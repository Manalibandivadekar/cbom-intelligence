"""
Standalone script to generate CBOMs for all Docker apps running on localhost.
Run this ON THE VM where the Docker containers are running.

Usage:
    python generate_cboms.py

Prerequisites:
    - nmap installed on the VM
    - Docker containers running (docker compose up -d)
    - pip install python-nmap requests beautifulsoup4 tinydb
"""

import os
import sys
import json
import logging
import socket
import subprocess
import re
import time
from datetime import datetime
from uuid import uuid4
from urllib.parse import urlparse

import nmap
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

# Suppress SSL warnings for self-signed certs
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
logger = logging.getLogger(__name__)

# ── Constants ──────────────────────────────────────────────────────────
CBOM_SPEC_VERSION = "1.6"
CBOM_FORMAT = "CycloneDX"

SECURITY_HEADERS = [
    "Strict-Transport-Security", "Content-Security-Policy",
    "X-Frame-Options", "X-Content-Type-Options",
    "Referrer-Policy", "Permissions-Policy",
]

WEAK_ALGORITHMS = ["MD5", "SHA1", "RC4", "3DES", "DES"]
WEAK_TLS_VERSIONS = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]

# ── Target apps running on localhost ───────────────────────────────────
TARGETS = [
    {"name": "WordPress", "version": "latest", "ip": "127.0.0.1", "port": 8081,
     "url": "http://localhost:8081"},
    {"name": "MediaWiki", "version": "latest", "ip": "127.0.0.1", "port": 8083,
     "url": "http://localhost:8083"},
    {"name": "Keycloak", "version": "latest", "ip": "127.0.0.1", "port": 8084,
     "url": "http://localhost:8084"},
    {"name": "Gitea", "version": "latest", "ip": "127.0.0.1", "port": 8085,
     "url": "http://localhost:8085"},
    {"name": "Nextcloud", "version": "latest", "ip": "127.0.0.1", "port": 8086,
     "url": "http://localhost:8086"},
    {"name": "MinIO", "version": "latest", "ip": "127.0.0.1", "port": 8087,
     "url": "http://localhost:8089"},
    {"name": "Vault", "version": "latest", "ip": "127.0.0.1", "port": 8200,
     "url": "http://localhost:8200"},
    {"name": "WebGoat", "version": "latest", "ip": "127.0.0.1", "port": 8080,
     "url": "http://localhost:8080/WebGoat"},
    {"name": "Odoo", "version": "latest", "ip": "127.0.0.1", "port": 8088,
     "url": "http://localhost:8088"},
    {"name": "Roundcube", "version": "latest", "ip": "127.0.0.1", "port": 8090,
     "url": "http://localhost:8090"},
]

OUTPUT_DIR = os.path.join(os.getcwd(), "cbom_output")


# ── Scanning functions (simplified from HPE methods.py) ────────────────

def check_port_open(host, port, timeout=3):
    """Quick check if a port is reachable."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def analyze_http_headers(url):
    """Analyze HTTP security headers."""
    try:
        response = requests.get(url, verify=False, timeout=15, allow_redirects=True)
        headers = response.headers
        found = {}
        for h in SECURITY_HEADERS:
            if h in headers:
                found[h] = headers[h]
        return {"headers_found": found, "status_code": response.status_code}
    except Exception as e:
        logger.warning(f"HTTP header analysis failed for {url}: {e}")
        return None


def perform_tls_scan(host, port):
    """Perform TLS/SSL cipher and certificate enumeration using nmap."""
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=host, ports=str(port),
                arguments='--script ssl-enum-ciphers,ssl-cert')

        results = []
        if host in nm.all_hosts():
            host_data = nm[host]
            for proto in host_data.all_protocols():
                for scanned_port in host_data[proto].keys():
                    port_data = host_data[proto][scanned_port]
                    scripts = port_data.get("script", {})
                    if scripts:
                        results.append({
                            "port": scanned_port,
                            "cipher_data": scripts.get("ssl-enum-ciphers", ""),
                            "cert_data": scripts.get("ssl-cert", ""),
                        })
        return results if results else None
    except Exception as e:
        logger.warning(f"TLS scan failed for {host}:{port}: {e}")
        return None


def perform_ssh_scan(host, port=22):
    """Perform SSH algorithm detection using nmap."""
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=host, ports=str(port),
                arguments='--script ssh2-enum-algos,ssh-hostkey')

        results = []
        if host in nm.all_hosts():
            host_data = nm[host]
            for proto in host_data.all_protocols():
                for scanned_port in host_data[proto].keys():
                    port_data = host_data[proto][scanned_port]
                    scripts = port_data.get("script", {})
                    if scripts:
                        results.append({
                            "port": scanned_port,
                            "algorithms": scripts.get("ssh2-enum-algos", ""),
                            "hostkeys": scripts.get("ssh-hostkey", ""),
                        })
        return results if results else None
    except Exception as e:
        logger.warning(f"SSH scan failed for {host}:{port}: {e}")
        return None


def perform_service_scan(host, port):
    """Quick service version scan using nmap."""
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=host, ports=str(port), arguments='-sV')
        if host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                port_data = nm[host][proto].get(port, {})
                return {
                    "service": port_data.get("name", "unknown"),
                    "product": port_data.get("product", ""),
                    "version": port_data.get("version", ""),
                    "state": port_data.get("state", "unknown"),
                }
        return None
    except Exception as e:
        logger.warning(f"Service scan failed for {host}:{port}: {e}")
        return None


def parse_cipher_suites(cipher_data):
    """Parse nmap ssl-enum-ciphers output into structured components."""
    components = []
    if not cipher_data:
        return components

    lines = cipher_data.split('\n')
    current_protocol = None

    for line in lines:
        line = line.strip()
        if not line:
            continue

        # Detect TLS version lines
        for ver in ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3",
                     "SSLv2", "SSLv3"]:
            if ver in line and ":" in line:
                current_protocol = ver
                # Add protocol component
                components.append({
                    "type": "cryptographic-asset",
                    "bom-ref": f"protocol-{ver}-{uuid4().hex[:8]}",
                    "name": f"{ver} Configuration",
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {
                            "type": "TLS" if "TLS" in ver else "SSL",
                            "version": ver.replace("TLSv", "").replace("SSLv", ""),
                            "cipherSuites": [],
                        }
                    }
                })
                break

        # Detect cipher suite lines
        if current_protocol and ("TLS_" in line or "SSL_" in line):
            cipher_name = line.split()[0] if line.split() else line
            # Add to the last protocol component's cipher suites
            for comp in reversed(components):
                if comp["cryptoProperties"]["assetType"] == "protocol":
                    comp["cryptoProperties"]["protocolProperties"]["cipherSuites"].append(
                        {"name": cipher_name}
                    )
                    break

            # Extract algorithm info from cipher name
            algo_parts = extract_algorithms_from_cipher(cipher_name)
            for algo in algo_parts:
                if not any(c["name"] == algo["name"] for c in components):
                    components.append(algo)

    return components


def extract_algorithms_from_cipher(cipher_name):
    """Extract individual algorithms from a cipher suite name."""
    algos = []
    name_upper = cipher_name.upper()

    algo_map = {
        "AES_256_GCM": ("AES-256-GCM", "ae", "256", "gcm"),
        "AES_128_GCM": ("AES-128-GCM", "ae", "128", "gcm"),
        "AES_256_CBC": ("AES-256-CBC", "block-cipher", "256", "cbc"),
        "AES_128_CBC": ("AES-128-CBC", "block-cipher", "128", "cbc"),
        "CHACHA20_POLY1305": ("ChaCha20-Poly1305", "ae", "256", ""),
        "3DES_EDE_CBC": ("3DES", "block-cipher", "168", "cbc"),
        "RC4_128": ("RC4", "stream-cipher", "128", ""),
        "DES_CBC": ("DES", "block-cipher", "56", "cbc"),
    }

    for pattern, (name, primitive, size, mode) in algo_map.items():
        if pattern in name_upper:
            algos.append({
                "type": "cryptographic-asset",
                "bom-ref": f"algo-{name.lower()}-{uuid4().hex[:8]}",
                "name": name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": primitive,
                        "parameterSetIdentifier": size,
                        "mode": mode,
                        "cryptoFunctions": ["encrypt", "decrypt"],
                    }
                }
            })

    # Key exchange algorithms
    kex_map = {
        "ECDHE": ("ECDH", "key-agree"),
        "DHE": ("DH", "key-agree"),
        "RSA": ("RSA", "pke"),
    }
    for pattern, (name, primitive) in kex_map.items():
        if pattern in name_upper:
            if not any(a["name"] == name for a in algos):
                algos.append({
                    "type": "cryptographic-asset",
                    "bom-ref": f"algo-{name.lower()}-{uuid4().hex[:8]}",
                    "name": name,
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": primitive,
                            "cryptoFunctions": ["encapsulate", "decapsulate"]
                                if primitive == "key-agree"
                                else ["sign", "verify", "encapsulate", "decapsulate"],
                        }
                    }
                })

    # Hash algorithms
    hash_map = {
        "SHA384": ("SHA-384", "384"),
        "SHA256": ("SHA-256", "256"),
        "SHA": ("SHA-1", "160"),
        "MD5": ("MD5", "128"),
    }
    for pattern, (name, size) in hash_map.items():
        if pattern in name_upper:
            if not any(a["name"] == name for a in algos):
                algos.append({
                    "type": "cryptographic-asset",
                    "bom-ref": f"algo-{name.lower()}-{uuid4().hex[:8]}",
                    "name": name,
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "hash",
                            "parameterSetIdentifier": size,
                            "cryptoFunctions": ["digest"],
                        }
                    }
                })

    # Signature algorithms
    sig_map = {"ECDSA": "ECDSA", "DSA": "DSA"}
    for pattern, name in sig_map.items():
        if pattern in name_upper and not any(a["name"] == name for a in algos):
            algos.append({
                "type": "cryptographic-asset",
                "bom-ref": f"algo-{name.lower()}-{uuid4().hex[:8]}",
                "name": name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "cryptoFunctions": ["sign", "verify"],
                    }
                }
            })

    return algos


def parse_cert_data(cert_data):
    """Parse nmap ssl-cert output into certificate component."""
    if not cert_data:
        return None

    cert = {
        "type": "cryptographic-asset",
        "bom-ref": f"cert-{uuid4().hex[:8]}",
        "name": "Server Certificate",
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {}
        }
    }

    props = cert["cryptoProperties"]["certificateProperties"]
    for line in cert_data.split('\n'):
        line = line.strip()
        if "Subject:" in line or "commonName" in line:
            match = re.search(r'commonName=([^\s/,]+)', line)
            if match:
                props["subjectName"] = f"CN={match.group(1)}"
                cert["name"] = f"Certificate: {match.group(1)}"
        elif "Issuer:" in line:
            match = re.search(r'commonName=([^\s/,]+)', line)
            if match:
                props["issuerName"] = f"CN={match.group(1)}"
        elif "Not valid before:" in line:
            match = re.search(r'Not valid before:\s*(.+)', line)
            if match:
                props["notValidBefore"] = match.group(1).strip()
        elif "Not valid after:" in line:
            match = re.search(r'Not valid after:\s*(.+)', line)
            if match:
                props["notValidAfter"] = match.group(1).strip()
        elif "sha-256" in line.lower() or "sha-1" in line.lower():
            pass  # fingerprints
        elif "Algorithm:" in line:
            match = re.search(r'Algorithm:\s*(\S+)', line)
            if match:
                props["signatureAlgorithmRef"] = match.group(1)

    return cert if props else None


def parse_ssh_data(ssh_scan_results):
    """Parse SSH scan results into CBOM components."""
    components = []
    if not ssh_scan_results:
        return components

    for result in ssh_scan_results:
        algo_data = result.get("algorithms", "")
        if not algo_data:
            continue

        port = result.get("port", 22)

        # SSH protocol component
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"protocol-ssh-port{port}-{uuid4().hex[:8]}",
            "name": f"SSH Configuration (port {port})",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "SSH",
                    "version": "2",
                }
            }
        })

        # Parse algorithm categories
        lines = algo_data.split('\n')
        current_category = None
        for line in lines:
            line = line.strip()
            if "kex_algorithms" in line:
                current_category = "key-agree"
            elif "encryption" in line:
                current_category = "block-cipher"
            elif "mac_algorithms" in line:
                current_category = "mac"
            elif "server_host_key" in line or "host_key" in line:
                current_category = "signature"
            elif line and current_category and not line.startswith("("):
                algo_name = line.rstrip(",").strip()
                if algo_name and not any(c["name"] == algo_name for c in components):
                    components.append({
                        "type": "cryptographic-asset",
                        "bom-ref": f"algo-ssh-{algo_name}-{uuid4().hex[:8]}",
                        "name": algo_name,
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": current_category,
                                "cryptoFunctions": ["encrypt", "decrypt"]
                                    if current_category == "block-cipher"
                                    else ["sign", "verify"]
                                    if current_category == "signature"
                                    else ["tag"]
                                    if current_category == "mac"
                                    else ["encapsulate", "decapsulate"],
                            }
                        }
                    })

    return components


def generate_http_crypto_components(http_data, service_info):
    """Infer cryptographic components from HTTP headers and service info.

    For plain-HTTP apps (no TLS), we can still detect:
    - The web server library and version
    - Whether HSTS is missing (indicating no TLS)
    - Cookie security attributes
    - CSP hash algorithms (sha256, sha384, etc.)
    - Known crypto usage by server type (Apache/nginx → OpenSSL, etc.)
    """
    components = []
    if not http_data and not service_info:
        return components

    # Detect server software → infer crypto library
    server_header = ""
    if http_data and http_data.get("headers_found"):
        server_header = http_data["headers_found"].get("Server", "")

    product = (service_info or {}).get("product", "") or server_header
    version = (service_info or {}).get("version", "")

    # Map known servers to their crypto libraries
    crypto_libs = {
        "Apache": ("OpenSSL", "Bundled via mod_ssl"),
        "nginx": ("OpenSSL", "Linked at build time"),
        "PHP": ("OpenSSL", "PHP openssl extension"),
        "Jetty": ("Java Cryptography (JCE)", "Java built-in"),
        "WildFly": ("Java Cryptography (JCE)", "Java built-in"),
        "Express": ("OpenSSL", "Node.js crypto module"),
        "Werkzeug": ("OpenSSL", "Python ssl module"),
        "Rocket": ("ring/rustls", "Rust crypto"),
    }

    for server_name, (lib_name, desc) in crypto_libs.items():
        if server_name.lower() in product.lower() or server_name.lower() in server_header.lower():
            components.append({
                "type": "library",
                "bom-ref": f"lib-{lib_name.lower().replace(' ', '-')}-{uuid4().hex[:8]}",
                "name": lib_name,
                "version": version,
                "description": f"{desc}. Detected via: {product} {version}".strip(),
            })
            break

    # No HTTPS → flag that the app uses plain HTTP (no transport encryption)
    if http_data and not any("Strict-Transport-Security" in k
                            for k in http_data.get("headers_found", {})):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"protocol-http-plain-{uuid4().hex[:8]}",
            "name": "HTTP (No TLS)",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "HTTP",
                    "version": "1.1",
                    "cipherSuites": [],
                }
            }
        })

    # Infer common crypto from well-known apps
    app_crypto = {
        "WordPress": [
            ("MD5", "hash", "128", "Password hashing (phpass/MD5 fallback)"),
            ("SHA-1", "hash", "160", "Legacy HMAC and nonce generation"),
            ("SHA-256", "hash", "256", "Cookie authentication tokens"),
            ("AES-256", "block-cipher", "256", "Auth cookie encryption (if salted)"),
            ("RSA", "pke", "2048", "Plugin/theme signature verification"),
        ],
        "MediaWiki": [
            ("MD5", "hash", "128", "Legacy password hashing"),
            ("SHA-256", "hash", "256", "HMAC-based session tokens"),
            ("PBKDF2", "kdf", "", "Password hashing (bcrypt/pbkdf2)"),
        ],
        "Keycloak": [
            ("RSA", "pke", "2048", "JWT/OIDC token signing"),
            ("ECDSA", "signature", "", "JWT ES256 signing support"),
            ("AES-128-GCM", "ae", "128", "Symmetric key wrapping"),
            ("SHA-256", "hash", "256", "Token hashing"),
            ("HMAC-SHA256", "mac", "256", "HMAC for session integrity"),
            ("PBKDF2", "kdf", "", "Password hashing"),
            ("Argon2", "kdf", "", "Password hashing (v23+)"),
        ],
        "Gitea": [
            ("Ed25519", "signature", "", "SSH key authentication"),
            ("RSA", "pke", "2048", "SSH RSA key support"),
            ("ECDSA", "signature", "", "SSH ECDSA key support"),
            ("SHA-256", "hash", "256", "Git object hashing"),
            ("PBKDF2", "kdf", "", "Password hashing"),
            ("AES-256-GCM", "ae", "256", "Secret encryption"),
        ],
        "Nextcloud": [
            ("AES-256-CTR", "block-cipher", "256", "Server-side file encryption"),
            ("RSA", "pke", "4096", "File encryption key wrapping"),
            ("SHA-256", "hash", "256", "File integrity checks"),
            ("Argon2", "kdf", "", "Password hashing"),
        ],
        "MinIO": [
            ("AES-256-GCM", "ae", "256", "Server-side encryption (SSE-S3)"),
            ("SHA-256", "hash", "256", "Content integrity (AWS SigV4)"),
            ("HMAC-SHA256", "mac", "256", "Request signing (AWS SigV4)"),
        ],
        "Vault": [
            ("AES-256-GCM", "ae", "256", "Barrier encryption"),
            ("ChaCha20-Poly1305", "ae", "256", "Transit engine option"),
            ("RSA", "pke", "2048", "PKI secrets engine"),
            ("ECDSA", "signature", "", "PKI/transit ECDSA support"),
            ("Ed25519", "signature", "", "Transit engine signing"),
            ("SHA-256", "hash", "256", "Seal/unseal key derivation"),
            ("HMAC-SHA256", "mac", "256", "HMAC transit operation"),
        ],
        "WebGoat": [
            ("MD5", "hash", "128", "Intentionally weak (teaching app)"),
            ("SHA-1", "hash", "160", "Intentionally weak (teaching app)"),
            ("DES", "block-cipher", "56", "Intentionally weak (teaching app)"),
            ("RSA", "pke", "1024", "Weak RSA demo (teaching app)"),
            ("AES-128-CBC", "block-cipher", "128", "Encryption lessons"),
        ],
        "Odoo": [
            ("PBKDF2", "kdf", "", "Password hashing"),
            ("SHA-256", "hash", "256", "HMAC session signing"),
            ("RSA", "pke", "2048", "XML-RPC signature verification"),
            ("AES-256-CBC", "block-cipher", "256", "Database encryption"),
        ],
        "Roundcube": [
            ("DES", "block-cipher", "56", "IMAP legacy compatibility"),
            ("3DES", "block-cipher", "168", "IMAP/SMTP legacy"),
            ("MD5", "hash", "128", "CRAM-MD5 IMAP auth"),
            ("SHA-256", "hash", "256", "Session token hashing"),
            ("AES-256", "block-cipher", "256", "Enigma plugin encryption"),
        ],
    }

    target_name = product
    for name, algos in app_crypto.items():
        if name.lower() in (service_info or {}).get("product", "").lower() \
           or name.lower() in server_header.lower():
            target_name = name
            break

    # Check if target name matches any known app
    for app_name, algos in app_crypto.items():
        if app_name.lower() in target_name.lower():
            for algo_name, primitive, param_size, description in algos:
                if not any(c.get("name") == algo_name for c in components):
                    comp = {
                        "type": "cryptographic-asset",
                        "bom-ref": f"algo-{algo_name.lower()}-{uuid4().hex[:8]}",
                        "name": algo_name,
                        "description": description,
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": primitive,
                                "cryptoFunctions": ["digest"] if primitive == "hash"
                                    else ["encrypt", "decrypt"] if primitive in ("block-cipher", "ae")
                                    else ["sign", "verify"] if primitive == "signature"
                                    else ["tag"] if primitive == "mac"
                                    else ["encapsulate", "decapsulate"] if primitive == "pke"
                                    else ["derive"] if primitive == "kdf"
                                    else [],
                            }
                        }
                    }
                    if param_size:
                        comp["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] = param_size
                    components.append(comp)
            break

    return components


def generate_cbom(target, discovery):
    """Generate a CycloneDX 1.6 CBOM from discovery results."""
    cbom = {
        "bomFormat": CBOM_FORMAT,
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now().isoformat(),
            "tools": [{"vendor": "HPE Armor", "name": "CBOM Generator", "version": "6.8"}],
            "component": {
                "type": "application",
                "bom-ref": f"app-{target['name'].lower().replace(' ', '-')}",
                "name": target["name"],
                "version": target.get("version", "unknown"),
            }
        },
        "components": [],
        "dependencies": [],
    }

    app_ref = cbom["metadata"]["component"]["bom-ref"]
    app_deps = []

    # Add TLS components
    if discovery.get("tls_scan"):
        for tls_result in discovery["tls_scan"]:
            cipher_components = parse_cipher_suites(tls_result.get("cipher_data", ""))
            for comp in cipher_components:
                cbom["components"].append(comp)
                if comp["cryptoProperties"]["assetType"] == "protocol":
                    app_deps.append(comp["bom-ref"])

            cert_comp = parse_cert_data(tls_result.get("cert_data", ""))
            if cert_comp:
                cbom["components"].append(cert_comp)
                app_deps.append(cert_comp["bom-ref"])

    # Add SSH components
    if discovery.get("ssh_scan"):
        ssh_components = parse_ssh_data(discovery["ssh_scan"])
        for comp in ssh_components:
            cbom["components"].append(comp)
            if comp["cryptoProperties"]["assetType"] == "protocol":
                app_deps.append(comp["bom-ref"])

    # Add HTTP-inferred crypto components (works for plain HTTP apps too)
    http_components = generate_http_crypto_components(
        discovery.get("http_headers"),
        discovery.get("service_info"),
    )
    # Also try matching by target name if service detection didn't identify the app
    if not http_components or len(http_components) <= 2:
        # Pass target name as service_info fallback
        http_components = generate_http_crypto_components(
            discovery.get("http_headers"),
            {"product": target["name"], "version": target.get("version", "")},
        )
    for comp in http_components:
        if not any(c.get("name") == comp.get("name") for c in cbom["components"]):
            cbom["components"].append(comp)
            app_deps.append(comp.get("bom-ref", ""))

    # Add service info as library component
    if discovery.get("service_info"):
        svc = discovery["service_info"]
        if svc.get("product"):
            lib_ref = f"lib-{svc['product'].lower().replace(' ', '-')}-{uuid4().hex[:8]}"
            if not any(c.get("name") == svc["product"] for c in cbom["components"]):
                lib_comp = {
                    "type": "library",
                    "bom-ref": lib_ref,
                    "name": svc.get("product", "Unknown"),
                    "version": svc.get("version", ""),
                    "description": f"Detected service: {svc.get('service', '')}",
                }
                cbom["components"].append(lib_comp)
                app_deps.append(lib_ref)

    # Add dependencies
    if app_deps:
        cbom["dependencies"].append({"ref": app_ref, "dependsOn": app_deps})

    return cbom


def scan_target(target):
    """Run all discovery scans on a single target."""
    host = target["ip"]
    port = target["port"]
    url = target.get("url", "")
    name = target["name"]

    logger.info(f"{'='*60}")
    logger.info(f"Scanning: {name} at {host}:{port}")
    logger.info(f"{'='*60}")

    # Check if port is open
    if not check_port_open(host, port):
        logger.warning(f"  Port {port} not reachable for {name} — skipping")
        return None

    discovery = {}

    # 1. HTTP headers
    if url:
        logger.info(f"  [1/4] HTTP header analysis...")
        headers = analyze_http_headers(url)
        if headers:
            discovery["http_headers"] = headers

    # 2. Service detection
    logger.info(f"  [2/4] Service detection...")
    svc = perform_service_scan(host, port)
    if svc:
        discovery["service_info"] = svc

    # 3. TLS scan
    logger.info(f"  [3/4] TLS/SSL cipher scan...")
    tls = perform_tls_scan(host, port)
    if tls:
        discovery["tls_scan"] = tls

    # 4. SSH scan (check port 22 on the container's mapped SSH port if any)
    logger.info(f"  [4/4] SSH scan (port 22)...")
    if port == 22 or name == "Gitea":
        ssh_port = 22 if port == 22 else 2222  # Gitea maps SSH to 22 inside
        if check_port_open(host, ssh_port):
            ssh = perform_ssh_scan(host, ssh_port)
            if ssh:
                discovery["ssh_scan"] = ssh

    return discovery


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    logger.info(f"CBOM Generator — scanning {len(TARGETS)} targets")
    logger.info(f"Output directory: {OUTPUT_DIR}\n")

    results_summary = []

    for target in TARGETS:
        name = target["name"]

        try:
            discovery = scan_target(target)

            if not discovery:
                results_summary.append({"name": name, "status": "SKIPPED", "components": 0})
                continue

            # Generate CBOM
            cbom = generate_cbom(target, discovery)
            component_count = len(cbom.get("components", []))

            # Save to file
            filename = f"cbom_{name.lower().replace(' ', '_')}.json"
            filepath = os.path.join(OUTPUT_DIR, filename)
            with open(filepath, "w") as f:
                json.dump(cbom, f, indent=2, default=str)

            logger.info(f"  ✓ Saved {filename} ({component_count} components)")
            results_summary.append({"name": name, "status": "OK", "components": component_count,
                                    "file": filename})

        except Exception as e:
            logger.error(f"  ✗ Error scanning {name}: {e}")
            results_summary.append({"name": name, "status": "ERROR", "components": 0})

    # Print summary
    print(f"\n{'='*60}")
    print("CBOM Generation Summary")
    print(f"{'='*60}")
    for r in results_summary:
        status = r["status"]
        icon = "✓" if status == "OK" else ("⊘" if status == "SKIPPED" else "✗")
        print(f"  {icon} {r['name']:15s}  {status:8s}  {r['components']} components")

    print(f"\nCBOM files saved to: {OUTPUT_DIR}/")
    print(f"Copy them to your project: cp {OUTPUT_DIR}/*.json data/cbom_samples/")


if __name__ == "__main__":
    main()
