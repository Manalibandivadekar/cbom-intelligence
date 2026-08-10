"""CBOM Generation Methods"""
import os
import shutil
import logging
import json
import socket
import subprocess
import requests
from datetime import datetime
from urllib.parse import urlparse
from uuid import uuid4
import nmap
import hashlib
import re
from bs4 import BeautifulSoup
from armortools.cbom.constants import (
    CBOM_SPEC_VERSION, CBOM_FORMAT, SECURITY_HEADERS, TLS_VERSIONS,
    WEAK_ALGORITHMS, WEAK_TLS_VERSIONS, MINIMUM_KEY_SIZES,
    OTL_LOGGER_URL, SERVICE_NAME, ENBALE_LOGGER_SERVICE
)
from armorutils.common_logging.otl_logging_wrapper import init_otel_logger, ServiceNameInjector, ScanIdInjector

logger = logging.getLogger(__name__)
logger.addHandler(logging.StreamHandler())
logger.setLevel(logging.DEBUG)

def setup_logging():
    # Configure root logger so all module loggers are captured by OTEL.
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)

    # Avoid duplicate handler attachment when setup is called more than once.
    root_logger.handlers.clear()

    # Console handler (local)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    root_logger.addHandler(console_handler)

    # Always apply structured formatter and filters so the log format is consistent
    # regardless of whether the OTEL logger service is enabled.
    structured_formatter = logging.Formatter(
        '[%(asctime)s] [service=%(service_name)s scan_id=%(scan_id)s method=%(funcName)s] %(levelname)s: %(message)s'
    )
    service_name_filter = ServiceNameInjector(SERVICE_NAME)
    scan_id_filter = ScanIdInjector()
    root_logger.addFilter(service_name_filter)
    root_logger.addFilter(scan_id_filter)
    for handler in root_logger.handlers:
        handler.addFilter(service_name_filter)
        handler.addFilter(scan_id_filter)
        handler.setFormatter(structured_formatter)

    # Initialize OTEL logging for root logger (sends all propagated logs to OpenTelemetry)
    print(f"ENBALE_LOGGER_SERVICE: {ENBALE_LOGGER_SERVICE}")
    if ENBALE_LOGGER_SERVICE:
        init_otel_logger(root_logger, OTL_LOGGER_URL, SERVICE_NAME)

    # Ensure cbom package loggers forward to root/OTEL instead of isolated StreamHandlers.
    for logger_name, logger_obj in logging.root.manager.loggerDict.items():
        if logger_name.startswith("armortools.cbom") and isinstance(logger_obj, logging.Logger):
            logger_obj.handlers.clear()
            logger_obj.propagate = True

    app_logger = logging.getLogger(SERVICE_NAME)
    app_logger.info(f"Logger initialized for {SERVICE_NAME}")

    return app_logger

def _to_json_safe(data):
    """Recursively convert values into JSON-serializable types.

    Handles common problematic types such as bytes, datetime, set, tuple,
    and nested dictionaries/lists.
    """
    if isinstance(data, dict):
        return {str(k): _to_json_safe(v) for k, v in data.items()}

    if isinstance(data, list):
        return [_to_json_safe(item) for item in data]

    if isinstance(data, tuple):
        return [_to_json_safe(item) for item in data]

    if isinstance(data, set):
        return [_to_json_safe(item) for item in data]

    if isinstance(data, bytes):
        # Try UTF-8 first, fallback to safe replacement for binary payloads
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.decode("utf-8", errors="replace")

    if isinstance(data, datetime):
        return data.isoformat()

    return data

def create_directory(armor_scan_id):
    """Create directory for CBOM output
    Args:
        armor_scan_id (str): Armor scan ID
    Returns:
        str: Directory path
    """
    try:
        logger.info("Creating directory for CBOM scan: %s", armor_scan_id, extra={"scan_id": armor_scan_id})
        directory = os.path.join(os.getcwd(), "cbomOutput", armor_scan_id)
        if not os.path.exists(directory):
            os.makedirs(directory)
        logger.info("Directory created: %s", directory, extra={"scan_id": armor_scan_id})
        return directory
    except Exception as e:
        logger.error("Error creating directory: %s", e, extra={"scan_id": armor_scan_id})
        raise ValueError("Error creating directory") from e


def get_health():
    """Get CBOM service health status
    Returns:
        dict: Health status information
    """
    try:
        # Check if required tools are available
        tools_status = {
            "nmap": check_tool_availability("nmap"),
        }
        
        all_tools_available = all(tool["available"] for tool in tools_status.values())
        
        return {
            "success": all_tools_available,
            "status": "healthy" if all_tools_available else "degraded",
            "message": "CBOM service is running",
            "tools": tools_status,
        }
    except Exception as e:
        logger.error("Error checking health: %s", e)
        return {
            "success": False,
            "status": "unhealthy",
            "message": str(e),
            "tools": {}
        }


def check_tool_availability(tool_name):
    """Check if a command-line tool is available
    Args:
        tool_name (str): Name of the tool
    Returns:
        dict: Dictionary with 'available' (bool) and 'version' (str) keys
    """
    try:
        # Check if tool exists
        result = subprocess.run(["which", tool_name], capture_output=True, text=True)
        if result.returncode != 0:
            return {"available": False, "version": None}
        
        # Try to get version
        version = None
        version_commands = ["--version", "-version", "-v"]
        
        for version_arg in version_commands:
            try:
                version_result = subprocess.run(
                    [tool_name, version_arg],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if version_result.returncode == 0:
                    # Get first non-empty line from output
                    output = version_result.stdout or version_result.stderr
                    for line in output.split('\n'):
                        line = line.strip()
                        if line:
                            version = line
                            break
                    break
            except Exception:
                continue
        
        return {"available": True, "version": version}
    except Exception:
        return {"available": False, "version": None}


def resolve_hostname(hostname, armor_scan_id):
    """Resolve hostname to IP address(es)
    Args:
        hostname (str): Target hostname
        armor_scan_id (str): Armor scan ID
    Returns:
        dict: Dictionary with 'primary_ip' and 'all_ips' list, or None if resolution fails
    """
    try:
        logger.info("Resolving hostname: %s", hostname, extra={"scan_id": armor_scan_id})
        # Get all IP addresses for the hostname using gethostbyname_ex
        # Returns tuple: (hostname, aliaslist, ipaddrlist)
        hostname_info = socket.gethostbyname_ex(hostname)
        all_ips = hostname_info[2]  # List of all IP addresses
        primary_ip = all_ips[0] if all_ips else None
        
        if primary_ip:
            logger.info("Resolved %s to %s (primary) [Total IPs: %d]", 
                       hostname, primary_ip, len(all_ips), extra={"scan_id": armor_scan_id})
            return {
                "primary_ip": primary_ip,
                "all_ips": all_ips
            }
        else:
            logger.error("No IP addresses found for hostname %s", hostname, extra={"scan_id": armor_scan_id})
            return None
    except socket.gaierror as e:
        logger.error("Failed to resolve hostname %s: %s", hostname, e, extra={"scan_id": armor_scan_id})
        return None
    except Exception as e:
        logger.error("Error resolving hostname %s: %s", hostname, e, extra={"scan_id": armor_scan_id})
        return None


def parse_url(url, armor_scan_id):
    """Parse and validate URL
    Args:
        url (str): Target URL
        armor_scan_id (str): Armor scan ID
    Returns:
        dict: Parsed URL components
    """
    try:
        logger.info("Parsing URL: %s", url, extra={"scan_id": armor_scan_id})
        parsed = urlparse(url)
        
        url_info = {
            "scheme": parsed.scheme,
            "hostname": parsed.hostname,
            "port": parsed.port or (443 if parsed.scheme == "https" else 80),
            "path": parsed.path or "/",
            "is_https": parsed.scheme == "https",
            "full_url": url
        }
        
        logger.info("URL parsed successfully", extra={"scan_id": armor_scan_id})
        return url_info
    except Exception as e:
        logger.error("Error parsing URL: %s", e, extra={"scan_id": armor_scan_id})
        return None


def analyze_http_headers(url, armor_scan_id):
    """Analyze HTTP security headers
    Args:
        url (str): Target URL
        armor_scan_id (str): Armor scan ID
    Returns:
        dict: Security headers analysis
    """
    try:
        logger.info("Analyzing HTTP headers for: %s", url, extra={"scan_id": armor_scan_id})
        response = requests.get(url, verify=False, timeout=30, allow_redirects=True)
        headers = response.headers
        
        security_headers_found = {}
        for header in SECURITY_HEADERS:
            if header in headers:
                security_headers_found[header] = headers[header]
        
        # Parse specific headers
        header_analysis = {
            "headers_found": security_headers_found,
            "hsts": parse_hsts_header(headers.get("Strict-Transport-Security")),
            "csp": parse_csp_header(headers.get("Content-Security-Policy")),
            "cookies": analyze_cookies(response.cookies)
        }
        
        logger.info("HTTP headers analyzed", extra={"scan_id": armor_scan_id})
        return header_analysis
    except Exception as e:
        logger.error("Error analyzing HTTP headers: %s", e, extra={"scan_id": armor_scan_id})
        return None


def parse_hsts_header(hsts_header):
    """Parse HSTS header
    Args:
        hsts_header (str): HSTS header value
    Returns:
        dict: Parsed HSTS configuration
    """
    try:
        if not hsts_header:
            return {"enabled": False}
        
        hsts_config = {"enabled": True}
        
        # Extract max-age
        max_age_match = re.search(r'max-age=(\d+)', hsts_header)
        if max_age_match:
            hsts_config["max_age"] = int(max_age_match.group(1))
        
        # Check for includeSubDomains
        hsts_config["include_subdomains"] = "includeSubDomains" in hsts_header
        
        # Check for preload
        hsts_config["preload"] = "preload" in hsts_header
        
        return hsts_config
    except Exception as e:
        logger.error("Error parsing HSTS header: %s", e)
        return {"enabled": False}


def parse_csp_header(csp_header):
    """Parse Content Security Policy header
    Args:
        csp_header (str): CSP header value
    Returns:
        dict: Parsed CSP configuration
    """
    try:
        if not csp_header:
            return {"enabled": False}
        
        csp_config = {"enabled": True, "directives": {}}
        
        # Parse CSP directives
        directives = csp_header.split(";")
        for directive in directives:
            directive = directive.strip()
            if directive:
                parts = directive.split(None, 1)
                if len(parts) == 2:
                    csp_config["directives"][parts[0]] = parts[1]
                else:
                    csp_config["directives"][parts[0]] = ""
        
        # Check for nonce usage
        csp_config["uses_nonce"] = "nonce-" in csp_header
        
        # Check for hash usage
        csp_config["uses_hash"] = "sha256-" in csp_header or "sha384-" in csp_header or "sha512-" in csp_header
        
        return csp_config
    except Exception as e:
        logger.error("Error parsing CSP header: %s", e)
        return {"enabled": False}


def analyze_cookies(cookies):
    """Analyze cookie security attributes
    Args:
        cookies: Cookie jar
    Returns:
        list: Cookie analysis results
    """
    try:
        cookie_analysis = []
        
        for cookie in cookies:
            cookie_info = {
                "name": cookie.name,
                "secure": cookie.secure,
                "httponly": cookie.has_nonstandard_attr("HttpOnly"),
                "samesite": cookie.get_nonstandard_attr("SameSite"),
                "domain": cookie.domain,
                "path": cookie.path
            }
            cookie_analysis.append(cookie_info)
        
        return cookie_analysis
    except Exception as e:
        logger.error("Error analyzing cookies: %s", e)
        return []


def perform_network_scan(target, armor_scan_id):
    """Perform network port and service discovery using nmap
    Args:
        target (str): Target host
        armor_scan_id (str): Armor scan ID
    Returns:
        dict: Scan results
    """
    try:
        logger.info("Starting network scan for %s", target, extra={"scan_id": armor_scan_id})
        
        nm = nmap.PortScanner()
        nm.scan(hosts=target, arguments='-sV -sC')
        
        scan_results = {
            "target": target,
            "scan_time": datetime.now().isoformat(),
            "hosts": {}
        }
        
        for host in nm.all_hosts():
            host_info = {
                "hostname": nm[host].hostname(),
                "state": nm[host].state(),
                "ports": []
            }
            
            for proto in nm[host].all_protocols():
                ports_list = nm[host][proto].keys()
                for port in ports_list:
                    port_info = {
                        "port": port,
                        "protocol": proto,
                        "state": nm[host][proto][port]['state'],
                        "service": nm[host][proto][port].get('name', ''),
                        "product": nm[host][proto][port].get('product', ''),
                        "version": nm[host][proto][port].get('version', '')
                    }
                    host_info["ports"].append(port_info)
            
            scan_results["hosts"][host] = host_info
        
        logger.info("Network scan completed", extra={"scan_id": armor_scan_id})
        return scan_results
    except Exception as e:
        logger.error("Error performing network scan: %s", e, extra={"scan_id": armor_scan_id})
        return None


def perform_tls_scan(host, armor_scan_id):
    """Perform TLS/SSL protocol and cipher enumeration
    Args:
        host (str): Target host
        armor_scan_id (str): Armor scan ID
    Returns:
        list: List of TLS scan results for each port with SSL/TLS
    """
    try:
        logger.info("Starting TLS scan for %s", host, extra={"scan_id": armor_scan_id})
        
        nm = nmap.PortScanner()
        nm.scan(hosts=host, arguments='--script ssl-enum-ciphers,ssl-cert')
        
        all_tls_results = []
        
        # Parse nmap script output
        if host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                ports_list = nm[host][proto].keys()
                
                # Iterate through all ports to find those with SSL/TLS scripts
                for port in ports_list:
                    port_data = nm[host][proto][port]
                    scripts = port_data.get('script', {})
                    
                    # Only process ports that have SSL/TLS script data
                    if 'ssl-enum-ciphers' in scripts or 'ssl-cert' in scripts:
                        tls_results = {
                            "host": host,
                            "port": port,
                            "protocols": [],
                            "cipher_suites": [],
                            "certificates": []
                        }
                        
                        # Parse SSL/TLS protocols and ciphers
                        if 'ssl-enum-ciphers' in scripts:
                            cipher_results = parse_ssl_enum_ciphers(scripts['ssl-enum-ciphers'])
                            tls_results["protocols"] = cipher_results.get("protocols", [])
                            tls_results["cipher_suites"] = cipher_results.get("cipher_suites", [])
                        
                        # Parse certificate information
                        if 'ssl-cert' in scripts:
                            tls_results["certificates"] = parse_ssl_cert(scripts['ssl-cert'])
                        
                        all_tls_results.append(tls_results)
        
        logger.info("TLS scan completed, found %d SSL/TLS enabled ports", len(all_tls_results), extra={"scan_id": armor_scan_id})
        return all_tls_results
    except Exception as e:
        logger.error("Error performing TLS scan: %s", e, extra={"scan_id": armor_scan_id})
        return None


def parse_ssl_enum_ciphers(cipher_data):
    """Parse SSL cipher enumeration data
    Args:
        cipher_data (str): Raw cipher data from nmap
    Returns:
        list: Parsed cipher suites with protocols
    """
    cipher_suites = []
    protocols = []
    
    try:
        # cipher_data is typically a multi-line string from nmap
        lines = cipher_data.split('\n')
        current_protocol = None
        
        for line in lines:
            line = line.strip()
            
            # Detect TLS/SSL protocol versions (e.g., "TLSv1.2:", "TLSv1.3:")
            for tls_version in TLS_VERSIONS:
                if tls_version.replace('.', '') in line or tls_version in line:
                    current_protocol = tls_version
                    if current_protocol not in protocols:
                        protocols.append(current_protocol)
                    break
            
            # Extract cipher suite names (typically indented lines with cipher names)
            # Common format: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
            if 'TLS_' in line or 'SSL_' in line:
                # Extract cipher name (usually before strength rating or dash)
                parts = line.split()
                for part in parts:
                    if 'TLS_' in part or 'SSL_' in part:
                        cipher_name = part.strip()
                        cipher_suites.append({
                            "name": cipher_name,
                            "protocol": current_protocol
                        })
                        break
        
        # Also store the raw data for reference
        return {
            "protocols": protocols,
            "cipher_suites": cipher_suites,
            "raw_data": cipher_data
        }
    
    except Exception as e:
        logger.error("Error parsing cipher data: %s", e)
        return {"protocols": [], "cipher_suites": [], "raw_data": cipher_data}


def parse_ssl_cert(cert_data):
    """Parse SSL certificate data
    Args:
        cert_data (str): Raw certificate data from nmap
    Returns:
        list: Parsed certificate information
    """
    certificates = []
    
    try:
        # cert_data is typically a multi-line string from nmap
        lines = cert_data.split('\n')
        current_cert = {}
        
        for line in lines:
            line = line.strip()
            
            # Extract subject information
            if 'Subject:' in line or 'subject:' in line:
                subject = line.split(':', 1)[1].strip() if ':' in line else ''
                current_cert['subject'] = subject
            
            # Extract issuer information
            if 'Issuer:' in line or 'issuer:' in line:
                issuer = line.split(':', 1)[1].strip() if ':' in line else ''
                current_cert['issuer'] = issuer
            
            # Extract Common Name
            if 'commonName=' in line or 'CN=' in line:
                if 'commonName=' in line:
                    cn = line.split('commonName=')[1].split('/')[0].split(',')[0].strip()
                else:
                    cn = line.split('CN=')[1].split('/')[0].split(',')[0].strip()
                current_cert['common_name'] = cn
            
            # Extract validity dates
            if 'Not valid before:' in line or 'notBefore=' in line:
                date_str = line.split(':', 1)[1].strip() if ':' in line else line.split('=')[1].strip()
                current_cert['not_before'] = date_str
            
            if 'Not valid after:' in line or 'notAfter=' in line:
                date_str = line.split(':', 1)[1].strip() if ':' in line else line.split('=')[1].strip()
                current_cert['not_after'] = date_str
            
            # Extract signature algorithm
            if 'Signature Algorithm:' in line or 'signatureAlgorithm:' in line:
                sig_alg = line.split(':', 1)[1].strip() if ':' in line else ''
                current_cert['signature_algorithm'] = sig_alg
            
            # Extract public key information
            if 'Public Key type:' in line or 'Subject Public Key Info:' in line:
                key_info = line.split(':', 1)[1].strip() if ':' in line else ''
                current_cert['public_key_type'] = key_info
            
            if 'Public Key bits:' in line or 'publicExponent:' in line:
                key_bits = line.split(':', 1)[1].strip() if ':' in line else ''
                current_cert['public_key_bits'] = key_bits
        
        # Add the parsed certificate if we found some data
        if current_cert:
            current_cert['format'] = 'X.509'
            current_cert['raw_data'] = cert_data
            certificates.append(current_cert)

        return certificates
    
    except Exception as e:
        logger.error("Error parsing certificate data: %s", e)
        return []


def perform_ssh_scan(host, armor_scan_id):
    """Perform SSH protocol and algorithm detection
    Args:
        host (str): Target host
        armor_scan_id (str): Armor scan ID
    Returns:
        list: List of SSH scan results for each port with SSH
    """
    try:
        logger.info("Starting SSH scan for %s", host, extra={"scan_id": armor_scan_id})
        
        nm = nmap.PortScanner()
        nm.scan(hosts=host, arguments='--script ssh2-enum-algos,ssh-hostkey')
        
        all_ssh_results = []
        
        # Parse nmap script output
        if host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                ports_list = nm[host][proto].keys()
                
                # Iterate through all ports to find those with SSH scripts
                for port_num in ports_list:
                    port_info = nm[host][proto][port_num]
                    scripts = port_info.get('script', {})
                    
                    # Only process ports that have SSH script data
                    if 'ssh2-enum-algos' in scripts or 'ssh-hostkey' in scripts:
                        ssh_results = {
                            "host": host,
                            "port": port_num,
                            "version": None,
                            "algorithms": {},
                            "host_keys": []
                        }
                        
                        # Extract SSH version from service detection
                        if 'product' in port_info:
                            ssh_results["version"] = port_info.get('product', '') + ' ' + port_info.get('version', '')
                            ssh_results["version"] = ssh_results["version"].strip()
                        elif 'name' in port_info:
                            ssh_results["version"] = port_info.get('name', '')
                        
                        # Parse SSH algorithms
                        if 'ssh2-enum-algos' in scripts:
                            ssh_results["algorithms"] = parse_ssh_algorithms(scripts['ssh2-enum-algos'])
                        
                        # Parse host keys from nmap
                        if 'ssh-hostkey' in scripts:
                            ssh_results["host_keys"] = parse_ssh_hostkeys(scripts['ssh-hostkey'])
                        
                        # If nmap didn't return host keys, use ssh-keyscan as fallback
                        if not ssh_results["host_keys"]:
                            logger.info("No host keys from nmap, trying ssh-keyscan fallback for port %s", port_num, extra={"scan_id": armor_scan_id})
                            ssh_results["host_keys"] = get_ssh_hostkeys_via_keyscan(host, port_num)
                        
                        all_ssh_results.append(ssh_results)
        
        logger.info("SSH scan completed, found %d SSH enabled ports", len(all_ssh_results), extra={"scan_id": armor_scan_id})
        return all_ssh_results
    except Exception as e:
        logger.error("Error performing SSH scan: %s", e, extra={"scan_id": armor_scan_id})
        return []


def parse_ssh_algorithms(algo_data):
    """Parse SSH algorithm data
    Args:
        algo_data (str): Raw algorithm data from nmap
    Returns:
        dict: Parsed SSH algorithms
    """
    algorithms = {
        "kex_algorithms": [],
        "encryption_algorithms": [],
        "mac_algorithms": [],
        "host_key_algorithms": []
    }
    
    try:
        # algo_data is typically a multi-line string from nmap
        lines = algo_data.split('\n')
        current_category = None
        
        for line in lines:
            line_stripped = line.strip()
            
            # Detect algorithm categories
            if 'kex_algorithms' in line.lower() or 'key exchange algorithms' in line.lower():
                current_category = 'kex_algorithms'
                continue
            elif 'encryption_algorithms' in line.lower() or 'encryption algorithms' in line.lower():
                current_category = 'encryption_algorithms'
                continue
            elif 'mac_algorithms' in line.lower() or 'mac algorithms' in line.lower():
                current_category = 'mac_algorithms'
                continue
            elif 'server_host_key_algorithms' in line.lower() or 'host key algorithms' in line.lower():
                current_category = 'host_key_algorithms'
                continue
            
            # Extract algorithm names (usually indented or start with specific patterns)
            if current_category and line_stripped:
                # Skip lines that are headers or separators
                if ':' in line_stripped and '(' not in line_stripped:
                    continue
                
                # Extract algorithm name (remove extra whitespace and special chars)
                algo_name = line_stripped
                
                # Clean up common nmap formatting
                if algo_name.startswith('(') and algo_name.endswith(')'):
                    algo_name = algo_name[1:-1]
                
                # Remove bullet points or numbering
                if algo_name and not any(header in algo_name.lower() for header in ['algorithms', 'none']):
                    algorithms[current_category].append(algo_name)
    except Exception as e:
        logger.error("Error parsing SSH algorithms: %s", e)
    return algorithms


def parse_ssh_hostkeys(hostkey_data):
    """Parse SSH host key data
    Args:
        hostkey_data (str): Raw host key data from nmap
    Returns:
        list: Parsed host keys
    """
    host_keys = []
    
    try:
        # hostkey_data is typically a multi-line string from nmap
        lines = hostkey_data.split('\n')
        current_key = {}
        
        for line in lines:
            line_stripped = line.strip()
            
            # Detect key type (RSA, ECDSA, ED25519, etc.)
            if any(key_type in line_stripped for key_type in ['RSA', 'ECDSA', 'ED25519', 'DSA', 'ssh-rsa', 'ssh-dss', 'ecdsa-sha2', 'ssh-ed25519']):
                # Save previous key if exists
                if current_key:
                    host_keys.append(current_key)
                
                current_key = {}
                
                # Extract key type
                for key_type in ['ssh-rsa', 'ssh-dss', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-ed25519']:
                    if key_type in line_stripped.lower():
                        current_key['type'] = key_type
                        break
                
                # Also check for simple type names
                if 'type' not in current_key:
                    for key_type in ['RSA', 'ECDSA', 'ED25519', 'DSA']:
                        if key_type in line_stripped:
                            current_key['type'] = key_type
                            break
            
            # Extract key bits/size
            if 'bits' in line_stripped.lower() or 'bit' in line_stripped.lower():
                # Try to extract number
                import re
                bits_match = re.search(r'(\d+)\s*bit', line_stripped, re.IGNORECASE)
                if bits_match:
                    current_key['bits'] = int(bits_match.group(1))
            
            # Extract fingerprint
            if 'fingerprint' in line_stripped.lower() or ':' in line_stripped:
                # Look for hex fingerprint pattern (e.g., aa:bb:cc:dd:...)
                import re
                fingerprint_match = re.search(r'([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}.*)', line_stripped, re.IGNORECASE)
                if fingerprint_match:
                    current_key['fingerprint'] = fingerprint_match.group(1).strip()
                # Also check for SHA256 fingerprints
                sha256_match = re.search(r'SHA256:([A-Za-z0-9+/=]+)', line_stripped)
                if sha256_match:
                    current_key['fingerprint_sha256'] = sha256_match.group(1).strip()
            
            # Extract key itself (base64 encoded public key)
            if line_stripped and not any(keyword in line_stripped.lower() for keyword in ['fingerprint', 'bits', 'key type']):
                # Check if it looks like a base64 key
                if len(line_stripped) > 50 and '=' in line_stripped[-5:]:
                    current_key['public_key'] = line_stripped
        
        # Add the last key
        if current_key:
            host_keys.append(current_key)
        return host_keys
    except Exception as e:
        logger.error("Error parsing SSH host keys: %s", e)
        return []


def get_ssh_hostkeys_via_keyscan(host, port=22):
    """Get SSH host keys using ssh-keyscan command
    Args:
        host (str): Target host
        port (int): SSH port
    Returns:
        list: Parsed host keys
    """
    import subprocess
    import hashlib
    import base64
    
    host_keys = []
    
    try:
        # Run ssh-keyscan to get host keys
        cmd = ['ssh-keyscan', '-t', 'rsa,ecdsa,ed25519', '-p', str(port), host]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        
        if result.returncode == 0 and result.stdout:
            lines = result.stdout.strip().split('\n')
            
            for line in lines:
                if not line or line.startswith('#'):
                    continue
                
                parts = line.split()
                if len(parts) >= 3:
                    # Format: hostname key-type base64-key
                    hostname = parts[0]
                    key_type = parts[1]
                    key_data = parts[2]
                    
                    # Calculate fingerprints
                    try:
                        key_bytes = base64.b64decode(key_data)
                        md5_hash = hashlib.md5(key_bytes).hexdigest()
                        md5_fingerprint = ':'.join([md5_hash[i:i+2] for i in range(0, len(md5_hash), 2)])
                        
                        sha256_hash = hashlib.sha256(key_bytes).digest()
                        sha256_fingerprint = base64.b64encode(sha256_hash).decode('utf-8').rstrip('=')
                    except:
                        md5_fingerprint = None
                        sha256_fingerprint = None
                    
                    # Determine key bits based on type
                    key_bits = None
                    if 'rsa' in key_type.lower():
                        # For RSA, we can estimate from key length
                        key_bits = len(key_data) * 6 // 8  # Rough estimate
                        if key_bits > 2000:
                            key_bits = 3072
                        elif key_bits > 1500:
                            key_bits = 2048
                        else:
                            key_bits = 1024
                    elif 'ecdsa' in key_type.lower():
                        if 'nistp256' in key_type.lower():
                            key_bits = 256
                        elif 'nistp384' in key_type.lower():
                            key_bits = 384
                        elif 'nistp521' in key_type.lower():
                            key_bits = 521
                    elif 'ed25519' in key_type.lower():
                        key_bits = 256
                    
                    host_key = {
                        'type': key_type,
                        'public_key': key_data
                    }
                    
                    if key_bits:
                        host_key['bits'] = key_bits
                    if md5_fingerprint:
                        host_key['fingerprint_md5'] = md5_fingerprint
                    if sha256_fingerprint:
                        host_key['fingerprint_sha256'] = sha256_fingerprint
                    
                    host_keys.append(host_key)
                    return host_keys
    except Exception as e:
        logger.error("Error parsing SSH host keys: %s", e)
        return []
    

def assess_crypto_security(crypto_type, value, context=None):
    """Assess cryptographic security based on known weak algorithms and standards
    Args:
        crypto_type (str): Type of crypto assessment ('algorithm', 'tls_version', 'key_size', 'cipher')
        value: Value to assess (algorithm name, version, key size, etc.)
        context (dict): Additional context for assessment
    Returns:
        dict: Security assessment with 'is_weak', 'severity', and 'reason'
    """
    assessment = {
        "is_weak": False,
        "severity": "info",
        "reason": ""
    }
    
    try:
        if crypto_type == "algorithm":
            # Check if algorithm contains weak cryptographic primitives
            for weak_algo in WEAK_ALGORITHMS:
                if weak_algo.upper() in str(value).upper():
                    assessment["is_weak"] = True
                    assessment["severity"] = "high" if weak_algo.upper() in ["MD5", "RC4", "DES"] else "medium"
                    assessment["reason"] = f"Uses weak cryptographic algorithm: {weak_algo}"
                    return assessment
        
        elif crypto_type == "tls_version":
            # Check for deprecated TLS/SSL versions
            if value in WEAK_TLS_VERSIONS:
                assessment["is_weak"] = True
                assessment["severity"] = "critical" if "SSL" in value else "high"
                assessment["reason"] = f"Uses deprecated TLS/SSL version: {value}"
                return assessment
        
        elif crypto_type == "key_size":
            # Check if key size meets minimum requirements
            if context and "key_type" in context:
                key_type = context["key_type"].upper()
                key_size = int(value) if value else 0
                
                for algo_type, min_size in MINIMUM_KEY_SIZES.items():
                    if algo_type in key_type:
                        if key_size < min_size:
                            assessment["is_weak"] = True
                            assessment["severity"] = "high"
                            assessment["reason"] = f"{key_type} key size {key_size} is below minimum recommended {min_size} bits"
                            return assessment
        
        elif crypto_type == "cipher":
            # Check cipher suite for weak components
            cipher_name = str(value).upper()
            for weak_algo in WEAK_ALGORITHMS:
                if weak_algo.upper() in cipher_name:
                    assessment["is_weak"] = True
                    assessment["severity"] = "high"
                    assessment["reason"] = f"Cipher suite uses weak algorithm: {weak_algo}"
                    return assessment
            
            # Check for export ciphers
            if "EXPORT" in cipher_name or "NULL" in cipher_name or "ANON" in cipher_name:
                assessment["is_weak"] = True
                assessment["severity"] = "critical"
                assessment["reason"] = "Cipher suite uses export-grade or null encryption"
                return assessment
    
    except Exception as e:
        logger.error("Error assessing crypto security: %s", e)
    
    return assessment


def detect_sri_hashes(url, armor_scan_id):
    """Detect Subresource Integrity (SRI) hashes
    Args:
        url (str): Target URL
        armor_scan_id (str): Armor scan ID
    Returns:
        list: SRI hash information
    """
    try:
        logger.info("Detecting SRI hashes for: %s", url, extra={"scan_id": armor_scan_id})
        
        response = requests.get(url, verify=False, timeout=30)
        soup = BeautifulSoup(response.content, 'html.parser')
        
        sri_resources = []
        
        # Find all script and link tags with integrity attribute
        for tag in soup.find_all(['script', 'link'], integrity=True):
            integrity = tag.get('integrity', '')
            src = tag.get('src') or tag.get('href')
            
            if integrity and src:
                # Parse integrity hash (format: sha384-base64hash)
                match = re.match(r'(sha256|sha384|sha512)-([\w+/=]+)', integrity)
                if match:
                    sri_info = {
                        "resource_url": src,
                        "resource_type": tag.name,
                        "algorithm": match.group(1).upper(),
                        "hash_value": match.group(2),
                        "crossorigin": tag.get('crossorigin', '')
                    }
                    sri_resources.append(sri_info)
        
        logger.info("SRI detection completed, found %d resources", len(sri_resources), extra={"scan_id": armor_scan_id})
        return sri_resources
    except Exception as e:
        logger.error("Error detecting SRI hashes: %s", e, extra={"scan_id": armor_scan_id})
        return []


def generate_cbom_structure(scan_id, target_info, discovery_results):
    """Generate CBOM structure in CycloneDX format
    Args:
        scan_id (str): Armor scan ID
        target_info (dict): Target information
        discovery_results (dict): All discovery results
    Returns:
        dict: CBOM structure
    """
    try:
        logger.info("Generating CBOM structure", extra={"scan_id": scan_id})
        
        cbom = {
            "bomFormat": CBOM_FORMAT,
            "specVersion": CBOM_SPEC_VERSION,
            "serialNumber": f"urn:uuid:{uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now().isoformat(),
                "tools": [
                    {
                        "vendor": "Armor",
                        "name": "CBOM Generator",
                        "version": "6.8"
                    }
                ],
                "component": {
                    "type": "application",
                    "name": target_info.get("name", "Unknown Application"),
                    "version": target_info.get("version", "Unknown Version")
                },
                "properties": []
            },
            "components": []
        }
        
        # Add target metadata
        if "url" in target_info:
            url_info = parse_url(target_info["url"], scan_id)
            if url_info:
                cbom["metadata"]["properties"].extend([
                    {"name": "target-url", "value": target_info["url"]},
                    {"name": "target-type", "value": "web-application"},
                    {"name": "url-scheme", "value": url_info["scheme"]},
                    {"name": "url-path", "value": url_info["path"]}
                ])
        
        # Add resolved IP if available
        if "resolved_ip" in discovery_results:
            cbom["metadata"]["properties"].append({
                "name": "resolved-ip",
                "value": discovery_results["resolved_ip"]
            })
        
        # Generate components from discovery results
        components = []
        
        # Add HTTP security headers as application component
        if "http_headers" in discovery_results:
            components.append(generate_http_security_component(discovery_results["http_headers"], target_info))
        
        # Add network services
        if "network_scan" in discovery_results:
            components.extend(generate_network_service_components(discovery_results["network_scan"]))
        
        # Add TLS/SSL components
        if "tls_scan" in discovery_results:
            components.extend(generate_tls_components(discovery_results["tls_scan"]))
        
        # Add SSH components
        if "ssh_scan" in discovery_results:
            components.extend(generate_ssh_components(discovery_results["ssh_scan"]))
        
        # Add SRI components
        if "sri_hashes" in discovery_results:
            components.extend(generate_sri_components(discovery_results["sri_hashes"]))
        
        cbom["components"] = components
        
        # Generate dependency relationships
        cbom["dependencies"] = generate_dependencies(discovery_results)
        
        logger.info("CBOM structure generated with %d components", len(components), extra={"scan_id": scan_id})
        return cbom
    except Exception as e:
        logger.error("Error generating CBOM structure: %s", e, extra={"scan_id": scan_id})
        return None


def generate_dependencies(discovery_results):
    """Generate dependency relationships between cryptographic components
    Args:
        discovery_results (dict): All discovery results
    Returns:
        list: List of dependency objects
    """
    dependencies = []
    
    try:
        # TLS dependencies: protocol depends on cipher suites and certificates
        if "tls_scan" in discovery_results:
            tls_data_list = discovery_results["tls_scan"]
            # Handle both list (new) and dict (old) formats for backward compatibility
            if not isinstance(tls_data_list, list):
                tls_data_list = [tls_data_list]
            
            for tls_data in tls_data_list:
                tls_ref = f"crypto/protocol/tls/{tls_data['host']}:{tls_data['port']}"
                depends_on = []
                
                # Add cipher suite dependencies
                for idx, cipher in enumerate(tls_data.get("cipher_suites", [])):
                    cipher_ref = f"crypto/algorithm/cipher/{cipher.get('name', f'cipher-{idx}')}"
                    depends_on.append(cipher_ref)
                
                # Add certificate dependencies
                for idx, cert in enumerate(tls_data.get("certificates", [])):
                    cert_ref = f"crypto/certificate/{tls_data['host']}:{tls_data['port']}/{idx}"
                    depends_on.append(cert_ref)
                
                if depends_on:
                    dependencies.append({
                        "ref": tls_ref,
                        "dependsOn": depends_on
                    })
                
                # Certificate provides support for TLS protocols
                for idx, cert in enumerate(tls_data.get("certificates", [])):
                    cert_ref = f"crypto/certificate/{tls_data['host']}:{tls_data['port']}/{idx}"
                    provides = []
                    
                    # Add protocols that this certificate supports
                    for protocol in tls_data.get("protocols", []):
                        provides.append(f"crypto/protocol/tls/{protocol}")
                    
                    if provides:
                        dependencies.append({
                            "ref": cert_ref,
                            "provides": provides
                        })
        
        # SSH dependencies: protocol depends on algorithms and host keys
        if "ssh_scan" in discovery_results:
            ssh_data_list = discovery_results["ssh_scan"]
            # Handle both list (new) and dict (old) formats for backward compatibility
            if not isinstance(ssh_data_list, list):
                ssh_data_list = [ssh_data_list]
            
            for ssh_data in ssh_data_list:
                ssh_ref = f"crypto/protocol/ssh/{ssh_data['host']}:{ssh_data['port']}"
                depends_on = []
                
                # Add algorithm dependencies
                algorithms = ssh_data.get("algorithms", {})
                for algo_type, algos in algorithms.items():
                    for algo in algos:
                        algo_ref = f"crypto/algorithm/{algo_type}/{algo}"
                        depends_on.append(algo_ref)
                
                # Add host key dependencies
                for idx, key in enumerate(ssh_data.get("host_keys", [])):
                    key_ref = f"crypto/key/ssh-hostkey/{ssh_data['host']}:{ssh_data['port']}/{idx}"
                    depends_on.append(key_ref)
                
                if depends_on:
                    dependencies.append({
                        "ref": ssh_ref,
                        "dependsOn": depends_on
                    })
                
                # SSH host keys provide support for SSH protocol
                for idx, key in enumerate(ssh_data.get("host_keys", [])):
                    key_ref = f"crypto/key/ssh-hostkey/{ssh_data['host']}:{ssh_data['port']}/{idx}"
                    provides = [ssh_ref]
                    
                    dependencies.append({
                        "ref": key_ref,
                        "provides": provides
                    })
        
    except Exception as e:
        logger.error("Error generating dependencies: %s", e)
    
    return dependencies


def generate_http_security_component(headers_data, target_info):
    """Generate HTTP security headers component
    Args:
        headers_data (dict): HTTP headers analysis
        target_info (dict): Target information
    Returns:
        dict: Component structure
    """
    try:
        properties = []
        
        # HSTS properties
        if headers_data.get("hsts", {}).get("enabled"):
            hsts = headers_data["hsts"]
            properties.extend([
                {"name": "hsts-enabled", "value": "true"},
                {"name": "hsts-max-age", "value": str(hsts.get("max_age", ""))},
                {"name": "hsts-include-subdomains", "value": str(hsts.get("include_subdomains", False)).lower()},
                {"name": "hsts-preload", "value": str(hsts.get("preload", False)).lower()}
            ])
        
        # CSP properties
        if headers_data.get("csp", {}).get("enabled"):
            csp = headers_data["csp"]
            properties.append({"name": "csp-enabled", "value": "true"})
            if "default-src" in csp.get("directives", {}):
                properties.append({"name": "csp-default-src", "value": csp["directives"]["default-src"]})
            properties.append({"name": "csp-uses-nonce", "value": str(csp.get("uses_nonce", False)).lower()})
            properties.append({"name": "csp-uses-hash", "value": str(csp.get("uses_hash", False)).lower()})
        
        # Other security headers
        for header, value in headers_data.get("headers_found", {}).items():
            if header not in ["Strict-Transport-Security", "Content-Security-Policy"]:
                properties.append({"name": header.lower(), "value": value})
        
        return {
            "type": "application",
            "bom-ref": f"webapp/{target_info.get('url', 'unknown')}",
            "name": f"Web Application - {target_info.get('url', 'unknown')}",
            "properties": properties
        }
    except Exception as e:
        logger.error("Error generating HTTP security component: %s", e)
        return {
            "type": "application",
            "bom-ref": f"webapp/{target_info.get('url', 'unknown')}",
            "name": f"Web Application - {target_info.get('url', 'unknown')}",
            "properties": []
        }


def generate_network_service_components(network_data):
    """Generate network service components
    Args:
        network_data (dict): Network scan results
    Returns:
        list: List of components
    """
    try:
        components = []
        
        for host, host_info in network_data.get("hosts", {}).items():
            for port_info in host_info.get("ports", []):
                component = {
                    "type": "application",
                    "bom-ref": f"service/{host}:{port_info['port']}",
                    "name": f"{port_info.get('service', 'unknown')} on port {port_info['port']}",
                    "properties": [
                        {"name": "port", "value": str(port_info['port'])},
                        {"name": "protocol", "value": port_info.get('protocol', 'tcp')},
                        {"name": "service-name", "value": port_info.get('service', '')},
                        {"name": "product", "value": port_info.get('product', '')},
                        {"name": "version", "value": port_info.get('version', '')},
                        {"name": "state", "value": port_info.get('state', '')}
                    ]
                }
                components.append(component)
        
        return components
    except Exception as e:
        logger.error("Error generating network service components: %s", e)
        return []


def generate_tls_components(tls_data):
    """Generate TLS/SSL cryptographic components
    Args:
        tls_data (list or dict): TLS scan results (list for multiple ports, dict for single port)
    Returns:
        list: List of components
    """
    try:
        components = []
        
        # Handle both list (new) and dict (old) formats for backward compatibility
        if not isinstance(tls_data, list):
            tls_data = [tls_data]
        
        for tls_result in tls_data:
            # TLS protocol component
            tls_component = {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/protocol/tls/{tls_result['host']}:{tls_result['port']}",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "properties": []
                    }
                }
            }
            
            # Add cipher suites if available
            if tls_result.get("cipher_suites"):
                tls_component["cryptoProperties"]["protocolProperties"]["cipherSuites"] = tls_result["cipher_suites"]
            
            # Security assessment for TLS protocols
            security_issues = []
            for protocol in tls_result.get("protocols", []):
                assessment = assess_crypto_security("tls_version", protocol)
                if assessment["is_weak"]:
                    security_issues.append({
                        "type": "weak-protocol",
                        "severity": assessment["severity"],
                        "description": assessment["reason"]
                    })
            
            if security_issues:
                tls_component["properties"] = tls_component.get("properties", [])
                tls_component["properties"].append({
                    "name": "security-findings",
                    "value": json.dumps(security_issues)
                })
            
            components.append(tls_component)
            
            # Create individual cipher suite components
            for idx, cipher in enumerate(tls_result.get("cipher_suites", [])):
                cipher_component = {
                    "type": "cryptographic-asset",
                    "bom-ref": f"crypto/algorithm/cipher/{cipher.get('name', f'cipher-{idx}')}",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "cipher",
                            "algorithmName": cipher.get("name", ""),
                            "properties": [
                                {"name": "protocol", "value": cipher.get("protocol", "")}
                            ]
                        }
                    }
                }
                
                # Security assessment for cipher suite
                cipher_assessment = assess_crypto_security("cipher", cipher.get("name", ""))
                if cipher_assessment["is_weak"]:
                    cipher_component["properties"] = [
                        {"name": "security-risk", "value": cipher_assessment["severity"]},
                        {"name": "security-reason", "value": cipher_assessment["reason"]}
                    ]
                
                components.append(cipher_component)
            
            # Certificate components
            for idx, cert in enumerate(tls_result.get("certificates", [])):
                cert_properties = {
                    "certificateFormat": "X.509"
                }
                
                # Add subject information
                if cert.get("subject"):
                    cert_properties["subject"] = cert["subject"]
                
                # Add issuer information
                if cert.get("issuer"):
                    cert_properties["issuer"] = cert["issuer"]
                
                # Add common name
                if cert.get("common_name"):
                    cert_properties["subjectCommonName"] = cert["common_name"]
                
                # Add validity dates
                if cert.get("not_before"):
                    cert_properties["notValidBefore"] = cert["not_before"]
                
                if cert.get("not_after"):
                    cert_properties["notValidAfter"] = cert["not_after"]
                
                # Add signature algorithm
                if cert.get("signature_algorithm"):
                    cert_properties["signatureAlgorithm"] = cert["signature_algorithm"]
                
                # Add public key information
                if cert.get("public_key_type"):
                    cert_properties["publicKeyType"] = cert["public_key_type"]
                
                if cert.get("public_key_bits"):
                    cert_properties["publicKeyBits"] = cert["public_key_bits"]
                
                cert_component = {
                    "type": "cryptographic-asset",
                    "bom-ref": f"crypto/certificate/{tls_result['host']}:{tls_result['port']}/{idx}",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": cert_properties
                    }
                }
                
                # Security assessments for certificate
                cert_security_issues = []
                
                # Check signature algorithm
                if cert.get("signature_algorithm"):
                    sig_assessment = assess_crypto_security("algorithm", cert["signature_algorithm"])
                    if sig_assessment["is_weak"]:
                        cert_security_issues.append({
                            "type": "weak-signature-algorithm",
                            "severity": sig_assessment["severity"],
                            "description": sig_assessment["reason"]
                        })
                
                # Check key size
                if cert.get("public_key_bits") and cert.get("public_key_type"):
                    key_assessment = assess_crypto_security(
                        "key_size",
                        cert["public_key_bits"],
                        {"key_type": cert["public_key_type"]}
                    )
                    if key_assessment["is_weak"]:
                        cert_security_issues.append({
                            "type": "weak-key-size",
                            "severity": key_assessment["severity"],
                            "description": key_assessment["reason"]
                        })
                
                # Add properties
                cert_component["properties"] = cert_component.get("properties", [])
                
                # Add raw certificate data if available
                if cert.get("raw_data"):
                    cert_component["properties"].append(
                        {"name": "raw-certificate-data", "value": cert["raw_data"][:500]}
                    )
                
                # Add security findings if any
                if cert_security_issues:
                    cert_component["properties"].append(
                        {"name": "security-findings", "value": json.dumps(cert_security_issues)}
                    )
                
                components.append(cert_component)
        
        return components
    except Exception as e:
        logger.error("Error generating TLS components: %s", e)
        return []


def generate_ssh_components(ssh_data):
    """Generate SSH cryptographic components
    Args:
        ssh_data (list or dict): SSH scan results (list for multiple ports, dict for single port)
    Returns:
        list: List of components
    """
    try:
        components = []
        
        # Handle both list (new) and dict (old) formats for backward compatibility
        if not isinstance(ssh_data, list):
            ssh_data = [ssh_data]
    
        for ssh_result in ssh_data:
            ssh_component = {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/protocol/ssh/{ssh_result['host']}:{ssh_result['port']}",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "ssh",
                        "version": ssh_result.get("version", "SSH-2.0"),
                        "properties": []
                    }
                }
            }
            
            # Add algorithm properties
            if ssh_result.get("algorithms"):
                for algo_type, algos in ssh_result["algorithms"].items():
                    if algos:
                        ssh_component["cryptoProperties"]["protocolProperties"]["properties"].append({
                            "name": algo_type.replace("_", "-"),
                            "value": ",".join(algos)
                        })
            
            # Add host keys
            if ssh_result.get("host_keys"):
                ssh_component["cryptoProperties"]["protocolProperties"]["host_keys"] = ssh_result["host_keys"]
            
            components.append(ssh_component)
            
            # Create individual algorithm components
            if ssh_result.get("algorithms"):
                for algo_type, algos in ssh_result["algorithms"].items():
                    for algo in algos:
                        algo_component = {
                            "type": "cryptographic-asset",
                            "bom-ref": f"crypto/algorithm/{algo_type}/{algo}",
                            "cryptoProperties": {
                                "assetType": "algorithm",
                                "algorithmProperties": {
                                    "primitive": algo_type.replace("_algorithms", "").replace("_", "-"),
                                    "algorithmName": algo,
                                    "properties": [
                                        {"name": "category", "value": algo_type}
                                    ]
                                }
                            }
                        }
                        
                        # Security assessment for SSH algorithm
                        algo_assessment = assess_crypto_security("algorithm", algo)
                        if algo_assessment["is_weak"]:
                            algo_component["properties"] = [
                                {"name": "security-risk", "value": algo_assessment["severity"]},
                                {"name": "security-reason", "value": algo_assessment["reason"]}
                            ]
                        
                        components.append(algo_component)
            
            # Create individual host key components
            for idx, key in enumerate(ssh_result.get("host_keys", [])):
                key_component = {
                    "type": "cryptographic-asset",
                    "bom-ref": f"crypto/key/ssh-hostkey/{ssh_result['host']}:{ssh_result['port']}/{idx}",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "public-key",
                            "algorithmRef": key.get("type", ""),
                            "properties": []
                        }
                    }
                }
                
                # Add key properties
                if key.get("bits"):
                    key_component["cryptoProperties"]["relatedCryptoMaterialProperties"]["properties"].append({
                        "name": "key-bits",
                        "value": str(key["bits"])
                    })
                
                if key.get("fingerprint_md5"):
                    key_component["cryptoProperties"]["relatedCryptoMaterialProperties"]["properties"].append({
                        "name": "fingerprint-md5",
                        "value": key["fingerprint_md5"]
                    })
                
                if key.get("fingerprint_sha256"):
                    key_component["cryptoProperties"]["relatedCryptoMaterialProperties"]["properties"].append({
                        "name": "fingerprint-sha256",
                        "value": key["fingerprint_sha256"]
                    })
                
                # Security assessment for key size
                key_security_issues = []
                if key.get("bits") and key.get("type"):
                    key_assessment = assess_crypto_security(
                        "key_size",
                        key["bits"],
                        {"key_type": key["type"]}
                    )
                    if key_assessment["is_weak"]:
                        key_security_issues.append({
                            "type": "weak-key-size",
                            "severity": key_assessment["severity"],
                            "description": key_assessment["reason"]
                        })
                
                # Add properties
                key_component["properties"] = key_component.get("properties", [])
                
                if key.get("public_key"):
                    key_component["properties"].append(
                        {"name": "public-key", "value": key["public_key"][:100]}
                    )
                
                if key_security_issues:
                    key_component["properties"].append(
                        {"name": "security-findings", "value": json.dumps(key_security_issues)}
                    )
                
                components.append(key_component)
        
        return components
    except Exception as e:
        logger.error("Error generating SSH components: %s", e)
        return []


def generate_sri_components(sri_data):
    """Generate SRI (Subresource Integrity) components
    Args:
        sri_data (list): SRI hash information
    Returns:
        list: List of components
    """
    try:
        components = []
        
        for sri_resource in sri_data:
            sri_component = {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/integrity/sri/{hashlib.md5(sri_resource['resource_url'].encode()).hexdigest()}",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "hash",
                        "algorithm": sri_resource["algorithm"],
                        "value": sri_resource["hash_value"]
                    }
                },
                "properties": [
                    {"name": "resource-url", "value": sri_resource["resource_url"]},
                    {"name": "resource-type", "value": sri_resource["resource_type"]},
                    {"name": "sri-verified", "value": "true"},
                    {"name": "crossorigin", "value": sri_resource.get("crossorigin", "")}
                ]
            }
            components.append(sri_component)
        
        return components
    except Exception as e:
        logger.error("Error generating SRI components: %s", e)
        return []


def save_cbom_report(scan_id, cbom_data, output_format="json"):
    """Save CBOM report to file
    Args:
        scan_id (str): Armor scan ID
        cbom_data (dict): CBOM data structure
        output_format (str): Output format (json, xml)
    Returns:
        tuple: (status, file_path or error message)
    """
    try:
        logger.info("Saving CBOM report for scan: %s", scan_id, extra={"scan_id": scan_id})
        
        directory = create_directory(scan_id)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if output_format == "json":
            file_path = os.path.join(directory, f"cbom_{scan_id}_{timestamp}.json")
            json_safe_cbom_data = _to_json_safe(cbom_data)
            with open(file_path, 'w') as f:
                json.dump(json_safe_cbom_data, f, indent=2, ensure_ascii=False)
        else:
            return False, f"Unsupported output format: {output_format}"
        
        logger.info("CBOM report saved to: %s", file_path, extra={"scan_id": scan_id})
        return True, file_path
    except Exception as e:
        logger.error("Error saving CBOM report: %s", e, extra={"scan_id": scan_id})
        return False, str(e)


def cleanup_scan_data(scan_id):
    """Clean up scan data and temporary files
    Args:
        scan_id (str): Armor scan ID
    Returns:
        bool: True if successful, False otherwise
    """
    try:
        logger.info("Cleaning up scan data for: %s", scan_id, extra={"scan_id": scan_id})
        
        directory = create_directory(scan_id)
        if os.path.exists(directory):
            # shutil.rmtree(directory)  # Commented out for initial phase, can be enabled later
            logger.info("Scan data cleaned up", extra={"scan_id": scan_id})
        return True
    except Exception as e:
        logger.error("Error cleaning up scan data: %s", e, extra={"scan_id": scan_id})
        return False
