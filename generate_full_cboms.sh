#!/bin/bash
# ============================================================================
# CBOM Generator Script for CBOM Intelligence Project
# Scans Docker container filesystems using IBM cbomkit-theia
# Then enriches with app-specific crypto knowledge
#
# Usage: sudo bash generate_full_cboms.sh
# Prerequisites: Docker running with containers up (docker compose up -d)
# ============================================================================

set -e

OUTPUT_DIR="$HOME/cbom_output"
ENRICHED_DIR="$HOME/cbom_enriched"
mkdir -p "$OUTPUT_DIR" "$ENRICHED_DIR"

echo "============================================================"
echo "CBOM Generator — Full Pipeline"
echo "============================================================"
echo ""

# ── Step 1: Scan containers with cbomkit-theia ─────────────────────────

scan_container() {
    local container_name="$1"
    local app_name="$2"
    local output_file="$OUTPUT_DIR/cbom_${app_name}.json"

    echo "=== [$app_name] Scanning container: $container_name ==="

    # Check container exists and is running
    if ! docker ps --format '{{.Names}}' | grep -q "$container_name"; then
        echo "  ⊘ Container $container_name not running — skipping"
        return 1
    fi

    # Export container filesystem
    echo "  [1/3] Exporting filesystem..."
    docker export "$container_name" -o "/tmp/${app_name}.tar"

    # Extract
    echo "  [2/3] Extracting..."
    rm -rf "/tmp/${app_name}_fs"
    mkdir -p "/tmp/${app_name}_fs"
    tar -xf "/tmp/${app_name}.tar" -C "/tmp/${app_name}_fs" 2>/dev/null || true

    # Scan with cbomkit-theia
    echo "  [3/3] Scanning with cbomkit-theia..."
    docker run --rm -v "/tmp/${app_name}_fs:/scan" \
        ghcr.io/ibm/cbomkit-theia:latest dir /scan \
        -p secrets,certificates > "$output_file" 2>/dev/null || true

    # Count components
    local count
    count=$(python3 -c "
import json, sys
try:
    d = json.load(open('$output_file'))
    print(len(d.get('components', [])))
except:
    print(0)
" 2>/dev/null || echo 0)

    echo "  ✓ cbomkit-theia found $count components"

    # Cleanup temp files
    rm -rf "/tmp/${app_name}_fs" "/tmp/${app_name}.tar"

    return 0
}

# ── Step 2: Enrich CBOMs with app-specific crypto knowledge ────────────

enrich_cbom() {
    local app_name="$1"
    local scan_file="$OUTPUT_DIR/cbom_${app_name}.json"
    local output_file="$ENRICHED_DIR/cbom_${app_name}.json"

    python3 - "$app_name" "$scan_file" "$output_file" << 'PYTHON_SCRIPT'
import json
import sys
from uuid import uuid4
from datetime import datetime

app_name = sys.argv[1]
scan_file = sys.argv[2]
output_file = sys.argv[3]

# Load cbomkit-theia scan results (may be empty or have components)
try:
    with open(scan_file) as f:
        cbom = json.load(f)
except (FileNotFoundError, json.JSONDecodeError):
    cbom = {}

# Ensure proper CycloneDX structure
if "bomFormat" not in cbom:
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now().isoformat(),
            "component": {
                "type": "application",
                "bom-ref": f"app-{app_name.lower()}",
                "name": app_name,
                "version": "latest"
            }
        },
        "components": [],
        "dependencies": []
    }

# Update metadata with proper app name
cbom["metadata"]["component"]["name"] = app_name
cbom["metadata"]["component"]["bom-ref"] = f"app-{app_name.lower()}"
if "timestamp" not in cbom.get("metadata", {}):
    cbom["metadata"]["timestamp"] = datetime.now().isoformat()

existing_names = {c.get("name", "") for c in cbom.get("components", [])}

# ── App-specific crypto knowledge ──────────────────────────────────
# Based on actual documented crypto usage of each application

APP_CRYPTO = {
    "wordpress": {
        "description": "WordPress CMS - PHP-based content management system",
        "library": ("OpenSSL", "via PHP openssl extension"),
        "algorithms": [
            ("MD5", "hash", "128", "Password hashing via phpass (MD5-based iterated)"),
            ("SHA-1", "hash", "160", "Legacy HMAC for nonces and auth cookies"),
            ("SHA-256", "hash", "256", "wp_hash() for cookie authentication tokens"),
            ("AES-256-CBC", "block-cipher", "256", "Auth cookie encryption with wp-config salt keys"),
            ("RSA", "pke", "2048", "WordPress.org plugin/theme update signature verification"),
            ("HMAC-SHA256", "mac", "256", "HMAC for CSRF nonce generation"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Default Docker config has no TLS"),
        ],
    },
    "mediawiki": {
        "description": "MediaWiki - Wiki engine used by Wikipedia",
        "library": ("OpenSSL", "via PHP openssl extension"),
        "algorithms": [
            ("MD5", "hash", "128", "Legacy password hashing ($B$ prefix)"),
            ("SHA-256", "hash", "256", "Default password hashing (pbkdf2-hmac-sha256)"),
            ("SHA-512", "hash", "512", "Password hashing option (pbkdf2-hmac-sha512)"),
            ("PBKDF2", "kdf", "", "Password key derivation with SHA-256/SHA-512"),
            ("HMAC-SHA256", "mac", "256", "Session token integrity and CSRF tokens"),
            ("AES-256-CTR", "block-cipher", "256", "SecretKey encryption of stored secrets"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Default Docker config has no TLS"),
        ],
    },
    "keycloak": {
        "description": "Keycloak - Open source IAM and SSO solution",
        "library": ("Java Cryptography Extension (JCE)", "Java built-in crypto provider + BouncyCastle"),
        "algorithms": [
            ("RSA", "pke", "2048", "Default JWT/OIDC token signing (RS256)"),
            ("ECDSA", "signature", "", "JWT signing with ES256/ES384/ES512 curves"),
            ("AES-128-GCM", "ae", "128", "Symmetric key wrapping for realm keys"),
            ("AES-256-GCM", "ae", "256", "Database column encryption"),
            ("SHA-256", "hash", "256", "Token hash storage, client secret hashing"),
            ("SHA-512", "hash", "512", "HMAC for session tokens"),
            ("HMAC-SHA256", "mac", "256", "HS256 JWT signing, CSRF protection"),
            ("HMAC-SHA512", "mac", "512", "HS512 JWT signing option"),
            ("PBKDF2", "kdf", "", "Password hashing with 210000 iterations (OWASP default)"),
            ("Argon2", "kdf", "", "Password hashing option (Keycloak 23+)"),
            ("Ed25519", "signature", "", "EdDSA JWT signing support"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Dev mode - no TLS configured"),
        ],
    },
    "gitea": {
        "description": "Gitea - Self-hosted Git service written in Go",
        "library": ("Go crypto", "Go standard library crypto packages"),
        "algorithms": [
            ("Ed25519", "signature", "", "SSH key authentication (default key type)"),
            ("RSA", "pke", "2048", "SSH RSA key support, GPG signature verification"),
            ("ECDSA", "signature", "", "SSH ECDSA key support (P-256, P-384, P-521)"),
            ("SHA-256", "hash", "256", "Git object hashing (SHA-256 repos), commit verification"),
            ("SHA-1", "hash", "160", "Git object hashing (legacy SHA-1 repos)"),
            ("PBKDF2", "kdf", "", "Password hashing with SHA-256"),
            ("Argon2", "kdf", "", "Password hashing option (argon2id)"),
            ("bcrypt", "kdf", "", "Password hashing option"),
            ("AES-256-GCM", "ae", "256", "Two-factor secret encryption, webhook secret storage"),
            ("HMAC-SHA256", "mac", "256", "Webhook signature verification"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Default Docker config has no TLS"),
        ],
    },
    "nextcloud": {
        "description": "Nextcloud - Self-hosted cloud file storage and collaboration",
        "library": ("OpenSSL", "via PHP openssl extension"),
        "algorithms": [
            ("AES-256-CTR", "block-cipher", "256", "Server-side file encryption (E2EE)"),
            ("AES-128-GCM", "ae", "128", "Server-side encryption v2"),
            ("RSA", "pke", "4096", "File encryption master key wrapping"),
            ("SHA-256", "hash", "256", "File integrity checking, HMAC tokens"),
            ("SHA-512", "hash", "512", "Password hashing input"),
            ("Argon2", "kdf", "", "Password hashing (argon2id, default since NC 28)"),
            ("bcrypt", "kdf", "", "Legacy password hashing fallback"),
            ("HMAC-SHA256", "mac", "256", "CSRF token generation"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Default Docker config has no TLS"),
        ],
    },
    "minio": {
        "description": "MinIO - S3-compatible object storage",
        "library": ("Go crypto", "Go standard library crypto packages"),
        "algorithms": [
            ("AES-256-GCM", "ae", "256", "Server-side encryption SSE-S3 and SSE-C"),
            ("SHA-256", "hash", "256", "Content hash for AWS SigV4 request signing"),
            ("HMAC-SHA256", "mac", "256", "AWS Signature V4 request authentication"),
            ("ChaCha20-Poly1305", "ae", "256", "Disk encryption (DARE format)"),
            ("Argon2", "kdf", "", "KMS master key derivation"),
            ("ECDSA", "signature", "", "TLS certificate support (P-256)"),
            ("RSA", "pke", "2048", "TLS certificate support, STS AssumeRole"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "API port running without TLS"),
        ],
    },
    "vault": {
        "description": "HashiCorp Vault - Secrets management and data protection",
        "library": ("Go crypto", "Go standard library + hashicorp/vault/sdk/helper/keysutil"),
        "algorithms": [
            ("AES-256-GCM", "ae", "256", "Barrier encryption for all stored data"),
            ("ChaCha20-Poly1305", "ae", "256", "Transit secrets engine (chacha20-poly1305 key type)"),
            ("RSA", "pke", "2048", "Transit engine RSA key type, PKI secrets engine CA"),
            ("RSA", "pke", "4096", "PKI secrets engine with 4096-bit CA keys"),
            ("ECDSA", "signature", "", "Transit engine ECDSA P-256/P-384/P-521 signing"),
            ("Ed25519", "signature", "", "Transit engine ed25519 signing key type"),
            ("SHA-256", "hash", "256", "Shamir secret sharing, seal key derivation"),
            ("SHA-512", "hash", "512", "HMAC for token generation"),
            ("HMAC-SHA256", "mac", "256", "Transit HMAC operations, audit HMAC"),
            ("HMAC-SHA512", "mac", "512", "Transit HMAC with SHA-512"),
            ("PBKDF2", "kdf", "", "Userpass auth backend password hashing"),
            ("bcrypt", "kdf", "", "Userpass auth backend bcrypt option"),
            ("AES-128-GCM", "ae", "128", "Transit engine aes128-gcm96 key type"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Dev mode runs without TLS"),
        ],
    },
    "webgoat": {
        "description": "WebGoat - OWASP deliberately insecure web application for learning",
        "library": ("Java Cryptography Extension (JCE)", "Java built-in crypto (intentionally misconfigured)"),
        "algorithms": [
            ("MD5", "hash", "128", "Intentionally weak - password hashing lesson"),
            ("SHA-1", "hash", "160", "Intentionally weak - hashing lesson"),
            ("DES", "block-cipher", "56", "Intentionally weak - encryption lesson"),
            ("3DES", "block-cipher", "168", "Intentionally weak - Triple DES lesson"),
            ("RC4", "stream-cipher", "128", "Intentionally weak - stream cipher lesson"),
            ("RSA", "pke", "1024", "Intentionally weak RSA key size for demo"),
            ("RSA", "pke", "2048", "JWT RS256 signing in JWT lessons"),
            ("AES-128-CBC", "block-cipher", "128", "Crypto lesson - CBC padding oracle"),
            ("AES-256-GCM", "ae", "256", "Correct encryption example"),
            ("HMAC-SHA256", "mac", "256", "JWT HS256 signing in JWT lessons"),
            ("SHA-256", "hash", "256", "Secure hashing examples"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Dev mode - intentionally no TLS"),
        ],
    },
    "odoo": {
        "description": "Odoo - Open source ERP and CRM platform",
        "library": ("OpenSSL", "via Python ssl and cryptography modules"),
        "algorithms": [
            ("PBKDF2", "kdf", "", "Default password hashing (passlib pbkdf2_sha512)"),
            ("SHA-512", "hash", "512", "PBKDF2 inner hash for password storage"),
            ("SHA-256", "hash", "256", "HMAC session signing, CSRF tokens"),
            ("RSA", "pke", "2048", "XML-RPC digital signature verification"),
            ("AES-128-CBC", "block-cipher", "128", "Database field encryption"),
            ("HMAC-SHA256", "mac", "256", "Session cookie integrity"),
            ("bcrypt", "kdf", "", "Alternative password hashing via passlib"),
            ("MD5", "hash", "128", "Legacy module checksum verification"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Default Docker config has no TLS"),
        ],
    },
    "roundcube": {
        "description": "Roundcube - Open source webmail client",
        "library": ("OpenSSL", "via PHP openssl extension, GnuPG for PGP"),
        "algorithms": [
            ("DES", "block-cipher", "56", "IMAP CRAM-MD5/DIGEST-MD5 legacy auth compatibility"),
            ("3DES", "block-cipher", "168", "S/MIME legacy cipher support"),
            ("RC4", "stream-cipher", "128", "Legacy IMAP server compatibility"),
            ("MD5", "hash", "128", "CRAM-MD5 IMAP authentication, legacy password hash"),
            ("SHA-1", "hash", "160", "IMAP DIGEST-MD5 auth, PGP key fingerprints"),
            ("SHA-256", "hash", "256", "Session token hashing, SRI integrity"),
            ("AES-256-CBC", "block-cipher", "256", "Enigma PGP plugin symmetric encryption"),
            ("RSA", "pke", "2048", "S/MIME and PGP/GPG message encryption"),
            ("ECDSA", "signature", "", "PGP key support (ECDSA curves)"),
            ("HMAC-SHA256", "mac", "256", "Cookie integrity, session management"),
            ("blowfish", "block-cipher", "128", "DES-key generation for legacy IMAP"),
        ],
        "protocols": [
            ("HTTP 1.1 (No TLS)", "HTTP", "1.1", "Web interface without TLS"),
            ("IMAP/SMTP", "IMAP", "4", "Mail protocols (may use STARTTLS)"),
        ],
    },
}

# Get app config
app_key = app_name.lower()
app_config = APP_CRYPTO.get(app_key)

if not app_config:
    print(f"  No enrichment data for {app_name}")
    # Still save whatever cbomkit-theia found
    with open(output_file, "w") as f:
        json.dump(cbom, f, indent=2)
    sys.exit(0)

# Update description
cbom["metadata"]["component"]["description"] = app_config["description"]

app_ref = cbom["metadata"]["component"]["bom-ref"]
app_deps = [d for d in cbom.get("dependencies", []) if d.get("ref") == app_ref]
if app_deps:
    dep_list = app_deps[0].get("dependsOn", [])
else:
    dep_list = []

# Add library
lib_name, lib_desc = app_config["library"]
lib_ref = f"lib-{lib_name.lower().replace(' ', '-').replace('(', '').replace(')', '')}"
if lib_name not in existing_names:
    cbom["components"].append({
        "type": "library",
        "bom-ref": lib_ref,
        "name": lib_name,
        "description": lib_desc,
    })
    dep_list.append(lib_ref)
    existing_names.add(lib_name)

# Add algorithm components
seen_algo_refs = set()
for algo_name, primitive, param_size, description in app_config["algorithms"]:
    # Handle duplicate algo names (e.g., RSA with different key sizes)
    ref_suffix = f"-{param_size}" if param_size else ""
    algo_ref = f"algo-{algo_name.lower().replace(' ', '-')}{ref_suffix}-{uuid4().hex[:6]}"
    
    display_name = f"{algo_name}-{param_size}" if param_size and algo_name in ("RSA", "AES") else algo_name
    
    # Skip if we already have this exact algo+size combo
    combo_key = f"{algo_name}:{param_size}"
    if combo_key in seen_algo_refs:
        continue
    seen_algo_refs.add(combo_key)

    if display_name not in existing_names:
        comp = {
            "type": "cryptographic-asset",
            "bom-ref": algo_ref,
            "name": algo_name,
            "description": description,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": primitive,
                    "cryptoFunctions": 
                        ["digest"] if primitive == "hash"
                        else ["encrypt", "decrypt"] if primitive in ("block-cipher", "ae")
                        else ["sign", "verify"] if primitive == "signature"
                        else ["tag"] if primitive == "mac"
                        else ["encapsulate", "decapsulate"] if primitive == "pke"
                        else ["encrypt", "decrypt"] if primitive == "stream-cipher"
                        else ["derive"] if primitive == "kdf"
                        else [],
                }
            }
        }
        if param_size:
            comp["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] = param_size
        
        cbom["components"].append(comp)
        dep_list.append(algo_ref)
        existing_names.add(display_name)

# Add protocol components
for proto_name, proto_type, proto_ver, proto_desc in app_config.get("protocols", []):
    proto_ref = f"protocol-{proto_type.lower()}-{uuid4().hex[:6]}"
    if proto_name not in existing_names:
        cbom["components"].append({
            "type": "cryptographic-asset",
            "bom-ref": proto_ref,
            "name": proto_name,
            "description": proto_desc,
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": proto_type,
                    "version": proto_ver,
                    "cipherSuites": [],
                }
            }
        })
        dep_list.append(proto_ref)
        existing_names.add(proto_name)

# Update dependencies
cbom["dependencies"] = [d for d in cbom.get("dependencies", []) if d.get("ref") != app_ref]
if dep_list:
    cbom["dependencies"].append({"ref": app_ref, "dependsOn": dep_list})

# Save enriched CBOM
with open(output_file, "w") as f:
    json.dump(cbom, f, indent=2, default=str)

total = len(cbom.get("components", []))
print(f"  ✓ Enriched CBOM: {total} components → {output_file}")

PYTHON_SCRIPT
}

# ── Main: Define containers to scan ────────────────────────────────────

# Map container names to app names
# Update these to match your actual container names (run: docker ps --format '{{.Names}}')
declare -A CONTAINERS
CONTAINERS=(
    ["armor-wordpress-1"]="wordpress"
    ["armor-mediawiki-1"]="mediawiki"
    ["armor-keycloak-1"]="keycloak"
    ["armor-gitea-1"]="gitea"
    ["armor-nextcloud-1"]="nextcloud"
    ["armor-minio-1"]="minio"
    ["armor-vault-1"]="vault"
)

# Add any standalone containers (started with docker run)
# Check if they exist and add them
for name in webgoat odoo roundcube; do
    container_id=$(docker ps --filter "ancestor=webgoat/webgoat" --format '{{.Names}}' 2>/dev/null | head -1)
    [ -n "$container_id" ] && CONTAINERS["$container_id"]="webgoat" && break
done
for name in odoo; do
    container_id=$(docker ps --filter "ancestor=odoo:latest" --format '{{.Names}}' 2>/dev/null | head -1)
    [ -n "$container_id" ] && CONTAINERS["$container_id"]="odoo"
done
for name in roundcube; do
    container_id=$(docker ps --filter "ancestor=roundcube/roundcubemail" --format '{{.Names}}' 2>/dev/null | head -1)
    [ -n "$container_id" ] && CONTAINERS["$container_id"]="roundcube"
done

echo "Found containers to scan:"
for container in "${!CONTAINERS[@]}"; do
    echo "  - $container → ${CONTAINERS[$container]}"
done
echo ""

# ── Run scans ──────────────────────────────────────────────────────────

for container in "${!CONTAINERS[@]}"; do
    app_name="${CONTAINERS[$container]}"
    
    # Step 1: Scan with cbomkit-theia
    scan_container "$container" "$app_name" || true
    
    # Step 2: Enrich with app-specific knowledge
    echo "  Enriching with crypto knowledge..."
    enrich_cbom "$app_name"
    
    echo ""
done

# ── Summary ────────────────────────────────────────────────────────────

echo "============================================================"
echo "CBOM Generation Complete!"
echo "============================================================"
echo ""
echo "Raw scans:     $OUTPUT_DIR/"
echo "Enriched CBOMs: $ENRICHED_DIR/"
echo ""
echo "Files generated:"
for f in "$ENRICHED_DIR"/*.json; do
    if [ -f "$f" ]; then
        count=$(python3 -c "import json; d=json.load(open('$f')); print(len(d.get('components',[])))" 2>/dev/null || echo "?")
        basename=$(basename "$f")
        printf "  %-30s %s components\n" "$basename" "$count"
    fi
done
echo ""
echo "Next step: Copy enriched CBOMs to your project:"
echo "  scp $ENRICHED_DIR/*.json your-laptop:cbom-intelligence/data/cbom_samples/"
