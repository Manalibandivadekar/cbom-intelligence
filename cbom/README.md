# CBOM Generation Microservice 🔐

CBOM (Cryptographic Bill of Materials) Generation is a comprehensive cryptographic asset discovery and documentation platform integrated into the Armor platform. This service provides automated discovery and cataloging of cryptographic assets including protocols, certificates, algorithms, and security configurations.

## Overview

This service provides a REST API that performs cryptographic asset discovery through multiple methods including network scanning, web application analysis, TLS/SSL enumeration, SSH detection, and certificate discovery. It generates standardized CBOM reports in CycloneDX format.

## Features

- **Multi-Method Discovery**: Network scanning, web analysis, TLS/SSL, SSH, and certificate discovery
- **Comprehensive Asset Detection**:
  - TLS/SSL protocols and cipher suites
  - X.509 certificates and certificate chains
  - SSH protocols and algorithms
  - HTTP security headers (HSTS, CSP, etc.)
  - Subresource Integrity (SRI) hashes
  - Cryptographic algorithms in use
- **Standardized Output**: CycloneDX 1.5 format for CBOM generation
- **RESTful API**: Full API for scan lifecycle management
- **Health Monitoring**: Built-in health checks and status endpoints

## Project Structure

The primary directory is **`cbom`**, containing Python services and configuration files.

| File Name | Description |
| :--- | :--- |
| **`__init__.py`** | Marks the directory as a Python package. |
| **`constants.py`** | Configuration constants including service settings, environment variables, JWT settings, CBOM specifications, and cryptographic asset type definitions. |
| **`controller.py`** | Core business logic for CBOM scan lifecycle management including setup, configuration, discovery orchestration, CBOM generation, status tracking, and cleanup. |
| **`methods.py`** | Helper functions for cryptographic asset discovery including network scanning, TLS/SSL analysis, SSH detection, certificate parsing, HTTP header analysis, SRI detection, and CBOM structure generation. |
| **`service.py`** | Flask web service providing RESTful API endpoints with JWT authentication. Entry point for the application. |
| **`README.md`** | Main documentation file for the project. |
| **`db.json`** | TinyDB database file storing scan metadata and status (auto-generated). |
| **`ecosystem.json`** | PM2 process manager configuration. |

## Running the Service

### Option 1: Direct Python Execution

```bash
# Navigate to the cbom directory
cd /home/armor/armor/orchestrator/armortools/armortools/cbom

# Run the service
python service.py
```

### Option 2: Using PM2 Process Manager

```bash
# Start the service with PM2
pm2 start ecosystem.json

# Check status
pm2 status

# View logs
pm2 logs cbom-app

# Stop the service
pm2 stop cbom-app

# Restart the service
pm2 restart cbom-app
```

## Discovery Methods

### Supported Discovery Methods

1. **network_scan**: Network port and service discovery using nmap
2. **web_analysis**: HTTP/HTTPS web application security analysis
3. **tls_scan**: TLS/SSL protocol, cipher, and certificate enumeration
4. **ssh_scan**: SSH protocol and algorithm detection
5. **certificate**: X.509 certificate discovery and validation

### Discovery Outputs

Each discovery method populates specific sections of the CBOM:

- **Hostname Resolution**: IP address mapping
- **Network Services**: Open ports, service identification
- **TLS/SSL**: Protocol versions, cipher suites, certificates
- **SSH**: Protocol version, algorithms, host keys
- **HTTP Headers**: HSTS, CSP, security headers
- **Certificates**: X.509 details, validity, chains
- **SRI**: Subresource integrity hashes
- **Algorithms**: Cryptographic primitives in use

## CBOM Structure

The service generates CBOM reports following the CycloneDX 1.6 specification:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:<uuid>",
  "version": 1,
  "metadata": {
    "timestamp": "2024-02-11T12:00:00Z",
    "tools": [...],
    "component": {...},
    "properties": [...]
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/protocol/tls/<host>:<port>",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {...}
      }
    }
  ]
}
```

### Cryptographic Asset Types

- **protocol**: TLS, SSH, HTTPS protocols
- **certificate**: X.509 certificates
- **algorithm**: Block ciphers, hash functions, key agreement algorithms
- **related-crypto-material**: Public/private keys, hashes, integrity data

## Dependencies

### Required Tools

The service requires the following command-line tools:
- **nmap**: Network scanning and service detection
- **openssl**: TLS/SSL analysis
- **curl**: HTTP/HTTPS requests

### Python Packages

- `flask`: Web framework
- `tinydb`: Lightweight database
- `python-nmap`: Nmap Python wrapper
- `requests`: HTTP client
- `beautifulsoup4`: HTML parsing
- `PyJWT`: JWT authentication
- `armorutils`: Armor utility libraries

## Monitoring

### Health Endpoints

The service provides health check endpoints to monitor:
- Service availability
- Tool availability (nmap, openssl, curl)
- Supported discovery methods
- Service version

### Status Tracking

Each scan is tracked with:
- Setup time
- Last update time
- Completion time
- Current status
- Error information (if any)

## Error Handling

The service provides comprehensive error handling:
- Input validation
- Tool availability checks
- Discovery method validation
- CBOM generation validation
- File system error handling

## Output Files

Generated files are stored in: `cbomOutput/<scan_id>/`

File naming convention: `cbom_<scan_id>_<timestamp>.json`

## Usage Example

### Complete Workflow

```bash
# 1. Setup scan
curl -X POST http://localhost:8447/cbom/scan \
  -H "Authorization: Bearer <token>" \
  -F 'scan_information={
    "armor_scan_id": "test_001",
    "target": {
      "name": "TestApp",
      "url": "https://example.com",
      "hostname": "example.com",
      "ports": "22,80,443"
    },
    "discovery_methods": ["web_analysis", "tls_scan"]
  }'

# 2. Start scan
curl -X POST http://localhost:8447/cbom/scan/test_001 \
  -H "Authorization: Bearer <token>"

# 3. Check status
curl -X GET http://localhost:8447/cbom/scan/test_001/status \
  -H "Authorization: Bearer <token>"

# 4. Download report
curl -X GET http://localhost:8447/cbom/scan/test_001/report \
  -H "Authorization: Bearer <token>" \
  -o cbom_report.json
```

## Development

### Adding New Discovery Methods

1. Implement discovery function in `methods.py`
2. Add method to `SUPPORTED_DISCOVERY_METHODS` in `constants.py`
3. Update `perform_discovery()` in `controller.py`
4. Add component generation function for CBOM mapping

### Testing

Test individual endpoints using curl or Postman with valid JWT tokens.

## Future Enhancements

- Certificate chain validation
- Weak cryptography detection and reporting
- Quantum-readiness assessment
- Integration with vulnerability databases
- Automated remediation suggestions
- Support for additional output formats (XML, HTML)