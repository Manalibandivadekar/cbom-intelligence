"""CBOM Service constants file"""
import os

# Start OpenTelemetry Logging Configuration #
SERVICE_NAME = os.environ.get("SERVICE_NAME") or "cbom_service"
SERVICE_VERSION = os.environ.get("SERVICE_VERSION") or "v1.0"
SERVICE_ENVIRONMENT = os.environ.get("SERVICE_ENVIRONMENT") or "qa"
OTL_LOGGER_URL = os.environ.get("OTL_LOGGER_URL") or "http://10.189.140.90:4318/v1/logs"
ENBALE_LOGGER_SERVICE = os.environ.get("ENBALE_LOGGER_SERVICE", "false").lower() == "true"
# End OpenTelemetry Logging Configuration #

PORT = os.environ.get("SERVICE_PORT") or 8080

HTTPS_SERVICE = os.environ.get("HTTPS_SERVICE") or False
HTTPS_SERVICE_CERT_PATH = os.environ.get("HTTPS_SERVICE_CERT_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'toolservice.crt')
HTTPS_SERVICE_KEY_PATH = os.environ.get("HTTPS_SERVICE_KEY_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'server.key')

JWT_SECRET = os.environ.get("JWT_SECRET")
JWT_ALGORITHM = os.environ.get("JWT_ALGORITHM")

# CBOM Generation Configuration
CBOM_SPEC_VERSION = "1.6"
CBOM_FORMAT = "CycloneDX"
CBOM_SERIAL_NUMBER = "urn:uuid:"

# Security header configurations
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

# TLS/SSL configurations
TLS_VERSIONS = ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]

# Weak cryptographic indicators
WEAK_ALGORITHMS = ["MD5", "SHA1", "RC4", "3DES", "DES"]
WEAK_TLS_VERSIONS = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]
MINIMUM_KEY_SIZES = {
    "RSA": 2048,
    "DSA": 2048,
    "DH": 2048,
    "ECDSA": 256
}
