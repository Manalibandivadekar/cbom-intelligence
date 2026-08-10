"""CBOM Web Service - RESTful API for Cryptographic Bill of Materials Generation"""
from flask import Flask, request, jsonify, send_file
import logging
import json
import jwt
import threading
from functools import wraps
from armortools.cbom import controller
from armorutils.sut_check import check_access
from armortools.cbom.constants import (
    PORT, HTTPS_SERVICE, HTTPS_SERVICE_CERT_PATH, HTTPS_SERVICE_KEY_PATH,
    JWT_SECRET, JWT_ALGORITHM, SERVICE_NAME, SERVICE_VERSION,
    SERVICE_ENVIRONMENT
)
from armorutils.armor_config import unset_proxy
from armortools.cbom.methods import setup_logging


def jwt_required(f):
    """JWT authentication decorator"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing token"}), 401
        token = auth_header.split(" ")[1]
        try:
            jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM], leeway=60)
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401
        return f(*args, **kwargs)
    return decorated_function


def create_app():
    """Create Flask application"""
    app = Flask(__name__)

    @app.route("/general/sut", methods=["POST"])
    @jwt_required
    def check_sut():
        """Check System Under Test accessibility"""
        target_data = {
            "ip": request.form.get("ip"),
            "port": request.form.get("port"),
            "start_url": request.form.get("url")
        }
        print(f"Target data: {target_data}, calling check_access")
        status, ports = check_access(target_data)
        return jsonify({"success": status, "ports": ports})

    @app.route("/cbom/health", methods=["GET"])
    @jwt_required
    def health_check():
        """Health check endpoint"""
        status, message = controller.get_health()
        return jsonify(message)

    @app.route("/cbom/scan", methods=["POST"])
    @jwt_required
    def setup():
        """Setup CBOM scan
        
        Expected form data:
        - scan_information: JSON string with scan configuration
    
        """
        try:
            scan_information = json.loads(request.form.get("scan_information"))
            status, message = controller.setup(scan_information)
            if status:
                return jsonify({
                    "success": True,
                    "message": message,
                    "scan_id": scan_information["armor_scan_id"]
                })
            else:
                return jsonify({"success": False, "message": message})
        
        except json.JSONDecodeError as e:
            return jsonify({"success": False, "message": f"Invalid JSON: {str(e)}"})
        except Exception as e:
            return jsonify({"success": False, "message": f"Error: {str(e)}"})

    @app.route("/cbom/scan/<scan_id>", methods=["POST"])
    @jwt_required
    def start_scan(scan_id):
        """Start CBOM discovery for a configured scan
        """
        def run_scan_async(scan_id):
            """Background task to run the scan"""
            try:
                logger.info(f"Starting background scan for scan_id: {scan_id}")
                status, message = controller.config(scan_id)
                if status:
                    logger.info(f"Scan completed successfully for scan_id: {scan_id}")
                else:
                    logger.error(f"Scan failed for scan_id: {scan_id}: {message}")
            except Exception as e:
                logger.error(f"Error in background scan for scan_id: {scan_id}: {str(e)}")
        
        try:
            # Start the scan in a background thread
            scan_thread = threading.Thread(target=run_scan_async, args=(scan_id,))
            scan_thread.daemon = True  # Thread will terminate when main program exits
            scan_thread.start()
            
            # Return immediately with success response
            return jsonify({
                "success": True,
                "message": f"CBOM scan started successfully for scan_id: {scan_id}",
                "scan_id": scan_id,
                "status": "inprogress"
            })
        
        except Exception as e:
            logger.error(f"Error starting scan thread for scan_id: {scan_id}: {str(e)}")
            return jsonify({
                "success": False,
                "status": "Failed",
                "message": f"Failed to start scan: {str(e)}"
            })

    @app.route("/cbom/scan/<scan_id>", methods=["GET"])
    @jwt_required
    def get_status(scan_id):
        """Get scan status and information"""
        status, scan_info = controller.get_status(scan_id)
        
        if status:
            return jsonify({"success": True, "data": scan_info})
        else:
            return jsonify({"success": False, "message": scan_info.get("error", "Unknown error")})

    @app.route("/cbom/scan/<scan_id>/report", methods=["POST"])
    @jwt_required
    def generate_report(scan_id):
        """Generate CBOM report for a completed scan"""
        status, message = controller.generate_report(scan_id)
        
        if status:
            return jsonify({"success": True, "message": message})
        else:
            return jsonify({"success": False, "message": message})

    @app.route("/cbom/scan/<scan_id>/report", methods=["GET"])
    @jwt_required
    def download_report(scan_id):
        """Download CBOM report"""
        status, result = controller.get_report(scan_id)
        
        if status:
            # result is the file path
            try:
                return send_file(
                    result,
                    as_attachment=True,
                    download_name=f"cbom_{scan_id}.json",
                    mimetype="application/json"
                )
            except Exception as e:
                return jsonify({"success": False, "message": f"Error sending file: {str(e)}"})
        else:
            return jsonify({"success": False, "message": result})

    @app.route("/cbom/scan/<scan_id>/cleanup", methods=["DELETE"])
    @jwt_required
    def cleanup(scan_id):
        """Clean up scan data"""
        status, message = controller.cleanup(scan_id)
        
        if status:
            return jsonify({"success": True, "message": message})
        else:
            return jsonify({"success": False, "message": message})

    return app


if __name__ == "__main__":
    # Setup logging
    logger = setup_logging()
    logger.info("Starting CBOM Service")
    logger.info(f"Service Name: {SERVICE_NAME}")
    logger.info(f"Service Version: {SERVICE_VERSION}")
    logger.info(f"Service Environment: {SERVICE_ENVIRONMENT}")
    logger.info(f"Port: {PORT}")
    
    # Unset proxy if needed
    unset_proxy()
    
    # Create Flask app
    app = create_app()
    
    # Run service
    if HTTPS_SERVICE and str(HTTPS_SERVICE).lower() == "true":
        logger.info("Starting HTTPS service")
        app.run(
            host="0.0.0.0",
            port=PORT,
            ssl_context=(HTTPS_SERVICE_CERT_PATH, HTTPS_SERVICE_KEY_PATH),
            debug=False
        )
    else:
        logger.info("Starting HTTP service")
        app.run(host="0.0.0.0", port=PORT, debug=False)
