"""CBOM Controller - Business Logic for CBOM Generation"""
from tinydb import TinyDB, Query
import os
import logging
import re
from armortools.cbom import methods

logger = logging.getLogger(__name__)
logger.addHandler(logging.StreamHandler())
logger.setLevel(logging.DEBUG)

current_dir = os.path.dirname(os.path.abspath(__file__))
db_path = os.path.join(current_dir, "db.json")
db = TinyDB(db_path)

SCAN_NOT_FOUND = "Scan not found"


def _get_scan_record(scan_id):
    """Helper function to retrieve scan record from database
    Args:
        scan_id (str): Armor scan ID
    
    Returns:
        tuple: (bool, dict or str) - (success status, scan record or error message)
    """
    try:
        scan_record = db.search(Query().armor_scan_id == scan_id)
        
        if not scan_record:
            logger.error("Scan not found", extra={"scan_id": scan_id})
            return False, SCAN_NOT_FOUND
        
        return True, scan_record[0]
    except Exception as e:
        logger.error("Error retrieving scan record: %s", e, extra={"scan_id": scan_id})
        return False, str(e)


def get_health():
    """Get health status of CBOM service
    Returns:
        tuple: (bool, dict) - (success status, health information)
    """
    try:
        health_info = methods.get_health()
        return health_info.get("success", False), health_info
    except Exception as e:
        logger.error("Error checking health: %s", e)
        return False, {
            "success": False,
            "status": "error",
            "message": str(e),
            "version": None
        }


def setup(scan_data):
    """Setup CBOM scan
    Steps:
        1. Validate scan information
        2. Insert validated data to database
    
    Args:
        scan_data (dict): Scan configuration data
    
    Returns:
        tuple: (bool, str) - (success status, message)
    """
    try:
        armor_scan_id = scan_data.get("armor_scan_id")
        logger.info("Setting up CBOM scan", extra={"scan_id": armor_scan_id})
        
        # Validate scan data
        if not armor_scan_id:
            return False, "Missing armor_scan_id in scan data"
        
        if not scan_data.get("target"):
            return False, "Missing target information"
        
        # Insert scan data into database
        scan_insert_data = {
            "armor_scan_id": armor_scan_id,
            "scan_data": scan_data,
            "status": "Started",
        }
        
        db.insert(scan_insert_data)
        logger.info("Scan setup completed successfully", extra={"scan_id": armor_scan_id})
        
        return True, "CBOM scan setup completed successfully"
    
    except Exception as e:
        logger.error("Error in setup: %s", e, extra={"scan_id": scan_data.get("armor_scan_id", "unknown")})
        return False, f"Error in setup: {str(e)}"


def config(scan_id):
    """Configure and start CBOM generation
    Steps:
        1. Retrieve scan data from database
        2. Parse target information
        3. Perform discovery operations
        4. Update scan status
    
    Args:
        scan_id (str): Armor scan ID
    
    Returns:
        tuple: (bool, str) - (success status, message)
    """
    try:
        logger.info("Configuring CBOM scan", extra={"scan_id": scan_id})
        
        # Retrieve scan data from database
        success, scan_record = _get_scan_record(scan_id)
        if not success:
            return False, scan_record  # scan_record contains error message
        
        scan_data = scan_record.get("scan_data", {})
        target_info = scan_data.get("target", {})
        
        # Update status to Running
        db.update({"status": "inprogress"}, Query().armor_scan_id == scan_id)
        
        # Perform discovery operations
        logger.info("Starting discovery operations", extra={"scan_id": scan_id})
        discovery_results = perform_discovery(scan_id, target_info)
        
        if not discovery_results:
            db.update({"status": "Failed", "error": "Discovery failed"}, 
                    Query().armor_scan_id == scan_id)
            return False, "Discovery operations failed"
        
        # Update database with discovery results
        db.update({
            "status": "Discovery Completed",
            "discovery_results": discovery_results,
        }, Query().armor_scan_id == scan_id)
        
        logger.info("CBOM discovery completed successfully", extra={"scan_id": scan_id})
        return True, f"CBOM discovery completed successfully."
    
    except Exception as e:
        logger.error("Error in config: %s", e, extra={"scan_id": scan_id})
        db.update({"status": "Failed", "error": str(e)}, 
                Query().armor_scan_id == scan_id)
        return False, f"Error in configuration: {str(e)}"


def _generate_and_save_cbom(scan_id, target_info, discovery_results):
    """Helper function to generate and save CBOM report
    Args:
        scan_id (str): Armor scan ID
        target_info (dict): Target information
        discovery_results (dict): Discovery results
    
    Returns:
        tuple: (bool, str) - (success status, file path or error message)
    """
    try:
        # Generate CBOM structure
        logger.info("Generating CBOM structure", extra={"scan_id": scan_id})
        cbom_data = methods.generate_cbom_structure(scan_id, target_info, discovery_results)
        
        if not cbom_data:
            return False, "Failed to generate CBOM structure"
        
        # Save CBOM report
        save_status, save_result = methods.save_cbom_report(scan_id, cbom_data)
        
        if not save_status:
            return False, f"Failed to save report: {save_result}"
        
        return True, save_result
    
    except Exception as e:
        logger.error("Error generating and saving CBOM: %s", e, extra={"scan_id": scan_id})
        return False, str(e)


def perform_discovery(scan_id, target_info):
    """Perform cryptographic asset discovery
    Args:
        scan_id (str): Armor scan ID
        target_info (dict): Target information
    
    Returns:
        dict: Discovery results
    """
    try:
        logger.info("Performing cryptographic asset discovery", extra={"scan_id": scan_id})
        
        discovery_results = {}
        
        # Check if target_info.get("ip") is FQDN or IP address
        hostname = ""
        if target_info.get("ip"):
            # IP address pattern (IPv4)
            ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
            is_ip = re.match(ip_pattern, target_info.get("ip"))
            if not is_ip:
                # It's an FQDN
                hostname = target_info.get("ip")
                logger.info("Detected FQDN: %s", hostname, extra={"scan_id": scan_id})
            else:
                logger.info("Detected IP address: %s", target_info.get("ip"), extra={"scan_id": scan_id})
        
        # Hostname resolution - resolve and update target_info with IP(s)
        if hostname:
            resolved_data = methods.resolve_hostname(hostname, scan_id)
            if resolved_data:
                # Update target_info with resolved IP(s) for use in subsequent scans
                target_info["ip"] = resolved_data["primary_ip"]
                if len(resolved_data["all_ips"]) > 1:
                    target_info["all_ips"] = resolved_data["all_ips"]
                
                # Store in discovery results
                discovery_results["resolved_ip"] = resolved_data["primary_ip"]
                if len(resolved_data["all_ips"]) > 1:
                    discovery_results["all_resolved_ips"] = resolved_data["all_ips"]
                
                logger.info("Updated target_info with resolved IP: %s", 
                           resolved_data["primary_ip"], extra={"scan_id": scan_id})
        
        # Web application analysis
        if target_info.get("url"):
            url = target_info["url"]
            
            # Analyze HTTP headers
            headers_analysis = methods.analyze_http_headers(url, scan_id)
            if headers_analysis:
                discovery_results["http_headers"] = headers_analysis
            
            # Detect SRI hashes
            sri_hashes = methods.detect_sri_hashes(url, scan_id)
            if sri_hashes:
                discovery_results["sri_hashes"] = sri_hashes
        
        # Network scanning
        if target_info.get("ip"):
            target_host = target_info.get("ip")
            if target_host:
                network_results = methods.perform_network_scan(target_host, scan_id)
                if network_results:
                    discovery_results["network_scan"] = network_results
        
        # TLS/SSL scanning
        if target_info.get("ip"):
            target_host = target_info.get("ip")
            if target_host:
                tls_results = methods.perform_tls_scan(target_host, scan_id)
                if tls_results:
                    discovery_results["tls_scan"] = tls_results
        
        # SSH scanning
        if target_info.get("ip"):
            target_host = target_info.get("ip")
            if target_host:
                ssh_results = methods.perform_ssh_scan(target_host, scan_id)
                if ssh_results:
                    discovery_results["ssh_scan"] = ssh_results
        
        logger.info("Discovery completed with %d methods", len(discovery_results), extra={"scan_id": scan_id})
        return discovery_results
    
    except Exception as e:
        logger.error("Error in discovery: %s", e, extra={"scan_id": scan_id})
        return None


def get_status(scan_id):
    """Get scan status
    Args:
        scan_id (str): Armor scan ID
    
    Returns:
        tuple: (bool, dict) - (success status, scan information)
    """
    try:
        logger.info("Retrieving scan status", extra={"scan_id": scan_id})
        
        # Retrieve scan record
        success, scan_record = _get_scan_record(scan_id)
        if not success:
            return False, {"error": scan_record}
        
        status_info = {
            "armor_scan_id": scan_id,
            "status": scan_record.get("status"),
            "error": scan_record.get("error")
        }
        
        return True, status_info
    
    except Exception as e:
        logger.error("Error retrieving status: %s", e, extra={"scan_id": scan_id})
        return False, {"error": str(e)}


def get_report(scan_id):
    """Get CBOM report file path
    Args:
        scan_id (str): Armor scan ID
    
    Returns:
        tuple: (bool, str) - (success status, file path or error message)
    """
    try:
        logger.info("Retrieving CBOM report", extra={"scan_id": scan_id})
        
        # Verify scan exists
        status_success, status_info = get_status(scan_id)
        if not status_success:
            return False, status_info.get("error", SCAN_NOT_FOUND)
        
        # Construct file path based on scan_id (matches save_cbom_report naming)
        output_dir = os.path.join(os.getcwd(), "cbomOutput", scan_id)
        
        # Check if directory exists
        if not os.path.exists(output_dir):
            return False, "CBOM report not found. Generate report first using generate_report endpoint."
        
        # Find the most recent CBOM JSON file in the directory
        cbom_files = [f for f in os.listdir(output_dir) if f.startswith(f"cbom_{scan_id}") and f.endswith(".json")]
        
        if not cbom_files:
            return False, "CBOM report file not found. Generate report first using generate_report endpoint."
        
        # Get the most recent file (in case multiple reports were generated)
        cbom_files.sort(reverse=True)  # Sort by filename (includes timestamp)
        cbom_file = os.path.join(output_dir, cbom_files[0])
        
        return True, cbom_file
    
    except Exception as e:
        logger.error("Error retrieving report: %s", e, extra={"scan_id": scan_id})
        return False, str(e)


def generate_report(scan_id):
    """Generate CBOM report for a completed scan
    Args:
        scan_id (str): Armor scan ID
    
    Returns:
        tuple: (bool, str) - (success status, message or file path)
    """
    try:
        logger.info("Generating CBOM report", extra={"scan_id": scan_id})
        
        # Retrieve scan record
        success, scan_record = _get_scan_record(scan_id)
        if not success:
            return False, scan_record
        
        # Check if discovery results exist
        discovery_results = scan_record.get("discovery_results")
        if not discovery_results:
            return False, "No discovery results found. Run the scan first."
        
        # Get target info
        scan_data = scan_record.get("scan_data", {})
        target_info = scan_data.get("target", {})
        
        # Generate and save CBOM report
        save_status, save_result = _generate_and_save_cbom(scan_id, target_info, discovery_results)
        
        if not save_status:
            db.update({"status": "Failed", "error": save_result}, Query().armor_scan_id == scan_id)
            return False, save_result
        
        # Update database with status only (file path is constructed on-demand)
        db.update({"status": "Completed"}, Query().armor_scan_id == scan_id)
        
        logger.info("CBOM report generated successfully", extra={"scan_id": scan_id})
        return True, "CBOM report generated successfully"
    except Exception as e:
        logger.error("Error generating report: %s", e, extra={"scan_id": scan_id})
        db.update({"status": "Failed", "error": str(e)}, Query().armor_scan_id == scan_id)
        return False, f"Error generating report: {str(e)}"
        
def cleanup(scan_id):
    """Clean up scan data and files
    Args:
        scan_id (str): Armor scan ID
    
    Returns:
        tuple: (bool, str) - (success status, message)
    """
    try:
        logger.info("Cleaning up scan data", extra={"scan_id": scan_id})
        # Retrieve scan record to verify it exists
        success, scan_record = _get_scan_record(scan_id)
        if not success:
            return False, scan_record
        
        # Clean up files
        cleanup_status = methods.cleanup_scan_data(scan_id)
        
        if cleanup_status:
            # Remove from database
            db.remove(Query().armor_scan_id == scan_id)
            logger.info("Cleanup completed successfully", extra={"scan_id": scan_id})
            return True, "Cleanup completed successfully"
        else:
            return False, "Failed to clean up scan data"
    
    except Exception as e:
        logger.error("Error during cleanup: %s", e, extra={"scan_id": scan_id})
        return False, f"Error during cleanup: {str(e)}"

if __name__ == "__main__":
    scan_data_init = {
        "armor_scan_id": "12345",
            "target": {
                "name": "ArmorQA",
                "version": "6.0",
                "ip": "armorqalr1.in.rdlabs.hpecorp.net",
                "url": "https://armorqalr1.in.rdlabs.hpecorp.net/",
            },
        }

    # print(setup(scan_data_init))
    # print(get_status("12345"))
    # print(config("12345"))
    # print(generate_report("12345"))
    # print(cleanup("12345"))
    print("CBOM Controller Completed")