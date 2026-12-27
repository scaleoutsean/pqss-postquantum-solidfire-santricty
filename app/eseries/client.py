"""
NetApp E-Series API client.
"""

import httpx
from pathlib import Path
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

# Path to CA bundle (generated from user-provided CAs)
CA_BUNDLE_PATH = Path("/etc/pqss/certs/ca.crt")


class ESeriesClient:
    """Client for NetApp E-Series Web Services API."""
    
    def __init__(self, controller_ip: str, username: str, password: str, verify_ssl: bool = True):
        """
        Initialize E-Series API client.
        
        Args:
            controller_ip: IP address of the controller
            username: API username
            password: API password
            verify_ssl: Whether to verify SSL certificates (default: True for security)
        """
        self.base_url = f"https://{controller_ip}:8443/devmgr/v2"
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        
        # Use CA bundle if available, otherwise use boolean verify
        if verify_ssl and CA_BUNDLE_PATH.exists():
            logger.debug(f"Using CA bundle: {CA_BUNDLE_PATH}")
            self.client = httpx.Client(verify=str(CA_BUNDLE_PATH), timeout=30.0)
        else:
            if verify_ssl and not CA_BUNDLE_PATH.exists():
                logger.warning(f"CA bundle not found at {CA_BUNDLE_PATH}, verification may fail")
            self.client = httpx.Client(verify=verify_ssl, timeout=30.0)
        
    def __enter__(self):
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.client.close()
        
    def get_storage_system(self) -> Dict[str, Any]:
        """Get storage system information."""
        try:
            response = self.client.get(
                f"{self.base_url}/storage-systems",
                auth=(self.username, self.password)
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPError as e:
            logger.error(f"Failed to get storage system info: {e}")
            raise
            
    def get_controllers(self) -> Dict[str, Any]:
        """Get controller information."""
        try:
            # First get storage system ID
            systems = self.get_storage_system()
            if not systems:
                raise ValueError("No storage systems found")
                
            system_id = systems[0].get("id")
            
            response = self.client.get(
                f"{self.base_url}/storage-systems/{system_id}/controllers",
                auth=(self.username, self.password)
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPError as e:
            logger.error(f"Failed to get controllers: {e}")
            raise
            
    def test_connection(self) -> bool:
        """Test connection to the E-Series system."""
        try:
            self.get_storage_system()
            return True
        except Exception as e:
            logger.error(f"Connection test failed: {e}")
            return False
