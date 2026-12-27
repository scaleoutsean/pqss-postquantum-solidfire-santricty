"""
NetApp SolidFire API client.
"""

import httpx
from pathlib import Path
from typing import Dict, Any, List, Optional
import logging

logger = logging.getLogger(__name__)

# Path to CA bundle (generated from user-provided CAs)
CA_BUNDLE_PATH = Path("/etc/pqss/certs/ca.crt")


class SolidFireClient:
    """Client for NetApp SolidFire Element API."""
    
    def __init__(self, mvip: str, username: str, password: str, verify_ssl: bool = True):
        """
        Initialize SolidFire API client.
        
        Args:
            mvip: Management Virtual IP address
            username: API username
            password: API password
            verify_ssl: Whether to verify SSL certificates (default: True for security)
        """
        self.mvip = mvip
        self.base_url = f"https://{mvip}/json-rpc/12.0"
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
        
    def _make_request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Make an Element API request.
        
        Args:
            method: API method name
            params: Method parameters (optional)
            
        Returns:
            API response result
        """
        payload = {
            "method": method,
            "params": params if params is not None else {},
            "id": 1
        }
        
        try:
            response = self.client.post(
                self.base_url,
                json=payload,
                auth=(self.username, self.password)
            )
            response.raise_for_status()
            result = response.json()
            
            if "error" in result:
                raise Exception(f"API Error: {result['error']}")
                
            return result.get("result", {})
        except httpx.HTTPError as e:
            logger.error(f"API request failed: {e}")
            raise
            
    def get_cluster_info(self) -> Dict[str, Any]:
        """Get cluster information."""
        return self._make_request("GetClusterInfo")
        
    def list_active_nodes(self) -> List[Dict[str, Any]]:
        """
        List all active nodes in the cluster.
        
        Returns:
            List of node information dictionaries
        """
        result = self._make_request("ListActiveNodes")
        return result.get("nodes", [])
        
    def get_node_ssl_certificate(self, node_id: int) -> Dict[str, Any]:
        """
        Get SSL certificate for a specific node.
        
        Args:
            node_id: Node ID
            
        Returns:
            Certificate information
        """
        return self._make_request("GetNodeSSLCertificate", {"nodeID": node_id})
        
    def get_api_about(self) -> Dict[str, Any]:
        """Get API version and cluster information."""
        return self._make_request("GetAPI")
        
    def test_connection(self) -> bool:
        """Test connection to the SolidFire cluster."""
        try:
            self.get_cluster_info()
            return True
        except Exception as e:
            logger.error(f"Connection test failed: {e}")
            return False
