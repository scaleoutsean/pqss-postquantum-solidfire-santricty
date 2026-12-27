"""
Node discovery for NetApp SolidFire clusters.
"""

from typing import List, Dict, Any
import logging
from .client import SolidFireClient

logger = logging.getLogger(__name__)


class SolidFireDiscovery:
    """Discover and enumerate nodes in a SolidFire cluster."""
    
    def __init__(self, client: SolidFireClient):
        """
        Initialize discovery service.
        
        Args:
            client: Authenticated SolidFire API client
        """
        self.client = client
        
    def discover_nodes(self) -> List[Dict[str, Any]]:
        """
        Discover all active nodes in the cluster.
        
        Returns:
            List of node information with IPs and management details
        """
        try:
            nodes = self.client.list_active_nodes()
            
            discovered = []
            for node in nodes:
                node_info = {
                    'node_id': node.get('nodeID'),
                    'name': node.get('name'),
                    'mip': node.get('mip'),  # Management IP
                    'sip': node.get('sip'),  # Storage IP
                    'cip': node.get('cip'),  # Cluster IP
                    'role': node.get('platformInfo', {}).get('nodeType', 'Unknown'),
                    'version': node.get('softwareVersion'),
                    'uuid': node.get('uuid')
                }
                discovered.append(node_info)
                logger.info(f"Discovered node: {node_info['name']} ({node_info['mip']})")
                
            return discovered
        except Exception as e:
            logger.error(f"Node discovery failed: {e}")
            raise
            
    def get_node_count(self) -> int:
        """Get the number of active nodes in the cluster."""
        try:
            nodes = self.discover_nodes()
            return len(nodes)
        except Exception:
            return 0
            
    def get_management_ips(self) -> List[str]:
        """
        Get list of all node management IP addresses.
        
        Returns:
            List of management IP addresses
        """
        nodes = self.discover_nodes()
        return [node['mip'] for node in nodes if node.get('mip')]
        
    def generate_proxy_hostnames(self, domain: str = "pqc.internal") -> List[Dict[str, str]]:
        """
        Generate proxy hostname mappings for all nodes.
        
        Args:
            domain: Domain for proxy hostnames
            
        Returns:
            List of mappings with backend IPs and frontend hostnames
        """
        nodes = self.discover_nodes()
        mappings = []
        
        for i, node in enumerate(nodes, 1):
            mapping = {
                'node_id': node['node_id'],
                'node_name': node['name'],
                'backend_ip': node['mip'],
                'backend_port': 443,
                'frontend_hostname': f"sfn{i}.{domain}",
                'frontend_port': 8443
            }
            mappings.append(mapping)
            
        return mappings
