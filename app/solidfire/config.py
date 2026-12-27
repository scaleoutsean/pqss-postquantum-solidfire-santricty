"""
Configuration models for NetApp SolidFire.
"""

from pydantic import BaseModel, ConfigDict, Field
from typing import List, Optional


class SolidFireConfig(BaseModel):
    """Configuration for SolidFire storage system."""
    
    mvip: str = Field(..., description="Management Virtual IP (MVIP)")
    username: str = Field(..., description="SolidFire API username")
    password: str = Field(..., description="SolidFire API password")
    port: int = Field(default=443, description="HTTPS port for SolidFire nodes")
    verify_ssl: bool = Field(default=True, description="Verify SSL certificates on backend connections")
    
    # PQC Proxy settings (domain should be passed from global config)
    proxy_domain: str = Field(..., description="Domain for proxy hostnames (from PQC_DOMAIN)")
    proxy_port: int = Field(default=8443, description="Proxy port for frontend")
    
    # Discovered nodes (populated after discovery)
    node_ips: List[str] = Field(default_factory=list, description="List of node management IPs")
    
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "mvip": "192.168.1.100",
                "username": "admin",
                "password": "secret",
                "port": 443,
                "verify_ssl": True,
                "proxy_domain": "pqc.internal",
                "proxy_port": 8443,
                "node_ips": ["192.168.1.101", "192.168.1.102", "192.168.1.103", "192.168.1.104"]
            }
        }
    )
    
    def get_node_count(self) -> int:
        """Get number of discovered nodes."""
        return len(self.node_ips)
    
    def get_endpoint_mapping(self, node_ips: Optional[List[str]] = None) -> List[dict]:
        """
        Get mapping of backend nodes to frontend proxy endpoints.
        
        Args:
            node_ips: List of node IPs to map (uses discovered IPs if not provided)
            
        Returns:
            List of endpoint mapping dictionaries
        """
        ips = node_ips if node_ips is not None else self.node_ips
        mappings = []
        
        for i, ip in enumerate(ips, 1):
            mappings.append({
                "backend_ip": ip,
                "backend_port": self.port,
                "frontend_hostname": f"sfn{i}.{self.proxy_domain}",
                "frontend_port": self.proxy_port
            })
            
        return mappings
