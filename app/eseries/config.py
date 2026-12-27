"""
Configuration models for NetApp E-Series.
"""

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress
from typing import List, Optional


class ESeriesConfig(BaseModel):
    """Configuration for E-Series storage system."""
    
    controller1_ip: str = Field(..., description="IP address of controller A")
    controller2_ip: str = Field(..., description="IP address of controller B")
    username: str = Field(..., description="E-Series API username")
    password: str = Field(..., description="E-Series API password")
    port: int = Field(default=8443, description="HTTPS port for E-Series API")
    verify_ssl: bool = Field(default=True, description="Verify SSL certificates on backend connections")
    
    # PQC Proxy settings
    proxy_hostname_c1: str = Field(..., description="Proxy hostname for controller 1")
    proxy_hostname_c2: str = Field(..., description="Proxy hostname for controller 2")
    proxy_port: int = Field(default=8443, description="Proxy port for frontend")
    
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "controller1_ip": "192.168.1.101",
                "controller2_ip": "192.168.1.102",
                "username": "admin",
                "password": "secret",
                "port": 8443,
                "verify_ssl": True,
                "proxy_hostname_c1": "eseriesc1.pqc.internal",
                "proxy_hostname_c2": "eseriesc2.pqc.internal",
                "proxy_port": 8443
            }
        }
    )
    
    def get_controller_ips(self) -> List[str]:
        """Get list of controller IP addresses."""
        return [self.controller1_ip, self.controller2_ip]
    
    def get_proxy_hostnames(self) -> List[str]:
        """Get list of proxy hostnames."""
        return [self.proxy_hostname_c1, self.proxy_hostname_c2]
    
    def get_endpoint_mapping(self) -> List[dict]:
        """Get mapping of backend to frontend endpoints."""
        return [
            {
                "backend_ip": self.controller1_ip,
                "backend_port": self.port,
                "frontend_hostname": self.proxy_hostname_c1,
                "frontend_port": self.proxy_port
            },
            {
                "backend_ip": self.controller2_ip,
                "backend_port": self.port,
                "frontend_hostname": self.proxy_hostname_c2,
                "frontend_port": self.proxy_port
            }
        ]
