"""
Shared configuration models for PQSS.
"""

from pydantic import BaseModel, ConfigDict, Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional, List, Literal
from enum import Enum


class CertStrategy(str, Enum):
    """Selection of externally supplied proxy certificates."""
    WILDCARD = "wildcard"
    SAN = "san"
    INDIVIDUAL = "individual"


class TLSVersion(str, Enum):
    """Supported TLS versions."""
    TLS_12 = "1.2"
    TLS_13 = "1.3"
    BOTH = "both"


class PQCAlgorithm(str, Enum):
    """
    Post-Quantum Cryptography algorithms.
    
    X25519MLKEM768 is available natively in OpenSSL 3.5+.
    This is the NIST-standardized ML-KEM-768 (formerly known as Kyber-768).
    """
    X25519MLKEM768 = "X25519MLKEM768"  # Hybrid: X25519 + ML-KEM-768 (NIST standardized)


class ProxyConfig(BaseModel):
    """Configuration for PQC proxy."""
    
    domain: str = Field(default="pqc.internal", description="Domain for proxy hostnames")
    listen_port: int = Field(default=8443, description="Port for NGINX to listen on")
    cert_strategy: CertStrategy = Field(default=CertStrategy.WILDCARD, description="Certificate strategy")
    tls_min_version: TLSVersion = Field(default=TLSVersion.TLS_13, description="Minimum TLS version")
    pqc_enabled: bool = Field(default=True, description="Enable post-quantum cryptography")
    pqc_algorithm: PQCAlgorithm = Field(default=PQCAlgorithm.X25519MLKEM768, description="PQC algorithm to use")
    pqc_allow_fallback: bool = Field(default=False, description="Allow classical crypto fallback for non-PQC clients")
    certificate_directory: Optional[str] = None
    
    model_config = ConfigDict(use_enum_values=True, validate_default=True)


class EndpointMapping(BaseModel):
    """Mapping of backend storage endpoint to frontend proxy."""
    
    backend_ip: str
    backend_port: int
    backend_hostname: Optional[str] = None
    frontend_hostname: str
    frontend_port: int
    cert_path: Optional[str] = None
    key_path: Optional[str] = None
    solidfire_ui_version: Optional[Literal["12.5"]] = None
    backend_verify_ssl: bool = False


class SystemConfig(BaseModel):
    """Complete system configuration."""
    
    proxy: ProxyConfig
    eseries_enabled: bool = False
    solidfire_enabled: bool = False
    endpoints: List[EndpointMapping] = []
    vault_addr: str = Field(default="http://vault:8200")
    vault_token: Optional[str] = None


class Settings(BaseSettings):
    """Application settings from environment."""
    
    # Vault
    vault_addr: str = Field(default="http://vault:8200")
    vault_token: str = Field(default="dev-token-change-in-production")
    
    # Proxy Configuration
    pqc_domain: str = Field(
        default="pqc.internal",
        description="Domain for all proxy hostnames (e.g., eseriesc1.pqc.internal, sfn1.pqc.internal)"
    )
    proxy_listen_port: int = Field(default=8443, description="Port for NGINX to listen on")
    
    # TLS
    tls_min_version: str = Field(default="1.3")
    enable_tls_12: bool = Field(default=False)
    pqc_enabled: bool = Field(default=True)
    pqc_allow_fallback: bool = Field(default=False, description="Allow classical crypto fallback for non-PQC clients")
    cert_strategy: str = Field(default="wildcard")
    
    # E-Series
    storage_a_controller1_ip: Optional[str] = None
    storage_a_controller2_ip: Optional[str] = None
    storage_a_username: Optional[str] = None
    storage_a_password: Optional[str] = None
    backend_verify_eseries: bool = Field(default=True, description="Verify SSL certificates for E-Series backend")
    
    # SolidFire
    storage_b_mgmt_vip: Optional[str] = None
    storage_b_username: Optional[str] = None
    storage_b_password: Optional[str] = None
    backend_verify_solidfire: bool = Field(default=True, description="Verify SSL certificates for SolidFire backend")
    
    # SIEM Integration
    siem_enabled: bool = Field(default=False)
    siem_host: Optional[str] = Field(default=None)
    siem_port: int = Field(default=514)
    siem_protocol: Literal["udp", "tcp", "tls"] = Field(default="udp")
    siem_format: Literal["cef", "json", "plain"] = Field(default="cef")
    
    # Certificate Monitoring
    cert_monitoring_enabled: bool = Field(default=False)
    check_interval: int = Field(default=3600, description="Check interval in seconds")
    tsdb_type: Literal["influxdb3", "influxdb2", "prometheus"] = Field(default="influxdb3")
    influxdb_url: Optional[str] = Field(default=None)
    influxdb_token: Optional[str] = Field(default=None)
    influxdb_bucket: str = Field(default="certificates")
    influxdb_ca_cert: str = Field(
        default="/etc/pqss/certs/ca.crt",
        description="PEM CA bundle path inside the container for InfluxDB HTTPS",
    )
    
    model_config = SettingsConfigDict(env_file=".env", case_sensitive=False)
