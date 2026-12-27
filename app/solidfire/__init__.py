"""
NetApp SolidFire storage system module.

SolidFire is a scale-out architecture with a virtual management IP (MVIP)
and multiple nodes, each with their own TLS certificates.
"""

from .client import SolidFireClient
from .discovery import SolidFireDiscovery
from .tls_inspector import SolidFireTLSInspector
from .config import SolidFireConfig

__all__ = ["SolidFireClient", "SolidFireDiscovery", "SolidFireTLSInspector", "SolidFireConfig"]
