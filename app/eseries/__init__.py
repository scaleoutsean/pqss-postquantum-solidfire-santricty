"""
NetApp E-Series storage system module.

E-Series has a dual-controller architecture with 2 management endpoints.
"""

from .client import ESeriesClient
from .tls_inspector import ESeriesTLSInspector
from .config import ESeriesConfig

__all__ = ["ESeriesClient", "ESeriesTLSInspector", "ESeriesConfig"]
