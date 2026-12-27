"""
SIEM integration for event notifications.
Supports Syslog with CEF, JSON, and plain text formats.
"""

import logging
import logging.handlers
import socket
import json
from datetime import datetime
from typing import Dict, Any, Optional
from enum import Enum


class EventSeverity(str, Enum):
    """CEF severity levels."""
    LOW = "3"
    MEDIUM = "5"
    HIGH = "7"
    CRITICAL = "10"


class EventType(str, Enum):
    """PQSS event types."""
    CERTIFICATE_EXPIRING = "certificate_expiring"
    CERTIFICATE_EXPIRED = "certificate_expired"
    CERTIFICATE_RENEWED = "certificate_renewed"
    TLS_VERSION_MISMATCH = "tls_version_mismatch"
    BACKEND_UNREACHABLE = "backend_unreachable"
    BACKEND_RESTORED = "backend_restored"
    CONFIG_CHANGED = "config_changed"
    PROXY_STARTED = "proxy_started"
    PROXY_STOPPED = "proxy_stopped"
    AUTH_FAILURE = "auth_failure"
    CERT_VALIDATION_FAILED = "cert_validation_failed"


class SIEMLogger:
    """SIEM event logger with multiple format support."""
    
    def __init__(
        self,
        host: str,
        port: int = 514,
        protocol: str = "udp",
        format_type: str = "cef",
        facility: int = logging.handlers.SysLogHandler.LOG_LOCAL0
    ):
        """
        Initialize SIEM logger.
        
        Args:
            host: SIEM/Syslog server hostname or IP
            port: Syslog port (default 514)
            protocol: 'udp', 'tcp', or 'tls'
            format_type: 'cef', 'json', or 'plain'
            facility: Syslog facility (default LOCAL0)
        """
        self.host = host
        self.port = port
        self.protocol = protocol.lower()
        self.format_type = format_type.lower()
        self.facility = facility
        
        # Set up syslog handler
        self.logger = logging.getLogger('pqss.siem')
        self.logger.setLevel(logging.INFO)
        
        # Configure address based on protocol
        if self.protocol in ['udp', 'tcp']:
            address = (host, port)
            socktype = socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM
        else:
            # TLS would need custom handler - placeholder for now
            address = (host, port)
            socktype = socket.SOCK_STREAM
            
        try:
            handler = logging.handlers.SysLogHandler(
                address=address,
                facility=facility,
                socktype=socktype
            )
            self.logger.addHandler(handler)
        except Exception as e:
            # Fall back to console logging if syslog unavailable
            console_handler = logging.StreamHandler()
            console_handler.setFormatter(logging.Formatter(
                '%(asctime)s - SIEM - %(levelname)s - %(message)s'
            ))
            self.logger.addHandler(console_handler)
            self.logger.warning(f"Failed to connect to SIEM at {host}:{port}, using console: {e}")
    
    def send_event(
        self,
        event_type: EventType,
        severity: EventSeverity,
        message: str,
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Send an event to SIEM.
        
        Args:
            event_type: Type of event
            severity: Event severity level
            message: Human-readable message
            details: Additional event details
        """
        if details is None:
            details = {}
            
        timestamp = datetime.utcnow().isoformat() + "Z"
        
        if self.format_type == "cef":
            formatted = self._format_cef(event_type, severity, message, details, timestamp)
        elif self.format_type == "json":
            formatted = self._format_json(event_type, severity, message, details, timestamp)
        else:
            formatted = self._format_plain(event_type, severity, message, details, timestamp)
            
        self.logger.info(formatted)
    
    def _format_cef(
        self,
        event_type: EventType,
        severity: EventSeverity,
        message: str,
        details: Dict[str, Any],
        timestamp: str
    ) -> str:
        """
        Format event as Common Event Format (CEF).
        
        CEF Format:
        CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        """
        # CEF Header
        vendor = "NetApp"
        product = "PQSS"
        version = "0.2.0"
        signature_id = event_type.value
        name = message
        
        # CEF Extensions
        extensions = [
            f"rt={timestamp}",
            f"deviceFacility=PQC-Proxy"
        ]
        
        # Add details as extensions
        for key, value in details.items():
            # CEF key mapping
            cef_key = key.replace('_', '').replace('-', '')
            extensions.append(f"{cef_key}={value}")
        
        extension_str = " ".join(extensions)
        
        cef_message = (
            f"CEF:0|{vendor}|{product}|{version}|{signature_id}|{name}|{severity.value}|{extension_str}"
        )
        
        return cef_message
    
    def _format_json(
        self,
        event_type: EventType,
        severity: EventSeverity,
        message: str,
        details: Dict[str, Any],
        timestamp: str
    ) -> str:
        """Format event as JSON."""
        event = {
            "timestamp": timestamp,
            "product": "PQSS",
            "vendor": "NetApp",
            "event_type": event_type.value,
            "severity": severity.value,
            "message": message,
            "details": details
        }
        return json.dumps(event)
    
    def _format_plain(
        self,
        event_type: EventType,
        severity: EventSeverity,
        message: str,
        details: Dict[str, Any],
        timestamp: str
    ) -> str:
        """Format event as plain text."""
        detail_str = " ".join([f"{k}={v}" for k, v in details.items()])
        return f"[{timestamp}] PQSS [{severity.value}] {event_type.value}: {message} {detail_str}"


# Convenience functions for common events
def log_certificate_expiring(siem: SIEMLogger, hostname: str, days_remaining: int) -> None:
    """Log certificate expiring soon."""
    siem.send_event(
        event_type=EventType.CERTIFICATE_EXPIRING,
        severity=EventSeverity.MEDIUM if days_remaining > 7 else EventSeverity.HIGH,
        message=f"Certificate for {hostname} expiring in {days_remaining} days",
        details={
            "hostname": hostname,
            "days_remaining": days_remaining,
            "action_required": "renew_certificate"
        }
    )


def log_certificate_expired(siem: SIEMLogger, hostname: str) -> None:
    """Log expired certificate."""
    siem.send_event(
        event_type=EventType.CERTIFICATE_EXPIRED,
        severity=EventSeverity.CRITICAL,
        message=f"Certificate for {hostname} has EXPIRED",
        details={
            "hostname": hostname,
            "action_required": "immediate_renewal"
        }
    )


def log_backend_unreachable(siem: SIEMLogger, backend_ip: str, error: str) -> None:
    """Log backend storage system unreachable."""
    siem.send_event(
        event_type=EventType.BACKEND_UNREACHABLE,
        severity=EventSeverity.HIGH,
        message=f"Backend storage {backend_ip} unreachable",
        details={
            "backend_ip": backend_ip,
            "error": error,
            "action_required": "check_backend"
        }
    )


def log_config_changed(siem: SIEMLogger, changed_by: str, changes: str) -> None:
    """Log configuration change."""
    siem.send_event(
        event_type=EventType.CONFIG_CHANGED,
        severity=EventSeverity.LOW,
        message="PQSS configuration changed",
        details={
            "changed_by": changed_by,
            "changes": changes
        }
    )


def log_proxy_started(siem: SIEMLogger) -> None:
    """Log proxy startup."""
    siem.send_event(
        event_type=EventType.PROXY_STARTED,
        severity=EventSeverity.LOW,
        message="PQSS proxy started successfully",
        details={
            "status": "operational"
        }
    )
