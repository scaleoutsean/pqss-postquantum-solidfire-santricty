"""
Certificate monitoring and status checking.
Supports InfluxDB v3 Line Protocol output for time-series monitoring.
"""

import ssl
import socket
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import requests


logger = logging.getLogger(__name__)


class CertificateMonitor:
    """Monitor TLS certificates on proxy endpoints."""
    
    def __init__(self, endpoints: List[Dict[str, Any]]):
        """
        Initialize certificate monitor.
        
        Args:
            endpoints: List of endpoint mappings with hostnames and ports
        """
        self.endpoints = endpoints
    
    def check_certificate(self, hostname: str, port: int) -> Optional[Dict[str, Any]]:
        """
        Check TLS certificate for an endpoint.
        
        Args:
            hostname: Hostname to check
            port: Port number
            
        Returns:
            Dictionary with comprehensive certificate details or None on failure
        """
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    # Get certificate in DER format for detailed parsing
                    der_cert = ssock.getpeercert(binary_form=True)
                    cert = x509.load_der_x509_certificate(der_cert, default_backend())
                    
                    # Get connection details
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # Calculate days until expiration
                    now = datetime.utcnow()
                    expires = cert.not_valid_after
                    days_remaining = (expires - now).days
                    
                    # Extract certificate details
                    cert_info = {
                        # Identification
                        "hostname": hostname,
                        "port": port,
                        "serial_number": format(cert.serial_number, 'x'),
                        
                        # Subject and Issuer
                        "subject_cn": self._get_cn(cert.subject),
                        "issuer_cn": self._get_cn(cert.issuer),
                        
                        # Validity
                        "not_before": cert.not_valid_before.isoformat(),
                        "not_after": cert.not_valid_after.isoformat(),
                        "days_remaining": days_remaining,
                        "is_expired": days_remaining < 0,
                        "expires_soon": days_remaining < 30,
                        
                        # TLS Connection
                        "tls_version": version,
                        "cipher_suite": cipher[0] if cipher else "unknown",
                        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else 0,
                        
                        # Key and Signature
                        "signature_algorithm": cert.signature_algorithm_oid._name,
                        "public_key_type": cert.public_key().__class__.__name__.replace('Public', '').replace('Key', ''),
                        "key_size": self._get_key_size(cert),
                        
                        # Extensions
                        "san": self._get_san(cert),
                        "key_usage": self._get_key_usage(cert),
                        
                        # PQC Detection
                        "is_pqc": self._is_pqc_algorithm(cert.signature_algorithm_oid._name, cipher[0] if cipher else ""),
                        
                        # Metadata
                        "check_timestamp": datetime.utcnow().isoformat() + "Z",
                        "check_success": True
                    }
                    
                    return cert_info
                    
        except Exception as e:
            logger.error(f"Failed to check certificate for {hostname}:{port}: {e}")
            return {
                "hostname": hostname,
                "port": port,
                "check_success": False,
                "error": str(e),
                "check_timestamp": datetime.utcnow().isoformat() + "Z"
            }
    
    def check_all_endpoints(self) -> List[Dict[str, Any]]:
        """
        Check certificates for all configured endpoints.
        
        Returns:
            List of certificate information dictionaries
        """
        results = []
        for endpoint in self.endpoints:
            hostname = endpoint.get('frontend_hostname')
            port = endpoint.get('frontend_port', 8443)
            
            if hostname:
                logger.info(f"Checking certificate for {hostname}:{port}")
                cert_info = self.check_certificate(hostname, port)
                if cert_info:
                    # Add endpoint context
                    cert_info['backend_ip'] = endpoint.get('backend_ip')
                    cert_info['backend_port'] = endpoint.get('backend_port')
                    results.append(cert_info)
        
        return results
    
    def _get_cn(self, name) -> str:
        """Extract Common Name from X.509 Name."""
        try:
            cn_oid = x509.NameOID.COMMON_NAME
            return name.get_attributes_for_oid(cn_oid)[0].value
        except (IndexError, AttributeError):
            return "N/A"
    
    def _get_san(self, cert) -> List[str]:
        """Extract Subject Alternative Names."""
        try:
            san_ext = cert.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            return [str(name) for name in san_ext.value]
        except x509.ExtensionNotFound:
            return []
    
    def _get_key_usage(self, cert) -> List[str]:
        """Extract key usage extensions."""
        try:
            ku_ext = cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE)
            usages = []
            if ku_ext.value.digital_signature:
                usages.append("digital_signature")
            if ku_ext.value.key_encipherment:
                usages.append("key_encipherment")
            if ku_ext.value.key_agreement:
                usages.append("key_agreement")
            return usages
        except x509.ExtensionNotFound:
            return []
    
    def _get_key_size(self, cert) -> int:
        """Get public key size in bits."""
        try:
            public_key = cert.public_key()
            if hasattr(public_key, 'key_size'):
                return public_key.key_size
            return 0
        except Exception:
            return 0
    
    def _is_pqc_algorithm(self, signature_alg: str, cipher: str) -> bool:
        """
        Detect if post-quantum cryptography is in use.
        
        Checks for Kyber, Dilithium, Falcon, SPHINCS+ in signatures or ciphers.
        """
        pqc_indicators = ['kyber', 'dilithium', 'falcon', 'sphincs', 'mceliece', 'ntru']
        signature_lower = signature_alg.lower()
        cipher_lower = cipher.lower()
        
        return any(indicator in signature_lower or indicator in cipher_lower 
                   for indicator in pqc_indicators)


class InfluxDBReporter:
    """Report certificate metrics to InfluxDB v3."""
    
    def __init__(self, url: str, token: str, bucket: str, ca_cert: Optional[str] = None):
        """
        Initialize InfluxDB reporter.
        
        Args:
            url: InfluxDB API URL (e.g., https://influx.internal:8181)
            token: InfluxDB authentication token
            bucket: Target InfluxDB 3 database name (legacy setting name)
            ca_cert: PEM CA bundle path inside the container; None uses system trust
        """
        self.url = url.rstrip('/')
        self.token = token
        self.bucket = bucket
        self.ca_cert = ca_cert or True
        self.write_endpoint = f"{self.url}/api/v3/write_lp"
    
    def send_metrics(self, cert_data: List[Dict[str, Any]]) -> bool:
        """
        Send certificate metrics to InfluxDB using Line Protocol.
        
        Args:
            cert_data: List of certificate information dictionaries
            
        Returns:
            True if successful, False otherwise
        """
        try:
            lines = []
            for cert in cert_data:
                line = self._to_line_protocol(cert)
                if line:
                    lines.append(line)
            
            if not lines:
                logger.warning("No valid certificate data to send")
                return False
            
            payload = "\n".join(lines)
            
            headers = {
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "text/plain; charset=utf-8"
            }
            
            params = {
                "db": self.bucket,
                "precision": "second",
                "accept_partial": "false",
            }
            
            response = requests.post(
                self.write_endpoint,
                headers=headers,
                params=params,
                data=payload,
                timeout=10,
                verify=self.ca_cert,
                allow_redirects=False,
            )
            
            response.raise_for_status()
            if not 200 <= response.status_code < 300:
                raise requests.HTTPError(f"Unexpected InfluxDB write status: {response.status_code}")
            logger.info(f"Sent {len(lines)} certificate metrics to InfluxDB")
            return True
            
        except (requests.RequestException, OSError) as e:
            logger.error(f"Failed to send metrics to InfluxDB: {e}")
            return False
    
    def _to_line_protocol(self, cert: Dict[str, Any]) -> Optional[str]:
        """
        Convert certificate data to InfluxDB Line Protocol.
        
        Format: measurement,tag1=value1,tag2=value2 field1=value1,field2=value2 timestamp
        """
        if not cert.get('check_success'):
            # For failed checks, still report the failure
            tags = [
                f"hostname={self._escape(cert.get('hostname', 'unknown'))}",
                f"port={cert.get('port', 0)}",
                "check_success=false"
            ]
            
            fields = [
                f"error=\"{self._escape_string(cert.get('error', 'unknown'))}\""
            ]
            
            tag_str = ",".join(tags)
            field_str = ",".join(fields)
            
            return f"certificate_check,{tag_str} {field_str}"
        
        # Tags (indexed, low cardinality)
        tags = [
            f"hostname={self._escape(cert.get('hostname', 'unknown'))}",
            f"port={cert.get('port', 0)}",
            f"backend_ip={self._escape(cert.get('backend_ip', 'unknown'))}",
            f"tls_version={self._escape(cert.get('tls_version', 'unknown'))}",
            f"is_pqc={str(cert.get('is_pqc', False)).lower()}",
            f"public_key_type={self._escape(cert.get('public_key_type', 'unknown'))}"
        ]
        
        # Fields (not indexed, high cardinality OK)
        fields = [
            f"days_remaining={cert.get('days_remaining', 0)}i",
            f"is_expired={str(cert.get('is_expired', False)).lower()}",
            f"expires_soon={str(cert.get('expires_soon', False)).lower()}",
            f"key_size={cert.get('key_size', 0)}i",
            f"cipher_bits={cert.get('cipher_bits', 0)}i",
            f"serial_number=\"{self._escape_string(cert.get('serial_number', 'unknown'))}\"",
            f"subject_cn=\"{self._escape_string(cert.get('subject_cn', 'unknown'))}\"",
            f"issuer_cn=\"{self._escape_string(cert.get('issuer_cn', 'unknown'))}\"",
            f"cipher_suite=\"{self._escape_string(cert.get('cipher_suite', 'unknown'))}\"",
            f"signature_algorithm=\"{self._escape_string(cert.get('signature_algorithm', 'unknown'))}\"",
            f"check_success=true"
        ]
        
        # Optional fields
        if cert.get('san'):
            san_str = ",".join(cert.get('san', []))
            fields.append(f"san=\"{self._escape_string(san_str)}\"")
        
        tag_str = ",".join(tags)
        field_str = ",".join(fields)
        
        # Line Protocol format
        return f"certificate_check,{tag_str} {field_str}"
    
    def _escape(self, value: str) -> str:
        """Escape tag values for Line Protocol."""
        return str(value).replace(" ", "\\ ").replace(",", "\\,").replace("=", "\\=")

    def _escape_string(self, value: str) -> str:
        """Escape quoted string fields for Line Protocol."""
        return str(value).replace("\\", "\\\\").replace('"', '\\"')


class PrometheusReporter:
    """Report certificate metrics in Prometheus format."""
    
    def __init__(self):
        """Initialize Prometheus reporter with gauges."""
        from prometheus_client import Gauge, CollectorRegistry
        
        self.registry = CollectorRegistry()
        
        # Certificate metrics
        self.days_remaining = Gauge(
            'pqss_certificate_days_remaining',
            'Days until certificate expiration',
            ['hostname', 'port', 'subject_cn', 'backend_ip'],
            registry=self.registry
        )
        
        self.is_expired = Gauge(
            'pqss_certificate_is_expired',
            'Certificate expiration status (1=expired, 0=valid)',
            ['hostname', 'port', 'subject_cn'],
            registry=self.registry
        )
        
        self.expires_soon = Gauge(
            'pqss_certificate_expires_soon',
            'Certificate expires within 30 days (1=yes, 0=no)',
            ['hostname', 'port', 'subject_cn'],
            registry=self.registry
        )
        
        self.is_pqc = Gauge(
            'pqss_certificate_is_pqc',
            'Certificate uses post-quantum cryptography (1=yes, 0=no)',
            ['hostname', 'port', 'tls_version', 'cipher_suite'],
            registry=self.registry
        )
        
        self.key_size = Gauge(
            'pqss_certificate_key_size_bits',
            'Certificate public key size in bits',
            ['hostname', 'port', 'public_key_type'],
            registry=self.registry
        )
        
        self.cipher_bits = Gauge(
            'pqss_certificate_cipher_bits',
            'TLS cipher strength in bits',
            ['hostname', 'port', 'cipher_suite', 'tls_version'],
            registry=self.registry
        )
        
        self.check_success = Gauge(
            'pqss_certificate_check_success',
            'Certificate check success (1=success, 0=failure)',
            ['hostname', 'port'],
            registry=self.registry
        )
        
        self.check_timestamp = Gauge(
            'pqss_certificate_check_timestamp',
            'Unix timestamp of last certificate check',
            ['hostname', 'port'],
            registry=self.registry
        )
    
    def update_metrics(self, cert_data: List[Dict[str, Any]]) -> bool:
        """
        Update Prometheus metrics with certificate data.
        
        Args:
            cert_data: List of certificate information dictionaries
            
        Returns:
            True if successful, False otherwise
        """
        try:
            import time
            
            for cert in cert_data:
                hostname = cert.get('hostname', 'unknown')
                port = cert.get('port', 0)
                
                if not cert.get('check_success'):
                    # Record failed check
                    self.check_success.labels(
                        hostname=hostname,
                        port=str(port)
                    ).set(0)
                    continue
                
                # Record successful check
                self.check_success.labels(
                    hostname=hostname,
                    port=str(port)
                ).set(1)
                
                # Update timestamp
                self.check_timestamp.labels(
                    hostname=hostname,
                    port=str(port)
                ).set(time.time())
                
                # Days remaining
                self.days_remaining.labels(
                    hostname=hostname,
                    port=str(port),
                    subject_cn=cert.get('subject_cn', 'unknown'),
                    backend_ip=cert.get('backend_ip', 'unknown')
                ).set(cert.get('days_remaining', 0))
                
                # Expiration status
                self.is_expired.labels(
                    hostname=hostname,
                    port=str(port),
                    subject_cn=cert.get('subject_cn', 'unknown')
                ).set(1 if cert.get('is_expired') else 0)
                
                self.expires_soon.labels(
                    hostname=hostname,
                    port=str(port),
                    subject_cn=cert.get('subject_cn', 'unknown')
                ).set(1 if cert.get('expires_soon') else 0)
                
                # PQC status
                self.is_pqc.labels(
                    hostname=hostname,
                    port=str(port),
                    tls_version=cert.get('tls_version', 'unknown'),
                    cipher_suite=cert.get('cipher_suite', 'unknown')
                ).set(1 if cert.get('is_pqc') else 0)
                
                # Key size
                self.key_size.labels(
                    hostname=hostname,
                    port=str(port),
                    public_key_type=cert.get('public_key_type', 'unknown')
                ).set(cert.get('key_size', 0))
                
                # Cipher bits
                self.cipher_bits.labels(
                    hostname=hostname,
                    port=str(port),
                    cipher_suite=cert.get('cipher_suite', 'unknown'),
                    tls_version=cert.get('tls_version', 'unknown')
                ).set(cert.get('cipher_bits', 0))
            
            logger.info(f"Updated Prometheus metrics for {len(cert_data)} certificates")
            return True
            
        except Exception as e:
            logger.error(f"Failed to update Prometheus metrics: {e}")
            return False
    
    def get_registry(self):
        """Get the Prometheus registry for FastAPI integration."""
        return self.registry
