"""
TLS certificate inspection for NetApp SolidFire nodes.
"""

import ssl
import socket
from pathlib import Path
from typing import Any, Dict, List, Optional
import logging
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa

logger = logging.getLogger(__name__)

# Path to CA bundle (generated from user-provided CAs)
CA_BUNDLE_PATH = Path("/etc/pqss/certs/ca.crt")


class SolidFireTLSInspector:
    """Inspect TLS certificates and configuration on SolidFire nodes."""
    
    def __init__(self, node_ips: List[str], port: int = 443):
        """
        Initialize TLS inspector for SolidFire.
        
        Args:
            node_ips: List of node management IP addresses
            port: HTTPS port (default 443)
        """
        self.node_ips = node_ips
        self.port = port
        
    def get_certificate_info(self, ip: str) -> Optional[Dict]:
        """
        Get certificate information from a node.
        
        Args:
            ip: Node management IP address
            
        Returns:
            Dictionary with certificate details or None on failure
        """
        try:
            context = ssl.create_default_context()
            
            # Load custom CA bundle if available
            if CA_BUNDLE_PATH.exists():
                logger.debug(f"Loading CA bundle from {CA_BUNDLE_PATH}")
                context.load_verify_locations(cafile=str(CA_BUNDLE_PATH))
                context.check_hostname = False  # Allow SNI mismatch (using IP)
                context.verify_mode = ssl.CERT_REQUIRED
            else:
                logger.warning("No CA bundle found, disabling certificate verification")
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((ip, self.port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # Get DER-encoded certificate for detailed crypto analysis
                    der_cert = ssock.getpeercert(binary_form=True)
                    cert_obj = x509.load_der_x509_certificate(der_cert, default_backend()) if der_cert else None
                    
                    # Parse certificate info
                    # cert.get() returns various types - cast to appropriate type for dict construction
                    common_name = 'N/A'
                    issuer_cn = 'N/A'
                    
                    if cert:
                        # Subject and issuer are lists of tuples: [(('commonName', 'value'),), ...]
                        # Flatten to get the inner tuples
                        subject_data = cert.get('subject', [])
                        if subject_data:
                            # Extract (key, value) pairs from nested structure
                            subject_pairs = [item for sublist in subject_data for item in sublist] if isinstance(subject_data, list) else []
                            subject_dict = dict(subject_pairs) if subject_pairs else {}
                            cn = subject_dict.get('commonName', 'N/A')
                            common_name = cn.decode('utf-8', errors='ignore') if isinstance(cn, bytes) else str(cn)
                        
                        issuer_data = cert.get('issuer', [])
                        if issuer_data:
                            issuer_pairs = [item for sublist in issuer_data for item in sublist] if isinstance(issuer_data, list) else []
                            issuer_dict = dict(issuer_pairs) if issuer_pairs else {}
                            icn = issuer_dict.get('commonName', 'N/A')
                            issuer_cn = icn.decode('utf-8', errors='ignore') if isinstance(icn, bytes) else str(icn)
                    
                    # Extract detailed cryptographic information
                    crypto_details = self._extract_crypto_details(cert_obj) if cert_obj else {}
                    
                    return {
                        'node_ip': ip,
                        'common_name': common_name,
                        'issuer': issuer_cn,
                        'valid_from': cert.get('notBefore') if cert else 'N/A',
                        'valid_until': cert.get('notAfter') if cert else 'N/A',
                        'serial_number': cert.get('serialNumber') if cert else 'N/A',
                        'tls_version': version,
                        'cipher_suite': cipher[0] if cipher else 'N/A',
                        'cipher_bits': cipher[2] if cipher and len(cipher) > 2 else 0,
                        'signature_algorithm': crypto_details.get('signature_algorithm', 'N/A'),
                        'public_key_algorithm': crypto_details.get('public_key_algorithm', 'N/A'),
                        'public_key_size': crypto_details.get('public_key_size', 0),
                        'elliptic_curve': crypto_details.get('elliptic_curve', 'N/A'),
                        'san': self._extract_san(cert) if cert else [],
                        'pqc_ready': self._is_pqc_ready(version, cipher)
                    }
        except Exception as e:
            logger.error(f"Failed to get certificate info from {ip}: {e}")
            return None
            
    def _extract_san(self, cert: Dict) -> List[str]:
        """Extract Subject Alternative Names from certificate."""
        san_list = []
        for ext in cert.get('subjectAltName', []):
            if ext[0] == 'DNS':
                san_list.append(ext[1])
            elif ext[0] == 'IP Address':
                san_list.append(ext[1])
        return san_list
    
    def _extract_crypto_details(self, cert_obj: x509.Certificate) -> Dict[str, Any]:
        """
        Extract detailed cryptographic information from certificate.
        
        Args:
            cert_obj: Cryptography X.509 certificate object
            
        Returns:
            Dictionary with signature algorithm, public key details, and elliptic curve info
        """
        details = {
            'signature_algorithm': 'N/A',
            'public_key_algorithm': 'N/A',
            'public_key_size': 0,
            'elliptic_curve': 'N/A'
        }
        
        try:
            # Get signature algorithm
            sig_alg = cert_obj.signature_algorithm_oid._name
            details['signature_algorithm'] = sig_alg
            
            # Get public key information
            public_key = cert_obj.public_key()
            
            if isinstance(public_key, rsa.RSAPublicKey):
                details['public_key_algorithm'] = 'RSA'
                details['public_key_size'] = public_key.key_size
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                details['public_key_algorithm'] = 'ECC'
                details['public_key_size'] = public_key.key_size
                details['elliptic_curve'] = public_key.curve.name
            elif isinstance(public_key, dsa.DSAPublicKey):
                details['public_key_algorithm'] = 'DSA'
                details['public_key_size'] = public_key.key_size
            else:
                details['public_key_algorithm'] = type(public_key).__name__
                
        except Exception as e:
            logger.warning(f"Failed to extract crypto details: {e}")
            
        return details
        
    def _is_pqc_ready(self, tls_version: Optional[str], cipher: Optional[tuple]) -> bool:
        """
        Check if the TLS configuration supports post-quantum cryptography.
        
        Currently checks for TLSv1.3 as a prerequisite.
        """
        if not tls_version or 'TLSv1.3' not in tls_version:
            return False
        return True
        
    def inspect_all_nodes(self) -> List[Dict]:
        """
        Inspect TLS configuration on all nodes.
        
        Returns:
            List of certificate information dictionaries
        """
        results = []
        for ip in self.node_ips:
            logger.info(f"Inspecting node: {ip}")
            cert_info = self.get_certificate_info(ip)
            if cert_info:
                results.append(cert_info)
        return results
        
    def check_consistency(self) -> Dict[str, Any]:
        """
        Check if TLS configuration is consistent across all nodes.
        
        Important for SolidFire clusters where certificate drift can occur.
        
        Returns:
            Dictionary with consistency check results
        """
        certs = self.inspect_all_nodes()
        
        if not certs:
            return {
                'consistent': False,
                'message': 'No certificates found',
                'certificates': []
            }
            
        # Check TLS versions
        tls_versions = set(c['tls_version'] for c in certs)
        cipher_suites = set(c['cipher_suite'] for c in certs)
        issuers = set(c['issuer'] for c in certs)
        
        # Check for certificate uniformity
        consistent = (
            len(tls_versions) == 1 and 
            len(cipher_suites) == 1 and
            len(issuers) == 1
        )
        
        warnings = []
        if len(tls_versions) > 1:
            warnings.append(f"Multiple TLS versions detected: {tls_versions}")
        if len(cipher_suites) > 1:
            warnings.append(f"Multiple cipher suites detected: {cipher_suites}")
        if len(issuers) > 1:
            warnings.append("Different certificate issuers detected (not using wildcard?)")
            
        return {
            'consistent': consistent,
            'node_count': len(certs),
            'tls_versions': list(tls_versions),
            'cipher_suites': list(cipher_suites),
            'issuers': list(issuers),
            'warnings': warnings,
            'certificates': certs,
            'message': 'TLS configuration is consistent across all nodes' if consistent 
                      else f'TLS configuration inconsistencies detected: {len(warnings)} warning(s)'
        }
