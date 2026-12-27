"""
Integration tests for TLS inspectors.

Tests both E-Series and SolidFire TLS inspection against mock test servers.
"""

import pytest
import sys
from pathlib import Path

# Add app directory to path
app_dir = Path(__file__).parent.parent.parent / "app"
sys.path.insert(0, str(app_dir))

from eseries.tls_inspector import ESeriesTLSInspector
from solidfire.tls_inspector import SolidFireTLSInspector


# Test data
ESERIES_TEST_IPS = [
    "eseriesc1.test.pqc.internal",
    "eseriesc2.test.pqc.internal"
]

SOLIDFIRE_TEST_IPS = [
    "mvip.test.pqc.internal",
    "mip1.test.pqc.internal"
]


class TestESeriesTLSInspector:
    """Tests for E-Series TLS inspector."""
    
    def test_single_controller_inspection(self):
        """Test inspection of a single E-Series controller."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['controller_ip'] == ESERIES_TEST_IPS[0]
        assert 'common_name' in cert_info
        assert 'issuer' in cert_info
        assert 'valid_from' in cert_info
        assert 'valid_until' in cert_info
        assert 'tls_version' in cert_info
        assert 'cipher_suite' in cert_info
        assert 'cipher_bits' in cert_info
        assert 'signature_algorithm' in cert_info
        assert 'public_key_algorithm' in cert_info
        assert 'public_key_size' in cert_info
        assert 'elliptic_curve' in cert_info
        assert 'pqc_ready' in cert_info
        
    def test_both_controllers_inspection(self):
        """Test inspection of both E-Series controllers."""
        inspector = ESeriesTLSInspector(ESERIES_TEST_IPS, port=8443)
        results = inspector.inspect_all_controllers()
        
        assert len(results) == 2
        assert results[0]['controller_ip'] == ESERIES_TEST_IPS[0]
        assert results[1]['controller_ip'] == ESERIES_TEST_IPS[1]
        
    def test_certificate_common_name(self):
        """Test that common name is correctly extracted."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['common_name'] != 'N/A'
        assert 'eseriesc1' in cert_info['common_name'].lower()
        
    def test_san_extraction(self):
        """Test Subject Alternative Name extraction."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        assert 'san' in cert_info
        assert isinstance(cert_info['san'], list)
        # Should have at least the hostname in SANs
        assert len(cert_info['san']) > 0
        
    def test_tls_version_detection(self):
        """Test TLS version is detected."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['tls_version'] is not None
        # Should be TLSv1.2 or TLSv1.3
        assert 'TLS' in cert_info['tls_version']
        
    def test_cipher_detection(self):
        """Test cipher suite is detected."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['cipher_suite'] != 'N/A'
        assert cert_info['cipher_bits'] > 0
    
    def test_crypto_details_extraction(self):
        """Test detailed cryptographic information extraction."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        # Signature algorithm should be detected
        assert cert_info['signature_algorithm'] != 'N/A'
        assert 'sha' in cert_info['signature_algorithm'].lower() or 'ecdsa' in cert_info['signature_algorithm'].lower()
        
        # Public key algorithm should be RSA or ECC
        assert cert_info['public_key_algorithm'] in ['RSA', 'ECC', 'DSA']
        
        # Key size should be reasonable (typically 2048+ for RSA, 256+ for ECC)
        assert cert_info['public_key_size'] >= 256
        
        # If ECC, should have curve name
        if cert_info['public_key_algorithm'] == 'ECC':
            assert cert_info['elliptic_curve'] != 'N/A'
        
    def test_pqc_readiness_check(self):
        """Test PQC readiness check."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        assert 'pqc_ready' in cert_info
        assert isinstance(cert_info['pqc_ready'], bool)
        
    def test_invalid_host(self):
        """Test handling of invalid/unreachable host."""
        inspector = ESeriesTLSInspector(["invalid.host.test"], port=8443)
        cert_info = inspector.get_certificate_info("invalid.host.test")
        
        assert cert_info is None
        
    def test_consistency_check(self):
        """Test consistency check across controllers."""
        inspector = ESeriesTLSInspector(ESERIES_TEST_IPS, port=8443)
        consistency = inspector.check_consistency()
        
        assert consistency is not None
        assert isinstance(consistency, dict)


class TestSolidFireTLSInspector:
    """Tests for SolidFire TLS inspector."""
    
    def test_single_node_inspection(self):
        """Test inspection of a single SolidFire node."""
        inspector = SolidFireTLSInspector([SOLIDFIRE_TEST_IPS[0]], port=443)
        cert_info = inspector.get_certificate_info(SOLIDFIRE_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['node_ip'] == SOLIDFIRE_TEST_IPS[0]
        assert 'common_name' in cert_info
        assert 'issuer' in cert_info
        assert 'valid_from' in cert_info
        assert 'valid_until' in cert_info
        assert 'tls_version' in cert_info
        assert 'cipher_suite' in cert_info
        assert 'cipher_bits' in cert_info
        assert 'signature_algorithm' in cert_info
        assert 'public_key_algorithm' in cert_info
        assert 'public_key_size' in cert_info
        assert 'elliptic_curve' in cert_info
        assert 'pqc_ready' in cert_info
        
    def test_all_nodes_inspection(self):
        """Test inspection of all SolidFire nodes."""
        inspector = SolidFireTLSInspector(SOLIDFIRE_TEST_IPS, port=443)
        results = inspector.inspect_all_nodes()
        
        assert len(results) == 2
        assert results[0]['node_ip'] == SOLIDFIRE_TEST_IPS[0]
        assert results[1]['node_ip'] == SOLIDFIRE_TEST_IPS[1]
        
    def test_mvip_certificate(self):
        """Test MVIP certificate inspection."""
        inspector = SolidFireTLSInspector([SOLIDFIRE_TEST_IPS[0]], port=443)
        cert_info = inspector.get_certificate_info(SOLIDFIRE_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['common_name'] != 'N/A'
        assert 'mvip' in cert_info['common_name'].lower()
        
    def test_mip_certificate(self):
        """Test MIP certificate inspection."""
        inspector = SolidFireTLSInspector([SOLIDFIRE_TEST_IPS[1]], port=443)
        cert_info = inspector.get_certificate_info(SOLIDFIRE_TEST_IPS[1])
        
        assert cert_info is not None
        assert cert_info['common_name'] != 'N/A'
        assert 'mip' in cert_info['common_name'].lower()
        
    def test_san_extraction(self):
        """Test Subject Alternative Name extraction."""
        inspector = SolidFireTLSInspector([SOLIDFIRE_TEST_IPS[0]], port=443)
        cert_info = inspector.get_certificate_info(SOLIDFIRE_TEST_IPS[0])
        
        assert cert_info is not None
        assert 'san' in cert_info
        assert isinstance(cert_info['san'], list)
        
    def test_serial_number_extraction(self):
        """Test serial number is extracted."""
        inspector = SolidFireTLSInspector([SOLIDFIRE_TEST_IPS[0]], port=443)
        cert_info = inspector.get_certificate_info(SOLIDFIRE_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['serial_number'] != 'N/A'
        
    def test_invalid_node(self):
        """Test handling of invalid/unreachable node."""
        inspector = SolidFireTLSInspector(["invalid.node.test"], port=443)
        cert_info = inspector.get_certificate_info("invalid.node.test")
        
        assert cert_info is None
        
    def test_consistency_check(self):
        """Test consistency check across nodes."""
        inspector = SolidFireTLSInspector(SOLIDFIRE_TEST_IPS, port=443)
        consistency = inspector.check_consistency()
        
        assert consistency is not None
        assert isinstance(consistency, dict)


class TestCertificateValidation:
    """Tests for certificate validation and edge cases."""
    
    def test_certificate_dates_are_valid(self):
        """Verify test certificates have valid date ranges."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        assert cert_info['valid_from'] != 'N/A'
        assert cert_info['valid_until'] != 'N/A'
        # Could add date parsing to check validity
        
    def test_key_sizes_are_reasonable(self):
        """Verify certificates have reasonable key sizes."""
        inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        cert_info = inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert cert_info is not None
        # Cipher strength should be 128+ bits
        assert cert_info['cipher_bits'] >= 128
        # Public key size should be 256+ bits
        assert cert_info['public_key_size'] >= 256
    
    def test_signature_algorithms(self):
        """Test that signature algorithms are properly detected."""
        # Test E-Series
        eseries_inspector = ESeriesTLSInspector([ESERIES_TEST_IPS[0]], port=8443)
        eseries_info = eseries_inspector.get_certificate_info(ESERIES_TEST_IPS[0])
        
        assert eseries_info is not None
        assert eseries_info['signature_algorithm'] != 'N/A'
        
        # Test SolidFire
        sf_inspector = SolidFireTLSInspector([SOLIDFIRE_TEST_IPS[0]], port=443)
        sf_info = sf_inspector.get_certificate_info(SOLIDFIRE_TEST_IPS[0])
        
        assert sf_info is not None
        assert sf_info['signature_algorithm'] != 'N/A'
    
    def test_elliptic_curve_detection(self):
        """Test elliptic curve detection for ECC certificates."""
        inspector = SolidFireTLSInspector([SOLIDFIRE_TEST_IPS[0]], port=443)
        cert_info = inspector.get_certificate_info(SOLIDFIRE_TEST_IPS[0])
        
        assert cert_info is not None
        # If using ECC, curve should be detected
        if cert_info['public_key_algorithm'] == 'ECC':
            assert cert_info['elliptic_curve'] != 'N/A'
            # Common curves
            assert any(curve in cert_info['elliptic_curve'].lower() for curve in 
                      ['secp', 'prime', 'curve', 'x25519', 'x448'])


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
