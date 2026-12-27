#!/usr/bin/env python3
"""
Generate test CA and certificates for PQSS test infrastructure.

This script creates a test Certificate Authority and generates certificates
that mimic real E-Series and SolidFire certificate structures.

Usage:
    python gen_test_ca_and_certs.py

Outputs:
    certs/ca.crt, certs/ca.key           - Test CA root
    certs/eseries-c1.crt, .key           - E-Series Controller A
    certs/eseries-c2.crt, .key           - E-Series Controller B
    certs/sf-mvip.crt, .key              - SolidFire MVIP
    certs/sf-mip1.crt, .key              - SolidFire MIP1
"""

import os
from datetime import datetime, timedelta
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


CERT_DIR = Path(__file__).parent / "certs"


def generate_private_key(key_size: int = 2048):
    """Generate RSA private key."""
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )


def save_private_key(private_key, filename: Path):
    """Save private key to PEM file."""
    with open(filename, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    os.chmod(filename, 0o600)
    print(f"  Generated: {filename}")


def save_certificate(cert, filename: Path):
    """Save certificate to PEM file."""
    with open(filename, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  Generated: {filename}")


def create_test_ca():
    """
    Create a test Certificate Authority.
    
    Returns:
        Tuple of (private_key, certificate)
    """
    print("\n[1/5] Generating Test CA...")
    
    # Generate CA private key
    ca_key = generate_private_key(key_size=4096)
    
    # Build CA certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Test State"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Test City"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PQSS Test CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PQSS Test Root CA"),
    ])
    
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256(), backend=default_backend())
    )
    
    # Save CA cert and key
    save_private_key(ca_key, CERT_DIR / "ca.key")
    save_certificate(ca_cert, CERT_DIR / "ca.crt")
    
    return ca_key, ca_cert


def create_certificate(
    ca_key,
    ca_cert,
    common_name: str,
    san_dns_names: list,
    san_ips: list,
    org_name: str,
    key_size: int = 2048,
    validity_days: int = 365
):
    """
    Create a certificate signed by the test CA.
    
    Args:
        ca_key: CA private key
        ca_cert: CA certificate
        common_name: Certificate CN
        san_dns_names: List of DNS names for SAN
        san_ips: List of IP addresses for SAN
        org_name: Organization name
        key_size: RSA key size
        validity_days: Certificate validity in days
    
    Returns:
        Tuple of (private_key, certificate)
    """
    # Generate private key for this cert
    private_key = generate_private_key(key_size)
    
    # Build subject
    # TODO: Update with real E-Series/SolidFire structure once samples are analyzed
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_name),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # Build certificate
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=validity_days))
    )
    
    # Add Subject Alternative Names (SAN)
    san_list = []
    for dns_name in san_dns_names:
        san_list.append(x509.DNSName(dns_name))
    for ip in san_ips:
        san_list.append(x509.IPAddress(ip))
    
    if san_list:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )
    
    # Add extensions
    builder = builder.add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    )
    
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=True,
            key_cert_sign=False,
            crl_sign=False,
            content_commitment=False,
            data_encipherment=False,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    
    builder = builder.add_extension(
        x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH,
        ]),
        critical=False,
    )
    
    # Sign with CA
    cert = builder.sign(ca_key, hashes.SHA256(), backend=default_backend())
    
    return private_key, cert


def generate_eseries_certificates(ca_key, ca_cert):
    """Generate E-Series controller certificates."""
    print("\n[2/5] Generating E-Series Controller A certificate...")
    
    # E-Series Controller A
    # NOTE: Update with real structure once samples are available
    key1, cert1 = create_certificate(
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="eseriesc1.test.pqc.internal",
        san_dns_names=["eseriesc1.test.pqc.internal", "eseriesc1"],
        san_ips=["192.168.1.101"],
        org_name="NetApp E-Series Test",
        key_size=2048,
        validity_days=365
    )
    
    save_private_key(key1, CERT_DIR / "eseries-c1.key")
    save_certificate(cert1, CERT_DIR / "eseries-c1.crt")
    
    print("\n[3/5] Generating E-Series Controller B certificate...")
    
    # E-Series Controller B
    key2, cert2 = create_certificate(
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="eseriesc2.test.pqc.internal",
        san_dns_names=["eseriesc2.test.pqc.internal", "eseriesc2"],
        san_ips=["192.168.1.102"],
        org_name="NetApp E-Series Test",
        key_size=2048,
        validity_days=365
    )
    
    save_private_key(key2, CERT_DIR / "eseries-c2.key")
    save_certificate(cert2, CERT_DIR / "eseries-c2.crt")


def generate_solidfire_certificates(ca_key, ca_cert):
    """Generate SolidFire node/MVIP certificates."""
    print("\n[4/5] Generating SolidFire MVIP certificate...")
    
    # SolidFire MVIP
    # NOTE: Update with real structure once samples are available
    key_mvip, cert_mvip = create_certificate(
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="mvip.test.pqc.internal",
        san_dns_names=["mvip.test.pqc.internal", "mvip"],
        san_ips=["192.168.1.200"],
        org_name="NetApp SolidFire Test",
        key_size=2048,
        validity_days=365
    )
    
    save_private_key(key_mvip, CERT_DIR / "sf-mvip.key")
    save_certificate(cert_mvip, CERT_DIR / "sf-mvip.crt")
    
    print("\n[5/5] Generating SolidFire MIP1 certificate...")
    
    # SolidFire MIP1
    key_mip1, cert_mip1 = create_certificate(
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="mip1.test.pqc.internal",
        san_dns_names=["mip1.test.pqc.internal", "mip1"],
        san_ips=["192.168.1.201"],
        org_name="NetApp SolidFire Test",
        key_size=2048,
        validity_days=365
    )
    
    save_private_key(key_mip1, CERT_DIR / "sf-mip1.key")
    save_certificate(cert_mip1, CERT_DIR / "sf-mip1.crt")


def main():
    """Generate all test certificates."""
    print("=" * 70)
    print("PQSS Test Certificate Generator")
    print("=" * 70)
    print(f"\nOutput directory: {CERT_DIR}")
    print("\nNOTE: Certificate structure uses generic defaults.")
    print("      Update this script with real cert samples from SAMPLES.md")
    
    # Ensure output directory exists
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    
    # Create CA
    ca_key, ca_cert = create_test_ca()
    
    # Generate system certificates
    generate_eseries_certificates(ca_key, ca_cert)
    generate_solidfire_certificates(ca_key, ca_cert)
    
    print("\n" + "=" * 70)
    print("Certificate generation complete!")
    print("=" * 70)
    print("\nGenerated files:")
    for file in sorted(CERT_DIR.glob("*.{crt,key}")):
        print(f"  - {file.name}")
    
    print("\nNext steps:")
    print("  1. Review generated certificates")
    print("  2. Paste real cert samples into certs/SAMPLES.md")
    print("  3. Update this script to match real certificate structure")
    print("  4. Regenerate certificates")
    print("  5. Start test infrastructure: docker compose -f docker-compose.test.yml up")


if __name__ == "__main__":
    main()
