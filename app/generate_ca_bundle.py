#!/usr/bin/env python3
"""
CA Certificate Bundle Generator for PQSS

This script concatenates all CA certificates in /etc/pqss/certs/*.crt
(except ca.crt itself) into a single ca.crt bundle for use by NGINX and Python app.
"""

import sys
from pathlib import Path


def generate_ca_bundle(certs_dir: Path = Path("/etc/pqss/certs")) -> None:
    """
    Generate ca.crt bundle from all *.crt files in the certs directory.
    
    Args:
        certs_dir: Directory containing CA certificate files
    """
    if not certs_dir.exists():
        print(f"⚠️  Certs directory not found: {certs_dir}", file=sys.stderr)
        print("   Creating directory...", file=sys.stderr)
        certs_dir.mkdir(parents=True, exist_ok=True)
        return

    # Find all .crt files except ca.crt
    cert_files = sorted([
        f for f in certs_dir.glob("*.crt") 
        if f.name != "ca.crt"
    ])

    if not cert_files:
        print(f"ℹ️  No CA certificates found in {certs_dir}", file=sys.stderr)
        print("   Place your CA certificates (*.crt) in the certs/ directory", file=sys.stderr)
        print("   Leaving any existing ca.crt unchanged; no certificates are generated.", file=sys.stderr)
        print("   Verified backend TLS requires a valid CA bundle; verification is not disabled.", file=sys.stderr)
        return

    # Generate bundle
    bundle_path = certs_dir / "ca.crt"
    print(f"📦 Generating CA bundle: {bundle_path}", file=sys.stderr)
    
    with bundle_path.open('w') as bundle:
        for cert_file in cert_files:
            print(f"   ├─ {cert_file.name}", file=sys.stderr)
            bundle.write(f"# {cert_file.name}\n")
            bundle.write(cert_file.read_text())
            bundle.write("\n")
    
    print(f"✅ CA bundle generated with {len(cert_files)} certificate(s)", file=sys.stderr)
    print(f"   Bundle path: {bundle_path}", file=sys.stderr)


if __name__ == "__main__":
    try:
        generate_ca_bundle()
    except Exception as e:
        print(f"❌ Error generating CA bundle: {e}", file=sys.stderr)
        sys.exit(1)
