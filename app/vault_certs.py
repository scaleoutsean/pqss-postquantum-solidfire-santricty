#!/usr/bin/env python3
"""
Vault certificate management for PQSS.
Handles uploading certificates to Vault and generating instructions.
"""

import sys
from pathlib import Path
from typing import Optional
import hvac
import os
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()


def get_vault_client() -> hvac.Client:
    """Get authenticated Vault client."""
    vault_addr = os.getenv("VAULT_ADDR", "http://localhost:8200")
    vault_token = os.getenv("VAULT_TOKEN", "dev-token-change-in-production")
    
    client = hvac.Client(url=vault_addr, token=vault_token)
    if not client.is_authenticated():
        raise Exception("Failed to authenticate with Vault")
    
    return client


def upload_cert_to_vault(
    cert_name: str,
    cert_path: Path,
    key_path: Path,
    vault_path: str = "secret/pqss/certs"
) -> bool:
    """
    Upload certificate and key to Vault.
    
    Args:
        cert_name: Name for the certificate (e.g., 'wildcard')
        cert_path: Path to certificate file
        key_path: Path to key file
        vault_path: Vault KV path prefix
        
    Returns:
        True if successful
    """
    try:
        client = get_vault_client()
        
        # Read cert and key
        with open(cert_path, 'r') as f:
            cert_data = f.read()
        with open(key_path, 'r') as f:
            key_data = f.read()
        
        # Store in Vault KV v2
        full_path = f"{vault_path}/{cert_name}"
        client.secrets.kv.v2.create_or_update_secret(
            path=full_path,
            secret={
                'cert': cert_data,
                'key': key_data
            }
        )
        
        console.print(f"[green]✓ Uploaded {cert_name} to Vault at {full_path}[/green]")
        return True
        
    except Exception as e:
        console.print(f"[red]✗ Failed to upload {cert_name}: {e}[/red]")
        return False


def generate_cert_upload_instructions(endpoints: list, domain: str) -> str:
    """
    Generate instructions for uploading certificates to Vault.
    
    Args:
        endpoints: List of endpoint configurations
        domain: Base domain
        
    Returns:
        Markdown formatted instructions
    """
    instructions = f"""
# Certificate Upload Instructions for PQSS

After running the setup wizard, you need to upload SSL certificates to Vault.

## Certificates Required

You need **ONE wildcard certificate** for: `*.{domain}`

This certificate will cover all endpoints:
"""
    
    for endpoint in endpoints:
        instructions += f"- {endpoint.get('frontend_hostname', 'N/A')}\n"
    
    instructions += f"""

## Option 1: Automated Upload (if you have certs locally)

If you have certificate files ready, use this command:

```bash
docker compose exec app python3 /app/vault_certs.py upload \\
  --cert /path/to/wildcard.{domain}.crt \\
  --key /path/to/wildcard.{domain}.key \\
  --name wildcard
```

## Option 2: Manual Upload via Vault CLI

If Vault CLI is installed on your host:

```bash
# Store certificate in Vault
vault kv put secret/pqss/certs/wildcard \\
  cert=@/path/to/wildcard.{domain}.crt \\
  key=@/path/to/wildcard.{domain}.key
```

## Option 3: Obtain a Certificate from Your CA

Use your existing CA or certificate client to obtain a server certificate
covering the configured proxy hostnames. PQSS does not issue certificates or
need the CA's private key. Supply the issued full chain and matching server
private key using one of the upload methods above, or use the read-only
certificate-tree mount described in README.md.

## Verification

After uploading, verify the certificate is in Vault:

```bash
vault kv get secret/pqss/certs/wildcard
```

Then restart NGINX to fetch the certificate:

```bash
docker compose restart nginx
```

## Email Template for Certificate Request

If you need to request certificates from your PKI team, use this template:

---

**Subject:** SSL Certificate Request for PQC Proxy

**To:** PKI Team

I need a wildcard SSL certificate for the Post-Quantum Cryptography proxy:

- **Common Name (CN):** *.{domain}
- **Subject Alternative Names (SANs):**
  - *.{domain}
  - {domain}

- **Key Type:** RSA-2048 or EC P-256
- **Validity:** 90 days minimum
- **Purpose:** TLS server authentication for reverse proxy

Please provide:
1. Certificate file (.crt or .pem)
2. Private key file (.key)
3. CA bundle/chain (if applicable)

---
"""
    
    return instructions


def main():
    """CLI entry point for certificate management."""
    import argparse
    
    parser = argparse.ArgumentParser(description="Manage certificates in Vault for PQSS")
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Upload command
    upload_parser = subparsers.add_parser('upload', help='Upload certificate to Vault')
    upload_parser.add_argument('--cert', required=True, help='Path to certificate file')
    upload_parser.add_argument('--key', required=True, help='Path to key file')
    upload_parser.add_argument('--name', default='wildcard', help='Name for certificate in Vault')
    upload_parser.add_argument('--path', default='secret/pqss/certs', help='Vault path prefix')
    
    args = parser.parse_args()
    
    if args.command == 'upload':
        cert_path = Path(args.cert)
        key_path = Path(args.key)
        
        if not cert_path.exists():
            console.print(f"[red]Certificate file not found: {cert_path}[/red]")
            sys.exit(1)
        
        if not key_path.exists():
            console.print(f"[red]Key file not found: {key_path}[/red]")
            sys.exit(1)
        
        success = upload_cert_to_vault(args.name, cert_path, key_path, args.path)
        sys.exit(0 if success else 1)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
