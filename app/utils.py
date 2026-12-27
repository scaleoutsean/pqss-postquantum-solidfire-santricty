"""
Utility functions for PQSS.
"""

import subprocess
import os
import json
from pathlib import Path
from typing import Dict, Optional, Tuple
import logging
from jinja2 import Environment, FileSystemLoader
import hvac

logger = logging.getLogger(__name__)


def generate_self_signed_cert(
    hostname: str,
    output_dir: Path,
    pqc_algorithm: str = "X25519MLKEM768",
    days_valid: int = 365
) -> Tuple[Path, Path]:
    """
    Generate a self-signed certificate.
    
    Note: The certificate itself uses RSA-2048. The pqc_algorithm parameter is ignored here
    because PQC algorithms (like X25519MLKEM768) are used for TLS key exchange via NGINX's
    ssl_ecdh_curve directive, not for the certificate's key pair.
    
    Args:
        hostname: Hostname for the certificate (e.g., "*.domain.lan")
        output_dir: Directory to save certificate and key
        pqc_algorithm: Ignored - kept for API compatibility
        days_valid: Certificate validity in days
        
    Returns:
        Tuple of (cert_path, key_path)
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # Sanitize hostname for filename (replace * with wildcard)
    safe_hostname = hostname.replace("*", "wildcard")
    cert_path = output_dir / f"{safe_hostname}.crt"
    key_path = output_dir / f"{safe_hostname}.key"
    
    # Generate RSA-2048 private key (standard for certificates)
    subprocess.run([
        "openssl", "genpkey",
        "-algorithm", "RSA",
        "-pkeyopt", "rsa_keygen_bits:2048",
        "-out", str(key_path)
    ], check=True)
    
    # Generate self-signed certificate with SAN
    subprocess.run([
        "openssl", "req", "-new", "-x509",
        "-key", str(key_path),
        "-out", str(cert_path),
        "-days", str(days_valid),
        "-subj", f"/CN={hostname}",
        "-addext", f"subjectAltName=DNS:{hostname}"
    ], check=True)
    
    logger.info(f"Generated certificate for {hostname} (RSA-2048, PQC key exchange via NGINX)")
    return cert_path, key_path


def generate_wildcard_cert(
    domain: str,
    output_dir: Path,
    pqc_algorithm: str = "X25519MLKEM768",
    days_valid: int = 365
) -> Tuple[Path, Path]:
    """
    Generate a wildcard certificate.
    
    Args:
        domain: Base domain (e.g., "pqc.internal")
        output_dir: Directory to save certificate and key
        pqc_algorithm: PQC algorithm to use
        days_valid: Certificate validity in days
        
    Returns:
        Tuple of (cert_path, key_path)
    """
    wildcard_hostname = f"*.{domain}"
    return generate_self_signed_cert(wildcard_hostname, output_dir, pqc_algorithm, days_valid)


def render_nginx_config(
    template_path: Path,
    output_path: Path,
    context: Dict
) -> None:
    """
    Render NGINX configuration from Jinja2 template.
    
    Args:
        template_path: Path to the Jinja2 template
        output_path: Path to save the rendered config
        context: Template context variables
    """
    certificate_files = []
    if context["cert_strategy"] == "individual" and not context["proxy_config"].get("certificate_directory"):
        for endpoint in context["endpoints"]:
            if not endpoint.get("cert_path") or not endpoint.get("key_path"):
                raise ValueError(
                    f"Individual certificate strategy requires certificate and key paths for "
                    f"{endpoint['frontend_hostname']}"
                )
            certificate_files.append({
                "cert_path": endpoint["cert_path"],
                "key_path": endpoint["key_path"],
            })
    env = Environment(loader=FileSystemLoader(template_path.parent))
    template = env.get_template(template_path.name)
    
    rendered = template.render(**context)
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered)
    compatibility_endpoints = [
        endpoint for endpoint in context["endpoints"]
        if endpoint.get("solidfire_ui_version")
    ]
    output_path.with_name("nginx-compat.json").write_text(
        json.dumps({
            "endpoints": compatibility_endpoints,
            "certificate_directory": context["proxy_config"].get("certificate_directory"),
            "certificate_files": certificate_files,
        }, indent=2)
    )
    
    logger.info(f"Rendered NGINX config to {output_path}")


def store_secret_in_vault(
    vault_client: hvac.Client,
    path: str,
    secret: Dict
) -> None:
    """
    Store a secret in Vault.
    
    Args:
        vault_client: Authenticated Vault client
        path: Secret path
        secret: Secret data dictionary
    """
    try:
        vault_client.secrets.kv.v2.create_or_update_secret(
            path=path,
            secret=secret
        )
        logger.info(f"Stored secret at {path}")
    except Exception as e:
        logger.error(f"Failed to store secret in Vault: {e}")
        raise


def retrieve_secret_from_vault(
    vault_client: hvac.Client,
    path: str
) -> Optional[Dict]:
    """
    Retrieve a secret from Vault.
    
    Args:
        vault_client: Authenticated Vault client
        path: Secret path
        
    Returns:
        Secret data or None if not found
    """
    try:
        response = vault_client.secrets.kv.v2.read_secret_version(path=path)
        return response['data']['data']
    except Exception as e:
        logger.error(f"Failed to retrieve secret from Vault: {e}")
        return None


def get_vault_client(vault_addr: str, vault_token: str) -> hvac.Client:
    """
    Get an authenticated Vault client.
    
    Args:
        vault_addr: Vault server address
        vault_token: Vault token
        
    Returns:
        Authenticated Vault client
    """
    client = hvac.Client(url=vault_addr, token=vault_token)
    
    if not client.is_authenticated():
        raise Exception("Failed to authenticate with Vault")
        
    return client


def generate_dns_entries(endpoints: list, proxy_ip: str) -> str:
    """
    Generate /etc/hosts entries for the proxy endpoints.
    
    Args:
        endpoints: List of endpoint mappings
        proxy_ip: IP address of the proxy server
        
    Returns:
        String with DNS entries
    """
    entries = ["# PQC Proxy DNS Entries"]
    entries.append(f"# Add these to /etc/hosts or your DNS server\n")
    
    for endpoint in endpoints:
        hostname = endpoint.get('frontend_hostname')
        entries.append(f"{proxy_ip:<15} {hostname}")
        
    return "\n".join(entries)
