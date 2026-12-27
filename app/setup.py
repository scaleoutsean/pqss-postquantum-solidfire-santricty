#!/usr/bin/env python3
"""
PQSS Setup Wizard - Interactive CLI for configuring PQC proxy.
"""

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from pathlib import Path
from typing import Optional, List
import json
import sys
import os

from config import (
    SystemConfig, ProxyConfig, EndpointMapping,
    CertStrategy, TLSVersion, PQCAlgorithm, Settings
)
from eseries import ESeriesClient, ESeriesTLSInspector, ESeriesConfig
from solidfire import SolidFireClient, SolidFireDiscovery, SolidFireTLSInspector, SolidFireConfig
from utils import (
    render_nginx_config, get_vault_client, store_secret_in_vault,
    generate_dns_entries
)

app = typer.Typer(
    name="pqss-setup",
    help="Post-Quantum for SolidFire and SANtricity - Setup Wizard",
    add_completion=False
)
console = Console()


def banner():
    """Display welcome banner."""
    console.print(Panel.fit(
        "[bold cyan]PQSS - Post-Quantum for SolidFire and SANtricity[/bold cyan]\n"
        "[dim]Setup Wizard v0.2.0[/dim]",
        border_style="cyan"
    ))


def select_storage_systems() -> tuple[bool, bool]:
    """Ask user which storage systems to protect."""
    console.print("\n[bold]Step 1: Select Storage Systems[/bold]")
    console.print("Which storage system(s) would you like to protect?\n")
    
    eseries = Confirm.ask("  Enable E-Series protection?", default=False)
    solidfire = Confirm.ask("  Enable SolidFire protection?", default=False)
    
    if not eseries and not solidfire:
        console.print("[red]Error: At least one storage system must be selected[/red]")
        sys.exit(1)
        
    return eseries, solidfire


def configure_eseries() -> tuple[ESeriesConfig, List[EndpointMapping]]:
    """Configure E-Series storage system."""
    console.print("\n[bold cyan]═══ E-Series Configuration ═══[/bold cyan]")
    
    controller1 = Prompt.ask("  Controller A IP address")
    controller2 = Prompt.ask("  Controller B IP address")
    username = Prompt.ask("  API Username", default="admin")
    password = Prompt.ask("  API Password", password=True)
    verify_ssl = Confirm.ask("  Verify SSL certificates on backend?", default=True)
    
    # Test connection
    console.print("\n[dim]Testing connection to controllers...[/dim]")
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
        progress.add_task("Connecting...", total=None)
        
        try:
            with ESeriesClient(controller1, username, password, verify_ssl) as client:
                if not client.test_connection():
                    console.print("[red]Failed to connect to Controller A[/red]")
                    sys.exit(1)
                    
            with ESeriesClient(controller2, username, password, verify_ssl) as client:
                if not client.test_connection():
                    console.print("[red]Failed to connect to Controller B[/red]")
                    sys.exit(1)
                    
            console.print("[green]✓ Successfully connected to both controllers[/green]")
        except Exception as e:
            console.print(f"[red]Connection failed: {e}[/red]")
            sys.exit(1)
    
    # Inspect TLS
    console.print("\n[dim]Inspecting TLS configuration...[/dim]")
    inspector = ESeriesTLSInspector([controller1, controller2])
    consistency = inspector.check_consistency()
    
    # Display TLS info
    table = Table(title="E-Series TLS Configuration")
    table.add_column("Controller", style="cyan")
    table.add_column("TLS Version", style="green")
    table.add_column("Cipher Suite", style="yellow")
    table.add_column("PQC Ready", style="magenta")
    
    for cert in consistency['certificates']:
        table.add_row(
            cert['controller_ip'],
            cert['tls_version'],
            cert['cipher_suite'][:40] + "..." if len(cert['cipher_suite']) > 40 else cert['cipher_suite'],
            "✓" if cert['pqc_ready'] else "✗"
        )
    
    console.print(table)
    console.print(f"\n[dim]{consistency['message']}[/dim]")
    
    # Configure proxy hostnames
    console.print("\n[bold]Proxy Hostname Configuration[/bold]")
    proxy_c1 = Prompt.ask("  Proxy hostname for Controller A", default="eseriesc1.pqc.internal")
    proxy_c2 = Prompt.ask("  Proxy hostname for Controller B", default="eseriesc2.pqc.internal")
    
    config = ESeriesConfig(
        controller1_ip=controller1,
        controller2_ip=controller2,
        username=username,
        password=password,
        verify_ssl=verify_ssl,
        proxy_hostname_c1=proxy_c1,
        proxy_hostname_c2=proxy_c2
    )
    
    endpoints = [
        EndpointMapping(
            backend_ip=controller1,
            backend_port=8443,
            frontend_hostname=proxy_c1,
            frontend_port=8443,
            backend_verify_ssl=verify_ssl
        ),
        EndpointMapping(
            backend_ip=controller2,
            backend_port=8443,
            frontend_hostname=proxy_c2,
            frontend_port=8443,
            backend_verify_ssl=verify_ssl
        )
    ]
    
    return config, endpoints


def configure_solidfire() -> tuple[SolidFireConfig, List[EndpointMapping]]:
    """Configure SolidFire storage system."""
    console.print("\n[bold cyan]═══ SolidFire Configuration ═══[/bold cyan]")
    
    console.print("\n[dim]💡 Tip: Use FQDN (e.g., mvip.domain.lan) if your backend cert is valid for it.[/dim]")
    console.print("[dim]   If using an IP address, ensure your backend cert has the IP in SAN.[/dim]")
    mvip = Prompt.ask("\n  MVIP/FQDN/hostname")
    username = Prompt.ask("  API Username", default="admin")
    password = Prompt.ask("  API Password", password=True)
    verify_ssl = Confirm.ask("  Verify SSL certificates on backend?", default=True)
    
    # Test connection and discover nodes
    console.print("\n[dim]Connecting to cluster and discovering nodes...[/dim]")
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
        task = progress.add_task("Discovering...", total=None)
        
        try:
            with SolidFireClient(mvip, username, password, verify_ssl) as client:
                if not client.test_connection():
                    console.print("[red]Failed to connect to SolidFire cluster[/red]")
                    sys.exit(1)
                    
                discovery = SolidFireDiscovery(client)
                nodes = discovery.discover_nodes()
                
            console.print(f"[green]✓ Discovered {len(nodes)} active nodes[/green]")
        except Exception as e:
            console.print(f"[red]Discovery failed: {e}[/red]")
            sys.exit(1)
    
    # Display discovered nodes
    table = Table(title="Discovered SolidFire Nodes")
    table.add_column("Node ID", style="cyan")
    table.add_column("Name", style="green")
    table.add_column("Management IP", style="yellow")
    table.add_column("Version", style="magenta")
    
    for node in nodes:
        table.add_row(
            str(node['node_id']),
            node['name'],
            node['mip'],
            node['version']
        )
    
    console.print(table)
    
    # Inspect TLS on nodes
    console.print("\n[dim]Inspecting TLS configuration on all nodes...[/dim]")
    node_ips = [node['mip'] for node in nodes]
    inspector = SolidFireTLSInspector(node_ips)
    consistency = inspector.check_consistency()
    
    if consistency['warnings']:
        console.print("\n[yellow]Warnings:[/yellow]")
        for warning in consistency['warnings']:
            console.print(f"  • {warning}")
    
    console.print(f"\n[dim]{consistency['message']}[/dim]")
    
    # Configure proxy domain
    proxy_domain = Prompt.ask("\n  Proxy domain", default="pqc.internal")
    
    # Ask which endpoints to create
    console.print("\n[cyan]Endpoint Configuration[/cyan]")
    console.print(f"  MVIP (Web UI):     {mvip}")
    console.print(f"  Node IPs (API):    {', '.join(node_ips)}")
    
    endpoint_choice = Prompt.ask(
        "\nWhich endpoints to proxy?",
        choices=["mvip", "nodes", "both"],
        default="mvip"
    )
    
    config = SolidFireConfig(
        mvip=mvip,
        username=username,
        password=password,
        verify_ssl=verify_ssl,
        proxy_domain=proxy_domain,
        node_ips=node_ips
    )
    
    # Generate endpoint mappings based on choice
    endpoints = []
    
    if endpoint_choice in ["mvip", "both"]:
        ui_compatibility = Confirm.ask(
            "  Enable the SolidFire 12.5 Web UI compatibility profile?",
            default=False
        )
        frontend_hostname = Prompt.ask(
            "  Proxy hostname for the MVIP (must be covered by your certificate)",
            default=f"sf.{proxy_domain}"
        )
        # MVIP endpoint for web UI
        endpoints.append(EndpointMapping(
            backend_ip=mvip,
            backend_port=443,
            frontend_hostname=frontend_hostname,
            frontend_port=8443,
            solidfire_ui_version="12.5" if ui_compatibility else None,
            backend_verify_ssl=verify_ssl
        ))
        console.print(f"\n[green]✓ MVIP endpoint: {frontend_hostname}:8443 → {mvip}:443[/green]")
    
    if endpoint_choice in ["nodes", "both"]:
        # Individual node endpoints for API access
        for i, ip in enumerate(node_ips, 1):
            endpoints.append(EndpointMapping(
                backend_ip=ip,
                backend_port=443,
                frontend_hostname=f"sfn{i}.{proxy_domain}",
                frontend_port=8443,
                backend_verify_ssl=verify_ssl
            ))
        console.print(f"[green]✓ Node endpoints: sfn1-{len(node_ips)}.{proxy_domain}:8443 → nodes[/green]")
    
    return config, endpoints


def configure_proxy_settings(domain: Optional[str] = None) -> ProxyConfig:
    """Configure PQC proxy settings."""
    console.print("\n[bold]Step 2: Proxy Configuration[/bold]")
    
    # TLS version
    console.print("\nTLS Version:")
    console.print("  1. TLS 1.3 only (Recommended)")
    console.print("  2. TLS 1.3 + TLS 1.2 (Legacy compatibility)")
    tls_choice = Prompt.ask("  Select", choices=["1", "2"], default="1")
    tls_version = TLSVersion.TLS_13 if tls_choice == "1" else TLSVersion.BOTH
    
    # PQC settings
    pqc_enabled = Confirm.ask("\nEnable Post-Quantum Cryptography (X25519+ML-KEM-768)?", default=True)
    
    # Native hybrid key exchange in OpenSSL 3.5+.
    pqc_algorithm = PQCAlgorithm.X25519MLKEM768
    pqc_allow_fallback = False
    
    if pqc_enabled:
        console.print("\n[dim]Using X25519+ML-KEM-768 (NIST-standardized hybrid PQC)[/dim]")
        pqc_allow_fallback = Confirm.ask(
            "\n[yellow]⚠️[/yellow]  Allow classical crypto fallback for non-PQC clients?",
            default=False
        )
        if pqc_allow_fallback:
            console.print("[yellow]  Warning:[/yellow] Non-PQC connections will be logged to SIEM for security monitoring")
        else:
            console.print("[green]  Secure:[/green] Only PQC clients will be allowed (non-PQC clients will be rejected)")
    
    # Certificate strategy
    console.print("\nCertificate Strategy:")
    console.print("  1. Wildcard certificate (Simplest)")
    console.print("  2. SAN certificate (More secure)")
    console.print("  3. Individual certificates (Most secure)")
    cert_map = {
        "1": CertStrategy.WILDCARD,
        "2": CertStrategy.SAN,
        "3": CertStrategy.INDIVIDUAL
    }
    default_strategy = CertStrategy(os.getenv("CERT_STRATEGY", "wildcard"))
    cert_choice = Prompt.ask(
        "  Select", choices=list(cert_map),
        default=next(choice for choice, strategy in cert_map.items() if strategy == default_strategy)
    )
    cert_strategy = cert_map[cert_choice]
    
    return ProxyConfig(
        domain=domain or "pqc.internal",
        tls_min_version=tls_version,
        pqc_enabled=pqc_enabled,
        pqc_algorithm=pqc_algorithm,
        pqc_allow_fallback=pqc_allow_fallback,
        cert_strategy=cert_strategy,
        certificate_directory=os.getenv("PROXY_CERTIFICATE_DIRECTORY") or None
    )


@app.command()
def setup(
    output_dir: Path = typer.Option(
        Path("/generated"),
        "--output",
        "-o",
        help="Output directory for generated files"
    )
):
    """Run the interactive setup wizard."""
    banner()
    
    # Step 1: Select systems
    eseries_enabled, solidfire_enabled = select_storage_systems()
    
    # Configure selected systems
    all_endpoints = []
    eseries_config = None
    solidfire_config = None
    
    if eseries_enabled:
        eseries_config, eseries_endpoints = configure_eseries()
        all_endpoints.extend(eseries_endpoints)
    
    if solidfire_enabled:
        solidfire_config, solidfire_endpoints = configure_solidfire()
        all_endpoints.extend(solidfire_endpoints)
    
    # Determine proxy domain from configured systems
    proxy_domain = None
    if solidfire_config:
        proxy_domain = solidfire_config.proxy_domain
    # TODO: Handle eseries_config.proxy_domain when E-Series support is complete
    
    # Step 2: Proxy settings
    proxy_config = configure_proxy_settings(proxy_domain)
    
    # Step 3: Locate externally issued certificates.
    console.print("\n[bold]Step 3: Proxy Certificates[/bold]")
    if proxy_config.certificate_directory:
        console.print(f"Using existing certificate tree: {proxy_config.certificate_directory}")
    elif proxy_config.cert_strategy == CertStrategy.INDIVIDUAL:
        for endpoint in all_endpoints:
            endpoint.cert_path = f"/var/cache/nginx/ssl/{endpoint.frontend_hostname}.crt"
            endpoint.key_path = f"/var/cache/nginx/ssl/{endpoint.frontend_hostname}.key"
        console.print("Place externally issued <proxy-hostname>.crt and .key files in nginx-certs/.")
    else:
        console.print("Supply an externally issued shared certificate and key to Vault.")
    console.print("[dim]No certificates or private keys are generated by setup.[/dim]")
    
    # Step 4: Generate NGINX config
    console.print("\n[bold]Step 4: Generating NGINX Configuration[/bold]")
    
    nginx_context = {
        "proxy_config": proxy_config.model_dump(),
        "endpoints": [e.model_dump() for e in all_endpoints],
        "tls_version": proxy_config.tls_min_version,
        "cert_strategy": proxy_config.cert_strategy
    }
    
    render_nginx_config(
        Path("/templates/nginx.conf.j2"),
        output_dir / "nginx.conf",
        nginx_context
    )
    
    console.print("[green]✓ NGINX configuration generated[/green]")
    
    # Step 5: Store config in Vault
    console.print("\n[bold]Step 5: Storing Configuration in Vault[/bold]")
    
    settings = Settings()
    try:
        vault_client = get_vault_client(settings.vault_addr, settings.vault_token)
        
        system_config = SystemConfig(
            proxy=proxy_config,
            eseries_enabled=eseries_enabled,
            solidfire_enabled=solidfire_enabled,
            endpoints=all_endpoints
        )
        
        store_secret_in_vault(
            vault_client,
            "pqss/config",
            system_config.model_dump()
        )
        
        console.print("[green]✓ Configuration stored in Vault[/green]")
    except Exception as e:
        console.print(f"[yellow]Warning: Could not store in Vault: {e}[/yellow]")
    
    # Step 6: Generate DNS entries
    console.print("\n[bold]Step 6: DNS Configuration[/bold]")
    proxy_ip = Prompt.ask("  Enter proxy server IP address", default="10.0.1.10")
    
    dns_entries = generate_dns_entries([e.model_dump() for e in all_endpoints], proxy_ip)
    dns_file = output_dir / "dns-entries.txt"
    dns_file.write_text(dns_entries)
    
    console.print(Panel(dns_entries, title="DNS Entries", border_style="green"))
    console.print(f"\n[dim]DNS entries saved to: {dns_file}[/dim]")
    
    # Step 7: Generate certificate upload instructions
    from vault_certs import generate_cert_upload_instructions
    
    console.print("\n[bold]Step 7: Certificate Management[/bold]")
    if proxy_config.certificate_directory:
        cert_instructions = (
            f"Use the existing fullchain.pem and privkey.pem in {proxy_config.certificate_directory}.\n"
            "Mount the complete certificate tree using docker-compose.certificates.yml.\n"
            "The certificate must cover every configured proxy hostname. No Vault upload is required.\n"
        )
    elif proxy_config.cert_strategy == CertStrategy.INDIVIDUAL:
        cert_instructions = (
            "Place externally issued <proxy-hostname>.crt (full chain) and "
            "<proxy-hostname>.key files in nginx-certs/ for each configured endpoint.\n"
            "Both nginx-init and NGINX mount this directory read-only. No Vault upload is required.\n"
        )
    else:
        cert_instructions = generate_cert_upload_instructions(
            [e.model_dump() for e in all_endpoints],
            proxy_config.domain
        )
    
    cert_instructions_file = output_dir / "CERTIFICATE_UPLOAD.md"
    cert_instructions_file.write_text(cert_instructions)
    
    if proxy_config.certificate_directory:
        console.print(f"[green]Using mounted certificate: {proxy_config.certificate_directory}[/green]")
        console.print("[dim]Use docker-compose.certificates.yml; no server certificate upload is required.[/dim]")
    elif proxy_config.cert_strategy == CertStrategy.INDIVIDUAL:
        console.print("[green]Using externally issued individual certificates from nginx-certs/.[/green]")
    else:
        console.print(Panel(
            f"Certificate upload instructions saved to:\n{cert_instructions_file}\n\n"
            f"[yellow]⚠ IMPORTANT:[/yellow] You must upload SSL certificates to Vault before NGINX will start.\n"
            f"See the instructions file for details.",
            title="Certificate Upload Required",
            border_style="yellow"
        ))
    
    # Summary
    console.print("\n" + "="*60)
    console.print("[bold green]✓ Setup Complete![/bold green]")
    console.print("="*60)
    console.print(f"\nGenerated files in: {output_dir}")
    console.print(f"  • NGINX config: {output_dir}/nginx.conf")
    console.print(f"  • Preparation manifest: {output_dir}/nginx-compat.json")
    console.print(f"  • Certificate instructions: {cert_instructions_file}")
    console.print(f"  • DNS entries: {dns_file}")
    console.print("\n[bold]Next steps:[/bold]")
    if proxy_config.certificate_directory:
        console.print("  1. Mount the certificate tree using docker-compose.certificates.yml")
    elif proxy_config.cert_strategy == CertStrategy.INDIVIDUAL:
        console.print("  1. Place the issued certificates and keys in nginx-certs/ (see CERTIFICATE_UPLOAD.md)")
    else:
        console.print("  1. Upload SSL certificates to Vault (see CERTIFICATE_UPLOAD.md)")
    console.print("  2. Add DNS entries to your DNS server or /etc/hosts")
    if proxy_config.certificate_directory:
        console.print("  3. Start NGINX: docker compose -f docker-compose.yml -f docker-compose.certificates.yml up -d nginx")
    else:
        console.print("  3. Start NGINX (and its preparation service): docker compose up -d nginx")
    console.print("  4. Test the proxy endpoints")
    console.print("\n[dim]For certificate upload help: cat {cert_instructions_file}[/dim]\n")


if __name__ == "__main__":
    app()
