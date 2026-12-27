"""Prepare Vault certificates and check the opt-in SolidFire UI profile."""

import argparse
import json
import logging
import os
import re
import ssl
from pathlib import Path

import httpx

from config import EndpointMapping

logger = logging.getLogger(__name__)
CA_BUNDLE = "/etc/pqss/certs/ca.crt"
DISCOVERY_FIELDS = (
    "jwks_uri", "authorization_endpoint", "token_endpoint",
    "userinfo_endpoint", "end_session_endpoint", "check_session_iframe",
    "device_authorization_endpoint",
)
APP_PATTERNS = (
    'redirect_uri:e+"/cluster/#/auth-callback"',
    'post_logout_redirect_uri:e+"/"',
    'silent_redirect_uri:e+"/cluster/#/silent-callback"',
)
LOGIN_PATTERN = "t&&(n.location.href=t)"
SESSION_PATTERN = "computeSessionStateHash(clientId, origin, currentSessionId, salt)"


def require_pattern(body: str, pattern: str, resource: str) -> None:
    if body.count(pattern) != 1:
        raise ValueError(
            f"Unsupported SolidFire UI: expected one compatibility pattern in {resource}. "
            "Do not enable the 12.5 profile; report a sanitized trace and UI version."
        )


def check_ui_compatibility(endpoint: EndpointMapping, client: httpx.Client) -> None:
    upstream = f"https://{endpoint.backend_ip}:{endpoint.backend_port}"
    headers = {"Host": f"{endpoint.backend_ip}:{endpoint.backend_port}"}

    def get(path: str) -> str:
        extensions = {"sni_hostname": endpoint.backend_hostname} if endpoint.backend_hostname else {}
        response = client.get(upstream + path, headers=headers, extensions=extensions)
        response.raise_for_status()
        return response.text

    discovery = get("/auth/.well-known/openid-configuration")
    for field in DISCOVERY_FIELDS:
        require_pattern(discovery, f'"{field}":"{upstream}/', "OIDC discovery")
    if json.loads(discovery)["issuer"] != upstream + "/auth":
        raise ValueError("Unsupported SolidFire OIDC issuer; refusing UI compatibility mode")

    cluster_html = get("/cluster/")
    scripts = re.findall(r'<script[^>]+src="((?:/?cluster/)?js/app-[^"/]+\.js)"', cluster_html)
    if len(scripts) != 1:
        raise ValueError("Unsupported SolidFire UI: cannot identify the cluster application script")
    app_path = "/" + scripts[0] if scripts[0].startswith("cluster/") else scripts[0]
    if not app_path.startswith("/cluster/"):
        app_path = "/cluster/" + app_path
    app_js = get(app_path)
    for pattern in APP_PATTERNS:
        require_pattern(app_js, pattern, "cluster JavaScript")

    login_html = get("/login/")
    scripts = re.findall(r'<script[^>]+src="(/login/main\.[^"/]+\.js)"', login_html)
    if len(scripts) != 1:
        raise ValueError("Unsupported SolidFire UI: cannot identify the login application script")
    require_pattern(get(scripts[0]), LOGIN_PATTERN, "login JavaScript")
    require_pattern(get("/auth/connect/checksession"), SESSION_PATTERN, "session iframe")
    logger.info("SolidFire 12.5 UI compatibility patterns verified for %s", endpoint.frontend_hostname)


def check_manifest(manifest: Path) -> tuple[Path | None, list[tuple[Path, Path]]]:
    if not manifest.exists():
        raise ValueError(
            f"Missing {manifest}; regenerate nginx.conf and nginx-compat.json with the "
            "setup wizard (DEV.md#container-setup), using the same Compose project as runtime. "
            "CA bundles and certificate strategy settings do not generate this configuration."
        )
    configuration = json.loads(manifest.read_text())
    for item in configuration["endpoints"]:
        endpoint = EndpointMapping.model_validate(item)
        if endpoint.solidfire_ui_version != "12.5":
            raise ValueError("Only the opt-in SolidFire 12.5 UI profile is supported")
        with httpx.Client(
            verify=CA_BUNDLE if endpoint.backend_verify_ssl else False,
            timeout=15,
            follow_redirects=False,
        ) as client:
            check_ui_compatibility(endpoint, client)
    directory = configuration.get("certificate_directory")
    certificate_files = []
    files = configuration.get("certificate_files", [])
    if not isinstance(files, list):
        raise ValueError("certificate_files must be a list of certificate and key paths")
    for item in files:
        if not isinstance(item, dict) or not all(
            isinstance(item.get(field), str) and item[field]
            for field in ("cert_path", "key_path")
        ):
            raise ValueError("Each certificate_files entry requires certificate and key paths")
        certificate_files.append((Path(item["cert_path"]), Path(item["key_path"])))
    return Path(directory) if directory else None, certificate_files


def fetch_certificates(cert_dir: Path) -> None:
    cert_dir.mkdir(parents=True, exist_ok=True)
    vault_addr = os.environ.get("VAULT_ADDR", "http://vault:8200")
    token = os.environ["VAULT_TOKEN"]
    cert_name = os.environ.get("CERT_NAME", "wildcard")
    with httpx.Client(base_url=vault_addr, headers={"X-Vault-Token": token}, timeout=15) as client:
        response = client.get(f"/v1/secret/data/pqss/certs/{cert_name}")
        response.raise_for_status()
        data = response.json()["data"]["data"]
        cert_file = cert_dir / "server.crt"
        key_file = cert_dir / "server.key"
        # Create private-key files with restrictive permissions even on first write.
        with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as key:
            os.chmod(key_file, 0o600)
            key.write(data["key"])
        cert_file.write_text(data["cert"])
        cert_file.chmod(0o644)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert_file, key_file)
        logger.info("Vault server certificate and key prepared")

        response = client.get("/v1/secret/data/pqss/certs/client-ca")
        ca_file = cert_dir / "client-ca.crt"
        if response.status_code == 404:
            ca_file.unlink(missing_ok=True)
            logger.info("No optional mTLS client CA in Vault")
        else:
            response.raise_for_status()
            certificate = response.json()["data"]["data"]["cert"]
            ssl.create_default_context(cadata=certificate)
            ca_file.write_text(certificate)
            ca_file.chmod(0o644)
            logger.info("Optional mTLS client CA prepared")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("/generated/nginx-compat.json"))
    parser.add_argument("--check-ui-only", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        certificate_directory, certificate_files = check_manifest(args.manifest)
        if not args.check_ui_only:
            if certificate_directory:
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
                    certificate_directory / "fullchain.pem",
                    certificate_directory / "privkey.pem",
                )
                logger.info("Mounted proxy certificate and key validated")
            elif certificate_files:
                for certificate, key in certificate_files:
                    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(certificate, key)
                logger.info("Mounted individual proxy certificates and keys validated")
            else:
                fetch_certificates(Path("/certs"))
    except (OSError, ValueError, KeyError, httpx.HTTPError) as error:
        logger.error("NGINX preparation failed: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
