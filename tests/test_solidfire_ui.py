import json
import tempfile
import unittest
import ssl
import os
from pathlib import Path
from unittest.mock import patch

import httpx
from pydantic import ValidationError

from config import EndpointMapping, ProxyConfig
from generate_ca_bundle import generate_ca_bundle
from nginx_init import (
    APP_PATTERNS, DISCOVERY_FIELDS, LOGIN_PATTERN, SESSION_PATTERN,
    check_manifest, check_ui_compatibility, fetch_certificates, main,
)
from utils import render_nginx_config


class SolidFireUICompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.endpoint = EndpointMapping(
            backend_ip="192.0.2.30", backend_port=443,
            frontend_hostname="sf.example.test", frontend_port=8443,
            solidfire_ui_version="12.5",
        )
        upstream = "https://192.0.2.30:443"
        self.resources = {
            "/auth/.well-known/openid-configuration": json.dumps(
                {"issuer": upstream + "/auth", **{
                    field: upstream + "/auth/" + field for field in DISCOVERY_FIELDS
                }}, separators=(",", ":"),
            ),
            "/cluster/": '<script src="js/app-test.js"></script>',
            "/cluster/js/app-test.js": ";".join(APP_PATTERNS),
            "/login/": '<script src="/login/main.test.js"></script>',
            "/login/main.test.js": LOGIN_PATTERN,
            "/auth/connect/checksession": SESSION_PATTERN,
        }

    def check(self):
        def respond(request):
            self.assertEqual(request.headers["Host"], "192.0.2.30:443")
            self.assertEqual(request.url.host, "192.0.2.30")
            self.assertEqual(request.extensions.get("sni_hostname"), self.endpoint.backend_hostname)
            return httpx.Response(200, text=self.resources[request.url.path])

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            check_ui_compatibility(self.endpoint, client)

    def test_known_profile_accepts_expected_public_resources(self):
        self.check()

    def test_backend_certificate_hostname_does_not_change_oidc_origin(self):
        self.endpoint.backend_hostname = "backend.example.test"
        self.check()

    def test_changed_scripts_fail_instead_of_enabling_a_partial_shim(self):
        for path in ("/cluster/js/app-test.js", "/login/main.test.js", "/auth/connect/checksession"):
            with self.subTest(path=path):
                original = self.resources[path]
                self.resources[path] = "changed frontend"
                with self.assertRaisesRegex(ValueError, "Unsupported SolidFire UI"):
                    self.check()
                self.resources[path] = original

    def test_duplicate_login_pattern_is_rejected(self):
        self.resources["/login/main.test.js"] *= 2
        with self.assertRaisesRegex(ValueError, "expected one"):
            self.check()

    def test_issuer_or_discovery_format_change_is_rejected(self):
        original = self.resources["/auth/.well-known/openid-configuration"]
        for discovery in (
            original.replace('"issuer":"https://192.0.2.30:443/auth"', '"issuer":"https://other/auth"'),
            original.replace('":"', '": "'),
        ):
            with self.subTest(discovery=discovery):
                self.resources["/auth/.well-known/openid-configuration"] = discovery
                with self.assertRaises(ValueError):
                    self.check()

    def test_unsupported_version_and_missing_manifest_are_rejected(self):
        with self.assertRaises(ValidationError):
            EndpointMapping.model_validate({**self.endpoint.model_dump(), "solidfire_ui_version": "12.9"})
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "regenerate"):
                check_manifest(Path(directory) / "missing.json")

    def test_disabled_profile_needs_no_backend_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "nginx-compat.json"
            manifest.write_text('{"endpoints":[]}')
            with patch("nginx_init.httpx.Client") as client:
                check_manifest(manifest)
                client.assert_not_called()

    def test_mounted_certificate_directory_is_used_by_preparation_and_nginx(self):
        template = Path(__file__).resolve().parents[1] / "nginx/templates/nginx.conf.j2"
        directory = "/etc/letsencrypt/live/proxy.example.test"
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "nginx.conf"
            render_nginx_config(template, output, {
                "proxy_config": ProxyConfig(certificate_directory=directory).model_dump(),
                "cert_strategy": "wildcard",
                "endpoints": [{**self.endpoint.model_dump(), "solidfire_ui_version": None}],
            })
            manifest = output.with_name("nginx-compat.json")
            self.assertEqual(check_manifest(manifest), (Path(directory), []))
            self.assertIn(f"ssl_certificate {directory}/fullchain.pem;", output.read_text())
            self.assertNotIn("/etc/nginx/ssl/server.crt", output.read_text())

    def test_individual_certificates_are_validated_without_vault_fetch(self):
        with tempfile.TemporaryDirectory() as temporary:
            manifest = Path(temporary) / "nginx-compat.json"
            manifest.write_text(json.dumps({
                "endpoints": [],
                "certificate_files": [{
                    "cert_path": "/var/cache/nginx/ssl/proxy.crt",
                    "key_path": "/var/cache/nginx/ssl/proxy.key",
                }],
            }))
            with patch("sys.argv", ["nginx_init", "--manifest", str(manifest)]):
                with patch("nginx_init.fetch_certificates") as fetch:
                    with patch("nginx_init.ssl.SSLContext") as context:
                        self.assertEqual(main(), 0)
                        context.return_value.load_cert_chain.assert_called_once_with(
                            Path("/var/cache/nginx/ssl/proxy.crt"),
                            Path("/var/cache/nginx/ssl/proxy.key"),
                        )
                    fetch.assert_not_called()
            for files in (None, [{"cert_path": "proxy.crt"}]):
                manifest.write_text(json.dumps({"endpoints": [], "certificate_files": files}))
                with self.assertRaisesRegex(ValueError, "certificate and key paths"):
                    check_manifest(manifest)

    def test_no_ca_inputs_preserves_an_existing_bundle_and_does_not_invent_one(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            generate_ca_bundle(directory)
            self.assertFalse((directory / "ca.crt").exists())
            bundle = directory / "ca.crt"
            bundle.write_text("externally supplied trust bundle\n")
            generate_ca_bundle(directory)
            self.assertEqual(bundle.read_text(), "externally supplied trust bundle\n")

    def test_setup_with_mounted_certificates_generates_configuration_but_no_keys(self):
        from setup import setup
        from solidfire.config import SolidFireConfig

        system = SolidFireConfig(
            mvip="192.0.2.30", username="test", password="test",
            proxy_domain="example.test",
        )
        template = Path(__file__).resolve().parents[1] / "nginx/templates/nginx.conf.j2"

        def render(_template, output, context):
            render_nginx_config(template, output, context)

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with (
                patch("setup.select_storage_systems", return_value=(False, True)),
                patch("setup.configure_solidfire", return_value=(system, [self.endpoint])),
                patch("setup.configure_proxy_settings", return_value=ProxyConfig(
                    certificate_directory="/existing/certificates",
                )),
                patch("setup.render_nginx_config", side_effect=render),
                patch("setup.get_vault_client"),
                patch("setup.store_secret_in_vault"),
                patch("setup.Prompt.ask", return_value="127.0.0.1"),
                patch("setup.console"),
                patch("utils.subprocess.run", side_effect=AssertionError("Setup must not issue certificates")),
            ):
                setup(output_dir=directory)
            self.assertTrue((directory / "nginx.conf").is_file())
            manifest = json.loads((directory / "nginx-compat.json").read_text())
            self.assertEqual(manifest["certificate_directory"], "/existing/certificates")
            self.assertFalse((directory / "certs").exists())

    def test_vault_certificate_preparation_keeps_keys_private_and_rejects_invalid_pem(self):
        def respond(request):
            if request.url.path.endswith("/client-ca"):
                return httpx.Response(404)
            return httpx.Response(200, json={"data": {"data": {"cert": "invalid PEM", "key": "invalid PEM"}}})

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            client = httpx.Client(base_url="http://vault.test", transport=httpx.MockTransport(respond))
            with patch.dict(os.environ, {"VAULT_TOKEN": "test-token"}):
                with patch("nginx_init.httpx.Client", return_value=client):
                    with self.assertRaises(ssl.SSLError):
                        fetch_certificates(directory)
            self.assertEqual((directory / "server.key").stat().st_mode & 0o777, 0o600)

    def test_shared_certificates_do_not_share_solidfire_rewrites(self):
        eseries = EndpointMapping(
            backend_ip="192.0.2.40", backend_port=8443,
            frontend_hostname="eseries.example.test", frontend_port=8443,
            backend_verify_ssl=True,
            cert_path="/generated/certs/eseries.crt", key_path="/generated/certs/eseries.key",
        )
        self.endpoint.cert_path = "/generated/certs/sf.crt"
        self.endpoint.key_path = "/generated/certs/sf.key"
        template = Path(__file__).resolve().parents[1] / "nginx/templates/nginx.conf.j2"
        for strategy in ("wildcard", "san", "individual"):
            with self.subTest(strategy=strategy), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "nginx.conf"
                render_nginx_config(template, output, {
                    "proxy_config": ProxyConfig(listen_port=9443).model_dump(),
                    "cert_strategy": strategy,
                    "endpoints": [self.endpoint.model_dump(), eseries.model_dump()],
                })
                rendered = output.read_text()
                sf, ordinary = rendered.split("server_name eseries.example.test;")
                self.assertIn('sub_filter \'"authorization_endpoint":', sf)
                self.assertNotIn('sub_filter \'"issuer":', sf)
                self.assertIn('computeSessionStateHash(clientId, "https://192.0.2.30"', sf)
                self.assertNotIn("sub_filter", ordinary)
                self.assertIn("proxy_pass https://192.0.2.40:8443;", ordinary)
                self.assertIn("proxy_ssl_verify on;", ordinary)
                self.assertIn("listen 9443 ssl;", rendered)
                self.assertIn("ssl_ecdh_curve X25519MLKEM768;", rendered)
                manifest = json.loads(output.with_name("nginx-compat.json").read_text())["endpoints"]
                self.assertEqual([item["frontend_hostname"] for item in manifest], ["sf.example.test"])
                if strategy == "individual":
                    self.assertIn("ssl_certificate /generated/certs/sf.crt;", sf)
                else:
                    self.assertIn("ssl_certificate /etc/nginx/ssl/server.crt;", sf)


if __name__ == "__main__":
    unittest.main()
