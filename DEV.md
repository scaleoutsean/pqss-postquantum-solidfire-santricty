# PQSS Development and Setup Tools

The FastAPI `app` service is optional. It is defined in `pqss-dev.yaml`, not the
runtime Compose file. NGINX does not send proxy traffic through it.
Use it for the configuration wizard, API development, and optional monitoring.
The runtime `nginx-init` service independently prepares the backend CA bundle and
checks SolidFire UI compatibility and proxy certificates.

The tooling image defaults to Python 3.15. Builds and focused checks are tested
on Python 3.11 and 3.15; intermediate versions have not been validated. The
updated Pydantic core and PyYAML provide wheels for Python 3.15, so a Rust
toolchain is not required for the tested image.

## Container Setup

Run commands from `pqss/`. Copy `.env.example` to `.env` and configure your
certificate paths first, following [the certificate contract](README.md#bring-your-own-proxy-certificate).
Place backend CA certificates in `certs/` before enabling upstream verification.

```bash
docker compose -f docker-compose.yml -f pqss-dev.yaml up -d vault app
docker compose -f docker-compose.yml -f pqss-dev.yaml exec app \
  python3 /app/generate_ca_bundle.py
docker compose -f docker-compose.yml -f pqss-dev.yaml exec app \
  python3 /app/setup.py
```

The wizard guides you through:

1. Selecting E-Series, SolidFire, or both.
2. Entering storage endpoints/credentials and testing connectivity.
3. Inspecting TLS and discovering SolidFire nodes.
4. Choosing MVIP, node API endpoints, or both; optionally enabling the SolidFire
   12.5 UI profile for the MVIP.
5. Choosing proxy hostnames, TLS policy, hybrid-key-exchange fallback policy,
   and certificate strategy.
6. Rendering configuration and recording it in Vault.
7. Generating DNS entries and instructions for externally issued certificates.

It writes `nginx.conf` and `nginx-compat.json` into the shared `generated-configs`
volume. Both are required by the runtime; do not deploy one without the other.
With mounted certificates, the manifest must contain the configured
`certificate_directory`, and the certificate must cover the chosen proxy names.
Neither the wizard nor `nginx-init` issues certificates or generates private
keys. With mounted certificates, the strategy selection is ignored: the existing
certificate must cover the configured hostnames. The MVIP hostname is
configurable, so a certificate for `dt.lan.scaleoutsean.com` can be used without
also issuing one for the default `sf.<domain>`.

Without a shared mounted certificate, wildcard/SAN mode uses an externally issued
certificate uploaded to Vault. Individual mode expects externally issued full
chains and matching keys at `nginx-certs/<proxy-hostname>.crt` and
`nginx-certs/<proxy-hostname>.key`; the initializer and NGINX mount these read-only.
Keep keys out of Git and restrict their permissions.

`CERT_STRATEGY` sets the wizard's default selection. Changing `.env` alone does
not regenerate configuration. If `nginx-init` reports a missing manifest, run the
wizard above; neither CA-bundle preparation nor certificate uploads create it.

After setup, stop the optional web service:

```bash
docker compose -f docker-compose.yml -f pqss-dev.yaml stop app
docker compose -f docker-compose.yml -f pqss-dev.yaml rm -f app
```

Then use the [runtime startup commands](README.md#quick-start), with the
certificate override if applicable. Keep the same Compose project name so the
runtime reuses the generated volume.

## Vault Certificate Tools

For the Vault-backed certificate mode, use the development service to upload
the externally issued certificate:

```bash
docker compose -f docker-compose.yml -f pqss-dev.yaml exec app \
  python3 /app/vault_certs.py upload \
  --cert /path/inside/container/server.crt \
  --key /path/inside/container/server.key --name wildcard
```

The paths must exist inside the container; use an explicit read-only bind mount
for externally issued certificates. Do not copy private keys into the repository.
See [Vault certificate management](docs/VAULT_CERTIFICATES.md) for the Vault CLI
alternative. Mounted-certificate mode requires no server-certificate upload.

For mTLS testing, `tests/gen_mtls_certs.sh` provides development certificates.
The client CA is separate from the proxy server's issuing CA. Upload it using
the same development override, then enable NGINX's client-certificate directives
and rerun runtime preparation. See [the mTLS guide](docs/MTLS_CLIENT_AUTHENTICATION.md).

## Local Python Development

```bash
cd app
python -m venv venv
. venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

Local setup requires access to Vault and the storage systems. The wizard's
template path defaults to `/templates` in the container, so use the container
workflow for configuration generation unless you supply that template location.
Do not commit development output, credentials, or private keys.

## Testing

Run the repeatable container checks from `pqss/`:

```bash
docker compose -f tests/docker-compose.python.yml run --build --rm python311
docker compose -f tests/docker-compose.python.yml run --build --rm python315
```

These build the actual tooling Dockerfile, check dependencies and Python syntax,
exercise CLI help and development API startup/schema generation, and run the
focused UI tests. They do not start Vault or access storage systems. The API
smoke check currently emits an upstream Starlette warning about its
`httpx`-based TestClient; runtime HTTP clients are unchanged.

With application dependencies installed, run from `pqss/`:

```bash
PYTHONPATH=app python -m unittest discover -s tests -p test_solidfire_ui.py -v
```

The [test guide](tests/README.md) describes storage/TLS fixtures and integration
tests. Live browser checks must block non-proxy requests and exercise login,
navigation, reload, silent renewal, and logout. Never publish raw browser traces
containing credentials, authorization codes, tokens, or application data.

## Optional Monitoring and APIs

These run in the development `app`, not in NGINX. Port 8000 is bound only to
localhost. This service uses development credentials and Uvicorn autoreload;
do not expose it as a production management service.

The development Compose file forwards the certificate-monitoring and InfluxDB
settings below from `.env`. Pass SIEM settings explicitly through a local
Compose override or the process environment.

### SIEM

```ini
SIEM_ENABLED=true
SIEM_HOST=192.0.2.50
SIEM_PORT=514
SIEM_PROTOCOL=udp
SIEM_FORMAT=cef
```

The application supports syslog output with CEF, JSON, or plain-text formatting.
Application startup and certificate-expiry notifications are separate from the
NGINX request/TLS logs.

### Certificate Monitoring

For InfluxDB v3:

```ini
CERT_MONITORING_ENABLED=true
CHECK_INTERVAL=3600
TSDB_TYPE=influxdb3
INFLUXDB_URL=https://influx.internal:8181
INFLUXDB_TOKEN=your-token
INFLUXDB_BUCKET=certificates
INFLUXDB_CA_CERT=/etc/pqss/certs/ca.crt
```

`INFLUXDB_BUCKET` is retained for compatibility but names an InfluxDB 3
**database**. The reporter uses `requests` to write line protocol to
`/api/v3/write_lp`, with Bearer authentication and second precision; it does not
query InfluxDB or use the `influxdb3-python` SDK. Partial writes and redirects are
disabled so a rejected batch is not reported as success.

Place the public CA certificates for the InfluxDB HTTPS server in `certs/` and
run the CA-bundle command in [Container Setup](#container-setup). The existing
directory mount exposes them inside `app`. Set `INFLUXDB_CA_CERT` to that bundle
or another PEM CA file inside the mounted directory (for example,
`/etc/pqss/certs/root_ca.crt`). Never put the CA's private key there.
HTTPS verifies both the server's chain and hostname. A missing/untrusted CA or
write failure is logged; verification is never disabled. Directory mounting
lets subsequent writes read updated CA files without rebuilding the image.

For a manual write check against your configured server:

```bash
curl --fail-with-body --cacert ./certs/ca.crt \
  "$INFLUXDB_URL/api/v3/write_lp?db=$INFLUXDB_BUCKET&precision=second&accept_partial=false" \
  --header "Authorization: Bearer $INFLUXDB_TOKEN" \
  --data-binary "pqss_write_test,source=manual value=1i"
```

This writes a test point. Use host paths for curl's `--cacert`, and container
paths for `INFLUXDB_CA_CERT`. Do not enable verbose request logging with tokens.

[SFC](https://github.com/scaleoutsean/sfc) is a project that collects SolidFire performance metrics and stores them in InfluxDB. InfluxDB 3 is configured as part of that stack, so you can consider using SFC and PQSS together.

For Prometheus:

```ini
CERT_MONITORING_ENABLED=true
CHECK_INTERVAL=3600
TSDB_TYPE=prometheus
```

The monitor reads configured backend endpoints from Vault. It reports certificate
identity, SANs, validity, TLS details, and expiry information. Certificate or
cipher-suite metadata alone does not establish hybrid key-exchange negotiation;
use NGINX's negotiated-group log for that check.

### API and Logs

```bash
curl http://localhost:8000/health
curl http://localhost:8000/config
curl http://localhost:8000/certificates/check
curl http://localhost:8000/certificates/status
curl http://localhost:8000/metrics
docker compose -f docker-compose.yml -f pqss-dev.yaml logs -f app
```

Metrics and certificate endpoints depend on the selected monitoring settings.
Do not treat the application's placeholder NGINX status/reload endpoints as
actual control of the proxy; use Docker Compose and `nginx -t`/`nginx -s reload`.
