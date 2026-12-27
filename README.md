# PQSS - Post-Quantum for SolidFire and SANtricity

PQSS is a container-based reverse proxy stack that adds modern* Post-Quantum Cryptography (PQC)
protection to TLS-enabled API endpoints of NetApp E-Series and SolidFire storage systems with 
weak or outdated TLS configurations. "Modern" today means ML-KEM i.e. `X25519MLKEM768`.

The way it works is the standard NGINX reverse proxy, but PQSS helps you (or your AI) get there faster. High-level overview:

- **SolidFire**: expose SolidFire MVIP to PQSS and "trusted" clients (use network-level ACLs, for example). Optionally, also expose MIPs of cluster nodes and IPMI addresses, although those should should best remain not exposed so PQSS does not do that. SolidFire 12.5 users gain TSLv1.3, ML-KEM and optionally Web UI access.
- **SANtricity**: expose your management API to PQSS and "trusted" clients. You gain MK-KEM. As of 12.10, SANtricity has no ML-KEM and PQSS does.
- **SolidFire and SANtricity**: consider using F5 NGINX+ and its advanced features including advanced authentication and IdP support

![PQSS](./images/pqss.png)

OpenSSL log:

```text
---
No client certificate CA names sent
Peer signing digest: SHA384
Peer signature type: ecdsa_secp384r1_sha384
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2472 bytes and written 1645 bytes
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 384 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 0 (ok)
---
```

If you enable optional Web UI access for SolidFire 12.5, your Web UI will work as well. If you have a newer version of SolidFire and Web UI can't be proxied, share your logs (or submit a signed pull request) and we'll add support for your version.

You can build and deploy PQSS to Kubernetes for high avaiability.

### About PQSS

PQSS was developed last year but no one asked, so I never spent time sharing the project on Github. Due to the recent acceleration in AI-assisted cryptography, I've decided to update and post it anyway. Even though SolidFire users may not be many, it benefits them, SANtricity users and everyone else with weak cryptography.

## Overview

- Hybrid X25519 + ML-KEM-768 protection without modifying backend infrastructure.
- E-Series dual-controller and SolidFire MVIP/node endpoint routing.
- An opt-in SolidFire 12.5 UI compatibility profile.
  - Web UI proxying works with **12.5**. Newer can be added if you contribute (sanitized) logs.
  - Optionally, mTLS can be enabled as well
- Externally supplied proxy certificates, with optional Vault certificate storage.
- Stock NGINX, read-only runtime mounts, and reduced container capabilities. The hybrid 
X25519MLKEM768 key exchange that current browsers offer is now an IETF standard (RFC 10024). 
NGINX Open Source supports it by default when it uses OpenSSL 3.5 or later (source: nginx.org)

The optional configuration wizard, FastAPI app, storage discovery, and monitoring
tools are documented in [DEV.md](DEV.md). They are not part of the default runtime
deployment and do not carry UI or API proxy traffic.

## Architecture

```text
Browser / API client
        |
        | TLS 1.3 + X25519MLKEM768
        v
NGINX reverse proxy :8443
        |
        | Backend TLS (legacy)
        +------> SolidFire MVIP / nodes
        +------> E-Series controllers
```

### Runtime Components

- **NGINX**: Stock `nginx:1.31-alpine`, with native OpenSSL 3.5+ hybrid key exchange.
  No NGINX/OpenSSL source build is required.
- **nginx-init**: A one-shot Python service that prepares the backend CA bundle,
  validates proxy certificates, and checks opted-in SolidFire UI compatibility.
  It does not issue proxy certificates or start a web server.
- **Vault**: Certificate/configuration storage. **The bundled development-mode**
  Vault is **for testing only; use an appropriately secured Vault in production**.

The Python tooling image is still built for `nginx-init`. The always-running
development `app` is defined separately in `pqss-dev.yaml`.

## Quick Start

### Prerequisites

- Docker with the Compose plugin and network access to storage systems.
- Prepared NGINX configuration and externally issued proxy certificates.
- DNS records pointing the configured proxy hostnames at the proxy.

Run commands from `pqss/`:

```bash
cp .env.example .env
```

1. Configure certificate paths and backend CA certificates as described below.
2. Prepare configuration once using [DEV.md](DEV.md#container-setup). The tools
   write `nginx.conf` and `nginx-compat.json` into the shared `generated-configs`
   volume. Stop/remove the development `app` afterward.
3. Start the runtime. With mounted certificates:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.certificates.yml up -d nginx
   ```

   With certificates already supplied to Vault:

   ```bash
   docker compose up -d nginx
   ```

4. Apply the generated DNS entries and open the proxy hostname. For SolidFire:
   `https://<proxy-hostname>:8443/cluster/`.

Keep the same Compose project name between setup and runtime so their generated
configuration volume is shared. The runtime has no dependency on the FastAPI
`app`; it must not be left running just to use the proxy.

## Configuration

### Docker Compose

The main Compose file includes NGINX, `nginx-init`, and Vault:

- Port 8443 avoids privileged host ports.
- NGINX has a read-only filesystem and `no-new-privileges`.
- Configuration and server certificates are mounted read-only into NGINX.
- Only `nginx-init` writes the backend CA bundle in `certs/`.
- The development service and port 8000 are absent unless `pqss-dev.yaml` is added.

### Certificate Strategies

- **Wildcard**: One certificate for hostnames under a domain; simplest management,
  but a single key compromise affects all covered endpoints.
- **SAN**: One certificate explicitly covering multiple proxy hostnames.
- **Individual**: Separate certificates for each configured endpoint.

A mounted certificate takes precedence over the strategy selection and
must cover every configured frontend hostname that uses it.
Without a shared mounted certificate, individual mode reads externally issued
full chains and keys from `nginx-certs/<proxy-hostname>.crt` and `.key`; wildcard
and SAN modes use the shared certificate supplied to Vault. Setup never issues
certificates. Changing `CERT_STRATEGY` alone does not regenerate configuration.

### TLS and PQC

TLS 1.3-only is recommended. TLS 1.3 + TLS 1.2 is a compatibility option for older
clients, but TLS 1.2 does not provide ML-KEM key exchange.

PQSS uses **X25519MLKEM768**, combining classical X25519 ECDH with ML-KEM-768.
ML-KEM is standardized in NIST FIPS 203. Native support is available in OpenSSL
3.5+.

Classical fallback (to TLSv1.3 w/o ML-KEM) is configurable. If enabled, successful 
TLS alone does not establish PQ protection; inspect the negotiated group in the 
proxy logs.

### SolidFire 12.5 Web UI

The configuration tools offer an **opt-in SolidFire 12.5 UI compatibility profile**
for the MVIP endpoint. Leave it disabled for API-only endpoints and other UI
versions. SANtricity uses ordinary proxying and does not receive these rewrites.

Open `https://<proxy-hostname>:8443/cluster/`, with DNS pointing to the proxy and
a trusted certificate for that hostname. The proxy forwards both UI and JSON-RPC
paths. The 12.5 profile also:

- Rewrites OIDC discovery endpoint URLs while preserving the signed-token issuer.
- Retains backend-registered authentication, silent-renewal, and logout callback
  URLs, while rewriting redirects and login navigation back to the proxy origin.
- Accounts for the registered callback origin in the session-monitoring hash,
  without changing the message recipient.

These are version-dependent JavaScript rewrites, not a new identity provider.
`nginx-init` checks public discovery, cluster/login scripts, and the session iframe
before NGINX starts. Missing or changed patterns cause an explicit failure. This
check is not a substitute for browser tests; only Element 12.5 has been tested.

After SolidFire upgrades, or changes in endpoint configuration, or Vault certificates, rerun
preparation before restarting NGINX:

```bash
docker compose run --rm nginx-init &&
docker compose restart nginx
```

Add `-f docker-compose.yml -f docker-compose.certificates.yml` to both commands
when using mounted certificates. Do not reload edited configuration without
rerunning preparation.

Block direct browser access to the storage system during validation. Exercise
login, navigation, renewal, reload, and logout. Verify `X25519MLKEM768` in
`/var/log/nginx/pqc_security.log`; TLS 1.3 alone does not prove ML-KEM was used.
Request logs omit OIDC query strings and authorization headers.

For verified upstream TLS, place the backend CA certificates in `certs/` and
enable certificate verification in the endpoint configuration. `nginx-init`
combines them into `certs/ca.crt`, used with the endpoint's backend identity.
This concatenates public CA certificates; it does not create a CA or require
its private key. Existing `ca.crt` is preserved when no other CA inputs exist.
The proxy's server certificate and private key are separate from this bundle.
If the backend certificate names a hostname rather than its IP address, configure
`backend_hostname` to that certificate name. Both the UI preflight and NGINX
verify that name while connecting to `backend_ip`; no browser redirect or backend
DNS override is required.
Disabling verification is suitable only for explicitly accepted test environments.
PQ protection remains hop-by-hop.

When reporting another UI version, provide its version and a **sanitized** trace.
Remove credentials, cookies, authorization headers, tokens, authorization codes,
state values, and private application data before sharing it. Proxy-side OIDC
with backend bearer-token authentication remains a future feature.

### Bring Your Own Proxy Certificate

Generate or obtain your certificate separately, using any CA or certificate
client. PQSS does not issue certificates or manage CA credentials. Provide:

```text
/srv/pqss/proxy-certs/
├── fullchain.pem  # Leaf/server certificate followed by intermediate certificates
└── privkey.pem    # Matching unencrypted private key
```

Rename/copy differently named files, or use symlinks with targets inside the
mounted tree. Keep private keys out of Git and restrict their permissions
(normally `0600`, owned by the account that must read them). The certificate's
SANs must cover all configured proxy hostnames, and clients must trust its CA.
This certificate is separate from the backend CA bundle in `certs/`.

Set these in `.env` before preparing configuration:

```ini
PROXY_CERTIFICATE_MOUNT=/srv/pqss/proxy-certs
PROXY_CERTIFICATE_DIRECTORY=/srv/pqss/proxy-certs
```

`PROXY_CERTIFICATE_MOUNT` is an existing absolute host directory mounted read-only
at the same container path. `PROXY_CERTIFICATE_DIRECTORY` locates the two files
inside that tree. Compose does not create a missing mount.

Use both runtime Compose files:

```bash
docker compose -f docker-compose.yml -f docker-compose.certificates.yml up -d nginx
```

Preparation validates `fullchain.pem` and `privkey.pem` instead of fetching the
server certificate from Vault. Optional mTLS CA fetching is not performed in this
mode; mount/configure that CA separately if needed. Rootless Docker must have
permission to read the lineage; do not make the private key world-readable.

#### Existing Certbot Lineage

Leave Certbot-managed files in place and mount the whole tree so `live/` symlinks
can resolve into `archive/`:

```ini
PROXY_CERTIFICATE_MOUNT=/etc/letsencrypt
PROXY_CERTIFICATE_DIRECTORY=/etc/letsencrypt/live/proxy.example.com
```

With rootful Docker, the NGINX master runs as container root and can read the
root-owned lineage through this read-only mount. `privileged: true` is not
required; worker processes still run as `nginx`.

#### Renewal

Your external renewal job must update the files and reload NGINX after successful
renewal. Run this with access to the correct Docker daemon:

```bash
docker compose -f /path/to/pqss/docker-compose.yml \
  -f /path/to/pqss/docker-compose.certificates.yml exec -T nginx \
  sh -c 'nginx -t -c /generated/nginx.conf &&
         nginx -s reload -c /generated/nginx.conf'
```

Directory mounts let NGINX follow updated symlinks on reload. Do not grant NGINX
access to the Docker socket or CA signing credentials for renewal.

## Security Considerations

### Rootless Docker and Port 8443

The runtime supports rootless Docker when its daemon can read the mounted files.
Port 8443 requires no privileged host-port binding and is commonly used for
alternative HTTPS endpoints. Storage systems use their own backend ports:
E-Series typically 8443, SolidFire MVIP 443 (MIP on storage nodes uses 442).

### Vault

The bundled development Vault uses **in-memory storage and a development token**.

Use proper authentication, persistent storage, and TLS for a production Vault.
Configuration and optional server/client-CA certificates are stored separately
from NGINX's proxy traffic.

### mTLS

NGINX supports optional or required client-certificate authentication. The client
CA is separate from the proxy server's issuing CA. See
[the mTLS guide](docs/MTLS_CLIENT_AUTHENTICATION.md) and
[development certificate tools](DEV.md#vault-certificate-tools).

### Network Isolation

Services share the isolated `pqc-network`. Restrict client access to backend
storage systems so UI/API traffic cannot bypass the proxy.

## Operations

- **NGINX health**: `https://<proxy-hostname>:8443/health`
- **Vault health**: `http://localhost:8200/v1/sys/health`

```bash
docker compose logs -f nginx
docker compose logs -f nginx-init
docker compose logs -f vault
```

Use the certificate override with these commands when applicable. Optional
application monitoring and API instructions are in [DEV.md](DEV.md#optional-monitoring-and-apis).

## Project Structure

```text
pqss/
├── docker-compose.yml               # Runtime services
├── docker-compose.certificates.yml  # Optional read-only certificate mount
├── pqss-dev.yaml                    # Optional FastAPI development service
├── DEV.md                           # Setup, development, and monitoring
├── app/                             # Shared Python setup/preflight tools
├── nginx/templates/                 # NGINX and SolidFire UI templates
├── certs/                           # Backend CA certificates
├── tests/                           # Development fixtures and focused tests
└── docs/                            # Additional documentation
```

## Contributing

1. Maintain security best practices.
2. Include tests for new features.
3. Update documentation.
4. Follow Python PEP 8 style.

### Helping Support SolidFire UI Versions Beyond 12.5

Only the Element 12.5 UI profile has been tested. Users of 12.6–12.9 or later can
help add a version-specific patch even if login or navigation through the proxy
does not work. You do not need to fix the JavaScript yourself.

**Start with a GitHub issue**, including:

- Exact Element software version/build and API version (these are not
  interchangeable), browser/version, and PQSS revision.
- Steps to reproduce and the first failure: preparation rejected the UI, login
  failed, navigation went directly to the backend, or session renewal looped.
- Redacted `nginx-init` errors and relevant NGINX/browser console errors (example: `docker compose logs nginx-init`)
- Whether the UI works directly on an approved, isolated management connection.
  Do not weaken production access restrictions to obtain a trace.

**Capture the failing workflow** using browser developer tools:

1. Open the Network panel before navigation, enable **Preserve log**, and disable
   the browser cache while developer tools are open.
2. Reproduce only the necessary steps, starting at the proxy's `/cluster/` path.
   Capture redirects, failed/blocked requests, their initiators, and console
   errors. A failed request or attempted navigation is useful evidence even
   when the backend cannot be reached directly.
3. Export a HAR, using the browser's sanitized export when available. If approved
   direct access works, capture a separate minimal direct-access trace for
   comparison. Stop after the failure; avoid unrelated administration workflows.

If `nginx-init` refuses the version, NGINX may never start, so NGINX HAR logs aren't 
required. Submit the preflight error, version information, and any approved
direct-access trace instead. Useful public-resource details include OIDC
discovery endpoint URLs and the filenames of the cluster/login scripts.
Do **not** select the 12.5 profile for another version or bypass its pattern
guard just to produce a trace. Share only minimal relevant code excerpts if
your license and organization's policy permit; do not upload entire vendor
JavaScript bundles or firmware.

**Clean every attachment before sharing.** trace files, console output, screenshots,
and logs can contain secrets even after a browser's sanitized export:

- Remove passwords, Authorization/Cookie/Set-Cookie headers, tokens/JWTs, OIDC
  authorization codes, state/session values, and credentials in request bodies.
  Inspect URL query strings, fragments, response bodies, and encoded URLs too.
- Remove usernames, cluster/node/volume identifiers, serial numbers, application
  data, and other organization-specific information.
- Replace private hosts/IPs consistently with distinct proxy/backend placeholders
  such as `proxy.example.test` and `192.0.2.30`. Keep schemes, ports (including
  explicit default ports), paths, parameter names, and redirect relationships;
  redact secret values rather than deleting the entire URL.
- Review the exported file as text, not just the visible Network table. Follow
  your organization's sharing policy. Never attach raw traces, `.env`, private
  keys, or credentials to an issue or send them unsolicited to the maintainer.

If safe redaction is uncertain, open a text-only issue first. The maintainer can
request a smaller set of specific, sanitized details; version support cannot be
promised from a trace alone.

A contributed patch should keep the new profile opt-in, retain strict preflight
checks, and add focused regression tests without changing other versions or
SANtricity routing. Validate login, navigation, reload, silent renewal, and logout
with direct browser-to-backend access blocked. Keep private traces out of Git;
use synthetic or sanitized minimal fixtures in tests.

## Documentation

- [DEV.md](DEV.md) - Configuration wizard, development, and optional monitoring
- [VAULT_CERTIFICATES.md](docs/VAULT_CERTIFICATES.md) - Vault certificate management
- [MTLS_CLIENT_AUTHENTICATION.md](docs/MTLS_CLIENT_AUTHENTICATION.md) - mTLS setup
- [QUICKREF.md](docs/QUICKREF.md) - Quick reference
- [nginx-mtls-example.conf](docs/nginx-mtls-example.conf) - Example mTLS configuration

## License

- MIT

## Support

For issues and questions, open a GitHub issue or ping me on X (verified users only).

**Security notice:** Hybrid key exchange protects the browser/client-to-proxy
hop; it does not repair vulnerabilities or modernize TLS on the legacy backend.
