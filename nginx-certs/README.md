# Proxy Certificates

Obtain certificates using your preferred CA or certificate client. PQSS does not
issue them or manage signing credentials.

An existing directory must contain:

- `fullchain.pem`: PEM server certificate followed by intermediate certificates.
- `privkey.pem`: Matching unencrypted PEM private key, with restricted permissions.

Use any directory outside the repository, such as `/srv/pqss/proxy-certs`, and set
these values before running the setup wizard:

```ini
PROXY_CERTIFICATE_MOUNT=/srv/pqss/proxy-certs
PROXY_CERTIFICATE_DIRECTORY=/srv/pqss/proxy-certs
```

Use `docker-compose.yml` together with `docker-compose.certificates.yml`.
Both services mount the existing certificate tree read-only at the same path.
Preparation validates the certificate/key pair before NGINX starts.

For Certbot, mount `/etc/letsencrypt` rather than individual files so `live/`
symlinks resolve into `archive/`. Reload NGINX after external renewal.

See [the certificate contract and commands](../README.md#bring-your-own-proxy-certificate).
The certificate must cover all configured proxy hostnames, and clients must trust
its issuing CA. Never commit private keys or make them world-readable.

The separate `certs/` directory holds CA certificates for verifying **backend**
storage systems; it is not the proxy's server certificate directory.
