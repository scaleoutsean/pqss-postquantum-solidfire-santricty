# PQSS Vault Certificate Management Quick Reference

The `app` service used by upload examples is optional development tooling.
Follow [DEV.md](../DEV.md#vault-certificate-tools) to start it, and add
`-f docker-compose.yml -f pqss-dev.yaml` to Compose commands targeting `app`.

## Overview

PQSS uses HashiCorp Vault to manage SSL certificates. This approach provides:
- Centralized certificate storage
- Automatic certificate rotation
- Secure key management
- Audit logging

## Workflow

```
1. Run setup wizard    →  2. Get certificate  →  3. Upload to Vault  →  4. Start NGINX
   (generates config)      (Step CA / PKI)         (vault_certs.py)        (auto-fetches)
```

## Quick Start

### 1. Run Setup Wizard

```bash
docker compose exec app python3 /app/setup.py
```

This generates:
- `/generated/nginx.conf` - NGINX configuration
- `/generated/CERTIFICATE_UPLOAD.md` - Certificate upload instructions
- `/generated/dns-entries.txt` - DNS entries needed

### 2. Get SSL Certificate

**Option A: Generate with Step CA (Recommended)**
```bash
step certificate create "*.dt.datafabric.lan" wildcard.crt wildcard.key \
  --profile leaf \
  --not-after 2160h \
  --san "*.dt.datafabric.lan" \
  --san "dt.datafabric.lan"
```

**Option B: Request from PKI Team**
See the email template in `CERTIFICATE_UPLOAD.md`

### 3. Upload Certificate to Vault

```bash
docker compose exec app python3 /app/vault_certs.py upload \
  --cert wildcard.crt \
  --key wildcard.key \
  --name wildcard
```

Or using Vault CLI directly:
```bash
vault kv put secret/pqss/certs/wildcard \
  cert=@wildcard.crt \
  key=@wildcard.key
```

### 4. Start/Restart NGINX

```bash
docker compose up -d nginx
# or
docker compose run --rm nginx-init && docker compose restart nginx
```

The one-shot `nginx-init` service fetches certificates from Vault and checks any
opted-in SolidFire UI profiles before NGINX starts. After changing certificates,
rerun preparation before restarting NGINX.

## Certificate Rotation

To rotate certificates:

1. **Generate new certificate** (same CN/SANs)
2. **Upload to Vault** (overwrites old cert)
   ```bash
   docker compose exec app python3 /app/vault_certs.py upload \
     --cert new-wildcard.crt \
     --key new-wildcard.key \
     --name wildcard
   ```
3. **Reload NGINX**
   ```bash
   docker compose run --rm nginx-init && docker compose restart nginx
   ```

## Verification

### Check Certificate in Vault
```bash
vault kv get secret/pqss/certs/wildcard
```

### Check Certificate NGINX is Using
```bash
echo | openssl s_client -connect localhost:8443 2>&1 | \
  openssl x509 -noout -subject -issuer -dates
```

### Test API with Certificate Validation
```bash
curl -H "Content-Type: application/json" \
  -d '{"id":1, "jsonrpc":"2.0", "method": "GetClusterVersionInfo"}' \
  https://admin:admin@sf.dt.datafabric.lan:8443/json-rpc/12.3
```

## Troubleshooting

### NGINX Won't Start

**Error:** `Failed to fetch certificate from Vault`

**Solution:**
1. Check Vault is running: `docker compose ps vault`
2. Verify certificate is uploaded: `vault kv get secret/pqss/certs/wildcard`
3. Check NGINX logs: `docker compose logs nginx`

### Certificate Not Trusted

**Issue:** Browsers/curl show "self-signed certificate" error

**Solution:** System needs to trust your CA root certificate
```bash
# For curl
curl --cacert ~/.step/certs/root_ca.crt https://sf.dt.datafabric.lan:8443/...

# For system-wide trust (Ubuntu/Debian)
sudo cp ~/.step/certs/root_ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```

### Wrong Certificate Loaded

**Issue:** NGINX serves old certificate after rotation

**Solution:** Fetch the updated Vault certificate, then restart to reload:
```bash
docker compose run --rm nginx-init && docker compose restart nginx
```

## Advanced

### Multiple Certificates

If you need different certificates for different endpoints:

```bash
# Upload certificate for specific endpoint
docker compose exec app python3 /app/vault_certs.py upload \
  --cert sfn1.crt \
  --key sfn1.key \
  --name sfn1 \
  --path secret/pqss/certs

# Update NGINX environment in docker-compose.yml
environment:
  CERT_NAME: "sfn1"  # or "wildcard"
```

### Automatic Rotation with Vault Agent

For production, configure Vault Agent to auto-renew and push certificates:
- https://developer.hashicorp.com/vault/docs/agent-and-proxy/agent

### Certificate Monitoring

Monitor certificate expiration:
```bash
# Check expiration date
docker compose exec nginx sh -c \
  "openssl x509 -in /etc/nginx/ssl/server.crt -noout -enddate"

# Alert if < 30 days
EXPIRY=$(docker compose exec nginx sh -c \
  "openssl x509 -in /etc/nginx/ssl/server.crt -noout -enddate | cut -d= -f2")
echo "Certificate expires: $EXPIRY"
```

## Security Best Practices

1. **Change default Vault token** in production
   - Edit `VAULT_DEV_ROOT_TOKEN_ID` in `docker-compose.yml`

2. **Use Vault policies** for least privilege access
   ```hcl
   path "secret/data/pqss/certs/*" {
     capabilities = ["read"]
   }
   ```

3. **Enable Vault audit logging**
   ```bash
   vault audit enable file file_path=/vault/logs/audit.log
   ```

4. **Rotate certificates regularly** (90 days recommended)

5. **Backup Vault data**
   ```bash
   docker compose exec vault vault operator raft snapshot save backup.snap
   ```

## References

- Vault KV Secrets: https://developer.hashicorp.com/vault/docs/secrets/kv
- Step CA Documentation: https://smallstep.com/docs/step-ca
- NGINX SSL Configuration: https://nginx.org/en/docs/http/configuring_https_servers.html
