# mTLS Client Authentication with PQSS

Commands targeting `app` require the optional development service. Follow
[DEV.md](../DEV.md#vault-certificate-tools) and add
`-f docker-compose.yml -f pqss-dev.yaml` to those Compose commands.

## Overview

PQSS can validate client certificates for mutual TLS (mTLS) authentication. This is ideal for:
- **Kubernetes CSI controllers** accessing the SolidFire API through NGINX proxy
- **Automated services** requiring certificate-based authentication
- **Zero-trust architectures** where both client and server must authenticate

## Architecture

```
┌─────────────────┐         mTLS          ┌──────────────┐         TLS        ┌─────────────┐
│  CSI Controller │ ◄──────────────────►  │ NGINX Proxy  │ ◄────────────────► │  SolidFire  │
│   (K8s Pod)     │   Client Cert +       │   (PQC)      │   Backend Auth     │    MVIP     │
│                 │   Validates Server    │              │                    │             │
└─────────────────┘                       └──────────────┘                    └─────────────┘
                                                 │
                                                 │ Fetches certs
                                                 ▼
                                          ┌──────────────┐
                                          │    Vault     │
                                          │  - Server    │
                                          │  - Client CA │
                                          └──────────────┘
```

## How It Works

1. **Client Certificate**: CSI controller presents its certificate to NGINX
2. **CA Validation**: NGINX validates client cert against trusted CA (from Vault)
3. **Access Control**: NGINX can enforce per-certificate access rules (optional)
4. **Backend Proxy**: NGINX proxies validated requests to SolidFire with backend auth

## Implementation

### Step 1: Generate Client CA Certificate

This CA will sign all client certificates (CSI controllers, services, etc.)

```bash
# Generate a dedicated client CA (separate from server CA)
step certificate create "PQSS Client CA" \
  client-ca.crt client-ca.key \
  --profile root-ca \
  --not-after 87600h \
  --no-password \
  --insecure

# This creates:
# - client-ca.crt (public CA certificate - goes to NGINX)
# - client-ca.key (private key - keep secure, used to sign client certs)
```

### Step 2: Generate Client Certificate for CSI Controller

```bash
# Generate client certificate signed by client CA
step certificate create "csi-controller.kube-system.svc.cluster.local" \
  csi-client.crt csi-client.key \
  --profile leaf \
  --ca client-ca.crt \
  --ca-key client-ca.key \
  --not-after 8760h \
  --no-password \
  --insecure

# This creates:
# - csi-client.crt (client certificate - CSI controller uses this)
# - csi-client.key (private key - CSI controller uses this)
```

### Step 3: Upload Client CA to Vault

NGINX needs the client CA to validate incoming client certificates:

```bash
# Upload client CA certificate to Vault
docker compose exec app python3 /app/vault_certs.py upload \
  --cert client-ca.crt \
  --key client-ca.key \
  --name client-ca

# Or with Vault CLI:
vault kv put secret/pqss/certs/client-ca \
  cert=@client-ca.crt \
  key=@client-ca.key
```

### Step 4: Update fetch-vault-certs.sh

Modify the NGINX startup script to also fetch the client CA:

```bash
# Add to /nginx/fetch-vault-certs.sh (after server cert fetch)

# Fetch client CA certificate for mTLS validation
echo "Fetching client CA certificate from Vault..."
CLIENT_CA_PATH="secret/data/pqss/certs/client-ca"
CLIENT_CA_JSON=$(curl -s -H "X-Vault-Token: ${VAULT_TOKEN}" \
  "${VAULT_ADDR}/v1/${CLIENT_CA_PATH}")

if [ $? -ne 0 ] || [ -z "$CLIENT_CA_JSON" ]; then
  echo "Warning: Could not fetch client CA from Vault (mTLS will be disabled)"
else
  echo "$CLIENT_CA_JSON" | python3 -c "
import sys, json
data = json.load(sys.stdin)
print(data['data']['data']['cert'])
" > /etc/nginx/ssl/client-ca.crt
  
  chmod 644 /etc/nginx/ssl/client-ca.crt
  echo "Client CA certificate fetched successfully"
fi
```

### Step 5: Configure NGINX for mTLS

Add mTLS directives to the server block in `nginx.conf`:

```nginx
server {
    listen 8443 ssl http2;
    server_name dt.datafabric.lan *.dt.datafabric.lan;

    # Server certificate (existing)
    ssl_certificate /etc/nginx/ssl/server.crt;
    ssl_certificate_key /etc/nginx/ssl/server.key;

    # ============ mTLS Configuration ============
    
    # Enable client certificate verification
    ssl_client_certificate /etc/nginx/ssl/client-ca.crt;
    
    # Verification mode:
    # - "on": Client cert REQUIRED (strict mTLS)
    # - "optional": Client cert OPTIONAL (mTLS + non-mTLS mixed)
    # - "optional_no_ca": Accept any client cert (testing only)
    ssl_verify_client optional;
    
    # Verify entire certificate chain
    ssl_verify_depth 2;
    
    # Pass client cert info to backend (optional)
    proxy_set_header X-Client-Cert $ssl_client_cert;
    proxy_set_header X-Client-Verify $ssl_client_verify;
    proxy_set_header X-Client-DN $ssl_client_s_dn;
    
    # ============================================

    # Rest of configuration...
}
```

### Step 6: Access Control (Optional)

You can enforce access control based on client certificate properties:

```nginx
# Allow only specific client CNs
location / {
    # Check client certificate verification succeeded
    if ($ssl_client_verify != SUCCESS) {
        return 403 "Client certificate verification failed";
    }
    
    # Optional: Restrict to specific client CNs
    if ($ssl_client_s_dn !~ "CN=csi-controller") {
        return 403 "Unauthorized client certificate";
    }
    
    # Proxy to backend
    proxy_pass $backend;
}
```

### Step 7: Deploy to CSI Controller

In Kubernetes, mount the client certificate as a Secret:

```yaml
# csi-client-cert-secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: solidfire-client-cert
  namespace: kube-system
type: kubernetes.io/tls
data:
  tls.crt: <base64-encoded csi-client.crt>
  tls.key: <base64-encoded csi-client.key>
  ca.crt: <base64-encoded server-ca.crt>  # Server CA (to validate NGINX)
```

Mount in CSI controller pod:

```yaml
# csi-controller-deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: solidfire-csi-controller
  namespace: kube-system
spec:
  template:
    spec:
      containers:
      - name: csi-provisioner
        env:
        - name: SOLIDFIRE_ENDPOINT
          value: "https://sf.dt.datafabric.lan:8443"
        - name: SSL_CERT_FILE
          value: "/etc/solidfire/tls/ca.crt"
        - name: SSL_CLIENT_CERT
          value: "/etc/solidfire/tls/tls.crt"
        - name: SSL_CLIENT_KEY
          value: "/etc/solidfire/tls/tls.key"
        volumeMounts:
        - name: client-cert
          mountPath: /etc/solidfire/tls
          readOnly: true
      volumes:
      - name: client-cert
        secret:
          secretName: solidfire-client-cert
```

## Testing

### Test mTLS with curl

```bash
# Without client certificate (should fail if ssl_verify_client on)
curl https://sf.dt.datafabric.lan:8443/json-rpc/12.3
# Expected: 400 Bad Request (No required SSL certificate was sent)

# With client certificate (should succeed)
curl --cert csi-client.crt --key csi-client.key \
  --cacert server-ca.crt \
  -H "Content-Type: application/json" \
  -d '{"id":1, "jsonrpc":"2.0", "method": "GetClusterVersionInfo"}' \
  https://admin:admin@sf.dt.datafabric.lan:8443/json-rpc/12.3
```

### Test with OpenSSL

```bash
# Check server requests client cert
openssl s_client -connect localhost:8443 -showcerts

# Look for:
# "Acceptable client certificate CA names"
# This shows NGINX is requesting client certificates

# Test with client cert
openssl s_client -connect localhost:8443 \
  -cert csi-client.crt \
  -key csi-client.key \
  -CAfile server-ca.crt
```

### Verify in NGINX Logs

```nginx
# Add to nginx.conf for debugging
log_format mtls '$remote_addr - $remote_user [$time_local] "$request" '
                '$status $body_bytes_sent '
                'client_verify:$ssl_client_verify '
                'client_dn:"$ssl_client_s_dn"';

access_log /var/log/nginx/mtls_access.log mtls;
```

Check logs:
```bash
docker compose exec nginx tail -f /var/log/nginx/mtls_access.log
```

## Configuration Modes

### Mode 1: Optional mTLS (Mixed Authentication)

```nginx
ssl_verify_client optional;

location / {
    # Both mTLS clients and regular clients allowed
    # Useful for gradual rollout
    proxy_pass $backend;
}
```

### Mode 2: Strict mTLS (Certificate Required)

```nginx
ssl_verify_client on;

location / {
    # ALL clients must present valid certificate
    # Best for production, service-to-service
    proxy_pass $backend;
}
```

### Mode 3: Path-Based mTLS

```nginx
ssl_verify_client optional;

# Admin API requires mTLS
location /json-rpc/ {
    if ($ssl_client_verify != SUCCESS) {
        return 403 "mTLS required for admin API";
    }
    proxy_pass $backend;
}

# Monitoring endpoint allows non-mTLS
location /healthz {
    return 200 "OK\n";
}
```

## Certificate Rotation

### Rotate Client Certificates

1. **Generate new client cert** (same CN, new keys)
2. **Deploy to K8s** (update Secret)
3. **Restart CSI pods** (automatically picks up new cert)
4. **Old cert expires** (grace period)

```bash
# Generate new client cert (1 year)
step certificate create "csi-controller.kube-system.svc.cluster.local" \
  csi-client-new.crt csi-client-new.key \
  --profile leaf \
  --ca client-ca.crt \
  --ca-key client-ca.key \
  --not-after 8760h

# Update K8s secret
kubectl create secret tls solidfire-client-cert \
  --cert=csi-client-new.crt \
  --key=csi-client-new.key \
  --namespace=kube-system \
  --dry-run=client -o yaml | kubectl apply -f -

# Restart CSI pods
kubectl rollout restart deployment/solidfire-csi-controller -n kube-system
```

### Rotate Client CA

⚠️ **Requires careful coordination** - all clients must trust new CA:

1. **Generate new client CA**
2. **Sign client certs with new CA**
3. **Configure NGINX to trust BOTH CAs** (transition period)
   ```nginx
   # Concatenate old + new CA
   cat client-ca-old.crt client-ca-new.crt > client-ca-bundle.crt
   ssl_client_certificate /etc/nginx/ssl/client-ca-bundle.crt;
   ```
4. **Rotate all client certificates**
5. **Remove old CA** (after all clients migrated)

## Security Best Practices

1. **Separate CAs**: Use different CAs for server certs and client certs
   - Server CA: Signs NGINX server certificates
   - Client CA: Signs CSI/service client certificates
   - Prevents privilege escalation

2. **Short-lived client certs**: 90 days or less
   - Reduces impact of compromised credentials
   - Forces regular rotation

3. **Certificate Revocation**: Implement CRL or OCSP
   ```nginx
   ssl_crl /etc/nginx/ssl/client-ca.crl;
   ```

4. **Access logging**: Always log client certificate details
   - Audit who accessed what
   - Detect anomalies

5. **Secure client key storage**:
   - K8s Secrets (encrypted at rest)
   - Vault (dynamic certificates)
   - Never commit to git

## Vault Dynamic Secrets (Advanced)

For production, use Vault PKI engine to issue short-lived certificates:

```bash
# Enable PKI engine
vault secrets enable pki
vault secrets tune -max-lease-ttl=87600h pki

# Configure client CA
vault write pki/root/generate/internal \
  common_name="PQSS Client CA" \
  ttl=87600h

# Create role for CSI controllers
vault write pki/roles/csi-controller \
  allowed_domains="svc.cluster.local" \
  allow_subdomains=true \
  max_ttl=720h \
  generate_lease=true

# CSI controller requests cert from Vault
vault write pki/issue/csi-controller \
  common_name="csi-controller.kube-system.svc.cluster.local" \
  ttl=168h
```

Integrate with Vault Agent or Cert-Manager for automatic rotation.

## Troubleshooting

### Client Connection Refused

**Error:** `curl: (35) error:14094410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure`

**Cause:** Client certificate not trusted by NGINX

**Solution:**
1. Verify client CA uploaded to Vault: `vault kv get secret/pqss/certs/client-ca`
2. Check NGINX has client CA: `docker compose exec nginx ls -la /etc/nginx/ssl/client-ca.crt`
3. Verify client cert signed by correct CA: `openssl verify -CAfile client-ca.crt csi-client.crt`

### NGINX Won't Start

**Error:** `nginx: [emerg] SSL_CTX_load_verify_locations("/etc/nginx/ssl/client-ca.crt") failed`

**Cause:** Client CA file missing or invalid

**Solution:**
1. Check fetch-vault-certs.sh ran: `docker compose logs nginx | grep "Client CA"`
2. Verify Vault has cert: `vault kv get secret/pqss/certs/client-ca`
3. Test CA validity: `openssl x509 -in client-ca.crt -noout -text`

### Client Cert Not Verified

**Logs:** `ssl_client_verify: FAILED:unable to get local issuer certificate`

**Cause:** Client CA not in NGINX trust store

**Solution:**
1. Ensure `ssl_client_certificate` points to correct CA bundle
2. Check `ssl_verify_depth` is sufficient (default 1, try 2)
3. Verify CA chain: `openssl verify -CAfile client-ca.crt csi-client.crt`

## References

- NGINX SSL Module: https://nginx.org/en/docs/http/ngx_http_ssl_module.html
- Step CA: https://smallstep.com/docs/step-ca
- Vault PKI Engine: https://developer.hashicorp.com/vault/docs/secrets/pki
- K8s CSI Driver: https://kubernetes-csi.github.io/docs/
