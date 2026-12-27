# Certificate Authority (CA) Certificates

This directory contains CA certificates used to verify TLS connections to E-Series and SolidFire storage systems.

## Usage

Place your CA certificate files in this directory with descriptive names:

```
certs/
  ├── eseries-ca.crt       # CA that signed E-Series controller certificates
  ├── solidfire-ca.crt     # CA that signed SolidFire cluster certificates
  ├── lan-ca.crt           # Your LAN/internal CA (if different)
  └── README.md            # This file
```

### Important Rules

1. **Use `.crt` extension** - All CA certificates must end with `.crt`
2. **Do NOT name any file `ca.crt`** - This filename is reserved for the auto-generated bundle
3. **PEM format required** - Certificates must be in PEM format (Base64-encoded)
4. **Multiple CAs supported** - You can have 1, 2, 3, or more CA certificates

### How It Works

On startup, PQSS automatically:
1. Finds all `*.crt` files in this directory (except `ca.crt`)
2. Concatenates them into a single `ca.crt` bundle
3. Configures both NGINX and the Python app to trust this bundle

### Example: Adding Your CA

If your E-Series controllers use certificates signed by your internal CA:

```bash
# Copy your CA certificate to the certs directory
cp /path/to/your/internal-ca.pem ./certs/eseries-ca.crt

# Restart the stack to apply changes
docker compose restart
```

### Verify CA Certificate Format

Your CA certificate should look like this:

```
-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAKZ... (base64 data)
...
-----END CERTIFICATE-----
```

### Multiple CAs Example

If you have different CAs for E-Series and SolidFire:

```bash
certs/
  ├── eseries-prod-ca.crt      # E-Series production CA
  ├── solidfire-prod-ca.crt    # SolidFire production CA
  └── corporate-ca.crt          # Corporate root CA
```

All three will be automatically combined into `ca.crt` for use by PQSS.

### Self-Signed Certificates

If your storage uses self-signed certificates, export the certificate itself as the CA:

```bash
# Export E-Series self-signed cert
openssl s_client -connect eseries-controller:8443 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -outform PEM > certs/eseries-selfsigned.crt

# Export SolidFire self-signed cert  
openssl s_client -connect solidfire-mvip:443 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -outform PEM > certs/solidfire-selfsigned.crt
```

### Troubleshooting

**Error: "certificate verify failed: Hostname mismatch"**
- Modern TLS only validates hostnames against the **Subject Alternative Name (SAN)** field
- The Subject CN (Common Name) is **ignored** per RFC 6125
- Check what's in the SAN: `openssl s_client -connect <host>:443 2>/dev/null | openssl x509 -noout -text | grep -A1 "Subject Alternative Name"`
- Use a hostname or IP that appears in the SAN field when connecting

**Error: "certificate verify failed"**
- Check that your CA certificate is in PEM format
- Verify the CA actually signed the storage system's certificate
- Check file permissions: `chmod 644 certs/*.crt`

**CA not being used**
- Ensure filename ends with `.crt`
- Check `ca.crt` was generated: `ls -la certs/ca.crt`
- Restart the stack: `docker compose restart`

### Security Notes

- CA certificates are public information (safe to commit to git)
- Private keys should NEVER be placed in this directory
- Review which CAs you trust - they can verify any certificate they sign
