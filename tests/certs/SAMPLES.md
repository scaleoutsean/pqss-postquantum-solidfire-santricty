# TLS Certificate Samples from Real Systems

Paste output from real E-Series and SolidFire systems here for analysis.

## How to Capture Certificate Details

### E-Series Controller

```bash
echo | openssl s_client -connect <eseries-controller-ip>:8443 -showcerts 2>/dev/null | \
  openssl x509 -text -noout > eseries-sample.txt
```

Paste the output below:

```
--- PASTE E-SERIES CONTROLLER A CERTIFICATE HERE ---
```

```
--- PASTE E-SERIES CONTROLLER B CERTIFICATE HERE ---
```

### SolidFire Node/MVIP

```bash
echo | openssl s_client -connect <solidfire-mvip>:443 -showcerts 2>/dev/null | \
  openssl x509 -text -noout > solidfire-sample.txt
```

Paste the output below:

```
--- PASTE SOLIDFIRE MVIP CERTIFICATE HERE ---
```

```
--- PASTE SOLIDFIRE NODE MIP CERTIFICATE HERE ---
```

## What to Look For

When analyzing real certificates, note:

- **Subject**: CN, O, OU, C fields
- **Issuer**: Self-signed or CA-signed?
- **Subject Alternative Names (SANs)**: DNS names, IP addresses
- **Key Size**: 2048-bit RSA? 4096-bit? Other?
- **Signature Algorithm**: sha256WithRSAEncryption?
- **Validity Period**: How long are certs valid by default?

## ⚠️ Critical: Subject Alternative Names (SAN)

**Modern TLS implementations ONLY check the SAN field for hostname validation** per RFC 6125. The Subject CN (Common Name) field is **ignored**.

### Example: Invalid Certificate Configuration

```text
Subject: CN = s34.datafabric.lan
X509v3 Subject Alternative Name: 
    DNS:dr, IP Address:192.168.1.34
```

❌ **Problem**: Connecting to `s34.datafabric.lan` will fail validation even though it matches the CN, because it's not in the SAN field.

✅ **Solution**: The certificate must include `s34.datafabric.lan` in the SAN:

```text
Subject: CN = s34.datafabric.lan
X509v3 Subject Alternative Name: 
    DNS:s34.datafabric.lan, DNS:dr, IP Address:192.168.1.34
```

### When Using PQSS Setup Wizard

If backend SSL verification is enabled:
- Use a hostname/FQDN **that exists in the SAN** (not just CN)
- Or use an IP address **that exists in the SAN**
- Check with: `openssl s_client -connect <host>:443 2>/dev/null | openssl x509 -noout -text | grep -A1 "Subject Alternative Name"`

The sample `solidfire-sample.txt` intentionally demonstrates this common misconfiguration for educational purposes.
- **Serial Number Format**: Hex? Length?
- **Extensions**: Key Usage, Extended Key Usage, Basic Constraints

This information will be used to generate realistic test certificates.
