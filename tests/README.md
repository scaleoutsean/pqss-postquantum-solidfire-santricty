# PQSS Test Suite

Comprehensive testing infrastructure for Post-Quantum Storage Security System.

## Directory Structure

```
tests/
├── README.md                    # This file
├── __init__.py
├── certs/                       # Test TLS certificates
│   ├── SAMPLES.md              # Paste real cert samples here
│   ├── ca.crt                  # Test CA root (generated)
│   ├── ca.key                  # Test CA private key (generated)
│   ├── eseries-c1.crt/.key     # E-Series controller A cert (generated)
│   ├── eseries-c2.crt/.key     # E-Series controller B cert (generated)
│   ├── sf-mvip.crt/.key        # SolidFire MVIP cert (generated)
│   └── sf-mip1.crt/.key        # SolidFire MIP1 cert (generated)
├── fixtures/                    # Test data fixtures
├── integration/                 # Integration tests
│   ├── __init__.py
│   └── test_tls_inspectors.py  # TLS inspector integration tests
├── nginx-test/                  # Test NGINX container
│   ├── Dockerfile
│   └── nginx.conf              # SNI-based test server config
├── gen_test_ca_and_certs.py    # Certificate generation script
├── docker-compose.python.yml  # Python 3.11/3.15 build and focused checks
└── docker-compose.test.yml     # Test infrastructure

```

## Quick Start

### Python Compatibility Checks

From `pqss/`:

```bash
docker compose -f tests/docker-compose.python.yml run --build --rm python311
docker compose -f tests/docker-compose.python.yml run --build --rm python315
```

These use the application Dockerfile and run dependency, syntax, CLI, API
lifespan/schema, and focused UI checks without external services. See
[DEV.md](../DEV.md#testing) for the tested versions and known upstream warning.

### Focused UI Compatibility Tests

With the application dependencies installed, run from `pqss/`:

```bash
PYTHONPATH=app python -m unittest discover -s tests -p test_solidfire_ui.py -v
```

These test the opt-in 12.5 pattern guard, failure paths, issuer preservation,
certificate strategies, and isolation from SANtricity routing. Live browser tests
must additionally block non-proxy requests and cover session behavior.

### 1. Generate Test Certificates

```bash
# Generate test CA and certificates (will be updated with real cert structure)
cd tests
python gen_test_ca_and_certs.py
```

This creates a test CA and generates certificates that mimic real E-Series and SolidFire certificate structures.

### 2. Start Test Infrastructure

```bash
# Start test NGINX container with SNI routing
docker compose -f docker-compose.test.yml up -d

# Verify containers are running
docker compose -f docker-compose.test.yml ps
```

### 3. Add Host Entries

Add these to `/etc/hosts`:

```
127.0.0.1 eseriesc1.test.pqc.internal
127.0.0.1 eseriesc2.test.pqc.internal
127.0.0.1 mvip.test.pqc.internal
127.0.0.1 mip1.test.pqc.internal
```

### 4. Run Tests

```bash
# Run all tests
pytest tests/

# Run with verbose output
pytest tests/ -v

# Run only integration tests
pytest tests/integration/

# Run specific test
pytest tests/integration/test_tls_inspectors.py::test_eseries_certificate_inspection
```

## Test Infrastructure

### NGINX Test Container

Single NGINX container serving 4 TLS endpoints via SNI (Server Name Indication):

- **E-Series Controllers** (port 8443):
  - `eseriesc1.test.pqc.internal` - Controller A
  - `eseriesc2.test.pqc.internal` - Controller B

- **SolidFire Nodes** (port 443):
  - `mvip.test.pqc.internal` - Management Virtual IP
  - `mip1.test.pqc.internal` - Management IP 1

### Certificate Structure

Certificates are generated to match real NetApp system certificates:

**E-Series:**
- Self-signed by test CA
- Common Name matching controller hostname
- SANs including IP addresses
- 2048-bit RSA keys (typical default)

**SolidFire:**
- Self-signed by test CA
- Common Name matching node/MVIP hostname
- SANs including cluster domain
- Key size matching typical SolidFire deployments

## Verification

### Test NGINX Endpoints

```bash
# Test E-Series controller A
curl --insecure -v https://eseriesc1.test.pqc.internal:8443

# Test E-Series controller B
curl --insecure -v https://eseriesc2.test.pqc.internal:8443

# Test SolidFire MVIP
curl --insecure -v https://mvip.test.pqc.internal:443

# Test SolidFire MIP1
curl --insecure -v https://mip1.test.pqc.internal:443
```

### Inspect Certificates

```bash
# View certificate details
echo | openssl s_client -connect eseriesc1.test.pqc.internal:8443 -showcerts 2>/dev/null | \
  openssl x509 -text -noout

# Check SNI routing
echo | openssl s_client -connect localhost:8443 -servername eseriesc1.test.pqc.internal 2>/dev/null | \
  openssl x509 -noout -subject
```

## Test Coverage

### TLS Inspector Tests

- ✓ Certificate parsing (subject, issuer, dates)
- ✓ SAN (Subject Alternative Name) extraction
- ✓ Cipher suite detection
- ✓ TLS version detection
- ✓ PQC readiness checks (TLSv1.3 detection)
- ✓ Consistency checks across multiple nodes
- ✓ Error handling (timeout, connection refused, invalid certs)

### Edge Cases

- Expired certificates
- Missing SANs
- Wrong Common Names
- Certificate/hostname mismatches
- Network failures

## Adding Real Certificate Samples

When you obtain real certificate samples from E-Series or SolidFire:

1. **Save the certificate output** to `certs/SAMPLES.md`:
   ```bash
   echo | openssl s_client -connect <ip>:8443 -showcerts 2>/dev/null | \
     openssl x509 -text -noout >> tests/certs/SAMPLES.md
   ```

2. **Update certificate generator** (`gen_test_ca_and_certs.py`) to match the real structure

3. **Regenerate test certificates**:
   ```bash
   cd tests
   python gen_test_ca_and_certs.py
   ```

4. **Restart test infrastructure**:
   ```bash
   docker compose -f docker-compose.test.yml restart
   ```

## Cleanup

```bash
# Stop test containers
docker compose -f docker-compose.test.yml down

# Clean generated certificates
rm tests/certs/*.crt tests/certs/*.key

# Remove test CA
rm tests/certs/ca.crt tests/certs/ca.key
```

## Dependencies

Test suite requires:

```bash
pip install pytest pytest-asyncio
```

Already included in main `requirements.txt`.
