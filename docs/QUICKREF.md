# PQSS Quick Reference

The runtime does not include `app`. Setup, monitoring, and any commands below
that target `app` require the development override; see [DEV.md](../DEV.md).
Add `-f docker-compose.yml -f pqss-dev.yaml` to those Compose commands.

## Common Commands

### Docker Operations

```bash
# Prepare configuration/certificates using DEV.md first
# Start NGINX after configuration/certificates are ready
docker compose up -d nginx

# View logs
docker-compose logs -f nginx
docker compose -f docker-compose.yml -f pqss-dev.yaml logs -f app
docker-compose logs -f vault

# Stop all containers
docker-compose down

# Rebuild containers
docker-compose build --no-cache
docker-compose up -d

# Check compatibility/fetch certificates before restarting after a change
docker compose run --rm nginx-init && docker compose restart nginx
```

### Setup Wizard

See [the development setup workflow](../DEV.md#container-setup). The optional
wizard is not part of the runtime deployment.

### Vault Operations

```bash
# Check Vault status
curl http://localhost:8200/v1/sys/health

# Read secret
docker-compose exec vault vault kv get pqss/config

# Write secret
docker-compose exec vault vault kv put pqss/test key=value
```

### Certificate Management

```bash
# List certificates
ls -la /path/to/certs/

# Check certificate details
openssl x509 -in cert.crt -text -noout

# Verify certificate chain
openssl verify -CAfile ca.crt cert.crt

# Check certificate expiration
openssl x509 -in cert.crt -noout -enddate
```

### Testing Endpoints

```bash
# Test NGINX health
curl -k https://eseriesc1.pqc.internal:8443/health

# Test with specific TLS version
curl -k --tlsv1.3 https://eseriesc1.pqc.internal:8443/health

# Check TLS details
openssl s_client -connect eseriesc1.pqc.internal:8443 -tls1_3

# Test PQC cipher
openssl s_client -connect eseriesc1.pqc.internal:8443 -curves kyber512
```

## Configuration Files

### Environment Variables (.env)

```bash
# Vault
VAULT_ADDR=http://vault:8200
VAULT_TOKEN=your-token-here

# E-Series
STORAGE_A_CONTROLLER1_IP=192.168.1.101
STORAGE_A_CONTROLLER2_IP=192.168.1.102
STORAGE_A_USERNAME=admin
STORAGE_A_PASSWORD=password
BACKEND_VERIFY_ESERIES=true      # Verify SSL on backend (set false for self-signed)

# SolidFire
STORAGE_B_MGMT_VIP=192.168.1.100
STORAGE_B_USERNAME=admin
STORAGE_B_PASSWORD=password
BACKEND_VERIFY_SOLIDFIRE=true    # Verify SSL on backend (set false for self-signed)

# Proxy Configuration
PQC_DOMAIN=pqc.internal        # Domain for ALL proxy hostnames
PROXY_LISTEN_PORT=8443
TLS_MIN_VERSION=1.3
PQC_ENABLED=true
CERT_STRATEGY=wildcard

# SIEM Integration (optional)
SIEM_ENABLED=false
SIEM_HOST=192.168.1.50
SIEM_PORT=514
SIEM_PROTOCOL=udp
SIEM_FORMAT=cef

# Certificate Monitoring (optional)
CERT_MONITORING_ENABLED=false
CHECK_INTERVAL=3600
TSDB_TYPE=influxdb3     # influxdb3 or prometheus
# For InfluxDB:
INFLUXDB_URL=https://influx.internal:8181
INFLUXDB_TOKEN=your-token-here
INFLUXDB_BUCKET=certificates  # InfluxDB 3 database name
INFLUXDB_CA_CERT=/etc/pqss/certs/ca.crt  # PEM CA bundle inside app
# For Prometheus: metrics at http://localhost:8000/metrics
```

### DNS Entries (/etc/hosts)

```bash
# E-Series endpoints
10.0.1.10  eseriesc1.pqc.internal
10.0.1.10  eseriesc2.pqc.internal

# SolidFire endpoints
10.0.1.10  sfn1.pqc.internal
10.0.1.10  sfn2.pqc.internal
10.0.1.10  sfn3.pqc.internal
10.0.1.10  sfn4.pqc.internal
```

## Troubleshooting

### Container won't start

```bash
# Check logs
docker-compose logs nginx

# Check if port is in use
netstat -tulpn | grep 8443

# Verify rootless Docker
docker context ls
```

### Certificate errors

```bash
# Regenerate certificates
rm -rf generated-configs/certs/*
docker compose -f docker-compose.yml -f pqss-dev.yaml exec app python setup.py

# Check certificate permissions
ls -la /certs/
```

### Vault connection issues

```bash
# Check Vault status
docker-compose exec vault vault status

# Verify token
echo $VAULT_TOKEN

# Re-authenticate
docker-compose exec vault vault login
```

### NGINX config errors

```bash
# Test configuration
docker-compose exec nginx nginx -t

# Reload without restart
docker-compose exec nginx nginx -s reload

# View current config
docker compose exec nginx cat /generated/nginx.conf
```

### Backend connection issues

```bash
# Test from app container
docker-compose exec app curl -k https://192.168.1.101:8443

# Check network connectivity
docker-compose exec app ping 192.168.1.101

# Verify DNS resolution
docker-compose exec nginx nslookup eseriesc1.pqc.internal
```

## Port Reference

| Service | Port | Protocol | Purpose |
|---------|------|----------|---------|
| NGINX | 8443 | HTTPS | PQC Proxy (public) |
| FastAPI | 8000 | HTTP | Management API & Prometheus /metrics |
| Vault | 8200 | HTTP | Secret storage |
| E-Series | 8443 | HTTPS | Backend API |
| SolidFire | 443 | HTTPS | Backend API |

## API Endpoints

### FastAPI Management API

```bash
# Health check
GET http://localhost:8000/health

# Get configuration
GET http://localhost:8000/config

# List endpoints
GET http://localhost:8000/endpoints

# NGINX status
GET http://localhost:8000/status/nginx

# Reload NGINX
POST http://localhost:8000/reload
```

### Certificate Monitoring

```bash
# Trigger certificate check immediately
curl http://localhost:8000/certificates/check

# Get certificate status summary
curl http://localhost:8000/certificates/status

# Pretty-print with jq
curl -s http://localhost:8000/certificates/status | jq '.'

# Check for expiring certificates
curl -s http://localhost:8000/certificates/status | jq '.certificates[] | select(.expires_soon == true)'

# View PQC-enabled certificates
curl -s http://localhost:8000/certificates/status | jq '.certificates[] | select(.is_pqc == true)'
```

### SIEM Integration

```bash
# Test syslog connectivity (UDP)
nc -u -v $SIEM_HOST $SIEM_PORT

# Watch SIEM events (if logging to file)
tail -f /var/log/pqss-siem.log

# Filter for certificate events
docker-compose logs app | grep "certificate_"
```

### InfluxDB Queries (for Grafana)

InfluxDB 3 requires a token and the the TLS certificate must match database host name.

```sh
influxdb3 show databases  --host https://FQDN:8181 \
  --tls-ca ./root_ca.crt \
  --token apiv3_something_something
```


```text
+---------------+
| iox::database |
+---------------+
| _internal     |
| certificates  |
+---------------+
```

Then you can query that table.

```sh
influxdb3 query \
  --host https://FQDN:8181 \
  --tls-ca ~/root_ca.crt \                       
  --token "$INFLUXDB_TOKEN" \
  --database certificates \
  'SELECT * FROM certificate_check ORDER BY time DESC LIMIT 10' 
+---------------+---------------------------------------+------------------------+------+---------------------+
| check_success | error                                 | hostname               | port | time                |
+---------------+---------------------------------------+------------------------+------+---------------------+
| false         | Intentional PQSS write transport test | sf.letsgobrandon.org   | 8443 | 2026-12-27T11:33:42 |
+---------------+---------------------------------------+------------------------+------+---------------------+
```

Because my proxy loads self-vended TLS certificates that expire in hours, any alerts I set would be if I have less than 10 minutes, rather than 10 days, left.

Tips:
- See the InfluxDB 3 Core documentation. Client must use HTTPS and the hostname from the certificate.
- [SolidFire Collector](https://github.com/scaleoutsean/sfc/) stack InfluxDB 3 Core. [The dashboards page](https://github.com/scaleoutsean/sfc/blob/master/docs/dashboards.md) and the utilities container give you one-shot access to InfluxDB, but you still need to feed PQSS into it.

### Prometheus Metrics

```bash
# View all metrics (human-readable)
curl http://localhost:8000/metrics

# Scrape with Prometheus
# Add to prometheus.yml:
#   scrape_configs:
#     - job_name: 'pqss'
#       static_configs:
#         - targets: ['localhost:8000']

# Query specific metrics
curl -s http://localhost:8000/metrics | grep pqss_certificate_days_remaining

# Check PQC-enabled certificates
curl -s http://localhost:8000/metrics | grep 'pqss_certificate_is_pqc.*1\.0'
```

## File Locations

### Inside Containers

```
/app                        # FastAPI application
/generated/nginx.conf       # NGINX configuration
/certs                      # Certificates (shared volume)
/generated                  # Generated configs
/vault/file                 # Vault storage
```

### On Host

```
pqss/
├── app/                    # Source code
├── nginx/templates/        # NGINX templates
├── vault/config/           # Vault config
└── (volumes managed by Docker)
```

## Monitoring

### Check System Status

```bash
# All services
docker-compose ps

# Resource usage
docker stats

# Disk usage
docker system df
```

### View Metrics

```bash
# NGINX connections
docker-compose exec nginx cat /var/log/nginx/access.log | wc -l

# Error rate
docker-compose exec nginx grep " 5[0-9][0-9] " /var/log/nginx/access.log | wc -l
```

## Security

### Rotate Credentials

```bash
# 1. Update storage system passwords
# 2. Update .env file
# 3. Store new credentials in Vault
docker-compose exec vault vault kv put secret/storage username=admin password=newpass

# 4. Restart app
docker-compose restart app
```

### Certificate Renewal

```bash
# 1. Generate new certificates
docker compose -f docker-compose.yml -f pqss-dev.yaml exec app python setup.py

# 2. Reload NGINX
docker compose run --rm nginx-init && docker compose restart nginx
```

### Audit Logs

```bash
# View Vault audit log
docker-compose exec vault cat /vault/logs/audit.log | jq '.'

# NGINX access patterns
docker-compose exec nginx cat /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -rn
```

## Backup & Recovery

### Backup Vault Data

```bash
# Stop Vault
docker-compose stop vault

# Backup volume
docker run --rm -v pqss_vault-data:/data -v $(pwd):/backup \
  alpine tar czf /backup/vault-backup.tar.gz -C /data .

# Restart Vault
docker-compose start vault
```

### Backup Configuration

```bash
# Backup all configs
tar czf pqss-config-backup.tar.gz \
  .env \
  docker-compose.yml \
  app/ \
  nginx/ \
  vault/
```

### Restore

```bash
# Restore Vault data
docker-compose stop vault
docker run --rm -v pqss_vault-data:/data -v $(pwd):/backup \
  alpine sh -c "cd /data && tar xzf /backup/vault-backup.tar.gz"
docker-compose start vault
```

## Performance Tuning

### NGINX Workers

Edit `nginx/templates/nginx.conf.j2`:
```nginx
worker_processes auto;  # Use all CPU cores
worker_connections 1024;  # Increase if needed
```

### Vault Performance

Edit `vault/config/vault.hcl`:
```hcl
disable_mlock = true  # Required for rootless
disable_cache = false  # Enable caching
```

## Useful One-Liners

```bash
# Count active connections
docker-compose exec nginx netstat -an | grep :8443 | grep ESTABLISHED | wc -l

# Top client IPs
docker-compose exec nginx awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -10

# Average response time (if logged)
docker-compose exec nginx awk '{print $NF}' /var/log/nginx/access.log | awk '{sum+=$1; count++} END {print sum/count}'

# Check PQC cipher usage
docker-compose exec nginx grep -o 'kyber[0-9]*' /var/log/nginx/access.log | sort | uniq -c
```

---

**For detailed documentation, see:**
- [README.md](../README.md) - Full documentation
- [SECURITY.md](SECURITY.md) - Security considerations
- [API Documentation](http://localhost:8000/docs) - Interactive API docs
