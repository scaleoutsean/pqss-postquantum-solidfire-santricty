#!/bin/bash
# Generate mTLS client certificates for PQSS
# This script creates a client CA and client certificates for services like Kubernetes CSI controllers

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${SCRIPT_DIR}/mtls-certs"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "=================================================="
echo "  PQSS mTLS Client Certificate Generator"
echo "=================================================="
echo ""

# Check if step CLI is installed
if ! command -v step &> /dev/null; then
    echo -e "${RED}Error: 'step' CLI not found${NC}"
    echo ""
    echo "Install step CLI:"
    echo "  macOS:   brew install step"
    echo "  Linux:   wget -O step.tar.gz https://dl.smallstep.com/cli/docs-cli-install/latest/step_linux_amd64.tar.gz"
    echo "           tar -xzf step.tar.gz && sudo mv step_*/bin/step /usr/local/bin/"
    echo ""
    exit 1
fi

# Create cert directory
mkdir -p "${CERT_DIR}"
cd "${CERT_DIR}"

echo -e "${GREEN}Step 1: Generate Client CA${NC}"
echo "This CA will sign all client certificates (CSI controllers, services, etc.)"
echo ""

if [ -f "client-ca.crt" ]; then
    echo -e "${YELLOW}Warning: client-ca.crt already exists${NC}"
    read -p "Regenerate? This will invalidate all existing client certificates! (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        echo "Using existing client CA"
    else
        echo "Generating new client CA..."
        step certificate create "PQSS Client CA" \
            client-ca.crt client-ca.key \
            --profile root-ca \
            --not-after 87600h \
            --no-password \
            --insecure \
            --force
        echo -e "${GREEN}✓ Client CA generated${NC}"
    fi
else
    echo "Generating client CA..."
    step certificate create "PQSS Client CA" \
        client-ca.crt client-ca.key \
        --profile root-ca \
        --not-after 87600h \
        --no-password \
        --insecure
    echo -e "${GREEN}✓ Client CA generated${NC}"
fi

echo ""
echo -e "${GREEN}Step 2: Upload Client CA to Vault${NC}"
echo ""
echo "Run this command to upload the client CA:"
echo -e "${YELLOW}"
echo "cd $(pwd)"
echo "docker compose -f ${SCRIPT_DIR}/../docker-compose.yml exec app python3 /app/vault_certs.py upload \\"
echo "  --cert client-ca.crt \\"
echo "  --key client-ca.key \\"
echo "  --name client-ca"
echo -e "${NC}"
read -p "Upload to Vault now? (Y/n): " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Nn]$ ]]; then
    docker compose -f "${SCRIPT_DIR}/../docker-compose.yml" exec app python3 /app/vault_certs.py upload \
        --cert client-ca.crt \
        --key client-ca.key \
        --name client-ca
    echo -e "${GREEN}✓ Client CA uploaded to Vault${NC}"
fi

echo ""
echo -e "${GREEN}Step 3: Generate Client Certificates${NC}"
echo ""

# Function to generate a client certificate
generate_client_cert() {
    local CLIENT_NAME=$1
    local CLIENT_CN=$2
    local VALIDITY_DAYS=${3:-365}
    local VALIDITY_HOURS=$((VALIDITY_DAYS * 24))
    
    echo "Generating certificate for: ${CLIENT_CN}"
    
    step certificate create "${CLIENT_CN}" \
        "${CLIENT_NAME}.crt" "${CLIENT_NAME}.key" \
        --profile leaf \
        --ca client-ca.crt \
        --ca-key client-ca.key \
        --not-after "${VALIDITY_HOURS}h" \
        --no-password \
        --insecure
    
    echo -e "${GREEN}✓ Generated ${CLIENT_NAME}.crt and ${CLIENT_NAME}.key${NC}"
    echo ""
}

# Example: Generate CSI controller certificate
read -p "Generate certificate for Kubernetes CSI controller? (Y/n): " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Nn]$ ]]; then
    read -p "Enter CSI controller Common Name [csi-controller.kube-system.svc.cluster.local]: " CSI_CN
    CSI_CN=${CSI_CN:-csi-controller.kube-system.svc.cluster.local}
    
    read -p "Enter validity in days [365]: " VALIDITY
    VALIDITY=${VALIDITY:-365}
    
    generate_client_cert "csi-client" "${CSI_CN}" "${VALIDITY}"
    
    # Generate Kubernetes secret YAML
    echo "Generating Kubernetes Secret manifest..."
    cat > csi-client-secret.yaml <<EOF
# Kubernetes Secret for SolidFire CSI Controller mTLS Client Certificate
# Apply with: kubectl apply -f csi-client-secret.yaml

apiVersion: v1
kind: Secret
metadata:
  name: solidfire-mtls-client-cert
  namespace: kube-system
type: kubernetes.io/tls
data:
  tls.crt: $(base64 < csi-client.crt | tr -d '\n')
  tls.key: $(base64 < csi-client.key | tr -d '\n')
  ca.crt: $(base64 < ../nginx-certs/server-ca.crt 2>/dev/null | tr -d '\n' || echo "UPDATE_WITH_SERVER_CA_BASE64")
---
# Example ConfigMap with CA certificate
apiVersion: v1
kind: ConfigMap
metadata:
  name: solidfire-mtls-ca
  namespace: kube-system
data:
  client-ca.crt: |
$(sed 's/^/    /' client-ca.crt)
EOF
    
    echo -e "${GREEN}✓ Created csi-client-secret.yaml${NC}"
    echo ""
fi

# Generate additional client certificates
while true; do
    read -p "Generate another client certificate? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        break
    fi
    
    read -p "Enter client name (e.g., monitoring-agent): " CLIENT_NAME
    read -p "Enter Common Name (e.g., monitoring.default.svc.cluster.local): " CLIENT_CN
    read -p "Enter validity in days [365]: " VALIDITY
    VALIDITY=${VALIDITY:-365}
    
    generate_client_cert "${CLIENT_NAME}" "${CLIENT_CN}" "${VALIDITY}"
done

echo ""
echo "=================================================="
echo "  Certificate Generation Complete"
echo "=================================================="
echo ""
echo "Generated files in ${CERT_DIR}:"
ls -lh
echo ""
echo -e "${GREEN}Next Steps:${NC}"
echo ""
echo "1. Verify client CA is uploaded to Vault:"
echo "   vault kv get secret/pqss/certs/client-ca"
echo ""
echo "2. Enable mTLS in NGINX (edit generated-configs/nginx.conf):"
echo "   Uncomment the mTLS section in server block:"
echo "   ssl_client_certificate /etc/nginx/ssl/client-ca.crt;"
echo "   ssl_verify_client optional;  # or 'on' for strict mTLS"
echo ""
echo "3. Restart NGINX to fetch client CA from Vault:"
echo "   docker compose restart nginx"
echo ""
echo "4. Verify NGINX has client CA:"
echo "   docker compose exec nginx ls -la /etc/nginx/ssl/client-ca.crt"
echo ""
echo "5. Test mTLS with curl:"
echo "   curl --cert ${CERT_DIR}/csi-client.crt --key ${CERT_DIR}/csi-client.key \\"
echo "     https://sf.dt.datafabric.lan:8443/json-rpc/12.3"
echo ""
echo "6. Deploy to Kubernetes (if applicable):"
echo "   kubectl apply -f ${CERT_DIR}/csi-client-secret.yaml"
echo ""
echo "See docs/MTLS_CLIENT_AUTHENTICATION.md for complete guide"
echo ""
