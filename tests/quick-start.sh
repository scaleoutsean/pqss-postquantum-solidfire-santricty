#!/bin/bash
# Quick start script for PQSS test infrastructure

set -e

echo "=================================="
echo "PQSS Test Infrastructure Setup"
echo "=================================="
echo ""

# Check if running from tests directory
if [ ! -f "gen_test_ca_and_certs.py" ]; then
    echo "Error: Please run this script from the tests/ directory"
    exit 1
fi

# Step 1: Generate certificates
echo "[1/4] Generating test certificates..."
python3 gen_test_ca_and_certs.py

# Step 2: Build test container
echo ""
echo "[2/4] Building test NGINX container..."
docker compose -f docker-compose.test.yml build

# Step 3: Start test infrastructure
echo ""
echo "[3/4] Starting test infrastructure..."
docker compose -f docker-compose.test.yml up -d

# Wait for container to be healthy
echo ""
echo "Waiting for test server to be ready..."
sleep 3

# Step 4: Check status
echo ""
echo "[4/4] Verifying test infrastructure..."
docker compose -f docker-compose.test.yml ps

echo ""
echo "=================================="
echo "Test Infrastructure Ready!"
echo "=================================="
echo ""
echo "Add these entries to /etc/hosts:"
echo "  127.0.0.1 eseriesc1.test.pqc.internal"
echo "  127.0.0.1 eseriesc2.test.pqc.internal"
echo "  127.0.0.1 mvip.test.pqc.internal"
echo "  127.0.0.1 mip1.test.pqc.internal"
echo ""
echo "Test endpoints:"
echo "  E-Series C1: https://eseriesc1.test.pqc.internal:8443"
echo "  E-Series C2: https://eseriesc2.test.pqc.internal:8443"
echo "  SF MVIP:     https://mvip.test.pqc.internal:443"
echo "  SF MIP1:     https://mip1.test.pqc.internal:443"
echo ""
echo "Run tests:"
echo "  cd .."
echo "  pytest tests/ -v"
echo ""
