#!/bin/bash

echo "=========================================="
echo "Testing Realtime Metrics API"
echo "=========================================="

# Base URL
API_BASE="http://localhost:5000/api/metrics/realtime"

# Test without authentication first (will fail but show the response)
echo -e "\n1. Testing /packets endpoint (last 24 hours):"
echo "GET $API_BASE/packets?range=24h"
curl -s "$API_BASE/packets?range=24h" | python3 -m json.tool || echo "Failed - may need authentication"

echo -e "\n\n2. Testing /verdicts endpoint (last 24 hours):"
echo "GET $API_BASE/verdicts?range=24h"
curl -s "$API_BASE/verdicts?range=24h" | python3 -m json.tool || echo "Failed - may need authentication"

echo -e "\n\n3. Testing /status endpoint:"
echo "GET $API_BASE/status"
curl -s "$API_BASE/status" | python3 -m json.tool || echo "Failed - may need authentication"

echo -e "\n\n=========================================="
echo "If you see 401 Unauthorized, you need to:"
echo "1. Login to get JWT token"
echo "2. Add header: -H 'Authorization: Bearer YOUR_TOKEN'"
echo "=========================================="
