#!/bin/bash
# Run drop tests on all layers and verify they appear in logs

echo "=== Running Network Layer Drop Tests ==="
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Test ports (must match test_layer_drops.sh)
TC_DROP_PORT=9001
NAT_DROP_PORT=9002
NFT_DROP_PORT=9004
ROUTING_DROP_IP="192.168.99.99"
TCP_RST_PORT=9999

REPEAT=${1:-5}  # Number of packets to send per test

echo "Sending $REPEAT test packets per layer..."
echo ""

echo -e "${YELLOW}[1] Testing TC Ingress Drop (port $TC_DROP_PORT)...${NC}"
for i in $(seq 1 $REPEAT); do
    curl -m 1 http://127.0.0.1:$TC_DROP_PORT 2>/dev/null &
done
wait
echo -e "  ${GREEN}✓ Sent $REPEAT packets to TC Ingress drop filter${NC}"
echo ""

echo -e "${YELLOW}[2] Testing NAT PREROUTING Drop (port $NAT_DROP_PORT)...${NC}"
for i in $(seq 1 $REPEAT); do
    curl -m 1 http://127.0.0.1:$NAT_DROP_PORT 2>/dev/null &
done
wait
echo -e "  ${GREEN}✓ Sent $REPEAT packets to NAT PREROUTING drop rule${NC}"
echo ""

echo -e "${YELLOW}[3] Testing Netfilter INPUT Drop (port $NFT_DROP_PORT)...${NC}"
for i in $(seq 1 $REPEAT); do
    curl -m 1 http://127.0.0.1:$NFT_DROP_PORT 2>/dev/null &
done
wait
echo -e "  ${GREEN}✓ Sent $REPEAT packets to Netfilter INPUT drop rule${NC}"
echo ""

echo -e "${YELLOW}[4] Testing Routing Decision Drop (IP $ROUTING_DROP_IP)...${NC}"
for i in $(seq 1 $REPEAT); do
    curl -m 1 http://$ROUTING_DROP_IP:80 2>/dev/null &
done
wait
echo -e "  ${GREEN}✓ Sent $REPEAT packets to blackhole route${NC}"
echo ""

echo -e "${YELLOW}[5] Testing TCP RST / No Socket (port $TCP_RST_PORT)...${NC}"
for i in $(seq 1 $REPEAT); do
    curl -m 1 http://127.0.0.1:$TCP_RST_PORT 2>/dev/null &
done
wait
echo -e "  ${GREEN}✓ Sent $REPEAT packets to non-listening port${NC}"
echo ""

echo -e "${GREEN}=== All tests completed! ===${NC}"
echo ""
echo "Check your realtime trace or logs to verify drops appear on each layer:"
echo "  - TC Ingress: $((REPEAT)) drops"
echo "  - NAT PREROUTING: $((REPEAT)) drops"
echo "  - Netfilter INPUT: $((REPEAT)) drops"
echo "  - Routing Decision: $((REPEAT)) drops"
echo "  - TCP Transport: $((REPEAT)) RST packets"
