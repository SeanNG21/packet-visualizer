#!/bin/bash
# Test script to generate packet drops on all network layers
# This helps verify drop counting and display on all graph nodes

set -e

echo "=== Network Layer Drop Test Setup ==="
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test ports for each layer
TC_DROP_PORT=9001
NAT_DROP_PORT=9002
ROUTING_DROP_PORT=9003
NFT_DROP_PORT=9004
TCP_RST_PORT=9999  # Non-listening port for TCP RST

# Interface
IFACE="${1:-lo}"  # Default to loopback

echo -e "${GREEN}[1] Setting up TC Ingress filter to drop packets...${NC}"
# Remove existing qdisc if any
tc qdisc del dev $IFACE clsact 2>/dev/null || true

# Add clsact qdisc (allows both ingress and egress filters)
tc qdisc add dev $IFACE clsact

# Add ingress filter to drop packets to port $TC_DROP_PORT
tc filter add dev $IFACE ingress protocol ip prio 1 \
    u32 match ip dport $TC_DROP_PORT 0xffff \
    action drop

echo -e "  ✓ TC will drop packets to port $TC_DROP_PORT"
echo ""

echo -e "${GREEN}[2] Setting up nftables rules for NAT PREROUTING drop...${NC}"
# Create table if not exists
nft add table ip drop_test 2>/dev/null || true

# Add PREROUTING chain
nft add chain ip drop_test prerouting { type filter hook prerouting priority -100 \; } 2>/dev/null || nft flush chain ip drop_test prerouting

# Drop packets to specific port in PREROUTING
nft add rule ip drop_test prerouting tcp dport $NAT_DROP_PORT counter drop

echo -e "  ✓ NAT PREROUTING will drop packets to port $NAT_DROP_PORT"
echo ""

echo -e "${GREEN}[3] Setting up nftables rules for general Netfilter drop...${NC}"
# Add INPUT chain for general netfilter drops
nft add chain ip drop_test input { type filter hook input priority 0 \; } 2>/dev/null || nft flush chain ip drop_test input

# Drop packets to specific port in INPUT
nft add rule ip drop_test input tcp dport $NFT_DROP_PORT counter drop

echo -e "  ✓ Netfilter INPUT will drop packets to port $NFT_DROP_PORT"
echo ""

echo -e "${GREEN}[4] Routing Decision drop (via blackhole route)...${NC}"
# Add a blackhole route for a specific IP to trigger routing drops
ip route add blackhole 192.168.99.99/32 2>/dev/null || true

echo -e "  ✓ Routing will drop packets to 192.168.99.99"
echo ""

echo -e "${YELLOW}[5] TCP RST (Transport layer 'drop')...${NC}"
echo -e "  ℹ Port $TCP_RST_PORT is not listening, will trigger TCP RST"
echo ""

echo -e "${GREEN}=== Setup Complete ===${NC}"
echo ""
echo "Now you can generate test traffic:"
echo ""
echo -e "${YELLOW}TC Ingress Drop:${NC}"
echo "  curl -m 1 http://127.0.0.1:$TC_DROP_PORT 2>/dev/null || echo 'Dropped by TC'"
echo ""
echo -e "${YELLOW}NAT PREROUTING Drop:${NC}"
echo "  curl -m 1 http://127.0.0.1:$NAT_DROP_PORT 2>/dev/null || echo 'Dropped by NAT PREROUTING'"
echo ""
echo -e "${YELLOW}Netfilter INPUT Drop:${NC}"
echo "  curl -m 1 http://127.0.0.1:$NFT_DROP_PORT 2>/dev/null || echo 'Dropped by Netfilter INPUT'"
echo ""
echo -e "${YELLOW}Routing Decision Drop:${NC}"
echo "  curl -m 1 http://192.168.99.99:80 2>/dev/null || echo 'Dropped by Routing (blackhole)'"
echo ""
echo -e "${YELLOW}TCP RST (No listening socket):${NC}"
echo "  curl -m 1 http://127.0.0.1:$TCP_RST_PORT 2>/dev/null || echo 'Connection refused (TCP RST)'"
echo ""
echo "Run all tests automatically:"
echo "  bash $(dirname $0)/run_drop_tests.sh"
echo ""
echo -e "${RED}To cleanup:${NC}"
echo "  bash $(dirname $0)/cleanup_drop_tests.sh"
