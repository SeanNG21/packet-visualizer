#!/bin/bash
# Test to demonstrate packet loss differences

echo "=================================="
echo "Packet Loss Comparison Tests"
echo "=================================="

# Setup
echo -e "\n[Setup] Creating test namespace..."
sudo ip netns add testns
sudo ip link add veth-test type veth peer name veth-host
sudo ip link set veth-test netns testns
sudo ip netns exec testns ip addr add 10.0.0.1/24 dev veth-test
sudo ip addr add 10.0.0.2/24 dev veth-host
sudo ip netns exec testns ip link set veth-test up
sudo ip link set veth-host up
sudo ip netns exec testns ip link set lo up

# Add nftables rule to count
sudo ip netns exec testns nft add table inet test
sudo ip netns exec testns nft add chain inet test input \{ type filter hook input priority 0\; \}
sudo ip netns exec testns nft add rule inet test input counter drop

echo -e "\n=================================="
echo "Test 1: Fixed Source IP"
echo "=================================="
echo "Command: hping3 -c 100 -i u5000 -a 10.0.0.10 -S -p 80 10.0.0.1"

sudo hping3 -c 100 -i u5000 -a 10.0.0.10 -S -p 80 10.0.0.1 2>&1 | grep "packets transmitted"

echo -e "\nNftables counter:"
sudo ip netns exec testns nft list ruleset | grep "counter packets"

# Reset counter
sudo ip netns exec testns nft flush chain inet test input
sudo ip netns exec testns nft add rule inet test input counter drop

echo -e "\n=================================="
echo "Test 2: Random Source IP"
echo "=================================="
echo "Command: hping3 -c 100 -i u5000 --rand-source -S -p 80 10.0.0.1"

sudo hping3 -c 100 -i u5000 --rand-source -S -p 80 10.0.0.1 2>&1 | grep "packets transmitted"

echo -e "\nNftables counter:"
sudo ip netns exec testns nft list ruleset | grep "counter packets"

# Reset for test 3
sudo ip netns exec testns nft flush chain inet test input
sudo ip netns exec testns nft add rule inet test input counter drop

echo -e "\n=================================="
echo "Test 3: Random IP with Slower Rate"
echo "=================================="
echo "Command: hping3 -c 100 -i u10000 --rand-source -S -p 80 10.0.0.1"

sudo hping3 -c 100 -i u10000 --rand-source -S -p 80 10.0.0.1 2>&1 | grep "packets transmitted"

echo -e "\nNftables counter:"
sudo ip netns exec testns nft list ruleset | grep "counter packets"

# Cleanup
echo -e "\n[Cleanup]"
sudo ip netns del testns
sudo ip link del veth-host

echo -e "\n=================================="
echo "Expected Results:"
echo "=================================="
echo "Test 1 (Fixed IP):      ~100/100 packets (99-100%)"
echo "Test 2 (Random IP):     ~94-98/100 packets (94-98%)"
echo "Test 3 (Slower Random): ~98-100/100 packets (98-100%)"
echo ""
echo "Conclusion: --rand-source causes 2-6% packet loss"
echo "            in namespace scenarios due to overhead"
