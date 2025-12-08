# NFT Tracer - Comprehensive Trace Functions Reference

## Overview
This document provides a complete reference of all BPF hook functions used in the NFT Tracer for both inbound and outbound packet tracing.

---

## INBOUND PACKET TRACING

### 1. Netfilter Layer (NFT)
#### `nft_do_chain`
- **Hook Type**: kprobe + kretprobe
- **Purpose**: Trace NFT chain execution and verdicts
- **Event Types**: EVENT_TYPE_NFT_CHAIN
- **Captures**: Chain address, hook type, PF, packet 5-tuple, nesting depth
- **Verdict Tracking**: ✅ (via kretprobe)
- **Use Case**: Track which NFT chains process each packet and their final verdict

#### `nft_immediate_eval`
- **Hook Type**: kprobe
- **Purpose**: Trace individual NFT rule evaluation
- **Event Types**: EVENT_TYPE_NFT_RULE
- **Captures**: Rule handle, rule sequence, verdict code, packet info
- **Verdict Tracking**: ✅ (immediate)
- **Use Case**: Identify which specific rule caused a drop/accept

#### `nf_hook_slow`
- **Hook Type**: kprobe + kretprobe
- **Purpose**: Track netfilter hook execution for all hooks (PREROUTING, INPUT, FORWARD, OUTPUT, POSTROUTING)
- **Event Types**: EVENT_TYPE_NF_VERDICT
- **Captures**: Hook number, PF, SKB address, verdict
- **Verdict Tracking**: ✅ (via kretprobe)
- **Use Case**: Overall netfilter processing per hook point

---

### 2. GRO (Generic Receive Offload) Layer
#### `dev_gro_receive`
- **Hook Type**: kprobe
- **Purpose**: Count packets entering GRO layer (earliest point in receive path)
- **Event Types**: EVENT_TYPE_GRO_IN (10)
- **Captures**: SKB address, packet 5-tuple, length
- **Verdict Tracking**: ❌ (entry point only)
- **Use Case**: Track packets at hardware receive offload stage
- **Layer Tracking**: LAYER_GRO (3)

---

### 3. TC Ingress Layer
#### `tcf_classify`
- **Hook Type**: kprobe + kretprobe
- **Purpose**: Track TC filter classification and verdict
- **Event Types**:
  - EVENT_TYPE_TC_IN (11) - entry
  - EVENT_TYPE_TC_VERDICT (12) - verdict
- **Captures**: SKB address, packet info, TC action (TC_ACT_SHOT, TC_ACT_OK, etc.)
- **Verdict Tracking**: ✅ (via kretprobe)
- **Use Case**: Track TC ingress filtering decisions
- **Layer Tracking**: LAYER_TC_INGRESS (4)
- **Special**: Maps TC_ACT_SHOT to DROP, others to ACCEPT

---

### 4. Conntrack Layer
#### `nf_conntrack_in`
- **Hook Type**: kprobe + kretprobe
- **Purpose**: Track connection tracking for ALL hooks (PREROUTING, INPUT, FORWARD, OUTPUT, POSTROUTING)
- **Event Types**:
  - EVENT_TYPE_CT_IN (15) - entry (all hooks)
  - EVENT_TYPE_CT_VERDICT (16) - verdict (all hooks)
  - EVENT_TYPE_NAT_PRE_IN (13) - entry (PREROUTING only)
  - EVENT_TYPE_NAT_PRE_VERDICT (14) - verdict (PREROUTING only)
- **Captures**: Hook number, PF, SKB address, packet info
- **Verdict Tracking**: ✅ (NF_ACCEPT/NF_DROP)
- **Use Case**: Track conntrack state and NAT decisions
- **Layer Tracking**:
  - LAYER_NAT_PREROUTING (6) - for hook 0
  - LAYER_CONNTRACK (7) - for other hooks
- **Special**: Emits dual events for PREROUTING (both NAT_PRE and CT)

---

### 5. Routing Decision Layer
#### `ip_route_input_noref`
- **Hook Type**: kprobe + kretprobe
- **Purpose**: Track routing decisions for inbound packets
- **Event Types**:
  - EVENT_TYPE_ROUTE_IN (17) - entry
  - EVENT_TYPE_ROUTE_VERDICT (18) - verdict
- **Captures**: SKB address, packet info
- **Verdict Tracking**: ✅ (0=success, non-zero=error/drop)
- **Use Case**: Identify routing failures causing packet drops
- **Layer Tracking**: LAYER_ROUTING (8)

---

### 6. Transport Layer (Inbound)
#### `tcp_v4_rcv`
- **Hook Type**: kprobe
- **Purpose**: Count TCP segments entering transport layer
- **Event Types**: EVENT_TYPE_TCP_IN (19)
- **Captures**: SKB address, TCP packet info
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track TCP packet volume at transport layer
- **Layer Tracking**: LAYER_TRANSPORT_TCP (10)

#### `tcp_v4_send_reset`
- **Hook Type**: kprobe
- **Purpose**: Count TCP drops due to no listening port (RST sent)
- **Event Types**: EVENT_TYPE_TCP_DROP (20)
- **Captures**: Packet info
- **Verdict Tracking**: ✅ (DROP)
- **Use Case**: Identify connection refused scenarios
- **Special**: Only counts when sk == NULL (no socket)

#### `__udp4_lib_rcv`
- **Hook Type**: kprobe
- **Purpose**: Count UDP datagrams entering transport layer
- **Event Types**: EVENT_TYPE_UDP_IN (21)
- **Captures**: SKB address, UDP packet info
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track UDP packet volume
- **Layer Tracking**: LAYER_TRANSPORT_UDP (11)

---

### 7. Socket Layer
#### `tcp_queue_rcv`
- **Hook Type**: kprobe
- **Purpose**: Count TCP packets successfully queued to socket
- **Event Types**: EVENT_TYPE_SOCK_TCP_IN (23)
- **Captures**: SKB address, socket info
- **Verdict Tracking**: ❌ (success point)
- **Use Case**: Track successful TCP delivery to application
- **Layer Tracking**: LAYER_SOCKET (12)

#### `udp_queue_rcv_skb`
- **Hook Type**: kprobe
- **Purpose**: Count UDP packets queued to socket
- **Event Types**: EVENT_TYPE_SOCK_UDP_IN (24)
- **Captures**: SKB address, socket info
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track UDP delivery to application
- **Layer Tracking**: LAYER_SOCKET (12)

---

## OUTBOUND PACKET TRACING

### 1. Application Layer (Optional)
#### `tcp_sendmsg`
- **Hook Type**: kprobe
- **Purpose**: Count application TCP send calls (before SKB creation)
- **Event Types**: EVENT_TYPE_APP_TCP_SEND (30)
- **Captures**: Size, PID, process name
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track application-level TCP send operations
- **Layer Tracking**: LAYER_APP_TCP (20)
- **Special**: No SKB available at this layer

#### `udp_sendmsg`
- **Hook Type**: kprobe
- **Purpose**: Count application UDP send calls
- **Event Types**: EVENT_TYPE_APP_UDP_SEND (31)
- **Captures**: Length, PID, process name
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track application-level UDP send operations
- **Layer Tracking**: LAYER_APP_UDP (21)
- **Special**: No SKB available at this layer

---

### 2. Transport Layer Out (TCP/UDP Output)
#### `__tcp_transmit_skb`
- **Hook Type**: kprobe
- **BPF Function Name**: `kprobe____tcp_transmit_skb` (4 underscores)
- **Purpose**: Trace TCP packets going out through transport layer
- **Event Types**: EVENT_TYPE_TCP_OUT (32)
- **Captures**: SKB address, packet 5-tuple, length
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track TCP packets at transport output
- **Layer Tracking**: LAYER_TCP_OUT (22)
- **Special**: Function has 2 leading underscores, requires 4 in BPF

#### `udp_send_skb`
- **Hook Type**: kprobe
- **Purpose**: Trace UDP packets going out through transport layer
- **Event Types**: EVENT_TYPE_UDP_OUT (33)
- **Captures**: SKB address, packet 5-tuple, length
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track UDP packets at transport output
- **Layer Tracking**: LAYER_UDP_OUT (23)

---

### 3. Routing Out Layer
#### `ip_route_output_flow`
- **Hook Type**: kprobe + kretprobe
- **Purpose**: Track routing lookups for outbound packets
- **Event Types**:
  - EVENT_TYPE_ROUTE_OUT_LOOKUP (34) - entry
  - EVENT_TYPE_ROUTE_OUT_LOOKUP_VERDICT (35) - verdict
- **Captures**: PID, process name (no SKB at this point)
- **Verdict Tracking**: ✅ (IS_ERR check)
- **Use Case**: Track outbound routing decisions and failures
- **Layer Tracking**: LAYER_ROUTING_OUT (24)
- **Special**: No SKB available, checks IS_ERR(rt)

#### `ip_local_out`
- **Hook Type**: kprobe
- **Purpose**: Count packets going through IP output (with SKB)
- **Event Types**: EVENT_TYPE_ROUTE_OUT (36)
- **Captures**: SKB address, packet info
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track packets at IP output stage
- **Layer Tracking**: LAYER_ROUTING_OUT (24)

#### `dst_discard_out`
- **Hook Type**: kprobe
- **Purpose**: Count route discard (blackhole routes)
- **Event Types**: EVENT_TYPE_ROUTE_OUT_DISCARD (37)
- **Captures**: SKB address, packet info
- **Verdict Tracking**: ✅ (DROP)
- **Use Case**: Identify packets hitting blackhole routes
- **Layer Tracking**: LAYER_ROUTING_OUT (24)

---

### 4. TC Egress Layer
#### `__dev_queue_xmit`
- **Hook Type**: kprobe
- **BPF Function Name**: `kprobe____dev_queue_xmit` (4 underscores)
- **Purpose**: Count packets entering TC/qdisc egress
- **Event Types**: EVENT_TYPE_TC_EGRESS_IN (38)
- **Captures**: SKB address, packet info
- **Verdict Tracking**: ❌ (entry point)
- **Use Case**: Track egress traffic control processing
- **Layer Tracking**: LAYER_TC_EGRESS (25)
- **Special**: Function has 2 leading underscores

---

### 5. Driver TX Layer
#### `dev_hard_start_xmit`
- **Hook Type**: kprobe + kretprobe
- **Purpose**: Track TX packets to driver and failures
- **Event Types**:
  - EVENT_TYPE_DRIVER_TX (40) - entry
  - EVENT_TYPE_DRIVER_TX_FAIL (41) - failure
- **Captures**: SKB address, packet info
- **Verdict Tracking**: ✅ (retval != NETDEV_TX_OK)
- **Use Case**: Track driver-level TX and detect hardware failures
- **Layer Tracking**: LAYER_DRIVER_TX (26)
- **Special**: kretprobe only emits event on failure

---

## Event Type Summary

### Inbound Events (10-25)
| Event Type | Value | Layer | Description |
|------------|-------|-------|-------------|
| EVENT_TYPE_GRO_IN | 10 | GRO | Packet enters GRO |
| EVENT_TYPE_TC_IN | 11 | TC Ingress | Packet enters TC classifier |
| EVENT_TYPE_TC_VERDICT | 12 | TC Ingress | TC classification verdict |
| EVENT_TYPE_NAT_PRE_IN | 13 | Conntrack | Conntrack at PREROUTING |
| EVENT_TYPE_NAT_PRE_VERDICT | 14 | Conntrack | Conntrack verdict at PREROUTING |
| EVENT_TYPE_CT_IN | 15 | Conntrack | Conntrack entry (all hooks) |
| EVENT_TYPE_CT_VERDICT | 16 | Conntrack | Conntrack verdict (all hooks) |
| EVENT_TYPE_ROUTE_IN | 17 | Routing Decision | Routing lookup entry |
| EVENT_TYPE_ROUTE_VERDICT | 18 | Routing Decision | Routing decision verdict |
| EVENT_TYPE_TCP_IN | 19 | TCP/UDP | TCP segment enters transport |
| EVENT_TYPE_TCP_DROP | 20 | TCP/UDP | TCP drop (no port) |
| EVENT_TYPE_UDP_IN | 21 | TCP/UDP | UDP datagram enters transport |
| EVENT_TYPE_UDP_DROP | 22 | TCP/UDP | UDP drop |
| EVENT_TYPE_SOCK_TCP_IN | 23 | Socket | TCP queued to socket |
| EVENT_TYPE_SOCK_UDP_IN | 24 | Socket | UDP queued to socket |
| EVENT_TYPE_SOCK_DROP | 25 | Socket | Socket layer drop |

### Outbound Events (30-41)
| Event Type | Value | Layer | Description |
|------------|-------|-------|-------------|
| EVENT_TYPE_APP_TCP_SEND | 30 | Application | App calls tcp_sendmsg |
| EVENT_TYPE_APP_UDP_SEND | 31 | Application | App calls udp_sendmsg |
| EVENT_TYPE_TCP_OUT | 32 | TCP/UDP Output | TCP packet at transport output |
| EVENT_TYPE_UDP_OUT | 33 | TCP/UDP Output | UDP packet at transport output |
| EVENT_TYPE_ROUTE_OUT_LOOKUP | 34 | Routing Lookup | Outbound routing lookup |
| EVENT_TYPE_ROUTE_OUT_LOOKUP_VERDICT | 35 | Routing Lookup | Routing lookup verdict |
| EVENT_TYPE_ROUTE_OUT | 36 | Routing Lookup | Packet through ip_local_out |
| EVENT_TYPE_ROUTE_OUT_DISCARD | 37 | Routing Lookup | Blackhole route discard |
| EVENT_TYPE_TC_EGRESS_IN | 38 | TC Egress | Packet enters TC egress |
| EVENT_TYPE_TC_EGRESS_VERDICT | 39 | TC Egress | TC egress verdict |
| EVENT_TYPE_DRIVER_TX | 40 | Driver TX | Packet to driver TX |
| EVENT_TYPE_DRIVER_TX_FAIL | 41 | Driver TX | Driver TX failure |

### NFT Events (1-3)
| Event Type | Value | Layer | Description |
|------------|-------|-------|-------------|
| EVENT_TYPE_NFT_CHAIN | 1 | Netfilter | NFT chain execution |
| EVENT_TYPE_NFT_RULE | 2 | Netfilter | NFT rule evaluation |
| EVENT_TYPE_NF_VERDICT | 3 | Netfilter | Netfilter hook verdict |

---

## Layer IDs

### Inbound Layers (3-12)
- **LAYER_GRO (3)**: Generic Receive Offload
- **LAYER_TC_INGRESS (4)**: Traffic Control Ingress
- **LAYER_NAT_PREROUTING (6)**: NAT at PREROUTING
- **LAYER_CONNTRACK (7)**: Connection Tracking
- **LAYER_ROUTING (8)**: Routing Decision
- **LAYER_TRANSPORT_TCP (10)**: TCP Transport
- **LAYER_TRANSPORT_UDP (11)**: UDP Transport
- **LAYER_SOCKET (12)**: Socket Layer

### Outbound Layers (20-26)
- **LAYER_APP_TCP (20)**: Application TCP
- **LAYER_APP_UDP (21)**: Application UDP
- **LAYER_TCP_OUT (22)**: TCP Output
- **LAYER_UDP_OUT (23)**: UDP Output
- **LAYER_ROUTING_OUT (24)**: Routing Lookup
- **LAYER_TC_EGRESS (25)**: TC Egress
- **LAYER_DRIVER_TX (26)**: Driver TX

---

## Packet Flow

### Inbound Flow
```
1. dev_gro_receive          → GRO Layer
2. tcf_classify             → TC Ingress
3. nf_conntrack_in          → Conntrack/NAT PREROUTING
4. ip_route_input_noref     → Routing Decision
5. nf_hook_slow (INPUT)     → Netfilter INPUT
6. tcp_v4_rcv/__udp4_lib_rcv → Transport Layer
7. tcp_queue_rcv/udp_queue_rcv_skb → Socket Layer
```

### Outbound Flow
```
1. tcp_sendmsg/udp_sendmsg     → Application Layer (optional)
2. __tcp_transmit_skb/udp_send_skb → Transport Output
3. nf_hook_slow (OUTPUT)       → Netfilter OUTPUT
4. ip_route_output_flow/ip_local_out → Routing Lookup
5. nf_hook_slow (POSTROUTING)  → Netfilter POSTROUTING
6. __dev_queue_xmit            → TC Egress
7. dev_hard_start_xmit         → Driver TX
```

---

## Special Notes

### Function Naming in BPF
Functions with leading underscores require special naming:
- `__tcp_transmit_skb` → `kprobe____tcp_transmit_skb` (2 underscores → 4 underscores)
- `__dev_queue_xmit` → `kprobe____dev_queue_xmit`
- `__udp4_lib_rcv` → `kprobe____udp4_lib_rcv`

### Packet Filtering
All hooks filter out backend/frontend traffic:
- Ports: 3000, 5000 (excluded)
- Events with protocol=0 and src_ip=0 are filtered

### Layer Tracking
Each hook updates `last_layer_map` with the current layer ID, enabling automatic drop attribution via `kfree_skb_reason`.

### Packet Info Caching
Successfully extracted packet info is cached in `packet_info_map` for enrichment of later events (e.g., verdict events).

---

## Usage in Python Backend

### Function → Layer Mapping
```python
FUNCTION_TO_LAYER = {
    '__tcp_transmit_skb': 'TCP/UDP Output',
    'udp_send_skb': 'TCP/UDP Output',
    # ... etc
}
```

### Event Type → Layer Mapping
```python
EVENT_TYPE_TO_LAYER = {
    32: 'TCP/UDP Output',  # EVENT_TYPE_TCP_OUT
    33: 'TCP/UDP Output',  # EVENT_TYPE_UDP_OUT
    # ... etc
}
```

### Direction Detection
- **Inbound**: GRO, TC Ingress, PREROUTING, INPUT, Routing Decision, TCP/UDP, Socket
- **Outbound**: Application, TCP/UDP Output, OUTPUT, Routing Lookup, POSTROUTING, TC Egress, Driver TX
- **Forward**: FORWARD hook

---

## Troubleshooting

### If a layer is not showing data:

1. **Check kernel support**: Some functions may not exist in older kernels
   ```bash
   cat /proc/kallsyms | grep -i tcp_transmit_skb
   ```

2. **Check BPF probe attachment**: Look for errors in backend logs when BPF loads

3. **Verify function name mapping**: Ensure Python mappings include both forms:
   - `tcp_transmit_skb` AND `__tcp_transmit_skb`

4. **Test with specific traffic**: Generate known traffic to test specific layers

---

Last Updated: 2025-12-08
