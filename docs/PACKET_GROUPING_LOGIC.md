# Packet Event Grouping Logic

## Overview

This document explains how packets are grouped into traces and how to prevent common grouping issues like OUTPUT/INPUT merge and duplicate traces from nested chains.

## Packet Key Format

Each packet trace is identified by a composite key:

```python
packet_key = "{skb_addr}:{protocol}:{src_ip}:{src_port}:{dst_ip}:{dst_port}:{direction}"
```

### Components:

1. **skb_addr**: SKB (socket buffer) memory address
2. **protocol**: IP protocol (6=TCP, 17=UDP, 1=ICMP)
3. **src_ip**: Source IP address
4. **dst_ip**: Destination IP address
5. **src_port**: Source port
6. **dst_port**: Destination port
7. **direction**: Packet direction ("Inbound", "Outbound", "Unknown")

### Why Direction is Critical:

Without direction in the key, loopback packets would merge OUTPUT and INPUT paths:

```
# WITHOUT direction (WRONG):
OUTPUT path: skb_addr=0xffff..., TCP 10.0.0.1:1234→10.0.0.2:80
INPUT path:  skb_addr=0xffff..., TCP 10.0.0.1:1234→10.0.0.2:80
→ Same key → Events merged into single trace ❌

# WITH direction (CORRECT):
OUTPUT path: skb_addr=0xffff..., TCP 10.0.0.1:1234→10.0.0.2:80:Outbound
INPUT path:  skb_addr=0xffff..., TCP 10.0.0.1:1234→10.0.0.2:80:Inbound
→ Different keys → Separate traces ✓
```

## Direction Detection

Direction is detected **before** creating packet_key:

### For Function Call Events (event_type=0):

```python
if func_name in FUNCTION_TO_LAYER:
    base_layer = FUNCTION_TO_LAYER[func_name]
    layer = refine_layer_by_hook(func_name, base_layer, event.hook)
    direction = detect_packet_direction(func_name, layer)
```

**Examples:**
- `__dev_queue_xmit` → Layer="Driver TX" → Direction="Outbound"
- `ip_local_deliver` → Layer="Local Delivery" → Direction="Inbound"

### For NFT Events (event_type=1,2,3):

```python
if event.hook in [0, 1, 2]:  # PREROUTING, INPUT, FORWARD
    direction = 'Inbound'
elif event.hook in [3, 4]:   # OUTPUT, POSTROUTING
    direction = 'Outbound'
```

## Trace Completion Logic

Traces are completed and moved to `completed_traces` when:

1. **DROP or STOLEN verdict** AND **main chain exit** (depth=0):
   ```python
   if event.verdict in [0, 2] and event.chain_depth == 0:
       complete_trace()
   ```

2. **Timeout** (no events for 1 second):
   ```python
   if now - trace.last_seen > trace_timeout_ns:
       complete_trace()
   ```

### Why Check chain_depth?

Nested chains (depth > 0) should NOT trigger completion. Only main chain exit (depth=0) completes the trace.

**Example:**
```
chain_exit depth=1, verdict=STOLEN  → Do NOT complete (nested chain)
chain_exit depth=0, verdict=STOLEN  → Complete trace (main chain)
```

Without this check, you get duplicate traces:
- Trace 1: Completed at nested chain exit
- Trace 2: New trace created at main chain exit ❌

## Common Issues and Solutions

### Issue 1: OUTPUT and INPUT Merged

**Symptom:**
```json
{
  "functions_path": [
    "__dev_queue_xmit",     // OUTPUT
    "ip_local_deliver"      // INPUT - should be separate!
  ]
}
```

**Cause:** No direction in packet_key

**Solution:** Add direction to `_make_packet_key()` (Fixed in commit 87278a88)

### Issue 2: Duplicate Traces from Same Packet

**Symptom:**
```json
[
  {
    "skb_addr": "0xffff...",
    "src_ip": "1.2.3.4",
    "nft_events": [...chain_exit depth=1...]
  },
  {
    "skb_addr": "0xffff...",  // Same!
    "src_ip": "1.2.3.4",      // Same!
    "nft_events": [...chain_exit depth=0...]
  }
]
```

**Cause:** Trace completed at nested chain exit, then new trace created at main chain exit

**Solution:** Only complete on `chain_depth == 0` (Fixed in this commit)

### Issue 3: Incorrect Branch Detection

**Symptom:**
```json
{
  "branch": "OUTPUT",  // WRONG!
  "functions_path": ["ip_local_deliver"]  // This is INPUT!
}
```

**Cause:** Branch detection only checked last 3 events

**Solution:** Check ALL function_call events + fallback to nft_events hooks (Fixed in commit 87278a88)

## Verification

To verify correct grouping, check the JSON export:

```bash
cat data/output/trace_full_*.json | jq '.traces[] | {
  direction,
  branch,
  skb_addr,
  functions_path
}'
```

**Expected results:**

1. **Loopback packets** should create 2 separate traces:
   - OUTPUT trace: `direction="Outbound"`, `branch="OUTPUT"`
   - INPUT trace: `direction="Inbound"`, `branch="LOCAL_DELIVERY"`

2. **No duplicate traces** with same skb_addr + 5-tuple + direction

3. **Branch matches direction:**
   - `direction="Inbound"` → `branch="LOCAL_DELIVERY"` or `"FORWARD"`
   - `direction="Outbound"` → `branch="OUTPUT"`

## Testing

### Test Case 1: Loopback Packet Separation

```bash
# Send loopback packet
ping -c 1 127.0.0.1

# Check traces
cat data/output/trace_full_*.json | jq '
  .traces[] |
  select(.src_ip == "127.0.0.1") |
  {direction, branch, functions_path}
'

# Expected: 2 traces (Outbound OUTPUT, Inbound INPUT)
```

### Test Case 2: No Duplicate Traces

```bash
# Count traces per unique packet
cat data/output/trace_full_*.json | jq '
  .traces |
  group_by(.skb_addr + .src_ip + .dst_ip + .src_port + .dst_port) |
  map({key: .[0].skb_addr, count: length}) |
  map(select(.count > 2))
'

# Expected: Empty (no packet should have >2 traces except with different directions)
```

## Debugging

Enable debug logging by checking console output:

```
[DEBUG] New trace: key=ffff8d93:6:10.0.0.1:1234:10.0.0.2:80:Outbound... direction=Outbound
[DEBUG] New trace: key=ffff8d93:6:10.0.0.1:1234:10.0.0.2:80:Inbound... direction=Inbound
```

Each unique packet_key should appear only once (or twice for loopback: once Outbound, once Inbound).

## Related Commits

- **87278a88**: Add direction to packet_key, fix branch detection
- **Current**: Fix nested chain completion, add direction to JSON export

## References

- `backend/app.py:1251-1276` - `_make_packet_key()` implementation
- `backend/app.py:1110-1147` - Direction detection logic
- `backend/app.py:617-639` - Branch detection logic
- `backend/app.py:1254-1260` - Trace completion logic
