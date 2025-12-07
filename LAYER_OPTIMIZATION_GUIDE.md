# Layer Optimization Implementation Guide

This document provides detailed instructions for updating session trace, realtime stats, and frontend to use the new optimized layer functions.

## Overview of Changes

The new optimized trace functions provide better accuracy for:
- **GRO Layer** (`dev_gro_receive`)
- **TC Ingress** (`tcf_classify`)
- **NAT PREROUTING** (`nf_conntrack_in` with hooknum=0)
- **Conntrack** (`nf_conntrack_in` all hooks)
- **Routing Decision** (`ip_route_input_noref`)
- **Transport TCP/UDP** (`tcp_v4_rcv`, `__udp4_lib_rcv`)
- **Socket** (`tcp_queue_rcv`, `udp_queue_rcv_skb`)

## 1. Session Trace Updates

### 1.1 Update `_start_full_mode()` in `backend/app.py`

**Current Issue:** The new layer functions are not attached yet.

**Solution:** Add the new optimized functions to the attach list:

```python
def _start_full_mode(self) -> bool:
    # ... existing code ...

    # NEW: Attach optimized layer functions with dedicated kprobes
    LAYER_OPTIMIZED_FUNCTIONS = {
        # GRO Layer
        'dev_gro_receive': 'kprobe__dev_gro_receive',

        # TC Ingress
        'tcf_classify': {'entry': 'kprobe__tcf_classify', 'exit': 'kretprobe__tcf_classify'},

        # NAT PREROUTING + Conntrack
        'nf_conntrack_in': {'entry': 'kprobe__nf_conntrack_in', 'exit': 'kretprobe__nf_conntrack_in'},

        # Routing Decision
        'ip_route_input_noref': {'entry': 'kprobe__ip_route_input_noref', 'exit': 'kretprobe__ip_route_input_noref'},

        # Transport TCP
        'tcp_v4_rcv': 'kprobe__tcp_v4_rcv',
        'tcp_v4_send_reset': 'kprobe__tcp_v4_send_reset',

        # Transport UDP
        '__udp4_lib_rcv': 'kprobe____udp4_lib_rcv',

        # Socket
        'tcp_queue_rcv': 'kprobe__tcp_queue_rcv',
        'udp_queue_rcv_skb': 'kprobe__udp_queue_rcv_skb',
    }

    print("[*] Attaching optimized layer-specific hooks...")
    for func_name, handler in LAYER_OPTIMIZED_FUNCTIONS.items():
        try:
            if isinstance(handler, dict):
                # Has kprobe + kretprobe
                self.bpf_full.attach_kprobe(event=func_name, fn_name=handler['entry'])
                self.bpf_full.attach_kretprobe(event=func_name, fn_name=handler['exit'])
                print(f"    • {func_name}: entry + exit hooks")
            else:
                # Kprobe only
                self.bpf_full.attach_kprobe(event=func_name, fn_name=handler)
                print(f"    • {func_name}: entry hook")
        except Exception as e:
            print(f"[!] Failed to attach {func_name}: {e}")
```

### 1.2 Update Event Handler to Process New Event Types

**Current Issue:** `_handle_full_event()` doesn't recognize new event types.

**Solution:** Add event type mapping:

```python
def _handle_full_event(self, cpu, data, size):
    # ... existing TraceEvent structure ...

    # Map event types to layers and verdicts
    EVENT_TYPE_TO_LAYER = {
        10: ('GRO', False),              # EVENT_TYPE_GRO_IN
        11: ('TC Ingress', False),       # EVENT_TYPE_TC_IN
        12: ('TC Ingress', True),        # EVENT_TYPE_TC_VERDICT (drop event)
        13: ('NAT PREROUTING', False),   # EVENT_TYPE_NAT_PRE_IN
        14: ('NAT PREROUTING', True),    # EVENT_TYPE_NAT_PRE_VERDICT
        15: ('Conntrack', False),        # EVENT_TYPE_CT_IN
        16: ('Conntrack', True),         # EVENT_TYPE_CT_VERDICT
        17: ('Routing Decision', False), # EVENT_TYPE_ROUTE_IN
        18: ('Routing Decision', True),  # EVENT_TYPE_ROUTE_VERDICT
        19: ('TCP/UDP', False),          # EVENT_TYPE_TCP_IN
        20: ('TCP/UDP', True),           # EVENT_TYPE_TCP_DROP
        21: ('TCP/UDP', False),          # EVENT_TYPE_UDP_IN
        22: ('TCP/UDP', True),           # EVENT_TYPE_UDP_DROP
        23: ('Socket', False),           # EVENT_TYPE_SOCK_TCP_IN
        24: ('Socket', False),           # EVENT_TYPE_SOCK_UDP_IN
        25: ('Socket', True),            # EVENT_TYPE_SOCK_DROP
    }

    layer, is_drop_event = EVENT_TYPE_TO_LAYER.get(event.event_type, (None, False))

    if layer:
        # Update layer statistics
        direction = detect_packet_direction_new(func_name, layer, event.hook)
        self.stats_by_direction_layer[direction][layer] += 1

        # If this is a drop event, record it
        if is_drop_event:
            # Add drop info to trace
            if skb_addr in self.packet_traces:
                self.packet_traces[skb_addr].events.append({
                    'timestamp': event.timestamp,
                    'function': func_name,
                    'layer': layer,
                    'verdict': 'DROP',
                    'verdict_raw': event.verdict_raw,
                    'cpu_id': event.cpu_id,
                    'comm': event.comm.decode('utf-8', errors='ignore')
                })
```

### 1.3 Update Drop Counting Logic

**Add to SessionTracer class:**

```python
def __init__(self, ...):
    # ... existing init ...

    # NEW: Track drops per layer
    self.drops_by_layer = defaultdict(int)
    self.accepts_by_layer = defaultdict(int)

def _handle_full_event(self, cpu, data, size):
    # ... after processing event ...

    # Count drops and accepts per layer
    if layer and event.verdict != 255:  # 255 = UNKNOWN
        if event.verdict == 0:  # DROP
            self.drops_by_layer[layer] += 1
        elif event.verdict == 1:  # ACCEPT
            self.accepts_by_layer[layer] += 1
```

### 1.4 Update JSON Export to Include Drop Stats

```python
def _export_json(self) -> str:
    # ... existing export code ...

    output_data = {
        'session_id': self.session_id,
        'mode': self.mode,
        'start_time': self.start_time.isoformat(),
        'end_time': self.end_time.isoformat() if self.end_time else None,
        'duration_seconds': duration.total_seconds(),
        'total_packets': len(self.completed_traces),

        # NEW: Add summary statistics
        'summary': {
            'total_events': self.total_events,
            'packets_accepted': sum(self.accepts_by_layer.values()),
            'packets_dropped': sum(self.drops_by_layer.values()),
            'drops_by_layer': dict(self.drops_by_layer),
            'accepts_by_layer': dict(self.accepts_by_layer),
        },

        # ... rest of export ...
    }
```

## 2. Realtime Stats Updates

### 2.1 Update `realtime_extension.py` Event Processing

**Current State:** Already updated with new event types in the earlier commit.

**Additional:** Ensure drop counting is working:

```python
class RealtimeStats:
    def __init__(self):
        # ... existing init ...
        self.drops_by_layer = defaultdict(int)
        self.accepts_by_layer = defaultdict(int)

    def process_event(self, event: PacketEvent):
        # ... existing processing ...

        # NEW: Track drops by layer
        if event.event_type in [12, 14, 16, 18, 20, 22, 25]:  # Drop event types
            layer = self._map_to_pipeline_layer(event.layer, event.function or '', event.hook)
            self.drops_by_layer[layer] += 1
```

### 2.2 Update `get_summary()` to Include Drop Stats

```python
def get_summary(self) -> Dict:
    # ... existing summary ...

    return {
        'total_packets': total_unique_packets,
        # ... other stats ...

        # NEW: Add per-layer drop statistics
        'drops_by_layer': dict(self.drops_by_layer),
        'accepts_by_layer': dict(self.accepts_by_layer),

        # ... rest of summary ...
    }
```

## 3. Frontend Updates

### 3.1 Update Analyze File Page (Display Packets Accepted/Dropped)

**File:** `frontend/src/pages/AnalyzeFilePage.tsx` (or similar)

**Current Issue:** Only shows "Packets Analyzed"

**Solution:** Add accept/drop counts to the header:

```typescript
interface SessionSummary {
  total_packets: number;
  packets_accepted: number;
  packets_dropped: number;
  drops_by_layer: Record<string, number>;
  accepts_by_layer: Record<string, number>;
}

// In the component:
<div className="stats-header">
  <div className="stat-card">
    <div className="stat-label">Packets Analyzed</div>
    <div className="stat-value">{summary.total_packets}</div>
  </div>

  {/* NEW */}
  <div className="stat-card success">
    <div className="stat-label">Packets Accepted</div>
    <div className="stat-value">{summary.packets_accepted}</div>
  </div>

  {/* NEW */}
  <div className="stat-card error">
    <div className="stat-label">Packets Dropped</div>
    <div className="stat-value">{summary.packets_dropped}</div>
  </div>
</div>

{/* NEW: Drops by layer breakdown */}
<div className="drops-breakdown">
  <h3>Drops by Layer</h3>
  {Object.entries(summary.drops_by_layer).map(([layer, count]) => (
    <div key={layer} className="layer-drop-stat">
      <span className="layer-name">{layer}</span>
      <span className="drop-count">{count}</span>
    </div>
  ))}
</div>
```

### 3.2 Update Realtime Graph Nodes

**File:** `frontend/src/components/RealtimeGraph.tsx` (or similar)

**Add drop count and function name to node display:**

```typescript
interface NodeStats {
  count: number;
  drop_count: number;
  latency_avg_us: number;
  functions: string[];  // List of functions that contribute to this node
}

// In node rendering:
<div className="node-info">
  <div className="node-name">{nodeName}</div>

  {/* NEW: Show primary function */}
  {node.functions && node.functions[0] && (
    <div className="node-function">{node.functions[0]}</div>
  )}

  <div className="node-stats">
    <div className="stat">
      <span className="label">Packets:</span>
      <span className="value">{node.count}</span>
    </div>

    {/* NEW: Show drops if any */}
    {node.drop_count > 0 && (
      <div className="stat error">
        <span className="label">Drops:</span>
        <span className="value">{node.drop_count}</span>
      </div>
    )}

    {/* NEW: Show latency */}
    {node.latency_avg_us > 0 && (
      <div className="stat">
        <span className="label">Latency:</span>
        <span className="value">{node.latency_avg_us.toFixed(1)}µs</span>
      </div>
    )}
  </div>
</div>
```

### 3.3 Update Session Graph Nodes

**File:** Session visualization component

**Show function path and latency like realtime:**

```typescript
// In packet trace detail view:
<div className="packet-path">
  <h4>Functions Called:</h4>
  {trace.functions_path.map((func, idx) => {
    const event = trace.events.find(e => e.function === func);
    return (
      <div key={idx} className="function-step">
        <div className="function-name">{func}</div>
        <div className="function-layer">[{event?.layer}]</div>

        {/* NEW: Show latency between steps */}
        {idx > 0 && (
          <div className="latency">
            +{calculateLatency(trace.events[idx], trace.events[idx-1])}µs
          </div>
        )}

        {/* NEW: Show verdict if any */}
        {event?.verdict && (
          <div className={`verdict ${event.verdict.toLowerCase()}`}>
            {event.verdict}
          </div>
        )}
      </div>
    );
  })}
</div>
```

## 4. Testing Checklist

### 4.1 eBPF Layer
- [x] Compile `full_tracer.bpf.c` without errors
- [ ] Verify GRO events have valid 5-tuple
- [ ] Verify TC Ingress events have valid 5-tuple
- [ ] Verify drop events are emitted with correct event_type
- [ ] Verify all layers emit events to perf buffer

### 4.2 Backend
- [ ] Session trace attaches all new kprobes successfully
- [ ] Session JSON export includes drop statistics
- [ ] Realtime stats API returns drops_by_layer
- [ ] Standalone verbose tracer shows colored output

### 4.3 Frontend
- [ ] Analyze file page shows Packets Accepted/Dropped
- [ ] Realtime graph nodes show drop counts
- [ ] Realtime graph nodes show primary function name
- [ ] Realtime graph nodes show latency
- [ ] Session graph shows function path with latency
- [ ] Session graph shows drop events in timeline

## 5. Quick Start Guide

### Run Verbose Standalone Tracer
```bash
cd /home/user/nft-tracer-app/backend
sudo python3 realtime_trace_standalone.py -v
```

### Test Session Trace
```bash
# Start backend
cd /home/user/nft-tracer-app/backend
sudo python3 app.py

# Create session via API
curl -X POST http://localhost:5000/api/sessions \
  -H "Content-Type: application/json" \
  -d '{"mode": "full"}'

# Generate traffic
ping -c 5 8.8.8.8

# Stop session and analyze
curl -X POST http://localhost:5000/api/sessions/{session_id}/stop
```

### Verify Drop Counting
```bash
# Create NFT rule to drop ICMP
sudo nft add table ip filter
sudo nft add chain ip filter input { type filter hook input priority 0 \; }
sudo nft add rule ip filter input icmp type echo-request counter drop

# Test - should see drops in GRO/TC/NAT_PRE/Routing layers
ping -c 5 8.8.8.8

# Check logs - should show EVENT_TYPE_*_VERDICT with DROP
sudo python3 realtime_trace_standalone.py -v
```

## 6. Known Issues & Solutions

### Issue: GRO/TC events still show 0.0.0.0
**Solution:** Already fixed with `extract_packet_info_from_skb_early()` - verify fix is applied

### Issue: Drop events not counted
**Solution:** Ensure event_type mapping includes all drop types (12, 14, 16, 18, 20, 22, 25)

### Issue: Function name not showing on graph
**Solution:** Update NodeStats to track contributing functions and display in tooltip

## 7. Performance Considerations

- **Buffer Size:** Increased to 512 pages (2MB) to handle burst traffic
- **Polling Frequency:** Poll every 10ms instead of 100ms
- **Memory Management:** Limit completed traces to 5000, cleanup oldest when exceeded
- **Map Cleanup:** Delete skb entries after processing to prevent memory leaks

## 8. Future Enhancements

1. **ICMP Port Unreachable Tracepoint** for UDP drops
2. **Socket Drop Tracepoints** (queue_full, buf_limit, udp_fail)
3. **Per-CPU Statistics** for better performance analysis
4. **Drop Reason Codes** to understand why packets were dropped
5. **Latency Heatmaps** showing bottlenecks per layer
