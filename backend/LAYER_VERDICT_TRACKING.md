# Layer Verdict Tracking - Implementation Documentation

## Overview

This document describes the implementation of layer verdict tracking in NFT Tracer's full session trace mode. Previously, verdicts from layer functions (like `nf_conntrack_in`, `tcf_classify`, `ip_route_input_noref`) were logged but not counted separately from NFT verdicts, causing confusion in the UI.

## Problem Statement

### Issue 1: Layer Verdicts Not Being Counted
- Functions like `nf_conntrack_in` (conntrack), `tcf_classify` (TC), `ip_route_input_noref` (routing) emit verdict events
- These verdicts were being logged to packet events but **NOT counted** in session statistics
- Users couldn't see how many packets were being affected by layer verdicts vs NFT verdicts

### Issue 2: Layer Verdicts Displayed Like NFT Verdicts
- In the packet detail timeline, layer verdicts (especially DROP) appeared with the same red badge styling as NFT verdicts
- This made it impossible to distinguish between:
  - **NFT verdicts**: from nftables rules (e.g., `nft drop`)
  - **Layer verdicts**: from kernel functions (e.g., conntrack DROP, routing DROP, TC DROP)

## Solution Architecture

### Backend Changes

#### 1. TraceSession Verdict Counters (`app.py`)

Added separate tracking for NFT and layer verdicts:

```python
# NEW: Verdict tracking (separate for NFT and layer verdicts)
self.nft_verdicts = defaultdict(int)    # NFT verdict counts
self.layer_verdicts = defaultdict(int)  # Layer verdict counts
```

#### 2. Layer Verdict Counting (Lines 1410-1413)

Count layer verdicts when verdict events are processed:

```python
# NEW: Count layer verdicts (separate from NFT verdicts)
if is_verdict_event and event.verdict != 255:
    verdict_name = self._verdict_str(event.verdict)
    self.layer_verdicts[verdict_name] += 1
```

**Which events are counted as layer verdicts:**
- `EVENT_TYPE_TC_VERDICT` (14) - Traffic Control verdict
- `EVENT_TYPE_NAT_PRE_VERDICT` (14) - NAT PREROUTING verdict
- `EVENT_TYPE_CT_VERDICT` (16) - Connection Tracking verdict
- `EVENT_TYPE_ROUTE_VERDICT` (18) - Routing Decision verdict
- `EVENT_TYPE_TCP_DROP` (20) - TCP drop
- `EVENT_TYPE_UDP_DROP` (22) - UDP drop
- `EVENT_TYPE_SOCK_DROP` (25) - Socket drop

#### 3. NFT Verdict Counting (Lines 1462-1465)

Count NFT verdicts from chain_exit events:

```python
# NEW: Count NFT verdicts (only for chain_exit events = trace_type 0)
if event.event_type == 1 and event.verdict != 255:  # chain_exit
    verdict_name = self._verdict_str(event.verdict)
    self.nft_verdicts[verdict_name] += 1
```

#### 4. PacketTrace Layer Verdict Tracking (`app.py`)

Added fields to track layer verdicts per packet:

```python
# NEW: Layer verdict tracking (separate from NFT verdicts)
layer_verdict_count: int = 0  # Total layer verdicts
layer_verdicts_by_type: Dict[str, int] = None  # Verdict breakdown
```

Count verdicts in `add_universal_event()` (Lines 474-476):

```python
# Count layer verdicts (separate from NFT verdicts)
self.layer_verdict_count += 1
self.layer_verdicts_by_type[verdict_str] += 1
```

#### 5. Statistics Export

**Session Stats API (`get_stats()`):**
```python
'layer_verdicts': dict(self.layer_verdicts),
'nft_verdicts': dict(self.nft_verdicts),
'total_layer_verdicts': sum(self.layer_verdicts.values()),
'total_nft_verdicts': sum(self.nft_verdicts.values())
```

**JSON Export (`_export_json()`):**
```python
'layer_verdicts': dict(self.layer_verdicts),
'nft_verdicts': dict(self.nft_verdicts),
'total_layer_verdicts': sum(self.layer_verdicts.values()),
'total_nft_verdicts': sum(self.nft_verdicts.values())
```

**Packet Summary (`to_summary()`):**
```python
'layer_verdict_count': self.layer_verdict_count,
'layer_verdicts_by_type': dict(self.layer_verdicts_by_type),
```

### Frontend Changes

#### 1. Timeline Visualization (`PacketDetail.jsx`)

Layer verdicts now display with distinct styling:

```jsx
{event.layer_verdict && (
  <>
    <span className="arrow">→</span>
    <span className={`layer-verdict-badge verdict-${event.layer_verdict.toLowerCase()}`}>
      {event.layer_verdict} (Layer)
    </span>
  </>
)}
```

**Key differences:**
- Layer verdicts show **(Layer)** label
- Use `layer-verdict-badge` CSS class (bordered, translucent)
- NFT verdicts use `badge verdict-*` class (solid background)

#### 2. Layer Verdict Details

Additional metadata shown for layer verdicts:

```jsx
{event.layer_verdict && (
  <span className="meta-item">
    <span className="meta-label">Layer Verdict:</span>
    <span className={`meta-value verdict-${event.layer_verdict.toLowerCase()}`}>
      {event.layer_verdict} (Code: {event.layer_verdict_code})
    </span>
  </span>
)}
```

#### 3. Layer Verdict Breakdown Section

New section in packet overview showing verdict statistics:

```jsx
{packet.layer_verdicts_by_type && Object.keys(packet.layer_verdicts_by_type).length > 0 && (
  <div className="layer-verdicts-section">
    <h5>Layer Verdict Breakdown</h5>
    <div className="verdict-breakdown-grid">
      {Object.entries(packet.layer_verdicts_by_type).map(([verdict, count]) => (
        <div key={verdict} className="verdict-item">
          <span className={`verdict-badge verdict-${verdict.toLowerCase()}`}>{verdict}</span>
          <span className="verdict-count">{count}</span>
        </div>
      ))}
    </div>
  </div>
)}
```

#### 4. CSS Styling (`PacketDetail.css`)

**Layer Verdict Badges:**
```css
.layer-verdict-badge {
  border: 2px solid;
  background: rgba(..., 0.2);  /* Translucent */
  opacity: 0.9;
}

.layer-verdict-badge.verdict-drop {
  background: rgba(244, 67, 54, 0.2);
  border-color: #f44336;
  color: #ff5252;
}
```

**Comparison:**
- **NFT verdicts**: Solid gradient background, no border
- **Layer verdicts**: Translucent background with colored border

## Data Flow

### 1. Event Capture (BPF)

```
nf_conntrack_in kretprobe
  ↓
Emits EVENT_TYPE_CT_VERDICT (event_type=16)
  ↓
verdict field contains return value (0=DROP, 1=ACCEPT)
```

### 2. Event Processing (Python)

```
_handle_full_event()
  ↓
Check if verdict event (lines 1405-1408)
  ↓
Count layer verdict (lines 1410-1413)
  ↓
Create UniversalEvent
  ↓
trace.add_universal_event()
  ↓
Count in PacketTrace (lines 474-476)
```

### 3. Stats Aggregation

```
TraceSession:
  - layer_verdicts: {'ACCEPT': 150, 'DROP': 3}
  - nft_verdicts: {'ACCEPT': 100, 'DROP': 1}

PacketTrace:
  - layer_verdict_count: 2
  - layer_verdicts_by_type: {'ACCEPT': 1, 'DROP': 1}
```

### 4. JSON Export

```json
{
  "statistics": {
    "layer_verdicts": {"ACCEPT": 150, "DROP": 3},
    "nft_verdicts": {"ACCEPT": 100, "DROP": 1},
    "total_layer_verdicts": 153,
    "total_nft_verdicts": 101
  },
  "traces": [
    {
      "layer_verdict_count": 2,
      "layer_verdicts_by_type": {"ACCEPT": 1, "DROP": 1},
      "events": [
        {
          "function": "nf_conntrack_in",
          "layer_verdict": "ACCEPT",
          "layer_verdict_code": 1
        }
      ]
    }
  ]
}
```

### 5. Frontend Display

```
Timeline Event:
  nf_conntrack_in → ACCEPT (Layer)
  [Translucent green badge with border]

vs

NFT Event:
  chain_exit → DROP
  [Solid red gradient badge]
```

## Event Types Reference

### Layer Verdict Events

| Event Type | Value | Function | Description |
|------------|-------|----------|-------------|
| `EVENT_TYPE_TC_VERDICT` | 12 | `tcf_classify` | Traffic Control verdict |
| `EVENT_TYPE_NAT_PRE_VERDICT` | 14 | `nf_conntrack_in` | NAT PREROUTING verdict |
| `EVENT_TYPE_CT_VERDICT` | 16 | `nf_conntrack_in` | Connection Tracking verdict |
| `EVENT_TYPE_ROUTE_VERDICT` | 18 | `ip_route_input_noref` | Routing Decision verdict |
| `EVENT_TYPE_TCP_DROP` | 20 | `tcp_v4_send_reset` | TCP drop (no socket) |
| `EVENT_TYPE_UDP_DROP` | 22 | `__udp4_lib_rcv` | UDP drop |
| `EVENT_TYPE_SOCK_DROP` | 25 | `tcp_queue_rcv` | Socket layer drop |

### NFT Verdict Events

| Event Type | Value | Description |
|------------|-------|-------------|
| `EVENT_TYPE_NFT_CHAIN` | 1 | NFT chain_exit (verdict) |
| `EVENT_TYPE_NFT_RULE` | 2 | NFT rule_eval |
| `EVENT_TYPE_NF_VERDICT` | 3 | NFT hook_exit |

## Testing

### Test Case 1: Conntrack DROP

**Setup:**
```bash
# Block new connections
nft add rule ip filter input ct state new drop
```

**Expected:**
- `nf_conntrack_in` emits `EVENT_TYPE_CT_VERDICT` with verdict=0 (DROP)
- Layer verdict count increments: `layer_verdicts['DROP'] += 1`
- NFT verdict count increments: `nft_verdicts['DROP'] += 1`
- Timeline shows both:
  - `nf_conntrack_in → DROP (Layer)` [translucent red badge]
  - `chain_exit → DROP` [solid red badge]

### Test Case 2: TC Accept + NFT Drop

**Setup:**
```bash
tc qdisc add dev eth0 ingress
tc filter add dev eth0 ingress matchall action ok

nft add rule ip filter input drop
```

**Expected:**
- TC: `EVENT_TYPE_TC_VERDICT` with verdict=1 (ACCEPT)
- NFT: `EVENT_TYPE_NFT_CHAIN` with verdict=0 (DROP)
- Stats:
  - `layer_verdicts = {'ACCEPT': 1}`
  - `nft_verdicts = {'DROP': 1}`

## Benefits

1. **Accurate Statistics**: Separate counts for layer vs NFT verdicts
2. **Clear Visualization**: Distinct badges prevent confusion
3. **Better Debugging**: Users can identify where packets are being dropped:
   - Conntrack layer?
   - Routing layer?
   - NFT rules?
4. **Complete Tracking**: All verdict events now counted and displayed

## Backward Compatibility

- Existing JSON exports include new fields (optional)
- Frontend gracefully handles missing `layer_verdict` fields
- Realtime mode continues to work (uses same event types)

## Files Modified

### Backend
- `backend/app.py`
  - TraceSession.__init__(): Added verdict counters
  - _handle_full_event(): Layer verdict counting
  - PacketTrace: Layer verdict fields and counting
  - get_stats(): Export verdict statistics
  - _export_json(): Include verdicts in JSON
  - to_summary(): Add layer verdicts to packet summary

### Frontend
- `frontend/src/components/Packet/PacketDetail.jsx`
  - Timeline: Display layer verdicts with (Layer) label
  - Overview: Show layer verdict count
  - New section: Layer verdict breakdown

- `frontend/src/components/Packet/PacketDetail.css`
  - Layer verdict badge styling (translucent with border)
  - Verdict breakdown grid layout
  - Highlighting for layer verdict counts

## Author
NFT Tracer Team - 2025-12-07
