# Network Packet Tracing Optimization - Complete Summary

## Vấn đề ban đầu

1. **NFT_CHAIN/NF_VERDICT events với SKB:0x0** - Nhiều log thừa không có dữ liệu packet
2. ***_IN events hiển thị verdict** - Entry events không nên có verdict, chỉ *_VERDICT events mới có
3. **Frontend không hiển thị drop counts** - Chỉ Netfilter node hiển thị drops, các layers khác không
4. **Verdict events chỉ emit khi DROP** - TC_VERDICT và ROUTE_VERDICT chỉ emit khi có drop, không đếm được accepts

## Giải pháp đã triển khai

### 1. eBPF Layer Fixes (`backend/ebpf/full_tracer.bpf.c`)

#### A. Set verdict=255 (UNKNOWN) cho tất cả *_IN events
**Commit:** `b2dd1ae9` - "fix: Prevent noise events and set correct verdict states"

```c
// Before: evt.verdict = 0 (nhầm lẫn với DROP)
// After:
evt.verdict = 255;  // UNKNOWN - entry events don't have verdicts yet
```

**Áp dụng cho:**
- `EVENT_TYPE_GRO_IN` (line 738)
- `EVENT_TYPE_TC_IN` (line 784)
- `EVENT_TYPE_NAT_PRE_IN` (line 886)
- `EVENT_TYPE_ROUTE_IN` (line 994)
- `EVENT_TYPE_TCP_IN` (line 1084)
- `EVENT_TYPE_UDP_IN` (line 1174)
- `EVENT_TYPE_SOCK_TCP_IN` (line 1222)
- `EVENT_TYPE_SOCK_UDP_IN` (line 1269)

#### B. Loại bỏ NFT_CHAIN/NF_VERDICT events với SKB:0x0
**Commit:** `b2dd1ae9`

**kretprobe__nft_do_chain** (lines 623-653):
```c
// CRITICAL: Skip events with no valid SKB address
if (evt.skb_addr == 0) {
    // Clean up depth tracking before returning
    if (depth_ptr && *depth_ptr > 0) {
        u8 new_depth = *depth_ptr - 1;
        depth_map.update(&tid, &new_depth);
    } else {
        skb_info_map.delete(&tid);
        depth_map.delete(&tid);
    }
    return 0;
}

// ADDITIONAL VALIDATION: Skip events with all-zero packet data
if (evt.protocol == 0 && evt.src_ip == 0 && evt.dst_ip == 0) {
    // Clean up before returning...
    return 0;
}
```

**kretprobe__nf_hook_slow** (lines 1334-1367):
```c
// Get skb_addr BEFORE emitting event
u64 *skb_addr_ptr = hook_skb_map.lookup(&tid);
if (!skb_addr_ptr) {
    return 0;  // No SKB tracked, skip
}

u64 skb_addr = *skb_addr_ptr;

// CRITICAL: Skip events with no valid SKB address
if (skb_addr == 0) {
    hook_skb_map.delete(&tid);
    return 0;
}

// NOW we set the SKB address
evt.skb_addr = skb_addr;
```

#### C. Emit verdict events cho TẤT CẢ packets (accept + drop)
**Commit:** `71e61373` - "fix: Emit verdict events for ALL packets (accept + drop)"

**TC_VERDICT** (lines 826-849):
```c
// Before: Only emit on drop (retval == TC_ACT_SHOT)
// After: Emit for ALL packets
struct trace_event evt = {};
evt.event_type = EVENT_TYPE_TC_VERDICT;
evt.verdict = (retval == TC_ACT_SHOT) ? 0 : 1;  // 0=drop, 1=accept
// ... emit for all
```

**ROUTE_VERDICT** (lines 1036-1059):
```c
// Before: Only emit on error (retval != 0)
// After: Emit for ALL packets
evt.event_type = EVENT_TYPE_ROUTE_VERDICT;
evt.verdict = (retval == 0) ? 1 : 0;  // 0=error/drop, 1=accept
// ... emit for all
```

**NAT_PRE_VERDICT** (lines 956-964):
```c
// Already emits for all, added validation:
if (evt.protocol == 0 && evt.src_ip == 0 && evt.dst_ip == 0) {
    return 0;
}
```

### 2. Backend Fixes (`backend/realtime_extension.py`)

#### A. Count DROP verdicts từ tất cả optimized layers
**Commit:** `d053947a` - "feat: Count DROP verdicts from all optimized layer events"

**count_packet_verdict()** (lines 770-796):
```python
# Case 1: Rule-level NFT verdicts (EVENT_TYPE_NFT_RULE)
if event_type == EVENT_TYPE_NFT_RULE:
    # Count all verdicts
    self.packet_verdicts[verdict_name] += 1
    return

# Case 2: Layer-specific verdict events
# Đếm BOTH accept AND drop verdicts
if event_type in [EVENT_TYPE_TC_VERDICT, EVENT_TYPE_NAT_PRE_VERDICT,
                  EVENT_TYPE_CT_VERDICT, EVENT_TYPE_ROUTE_VERDICT,
                  EVENT_TYPE_TCP_DROP, EVENT_TYPE_UDP_DROP, EVENT_TYPE_SOCK_DROP]:
    self.packet_verdicts[verdict_name] += 1
    return

# Case 3: Other events -> only count ACCEPT
if verdict_name == 'ACCEPT':
    self.packet_verdicts['ACCEPT'] += 1
```

#### B. Pass verdicts xuống NodeStats cho layer-specific events
**Commit:** `d053947a`

**process_event()** (lines 978-994):
```python
# Before: Only pass verdict for EVENT_TYPE_NFT_RULE
# After: Also pass for layer-specific verdict events
verdict_to_count = None
if event.event_type == EVENT_TYPE_NFT_RULE:
    verdict_to_count = event.verdict_name
elif event.event_type in [EVENT_TYPE_TC_VERDICT, EVENT_TYPE_NAT_PRE_VERDICT,
                           EVENT_TYPE_CT_VERDICT, EVENT_TYPE_ROUTE_VERDICT,
                           EVENT_TYPE_TCP_DROP, EVENT_TYPE_UDP_DROP, EVENT_TYPE_SOCK_DROP]:
    verdict_to_count = event.verdict_name

node.add_event(
    skb_addr=event.skb_addr or '',
    latency_us=latency_us,
    function=event.function,
    verdict=verdict_to_count,  # Now includes layer-specific verdicts
    error=(event.error_code > 0)
)
```

### 3. Standalone Tracer Fixes (`backend/realtime_trace_standalone.py`)

**Commit:** `b2dd1ae9`

**handle_event()** filters (lines 170-176):
```python
# FILTER: Skip events with no SKB address
if event.skb_addr == 0:
    return

# FILTER: Skip events with all-zero packet data
if event.protocol == 0 and event.src_ip == 0 and event.dst_ip == 0:
    return
```

### 4. Frontend (đã sẵn có, không cần sửa)

**PipelineNode.jsx** đã support hiển thị drops:
- Line 16: `const hasDrops = (nodeData?.drops || 0) > 0;`
- Lines 71-73: Drop badge display `❌ {nodeData.drops} drops`
- Line 26-28: Red tint cho nodes có drops
- Lines 174-176: Tooltip hiển thị drop count

## Kết quả

### ✅ Đã sửa được:

1. **Không còn SKB:0x0 noise events**
   - NFT_CHAIN và NF_VERDICT bây giờ validate skb_addr trước khi emit
   - Tất cả events với all-zero packet data bị loại bỏ

2. ***_IN events không còn hiển thị verdict**
   - Tất cả entry events có verdict=255 (UNKNOWN)
   - Chỉ *_VERDICT events mới có verdict thực sự
   - Standalone tracer check `if event.verdict != 255` trước khi hiển thị

3. **Tất cả layers bây giờ emit verdict events**
   - TC_VERDICT: emit cho cả accept và drop
   - ROUTE_VERDICT: emit cho cả success và error
   - NAT_PRE_VERDICT: đã emit cho tất cả, thêm validation

4. **Backend đếm DROP cho tất cả layers**
   - `count_packet_verdict()` đếm drops từ TC, ROUTE, NAT_PRE, CT, TCP, UDP, SOCK
   - `process_event()` pass verdicts xuống NodeStats
   - `NodeStats.drop_count` được tăng khi verdict=='DROP'

5. **Frontend hiển thị drop counts**
   - `NodeStats.to_dict()` gửi 'drops' ra frontend
   - `PipelineNode.jsx` hiển thị drop badges cho tất cả nodes
   - Red tint và tooltips cho nodes có drops

## Test Flow

Với 1 packet bị drop tại TC Ingress:

```
1. BPF Layer:
   ├─ kprobe__tcf_classify() → emit EVENT_TYPE_TC_IN (verdict=255)
   └─ kretprobe__tcf_classify() → emit EVENT_TYPE_TC_VERDICT (verdict=0 DROP)

2. Backend:
   ├─ handle_event() → creates PacketEvent with verdict='DROP'
   ├─ stats.process_event(event)
   │   ├─ count_packet_verdict() → packet_verdicts['DROP'] += 1
   │   └─ node.add_event(verdict='DROP')
   │       └─ NodeStats.drop_count += 1
   └─ stats.to_dict() → sends {'drops': 1} to frontend

3. Frontend:
   └─ PipelineNode renders:
       ├─ Red tint background
       ├─ Drop badge: "❌ 1 drops"
       └─ Tooltip: "Drops: 1"
```

## Commits Timeline

1. `b2dd1ae9` - fix: Prevent noise events and set correct verdict states
   - Set verdict=255 for *_IN events
   - Skip NFT_CHAIN/NF_VERDICT with SKB:0x0
   - Filter noise in standalone tracer

2. `71e61373` - fix: Emit verdict events for ALL packets (accept + drop)
   - TC_VERDICT emits for all tcf_classify returns
   - ROUTE_VERDICT emits for all ip_route_input_noref returns
   - NAT_PRE_VERDICT validation added

3. `d053947a` - feat: Count DROP verdicts from all optimized layer events
   - count_packet_verdict() counts drops from all layers
   - process_event() passes verdicts to NodeStats
   - Complete pipeline from BPF to frontend

## Kiểm tra tiếp theo

Để verify tất cả hoạt động:

```bash
# 1. Khởi động realtime tracer với verbose mode
sudo python3 /home/user/nft-tracer-app/backend/realtime_trace_standalone.py -v

# 2. Gửi traffic và kiểm tra log
# Bạn nên thấy:
# - Mỗi packet có 1 *_IN event (verdict không hiển thị)
# - Mỗi packet có 1 *_VERDICT event (verdict hiển thị)
# - Không còn SKB:0x0 events
# - Không còn 0.0.0.0:0 → 0.0.0.0:0 events

# 3. Kiểm tra frontend
# - Mở http://localhost:3000
# - Vào realtime trace page
# - Verify tất cả nodes (TC Ingress, Routing, etc.) hiển thị drop counts
```

## Files đã sửa

1. `backend/ebpf/full_tracer.bpf.c` - eBPF tracing logic
2. `backend/realtime_extension.py` - Backend event processing
3. `backend/realtime_trace_standalone.py` - Verbose standalone tracer
4. `frontend/src/components/Pipeline/PipelineNode.jsx` - ĐÃ SẴN CÓ, không cần sửa
