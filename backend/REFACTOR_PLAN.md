# Kế Hoạch Refactor: Unified Pipeline Model

## Mục tiêu
Thống nhất logic giữa Trace Session (app.py) và Realtime (realtime_extension.py) bằng cách sử dụng module chung `pipeline_model.py`.

## Nguyên tắc
1. **Backward Compatible**: Giữ nguyên API public (REST endpoints, WebSocket events)
2. **Single Source of Truth**: Mọi logic mapping/detection đều trong `pipeline_model.py`
3. **Same Engine**: Cả 2 file đều kế thừa/sử dụng `BasePipelineEngine`
4. **No Duplication**: Xóa hết code trùng lặp

---

## PHASE 1: Refactor realtime_extension.py

### ❌ XÓA (duplicate với pipeline_model.py):
```python
# Lines 36-153: HOOK_MAP, LAYER_MAP, HOOK_LAYER_MAP, LAYER_ORDER,
#               VERDICT_MAP, ERROR_MAP, EVENT_TYPE constants,
#               PROTO_MAP, FUNCTION_TO_LAYER, EVENT_TYPE_TO_LAYER
```

### ✅ THAY BẰNG:
```python
from pipeline_model import (
    HOOK_MAP, VERDICT_MAP, ERROR_MAP, PROTO_MAP,
    EVENT_TYPE_FUNCTION_CALL, EVENT_TYPE_NFT_CHAIN, EVENT_TYPE_NFT_RULE,
    EVENT_TYPE_NF_VERDICT, EVENT_TYPE_GRO_IN, EVENT_TYPE_TC_IN,
    # ... all event types
    FUNCTION_TO_LAYER, EVENT_TYPE_TO_LAYER, PIPELINE_TOPOLOGY,
    refine_layer_by_hook, detect_packet_direction,
    get_layer_from_function, get_layer_from_event_type,
    NodeStats, PipelineStats, BasePipelineEngine,
    EXCLUDED_PORTS, should_filter_event
)
```

### 🔧 SỬA CLASS:
```python
# OLD:
class RealtimeStats:
    def __init__(self):
        self.stats_by_direction_layer = ...
        self.packet_verdicts = ...
        # ... custom logic

# NEW:
class RealtimeStats(BasePipelineEngine):
    def __init__(self):
        super().__init__()  # Initialize base pipeline engine
        self.packet_verdicts = ...
        # ... reuse base class pipelines

    def process_event(self, event):
        # Call base class to get layer/node/direction
        layer, node, direction = super().process_event(event)

        # Add realtime-specific logic (WebSocket broadcast, etc.)
        # ...
```

### ❌ XÓA FUNCTIONS (đã có trong pipeline_model.py):
- Line 265: `refine_layer_by_hook()` → import from pipeline_model
- Line 291: `detect_packet_direction_new()` → use pipeline_model.detect_packet_direction
- Line 818: `_detect_direction()` → use pipeline_model.detect_packet_direction
- Line 849: `_map_to_pipeline_layer()` → use refine_layer_by_hook

### ✅ CÁC CLASS GIỮ NGUYÊN (nhưng inherit từ base):
- `SessionStatsTracker` → inherit từ BasePipelineEngine
- `RealtimeStats` → inherit từ BasePipelineEngine
- `AlertEngine`, `MetricsBucketManager` → giữ nguyên (không liên quan)

---

## PHASE 2: Refactor app.py

### ❌ XÓA (duplicate với pipeline_model.py):
```python
# Lines 92-137: EVENT_TYPE constants, EVENT_TYPE_TO_LAYER
# Lines 139-212: FUNCTION_TO_LAYER
# Lines 216-268: PIPELINE_STRUCTURE
# Lines 269-294: refine_layer_by_hook()
# Lines 296-333: detect_packet_direction()
```

### ✅ THAY BẰNG:
```python
from pipeline_model import (
    HOOK_MAP, VERDICT_MAP, ERROR_MAP, PROTO_MAP,
    EVENT_TYPE_*, FUNCTION_TO_LAYER, EVENT_TYPE_TO_LAYER,
    PIPELINE_TOPOLOGY, refine_layer_by_hook, detect_packet_direction,
    get_layer_from_function, get_layer_from_event_type,
    NodeStats, PipelineStats, BasePipelineEngine,
    EXCLUDED_PORTS, should_filter_event
)

# Keep FIXED_TRACE_FUNCTIONS (generated from FUNCTION_TO_LAYER)
FIXED_TRACE_FUNCTIONS = list(FUNCTION_TO_LAYER.keys())
```

### 🔧 SỬA CLASS:
```python
# OLD:
class TraceSession:
    def __init__(self):
        self.packet_traces = {}
        self.stats_by_direction_layer = defaultdict(lambda: defaultdict(int))
        # ... custom logic

# NEW:
class TraceSession(BasePipelineEngine):
    def __init__(self):
        super().__init__()  # Initialize base pipeline engine
        self.packet_traces = {}
        # Reuse self.pipelines from base class instead of stats_by_direction_layer

    def _handle_full_event(self, cpu, data, size):
        # Parse event
        # ...

        # Call base class to process event
        layer, node, direction = self.process_event({
            'skb_addr': hex(event.skb_addr),
            'func_name': func_name,
            'event_type': event.event_type,
            'hook': event.hook,
            'verdict': event.verdict,
            'timestamp': event.timestamp,
        })

        # Add to PacketTrace (per-packet JSON)
        trace.add_event({
            'timestamp': event.timestamp,
            'function': func_name,
            'layer': layer,
            'node': node,  # NEW!
            'direction': direction,  # NEW!
            'cpu_id': event.cpu_id,
            'comm': event.comm
        })
```

### ✅ SỬA PacketTrace CLASS:
```python
class PacketTrace:
    def __init__(self, skb_addr, first_seen, last_seen, events, mode):
        self.skb_addr = skb_addr
        self.events = events  # Each event now has: function, layer, node, direction
        self.nft_events = []
        # NEW: Add pipeline stats per packet
        self.pipeline_engine = BasePipelineEngine()

    def to_dict(self):
        return {
            'skb_addr': self.skb_addr,
            'events': [
                {
                    'timestamp': evt['timestamp'],
                    'function': evt['function'],
                    'layer': evt['layer'],
                    'node': evt['node'],  # NEW!
                    'direction': evt['direction'],  # NEW!
                    'cpu_id': evt['cpu_id'],
                    'comm': evt['comm']
                }
                for evt in self.events
            ],
            'nft_events': self.nft_events,
            # NEW: Add realtime-like stats
            'realtime_like_stats': {
                'pipelines': self.pipeline_engine.get_pipeline_stats()
            }
        }
```

---

## PHASE 3: Ensure Identical Behavior

### ✅ VERIFICATION CHECKLIST:
- [ ] Trace Session và Realtime đều dùng cùng `FUNCTION_TO_LAYER`
- [ ] Trace Session và Realtime đều dùng cùng `refine_layer_by_hook()`
- [ ] Trace Session và Realtime đều dùng cùng `detect_packet_direction()`
- [ ] Trace Session và Realtime đều dùng cùng `NodeStats` / `PipelineStats`
- [ ] Trace Session JSON có `node` và `direction` cho mỗi event
- [ ] Trace Session JSON có `realtime_like_stats` với pipelines/nodes/edges
- [ ] Frontend Enhanced Pipeline Flow đọc từ cùng engine
- [ ] Filter logic giống nhau (dùng `should_filter_event()`)

### 🧪 TEST CASES:
```python
# Test 1: Same event → same result
event = {'skb_addr': '0xabc', 'func_name': 'tcp_v4_rcv', ...}

# Realtime
realtime_stats = RealtimeStats()
realtime_layer, realtime_node, realtime_dir = realtime_stats.process_event(event)

# Trace Session
session = TraceSession()
session_layer, session_node, session_dir = session.process_event(event)

assert realtime_layer == session_layer
assert realtime_node == session_node
assert realtime_dir == session_dir
```

---

## PHASE 4: API Compatibility

### ✅ GIỮ NGUYÊN (Backward Compatible):
- REST endpoints: `/api/session/start`, `/api/session/stop`, `/api/session/export`
- WebSocket events: `packet_event`, `stats_update`, `pipeline_update`
- JSON structure keys: `skb_addr`, `protocol`, `direction`, `events`, `nft_events`

### ✨ BỔ SUNG MỚI (Non-breaking):
- Event field: `node` (node name in pipeline)
- Event field: `direction` (explicit instead of inferred)
- Top-level field: `realtime_like_stats` với:
  - `pipelines.Inbound.nodes` (array of node stats)
  - `pipelines.Inbound.edges` (array of edge counts)

---

## IMPLEMENTATION ORDER

### Day 1: Core Infrastructure
1. ✅ Create `pipeline_model.py` (DONE)
2. ⏳ Add imports to `realtime_extension.py`
3. ⏳ Add imports to `app.py`

### Day 2: Refactor Realtime
4. ⏳ Remove duplicate constants/functions from `realtime_extension.py`
5. ⏳ Make `RealtimeStats` inherit from `BasePipelineEngine`
6. ⏳ Make `SessionStatsTracker` inherit from `BasePipelineEngine`
7. ⏳ Test realtime trace still works

### Day 3: Refactor Trace Session
8. ⏳ Remove duplicate constants/functions from `app.py`
9. ⏳ Make `TraceSession` inherit from `BasePipelineEngine`
10. ⏳ Update `PacketTrace` to include `realtime_like_stats`
11. ⏳ Update event format to include `node` and `direction`
12. ⏳ Test session trace still works

### Day 4: Integration Testing
13. ⏳ Compare outputs: Realtime stats vs Session realtime_like_stats
14. ⏳ Verify frontend Enhanced Pipeline Flow works with both
15. ⏳ Performance testing (ensure no regression)

---

## RISKS & MITIGATION

### Risk 1: Breaking Changes
**Mitigation**: Keep old code commented out initially, test thoroughly, then delete

### Risk 2: Performance Regression
**Mitigation**: Benchmark before/after, ensure BasePipelineEngine is efficient

### Risk 3: Missing Edge Cases
**Mitigation**:
- Keep fallback logic in `detect_packet_direction()` and `refine_layer_by_hook()`
- Extensive testing with real traffic

---

## SUCCESS CRITERIA

✅ **Functional Requirements**:
1. Trace Session JSON có đủ fields: `node`, `direction`, `realtime_like_stats`
2. Realtime và Session dùng chung logic → outputs giống nhau
3. Frontend graph sáng đúng nodes cho cả Realtime và Session

✅ **Code Quality**:
1. Không còn duplicate code giữa `app.py` và `realtime_extension.py`
2. Tất cả mapping logic đều trong `pipeline_model.py`
3. Comments rõ ràng: "Single source of truth", "Inherited from BasePipelineEngine"

✅ **Performance**:
1. Session trace không chậm hơn (latency < 5% increase)
2. Realtime trace không chậm hơn (throughput > 95% of before)

---

## ROLLBACK PLAN

Nếu có vấn đề nghiêm trọng:
1. `git revert <commit>` về trước khi refactor
2. Hoặc: Comment out `from pipeline_model import *` và uncomment old code
3. Restart backend để load old code

---

**Prepared by**: NFT Tracer Team
**Date**: 2025-01-XX
**Status**: Ready for implementation
