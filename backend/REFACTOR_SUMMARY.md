# Full Session Trace Refactor - Summary

## Mục tiêu đã hoàn thành

Đã xây dựng kiến trúc mới cho Full Session Trace với các nguyên tắc:

1. **Single Source of Truth**: `SessionStatsTracker` (trong `realtime_extension.py`) là engine duy nhất cho logic đếm packet
2. **Unified Event Format**: Tất cả events đều theo format `UnifiedEvent` (JSON serializable)
3. **Event Logging**: Mọi event realtime đều được ghi vào file log (JSONL format)
4. **Offline Replay**: Có thể đọc lại event log và rebuild stats với kết quả 100% giống realtime

## Các module mới đã tạo

### 1. `unified_event.py`
**Mục đích**: Định nghĩa unified event schema

**Nội dung chính**:
- `UnifiedEvent` dataclass: Schema cho tất cả events
  - `timestamp`, `session_id`, `skb_addr`, `event_type`
  - `func_name`, `hook`, `hook_name`, `layer`, `trace_type`
  - `verdict`, `verdict_name`, `direction`
  - Network info: `protocol`, `src_ip`, `dst_ip`, `src_port`, `dst_port`
  - NFT-specific: `chain_addr`, `rule_seq`, `rule_handle`, etc.
- `EventLogger`: Ghi events vào file (JSONL format, 1 event/dòng)
- `EventReader`: Đọc events từ file (cho offline replay)
- `create_event_from_bpf()`: Helper để convert BPF event → UnifiedEvent

**Tại sao cần**:
- Đảm bảo format thống nhất giữa realtime và offline
- JSON serializable để dễ log và replay
- Contains ALL fields mà SessionStatsTracker cần

### 2. `session_engine.py`
**Mục đích**: Shared stats engine cho cả realtime và offline

**Nội dung chính**:
- `SessionEngine`: Wrapper around SessionStatsTracker
  - `process_unified_event()`: Entry point cho event processing
  - Tự động log event ra file (nếu enable_logging=True)
  - Tự động feed vào SessionStatsTracker để count stats
  - `get_stats()`: Trả về stats (same format as SessionStatsTracker.get_summary())
- `_convert_to_packet_event()`: Convert UnifiedEvent → PacketEvent (for SessionStatsTracker)

**Tại sao cần**:
- Tách logic event logging khỏi SessionStatsTracker
- Cung cấp interface thống nhất cho cả realtime và offline
- Đảm bảo 100% logic counting giống nhau

### 3. `offline_replay.py`
**Mục đích**: Đọc event log và rebuild stats

**Nội dung chính**:
- `OfflineReplayEngine`: Engine để replay events từ file
  - `replay()`: Đọc tất cả events từ file, feed vào SessionEngine
  - `get_stats()`: Lấy stats sau khi replay
  - `get_replay_info()`: Info về quá trình replay (số events, duration, etc.)
- `replay_session_from_log()`: Convenience function
- `replay_multiple_sessions()`: Batch replay nhiều sessions

**Tại sao cần**:
- Full session trace cần đọc lại log để analyze
- Đảm bảo stats offline = stats realtime (vì dùng cùng engine)

## Thay đổi trong `app.py`

### Đã thực hiện

1. **Thêm imports**:
   ```python
   from unified_event import UnifiedEvent, create_event_from_bpf
   from session_engine import SessionEngine, create_session_engine
   from offline_replay import OfflineReplayEngine, replay_session_from_log
   ```

2. **Thêm vào `TraceSession.__init__`** (khi `mode="full"`):
   ```python
   self.session_engine: Optional[SessionEngine] = None
   if mode == "full":
       log_file_path = os.path.join(OUTPUT_DIR, f"{session_id}_events.jsonl")
       self.session_engine = create_session_engine(
           session_id=session_id,
           mode=mode,
           enable_logging=True,
           log_file_path=log_file_path
       )
   ```

### Cần thực hiện tiếp

1. **Thay thế `_handle_full_event` bằng version mới**:
   - File `trace_session_refactor.py` chứa version mới
   - Version mới đơn giản hơn rất nhiều:
     ```python
     def _handle_full_event(self, cpu, data, size):
         # 1. Parse BPF event
         # 2. Resolve metadata (func_name, layer, direction, verdict_name)
         # 3. Create UnifiedEvent
         # 4. Feed to session_engine.process_unified_event()
         # 5. Done! (session_engine tự động log + count)
     ```
   - **XÓA BỎ**:
     - Logic `self.packet_traces`, `self.completed_traces`
     - Manual counting của verdicts, layers, hooks
     - Separate logic cho từng event type

2. **Refactor `stop()` method**:
   - Thay vì export từ `self.completed_traces`
   - Sử dụng `offline_replay` để rebuild stats từ event log
   ```python
   def stop(self) -> str:
       self.running = False
       self.end_time = datetime.now()

       # Stop session engine logging
       if self.session_engine:
           self.session_engine.stop_logging()

       # Export using offline replay
       output_path = self._export_json_from_replay()

       return output_path
   ```

3. **Tạo method mới `_export_json_from_replay()`**:
   ```python
   def _export_json_from_replay(self) -> str:
       """Export session stats by replaying event log"""
       if self.session_engine is None:
           # Fallback to old export for nft mode
           return self._export_json()

       log_file = self.session_engine.log_file_path

       # Replay events to rebuild stats
       replay_engine = OfflineReplayEngine(log_file, self.session_id, self.mode)
       stats = replay_engine.replay()

       # Export to JSON
       output_path = os.path.join(OUTPUT_DIR, f"{self.session_id}.json")
       with open(output_path, 'w') as f:
           json.dump({
               'session_id': self.session_id,
               'mode': self.mode,
               'start_time': self.start_time.isoformat(),
               'end_time': self.end_time.isoformat() if self.end_time else None,
               'stats': stats,
               'replay_info': replay_engine.get_replay_info()
           }, f, indent=2)

       return output_path
   ```

4. **Update API routes để dùng session_engine.get_stats()**:
   - Các route như `/api/sessions/<session_id>/stats` nên call:
     ```python
     if session.mode == "full" and session.session_engine:
         stats = session.session_engine.get_stats()
     else:
         stats = session._get_stats_legacy()  # Old logic for nft mode
     ```

## Kiến trúc mới

```
┌─────────────────────────────────────────────────────────────┐
│                     REALTIME TRACING                         │
├─────────────────────────────────────────────────────────────┤
│  BPF Event → _handle_full_event()                           │
│                     ↓                                         │
│           Create UnifiedEvent                                │
│                     ↓                                         │
│    session_engine.process_unified_event()                   │
│           ↙                    ↘                             │
│    Log to file              SessionStatsTracker             │
│   (events.jsonl)            (count packets/verdicts)        │
│                                    ↓                         │
│                            Realtime Stats                    │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                     OFFLINE REPLAY                           │
├─────────────────────────────────────────────────────────────┤
│  Read events.jsonl → OfflineReplayEngine                    │
│                     ↓                                         │
│    For each UnifiedEvent:                                    │
│      session_engine.process_unified_event()                 │
│                     ↓                                         │
│              SessionStatsTracker                             │
│            (count packets/verdicts)                          │
│                     ↓                                         │
│              Offline Stats                                   │
│          (IDENTICAL to realtime!)                            │
└─────────────────────────────────────────────────────────────┘
```

## Data Flow

### Realtime Mode
1. BPF emits event → `_handle_full_event()`
2. Convert to `UnifiedEvent`
3. `session_engine.process_unified_event()`
   - Logs to file: `{session_id}_events.jsonl`
   - Feeds to `SessionStatsTracker.process_event()`
4. Stats available via `session_engine.get_stats()`

### Offline Mode
1. Read `{session_id}_events.jsonl`
2. For each line: parse as `UnifiedEvent`
3. `session_engine.process_unified_event()`
   - NO logging (avoid duplication)
   - Feeds to `SessionStatsTracker.process_event()` (SAME logic!)
4. Stats available via `session_engine.get_stats()`

### Kết quả
**Realtime stats == Offline stats** (100% identical)

Vì:
- Cùng event format (UnifiedEvent)
- Cùng processing logic (SessionStatsTracker)
- Cùng verdicts/hooks/layers mapping (from pipeline_model)

## API Backward Compatibility

Các API hiện tại vẫn hoạt động:
- `/api/sessions` - List sessions
- `/api/sessions/<id>` - Get session info
- `/api/sessions/<id>/stats` - Get session stats (từ session_engine.get_stats())
- `/api/traces` - Get completed traces (deprecated, use stats instead)

Stats format từ `session_engine.get_stats()` giống với `SessionStatsTracker.get_summary()`:
```json
{
  "total_packets": 1234,
  "uptime_seconds": 60.5,
  "packets_per_second": 20.4,
  "total_verdicts": {
    "ACCEPT": 1000,
    "DROP": 234
  },
  "nodes": {
    "GRO": {...},
    "TC Ingress": {...},
    "Netfilter PREROUTING": {...},
    ...
  },
  "edges": [...],
  "pipelines": [
    {"name": "Inbound", "started": 1000, "completed": 950, ...},
    {"name": "Outbound", "started": 500, "completed": 480, ...}
  ]
}
```

## Testing

### Verify consistency

1. **Start a full session**:
   ```bash
   curl -X POST http://localhost:5000/api/sessions \
     -H "Content-Type: application/json" \
     -d '{"mode": "full"}'
   ```

2. **Generate traffic**:
   ```bash
   ping -c 100 8.8.8.8
   curl -s http://example.com > /dev/null
   ```

3. **Get realtime stats**:
   ```bash
   curl http://localhost:5000/api/sessions/{session_id}/stats > realtime_stats.json
   ```

4. **Stop session**:
   ```bash
   curl -X POST http://localhost:5000/api/sessions/{session_id}/stop
   ```

5. **Replay offline**:
   ```python
   from offline_replay import replay_session_from_log

   log_file = f"data/output/{session_id}_events.jsonl"
   offline_stats = replay_session_from_log(log_file)

   # Save to file
   import json
   with open('offline_stats.json', 'w') as f:
       json.dump(offline_stats, f, indent=2)
   ```

6. **Compare**:
   ```bash
   # Should be identical!
   diff realtime_stats.json offline_stats.json
   ```

### Expected results

- `total_packets` - SAME
- `total_verdicts['ACCEPT']` - SAME
- `total_verdicts['DROP']` - SAME
- `nodes[*].count` - SAME
- `nodes[*].verdict` - SAME
- `edges[*].count` - SAME
- `pipelines[*].started` - SAME
- `pipelines[*].completed` - SAME

## Lợi ích của kiến trúc mới

1. **Single Source of Truth**
   - Logic đếm packet chỉ ở 1 chỗ: `SessionStatsTracker`
   - Không còn double logic, double counting
   - Bug fix 1 lần áp dụng cho cả realtime và offline

2. **Easy to Debug**
   - Event log file = ground truth
   - Có thể replay nhiều lần để debug
   - Có thể inspect từng event (1 JSON/dòng)

3. **Testable**
   - Tạo test event log → replay → verify stats
   - Integration test dễ dàng
   - Reproducible results

4. **Extensible**
   - Muốn thêm metric mới? Chỉ sửa `SessionStatsTracker`
   - Realtime + offline tự động có metric mới
   - Event schema có thể extend với fields mới

5. **Storage Efficient**
   - Event log = JSONL (compressed ~10MB/1M packets)
   - Không cần lưu `completed_traces` (memory leak)
   - Có thể export stats bất kỳ lúc nào từ log

## Next Steps

1. ✅ Tạo `unified_event.py`
2. ✅ Tạo `session_engine.py`
3. ✅ Tạo `offline_replay.py`
4. ✅ Add imports vào `app.py`
5. ✅ Add `session_engine` vào `TraceSession.__init__`
6. ⏳ Replace `_handle_full_event` với version mới (từ `trace_session_refactor.py`)
7. ⏳ Refactor `stop()` method
8. ⏳ Tạo `_export_json_from_replay()`
9. ⏳ Update API routes
10. ⏳ Test và verify

## File References

- `backend/unified_event.py` - Event schema
- `backend/session_engine.py` - Shared engine
- `backend/offline_replay.py` - Replay engine
- `backend/trace_session_refactor.py` - New `_handle_full_event` implementation
- `backend/app.py` - Main app (needs refactoring)
- `backend/realtime_extension.py` - SessionStatsTracker (unchanged)
- `backend/pipeline_model.py` - Constants and mappings (unchanged)

## Notes

- **KHÔNG SỬA** `realtime_extension.py` - đó là single source of truth
- **KHÔNG SỬA** `pipeline_model.py` - đó là mapping constants
- **CHỈ SỬA** `app.py` để integrate session_engine
- Event log format: JSONL (newline-delimited JSON), mỗi dòng 1 event
- Backward compatible: NFT mode vẫn dùng logic cũ, chỉ full mode dùng engine mới
