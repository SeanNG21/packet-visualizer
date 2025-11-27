# 🔄 Sync Realtime Metrics to Aggregator Tables

## Tổng quan

Script `sync_realtime_to_aggregator.py` đồng bộ dữ liệu từ bảng **realtime_timeseries_metrics** (Hệ thống A - Realtime) sang hai bảng aggregator **packet_metrics_10m** và **verdict_metrics_10m** (Hệ thống B - Aggregator).

### Tại sao cần sync?

1. **Hệ thống Realtime** (A): Tạo bucket metrics tự động khi trace đang chạy → Lưu vào `realtime_timeseries_metrics`
2. **Hệ thống Aggregator** (B): API frontend đang đọc từ `packet_metrics_10m` và `verdict_metrics_10m` nhưng các bảng này trống vì không có raw events
3. **Giải pháp**: Sync từ A → B để frontend có thể đọc được data

### Data Flow

```
Realtime Tracer → MetricsBucketManager → realtime_timeseries_metrics
                                                    ↓
                                          [SYNC SCRIPT]
                                                    ↓
                                    packet_metrics_10m + verdict_metrics_10m
                                                    ↓
                                            Frontend API
```

## 📋 Cách sử dụng

### 1. Chạy thủ công (Manual Run)

#### Chế độ thường (commit vào DB):

```bash
cd backend
python3 sync_realtime_to_aggregator.py
```

#### Dry run (chỉ xem preview, không commit):

```bash
cd backend
python3 sync_realtime_to_aggregator.py --dry-run
# hoặc
python3 sync_realtime_to_aggregator.py -n
```

#### Sync từ source cụ thể:

```bash
python3 sync_realtime_to_aggregator.py --source=realtime_session_123
```

### 2. Tích hợp vào code Python

```python
from flask import Flask
from sync_realtime_to_aggregator import sync_realtime_to_10m

app = Flask(__name__)

# Sync all realtime_global metrics
stats = sync_realtime_to_10m(app)

# Dry run
stats = sync_realtime_to_10m(app, dry_run=True)

# Custom source filter
stats = sync_realtime_to_10m(app, source_filter='realtime_session_xyz')

# Check results
print(f"Created {stats['packet_buckets_created']} packet buckets")
print(f"Updated {stats['packet_buckets_updated']} packet buckets")
if stats['errors']:
    print(f"Errors: {stats['errors']}")
```

### 3. Tích hợp vào Cron (Auto-sync mỗi 10 phút)

Mở crontab:

```bash
crontab -e
```

Thêm dòng sau (thay đổi path cho đúng):

```cron
# Sync realtime metrics to aggregator tables every 10 minutes
*/10 * * * * cd /home/user/nft-tracer-app/backend && /usr/bin/python3 sync_realtime_to_aggregator.py >> /var/log/metrics_sync.log 2>&1
```

**Giải thích:**
- `*/10 * * * *`: Chạy mỗi 10 phút
- `cd /home/user/nft-tracer-app/backend`: Di chuyển vào thư mục backend
- `/usr/bin/python3 sync_realtime_to_aggregator.py`: Chạy script
- `>> /var/log/metrics_sync.log 2>&1`: Ghi log vào file

**Kiểm tra đường dẫn Python:**

```bash
which python3
# Output: /usr/bin/python3 (dùng đường dẫn này trong cron)
```

### 4. Tích hợp vào Flask App (Auto-sync khi disable trace)

Sửa file `backend/realtime_extension.py`:

```python
from sync_realtime_to_aggregator import sync_realtime_to_10m

class RealtimeTracer:
    def stop(self):
        # ... existing code ...

        # Flush last bucket
        if self.bucket_manager and self.flask_app:
            try:
                current_stats = self.stats.get_summary()
                self.bucket_manager.disable(current_stats, self.flask_app)
                print("[✓] Flushed last metrics bucket on disable")

                # 🆕 AUTO-SYNC TO AGGREGATOR TABLES
                print("[🔄] Syncing to aggregator tables...")
                stats = sync_realtime_to_10m(self.flask_app, source_filter='realtime_global')
                print(f"[✓] Sync complete: {stats['packet_buckets_created']} new, {stats['packet_buckets_updated']} updated")

            except Exception as e:
                print(f"[!] Final bucket flush/sync error: {e}")
```

## 📊 Output mẫu

### Successful Run:

```
============================================================
🔄 SYNC REALTIME METRICS → AGGREGATOR TABLES
============================================================
Source filter: realtime_global
Dry run: False

📊 Found 3 realtime metric buckets to sync

[1/3] Processing bucket:
  Time: 2025-11-26 22:39:17 → 2025-11-26 22:39:31 (14s)
  Packets: 126
  Verdicts: A=126 D=2 C=1
  ✅ Created PacketMetrics10m: 126 packets
  ✅ Created VerdictMetrics10m

[2/3] Processing bucket:
  Time: 2025-11-26 22:50:00 → 2025-11-26 23:00:00 (600s)
  Packets: 543
  Verdicts: A=540 D=3 C=0
  ✅ Created PacketMetrics10m: 543 packets
  ✅ Created VerdictMetrics10m

[3/3] Processing bucket:
  Time: 2025-11-26 23:00:00 → 2025-11-26 23:10:00 (600s)
  Packets: 892
  Verdicts: A=889 D=2 C=1
  ✅ Created PacketMetrics10m: 892 packets
  ✅ Created VerdictMetrics10m

✅ All changes committed successfully!

============================================================
📊 SYNC SUMMARY
============================================================
Total realtime buckets processed: 3

PacketMetrics10m:
  Created: 3
  Updated: 0

VerdictMetrics10m:
  Created: 3
  Updated: 0

✨ No errors!
============================================================
```

### Dry Run:

```
============================================================
🔄 SYNC REALTIME METRICS → AGGREGATOR TABLES
============================================================
Source filter: realtime_global
Dry run: True

📊 Found 3 realtime metric buckets to sync

[1/3] Processing bucket:
  ...
  ✅ Created PacketMetrics10m: 126 packets
  ✅ Created VerdictMetrics10m

🔍 DRY RUN - No changes committed to database

============================================================
📊 SYNC SUMMARY
============================================================
...
```

## 🔍 Verify Sync Results

### Kiểm tra dữ liệu trong aggregator tables:

```bash
python3 -c "
from app import app
from metrics_models import PacketMetrics10m, VerdictMetrics10m

with app.app_context():
    packet_count = PacketMetrics10m.query.count()
    verdict_count = VerdictMetrics10m.query.count()

    print(f'📊 PacketMetrics10m: {packet_count} buckets')
    print(f'📊 VerdictMetrics10m: {verdict_count} buckets')

    if packet_count > 0:
        latest = PacketMetrics10m.query.order_by(PacketMetrics10m.bucket_start.desc()).first()
        print(f'\\nLatest packet bucket:')
        print(f'  Time: {latest.bucket_start} → {latest.bucket_end}')
        print(f'  Packets: {latest.total_packets}')
"
```

### Kiểm tra frontend có nhận được data không:

```bash
# Test API endpoint (thay YOUR_TOKEN bằng JWT token thực)
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:5000/api/metrics/packets?range=24h"
```

**Kết quả mong đợi:**

```json
{
  "source": "aggregation",
  "buckets": [
    {
      "bucket_start": "2025-11-26T22:30:00",
      "bucket_end": "2025-11-26T22:40:00",
      "total_packets": 126
    },
    ...
  ]
}
```

## 🔄 Field Mapping

### Realtime → PacketMetrics10m:

| Realtime Field | PacketMetrics10m Field | Conversion |
|---------------|------------------------|------------|
| `bucket_start_ts` (epoch) | `bucket_start` (DateTime) | `datetime.fromtimestamp()` |
| `bucket_end_ts` (epoch) | `bucket_end` (DateTime) | `datetime.fromtimestamp()` |
| `total_packets` | `total_packets` | Direct copy |

### Realtime → VerdictMetrics10m:

| Realtime Field | VerdictMetrics10m Field | Conversion |
|---------------|------------------------|------------|
| `bucket_start_ts` (epoch) | `bucket_start` (DateTime) | `datetime.fromtimestamp()` |
| `bucket_end_ts` (epoch) | `bucket_end` (DateTime) | `datetime.fromtimestamp()` |
| `verdict_accept` | `accept_count` | Direct copy |
| `verdict_drop` | `drop_count` | Direct copy |
| `verdict_continue` | `continue_count` | Direct copy |
| `verdict_queue` | `queue_count` | Direct copy |
| `verdict_break` | `break_count` | Direct copy |
| `verdict_return` | `return_count` | Direct copy |
| `verdict_stolen` | `stolen_count` | Direct copy |
| N/A | `jump_count` | Set to 0 |
| N/A | `goto_count` | Set to 0 |
| N/A | `repeat_count` | Set to 0 |
| N/A | `stop_count` | Set to 0 |

## 🎯 Use Cases

### Use Case 1: Initial Migration

Bạn đã có nhiều data trong `realtime_timeseries_metrics` và muốn migrate tất cả sang aggregator tables:

```bash
# 1. Dry run để xem có gì
python3 sync_realtime_to_aggregator.py --dry-run

# 2. Nếu OK, run thật
python3 sync_realtime_to_aggregator.py

# 3. Verify
python3 -c "from app import app; from metrics_models import PacketMetrics10m; print(f'Total: {PacketMetrics10m.query.count()}')"
```

### Use Case 2: Periodic Sync (Cron)

Set up cron job để tự động sync mỗi 10 phút (xem phần Cron ở trên).

### Use Case 3: One-time Sync After Testing

Sau khi test realtime tracer, bạn muốn sync data để xem trên dashboard:

```bash
# Enable trace → test → disable trace
# Sau đó sync:
cd backend
python3 sync_realtime_to_aggregator.py

# Refresh frontend dashboard → thấy data
```

### Use Case 4: Auto-sync on Trace Disable

Tích hợp vào `realtime_extension.py` để tự động sync mỗi khi disable trace (xem phần 4 ở trên).

## ⚠️ Important Notes

### 1. Bucket Uniqueness

- Script sử dụng `bucket_start` làm unique key
- Nếu bucket đã tồn tại → **UPDATE** (không tạo duplicate)
- Nếu bucket chưa tồn tại → **CREATE**

### 2. Missing Fields

Realtime model không có một số verdicts (jump, goto, repeat, stop):
- Script sẽ set các field này = 0 khi create new record
- Khi update, các field này giữ nguyên giá trị cũ

### 3. Transaction Safety

- Script dùng SQLAlchemy session với transaction
- Nếu có lỗi → rollback toàn bộ
- Dry run → rollback sau khi xử lý

### 4. Performance

- Script xử lý tuần tự (sequential)
- Với 1000 buckets ≈ vài giây
- Nếu có hàng triệu buckets → consider batch processing

## 🆘 Troubleshooting

### Lỗi: "No realtime metrics found to sync"

**Nguyên nhân:** Bảng `realtime_timeseries_metrics` trống.

**Giải pháp:**
1. Enable realtime trace qua UI
2. Disable sau 10 phút (hoặc ngay lập tức)
3. Check lại bảng
4. Chạy sync lại

### Lỗi: "IntegrityError: UNIQUE constraint failed"

**Nguyên nhân:** Đã tồn tại bucket với cùng `bucket_start`.

**Giải pháp:** Đây là lỗi không nên xảy ra vì script đã check. Nếu vẫn gặp:
1. Check source code của sync script
2. Verify database có index unique chưa
3. Report bug

### Lỗi: "No module named 'app'"

**Nguyên nhân:** Python không tìm thấy Flask app.

**Giải pháp:**
```bash
# Phải chạy từ thư mục backend
cd backend
python3 sync_realtime_to_aggregator.py
```

### Frontend vẫn không thấy data sau khi sync

**Check list:**
1. ✅ Sync thành công? (xem output "All changes committed")
2. ✅ Verify database có data? (query PacketMetrics10m)
3. ✅ API trả về data? (test với curl)
4. ✅ Frontend đang query đúng time range?
5. ✅ JWT token còn valid?

## 📚 Related Files

- `backend/sync_realtime_to_aggregator.py` - Main sync script
- `backend/realtime_timeseries_models.py` - Realtime model (source)
- `backend/metrics_models.py` - Aggregator models (destination)
- `backend/metrics_api.py` - API endpoints reading from aggregator tables
- `backend/realtime_timeseries_api.py` - API endpoints reading from realtime table

## 🎉 Success Indicators

Sau khi sync thành công, bạn sẽ thấy:

1. ✅ Script output shows "All changes committed successfully"
2. ✅ Database queries return buckets in `packet_metrics_10m` and `verdict_metrics_10m`
3. ✅ API `/api/metrics/packets` returns data with `"source": "aggregation"`
4. ✅ Frontend Metrics tab shows charts with data
5. ✅ Badge shows **📦 DEMO/AGGREGATED** (instead of 🔴 REALTIME TRACER)

**Note:** Frontend sẽ ưu tiên realtime API trước. Nếu realtime có data → hiện realtime. Chỉ khi realtime trống → mới fallback sang aggregation. Nếu bạn muốn luôn dùng aggregation data, bạn có thể tắt realtime API hoặc xóa data trong `realtime_timeseries_metrics`.
