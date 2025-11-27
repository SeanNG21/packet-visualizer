# ⚡ Quick Start: Sync Realtime to Aggregator

## TL;DR

```bash
# Chạy sync ngay bây giờ
cd backend
python3 sync_realtime_to_aggregator.py

# Hoặc dry-run để xem preview
python3 sync_realtime_to_aggregator.py --dry-run
```

## Khi nào cần chạy?

### Scenario 1: Sau khi test realtime tracer

```bash
# 1. Enable realtime trace qua UI
# 2. Disable sau vài phút (hoặc chờ 10 phút để auto-flush)
# 3. Backend logs sẽ hiển thị "Flushed bucket"
# 4. Chạy sync:
cd backend
python3 sync_realtime_to_aggregator.py

# 5. Refresh frontend dashboard → thấy data
```

### Scenario 2: Setup cron để auto-sync

```bash
# Edit crontab
crontab -e

# Thêm dòng này (sync mỗi 10 phút)
*/10 * * * * cd /home/user/nft-tracer-app/backend && /usr/bin/python3 sync_realtime_to_aggregator.py >> /tmp/metrics_sync.log 2>&1
```

### Scenario 3: Auto-sync khi disable trace

Thêm vào `backend/realtime_extension.py` trong method `stop()`:

```python
# Sau dòng flush bucket
from sync_realtime_to_aggregator import sync_realtime_to_10m

# ... existing code ...
self.bucket_manager.disable(current_stats, self.flask_app)
print("[✓] Flushed last metrics bucket on disable")

# Thêm dòng này
stats = sync_realtime_to_10m(self.flask_app)
print(f"[✓] Synced {stats['packet_buckets_created']} buckets to aggregator")
```

## Verify nó hoạt động

### Check database trước khi sync:

```bash
python3 -c "
from app import app
from metrics_models import PacketMetrics10m

with app.app_context():
    count = PacketMetrics10m.query.count()
    print(f'Before: {count} buckets')
"
```

### Chạy sync:

```bash
python3 sync_realtime_to_aggregator.py
```

### Check database sau khi sync:

```bash
python3 -c "
from app import app
from metrics_models import PacketMetrics10m

with app.app_context():
    count = PacketMetrics10m.query.count()
    print(f'After: {count} buckets')

    if count > 0:
        latest = PacketMetrics10m.query.order_by(
            PacketMetrics10m.bucket_start.desc()
        ).first()
        print(f'Latest: {latest.bucket_start} - {latest.total_packets} packets')
"
```

## Expected Output

```
============================================================
🔄 SYNC REALTIME METRICS → AGGREGATOR TABLES
============================================================
Source filter: realtime_global
Dry run: False

📊 Found 1 realtime metric buckets to sync

[1/1] Processing bucket:
  Time: 2025-11-26 22:39:17 → 2025-11-26 22:39:31 (14s)
  Packets: 126
  Verdicts: A=126 D=2 C=1
  ✅ Created PacketMetrics10m: 126 packets
  ✅ Created VerdictMetrics10m

✅ All changes committed successfully!

============================================================
📊 SYNC SUMMARY
============================================================
Total realtime buckets processed: 1

PacketMetrics10m:
  Created: 1
  Updated: 0

VerdictMetrics10m:
  Created: 1
  Updated: 0

✨ No errors!
============================================================
```

## Troubleshooting

### "No realtime metrics found to sync"

→ Bảng `realtime_timeseries_metrics` trống. Enable/disable realtime trace trước.

### "ModuleNotFoundError: No module named 'flask'"

→ Phải chạy trong môi trường có Flask. Check:

```bash
python3 -c "import flask; print('OK')"
```

### Frontend không thấy data sau sync

→ Check:

1. API endpoint: `curl http://localhost:5000/api/metrics/packets?range=24h`
2. Frontend đang query time range nào?
3. JWT token còn valid?

## 🎯 That's it!

Đọc `SYNC_METRICS_GUIDE.md` để biết chi tiết hơn về:
- Cách tích hợp vào code
- Field mapping
- Advanced use cases
- Troubleshooting đầy đủ
