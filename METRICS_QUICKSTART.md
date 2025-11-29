# ⚡ Quick Start - Time-Series Metrics

## 🚀 Cài đặt nhanh (5 phút)

### Option 1: Automated Setup Script (Recommended)

```bash
# Chạy setup script tự động
./setup_metrics.sh
```

Script sẽ tự động:
- ✅ Chạy database migration
- ✅ Cài đặt Recharts
- ✅ Generate demo data (optional)

### Option 2: Manual Setup

```bash
# 1. Database migration
cd backend
python3 migrate_metrics_tables.py

# 2. Install frontend dependencies
cd ../frontend
npm install recharts

# 3. Generate demo data (optional)
cd ../backend
python3 generate_demo_metrics.py --hours 24 --pattern normal
```

## 🎯 Chạy ứng dụng

### Terminal 1: Backend
```bash
cd backend
python3 app.py
```

### Terminal 2: Frontend
```bash
cd frontend
npm start
```

### Terminal 3: Aggregation Job (Optional - for real data)
```bash
cd backend
python3 metrics_aggregator.py
```

## 🌐 Sử dụng

1. Mở trình duyệt: `http://localhost:3000`
2. Login với credentials
3. Click tab **"📊 Metrics (10min)"**
4. Xem các đồ thị:
   - **Packet Volume Chart**: Tổng số packets mỗi 10 phút
   - **Verdict Statistics Chart**: ACCEPT, DROP, CONTINUE...

## 🎨 Features

### Packet Volume Chart
- 📈 Line chart hiển thị packet volume
- ⏰ Time range: 1h, 2h, 24h, 7d
- 📊 Summary stats: Total, Average, Buckets
- 🎯 Interactive tooltip

### Verdict Statistics Chart
- 📊 Multiple lines cho từng verdict type
- 🎨 Color-coded: Green (ACCEPT), Red (DROP), Orange (CONTINUE)
- 👁️ Toggle visibility của từng line
- 📋 Summary cards cho mỗi verdict type

## 🔄 Setup Cron Job (Production)

Để tự động aggregate metrics mỗi 10 phút:

```bash
# Thêm vào crontab
crontab -e

# Paste dòng sau (thay đường dẫn cho đúng)
*/10 * * * * cd /path/to/nft-tracer-app/backend && python3 metrics_aggregator.py >> /var/log/nft-metrics.log 2>&1
```

## 📋 API Endpoints

### Get Packet Metrics
```bash
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:5000/api/metrics/packets?range=2h"
```

### Get Verdict Metrics
```bash
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:5000/api/metrics/verdicts?range=24h"
```

### Get Summary
```bash
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:5000/api/metrics/summary?range=7d"
```

## 🐛 Troubleshooting

### Không có dữ liệu trên đồ thị?

**Giải pháp 1: Generate demo data**
```bash
cd backend
python3 generate_demo_metrics.py --hours 24 --pattern normal
```

**Giải pháp 2: Chạy aggregation job**
```bash
cd backend
python3 metrics_aggregator.py
```

**Giải pháp 3: Check database**
```bash
sqlite3 backend/nft_tracer.db "SELECT COUNT(*) FROM packet_metrics_10m;"
```

### API trả về 401 Unauthorized?

Đảm bảo:
- ✅ Đã login trên web UI
- ✅ JWT token valid
- ✅ Header: `Authorization: Bearer YOUR_TOKEN`

### Frontend không load Recharts?

```bash
cd frontend
rm -rf node_modules package-lock.json
npm install
npm start
```

## 📚 Chi tiết đầy đủ

Xem tài liệu đầy đủ: **[METRICS_TIMESERIES_GUIDE.md](METRICS_TIMESERIES_GUIDE.md)**

## 🎉 Demo Patterns

Generate different traffic patterns:

```bash
# Normal traffic pattern
python3 generate_demo_metrics.py --hours 24 --pattern normal

# Traffic spike (DDoS simulation)
python3 generate_demo_metrics.py --hours 12 --pattern spike

# Declining traffic
python3 generate_demo_metrics.py --hours 24 --pattern decline

# Random traffic
python3 generate_demo_metrics.py --hours 48 --pattern random
```

---

**🎯 Thế là xong!** Bạn đã có hệ thống metrics time-series hoàn chỉnh.

**Questions?** Check [METRICS_TIMESERIES_GUIDE.md](METRICS_TIMESERIES_GUIDE.md) hoặc open an issue!
