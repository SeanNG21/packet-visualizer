# 🔧 API 404 Error - Troubleshooting & Fixes

## 📋 Tóm tắt vấn đề

**Triệu chứng:**
- React UI báo "Không có dữ liệu metrics"
- Console: `Failed to load resource: 404 (NOT FOUND)` cho `/api/metrics/packets`
- Database có data trong `realtime_timeseries_metrics` nhưng frontend không hiển thị

**Root Causes (ĐÃ FIX):**
1. ❌ API endpoints yêu cầu JWT token nhưng frontend không gửi
2. ❌ Bảng `packet_metrics_10m` và `verdict_metrics_10m` không tồn tại
3. ❌ Frontend gọi API mà không có Authorization header

## ✅ Đã Fix

### 1. Frontend - Thêm Authentication Header

**File đã sửa:** `frontend/src/components/Metrics/PacketVolumeChart.js`

**Thay đổi:**
```javascript
// BEFORE (thiếu token):
response = await axios.get(`${API_BASE}/metrics/realtime/packets`, {
  params: { range: timeRange }
});

// AFTER (có token):
const token = localStorage.getItem('token');
response = await axios.get(`${API_BASE}/metrics/realtime/packets`, {
  params: { range: timeRange },
  headers: token ? {
    'Authorization': `Bearer ${token}`
  } : {}
});
```

### 2. Database - Tạo Aggregator Tables

**Đã tạo:**
- ✅ `packet_metrics_10m` table với indexes
- ✅ `verdict_metrics_10m` table với indexes

**Schema:**
```sql
CREATE TABLE packet_metrics_10m (
    id INTEGER PRIMARY KEY,
    bucket_start DATETIME UNIQUE NOT NULL,
    bucket_end DATETIME NOT NULL,
    total_packets INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE verdict_metrics_10m (
    id INTEGER PRIMARY KEY,
    bucket_start DATETIME UNIQUE NOT NULL,
    bucket_end DATETIME NOT NULL,
    accept_count INTEGER NOT NULL DEFAULT 0,
    drop_count INTEGER NOT NULL DEFAULT 0,
    continue_count INTEGER NOT NULL DEFAULT 0,
    -- ... other verdict fields
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

## 🚀 Next Steps - Làm Gì Bây Giờ?

### BƯỚC 1: Restart Frontend

```bash
cd frontend
npm start
```

### BƯỚC 2: Đảm Bảo Đã Login

1. Mở browser: `http://localhost:3000`
2. Login với credentials (username/password)
3. Check localStorage có token:
   - F12 → Console
   - Chạy: `localStorage.getItem('token')`
   - Nếu null → login lại

### BƯỚC 3: Populate Database (Chọn 1 trong 3 cách)

#### Option A: Sync từ Realtime Data (Nếu có data)

```bash
cd /home/user/nft-tracer-app
./sync-metrics.sh
```

#### Option B: Tạo Demo Data để Test

```bash
python3 -c "
from datetime import datetime, timedelta
import sqlite3

conn = sqlite3.connect('/home/user/nft-tracer-app/backend/nft_tracer.db')
cursor = conn.cursor()

now = datetime.utcnow()
for i in range(10):
    bucket_start = now - timedelta(minutes=(10-i)*10)
    bucket_end = bucket_start + timedelta(minutes=10)
    packets = 100 + i * 50

    cursor.execute('''
        INSERT INTO packet_metrics_10m (bucket_start, bucket_end, total_packets)
        VALUES (?, ?, ?)
    ''', (bucket_start, bucket_end, packets))

    cursor.execute('''
        INSERT INTO verdict_metrics_10m (
            bucket_start, bucket_end,
            accept_count, drop_count, continue_count
        )
        VALUES (?, ?, ?, ?, ?)
    ''', (bucket_start, bucket_end, packets - 5, 3, 2))

conn.commit()
print(f'✅ Created 10 demo buckets')
conn.close()
"
```

#### Option C: Tạo Realtime Data Mới

1. **Enable realtime trace:**
   - UI → Realtime tab → Enable

2. **Generate traffic:**
   - Ping, curl, browse web, etc.

3. **Wait hoặc disable:**
   - Chờ 10 phút (auto-flush) HOẶC disable ngay

4. **Sync to aggregator:**
   ```bash
   ./sync-metrics.sh
   ```

### BƯỚC 4: Verify API Works

```bash
# Get your JWT token from browser
TOKEN=$(python3 -c "
import sqlite3
conn = sqlite3.connect('/home/user/nft-tracer-app/backend/nft_tracer.db')
cursor = conn.cursor()
cursor.execute('SELECT token FROM users WHERE username=\"admin\" LIMIT 1')
result = cursor.fetchone()
print(result[0] if result else 'No token')
conn.close()
")

# Test API
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:5000/api/metrics/packets?range=24h"
```

**Expected Output:**
```json
{
  "from": "2025-11-26T...",
  "to": "2025-11-27T...",
  "total_buckets": 10,
  "total_packets": 2750,
  "buckets": [
    {
      "start": "2025-11-27T10:00:00",
      "end": "2025-11-27T10:10:00",
      "total_packets": 250
    },
    ...
  ]
}
```

### BƯỚC 5: Refresh Frontend

1. Mở `http://localhost:3000`
2. Navigate to **Metrics** tab
3. Nếu có data → thấy chart với số liệu
4. Check badge:
   - 🔴 **REALTIME TRACER** = data từ realtime API
   - 📦 **DEMO/AGGREGATED** = data từ aggregator tables

## 🔍 Debugging Commands

### Check Database Tables

```bash
python3 -c "
import sqlite3
conn = sqlite3.connect('/home/user/nft-tracer-app/backend/nft_tracer.db')
cursor = conn.cursor()

tables = ['realtime_timeseries_metrics', 'packet_metrics_10m', 'verdict_metrics_10m']
for table in tables:
    cursor.execute(f'SELECT COUNT(*) FROM {table}')
    count = cursor.fetchone()[0]
    print(f'{table}: {count} records')
conn.close()
"
```

### Test API Without Token (Should Fail)

```bash
curl -v http://localhost:5000/api/metrics/packets?range=24h

# Expected: 401 Unauthorized or 403 Forbidden
```

### Test API With Token (Should Work)

```bash
# Get token from browser:
# F12 → Console → localStorage.getItem('token')

TOKEN="paste_token_here"
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:5000/api/metrics/packets?range=24h" | jq
```

### Check Frontend Console

1. F12 → Console
2. Look for:
   - `[PacketVolumeChart] Using realtime tracer data` ✅
   - `[PacketVolumeChart] Falling back to aggregation data` ⚠️
   - `Error fetching packet metrics:` ❌

### Check Network Tab

1. F12 → Network
2. Filter: XHR
3. Look for calls to `/api/metrics/*`
4. Check:
   - Request Headers → Authorization: Bearer ...
   - Response → Status Code (should be 200, not 404/401)

## ❓ Common Issues

### Issue 1: "Token missing" hoặc 401 Unauthorized

**Nguyên nhân:** Chưa login hoặc token expired

**Fix:**
1. Logout → Login lại
2. Check localStorage.getItem('token')
3. Nếu null → login lại

### Issue 2: API trả về empty buckets []

**Nguyên nhân:** Database tables trống

**Fix:**
```bash
# Check if tables have data
python3 -c "
import sqlite3
conn = sqlite3.connect('/home/user/nft-tracer-app/backend/nft_tracer.db')
cursor = conn.cursor()
cursor.execute('SELECT COUNT(*) FROM packet_metrics_10m')
print(f'packet_metrics_10m: {cursor.fetchone()[0]} records')
conn.close()
"

# If 0, create demo data (see Option B above)
```

### Issue 3: CORS errors

**Nguyên nhân:** Backend CORS không được cấu hình đúng

**Check:** Backend app.py line 46-51 phải có:
```python
CORS(app, resources={r"/api/*": {
    "origins": "*",
    "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    "allow_headers": ["Content-Type", "Authorization"]
}})
```

**Đã fix:** ✅ CORS đã được cấu hình đúng trong app.py

### Issue 4: "Không thể tải dữ liệu"

**Possible Causes:**
1. Backend không chạy (check `http://localhost:5000/api/health`)
2. Port sai (check frontend .env hoặc package.json proxy)
3. Firewall blocking localhost communication

**Fix:**
```bash
# Check backend health
curl http://localhost:5000/api/health

# Expected:
# {"status": "ok", "bcc_available": true, ...}
```

## 📚 Related Files

- `frontend/src/components/Metrics/PacketVolumeChart.js` - Fixed to add JWT token
- `backend/metrics_api.py` - API endpoints với @token_required
- `backend/app.py` - CORS và blueprint registration
- `backend/nft_tracer.db` - SQLite database với aggregator tables
- `sync_realtime_to_aggregator.py` - Script để sync data
- `sync-metrics.sh` - Wrapper script dễ dùng

## ✨ Summary

**Đã fix:**
- ✅ Frontend gửi JWT token trong Authorization header
- ✅ Tạo packet_metrics_10m và verdict_metrics_10m tables
- ✅ CORS đã được cấu hình đúng
- ✅ API endpoints đã được đăng ký

**Bạn cần làm:**
1. Restart frontend
2. Login để lấy JWT token
3. Populate database (demo data hoặc sync from realtime)
4. Refresh browser → thấy charts với data

**Nếu vẫn lỗi:**
- Check console errors
- Check network tab (F12)
- Run debug commands above
- Verify JWT token exists in localStorage
- Test API với curl
