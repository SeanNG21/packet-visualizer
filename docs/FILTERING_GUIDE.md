# Hướng dẫn sử dụng Filter 5-Tuple

## 🎯 Mục đích

Filter 5-tuple giúp bạn chỉ trace những packets khớp với điều kiện nhất định, giúp:
- **Giảm nhiễu** trong môi trường có traffic cao
- **Tập trung** vào luồng traffic cụ thể cần phân tích
- **Tiết kiệm tài nguyên** bằng cách lọc bỏ events không cần thiết
- **Debug** các vấn đề mạng của ứng dụng cụ thể

## 📋 Các trường Filter

| Trường | Mô tả | Ví dụ |
|--------|-------|-------|
| `src_ip` | IP nguồn | `"192.168.1.100"` |
| `dst_ip` | IP đích | `"10.0.0.1"` |
| `src_port` | Port nguồn | `"8080"` |
| `dst_port` | Port đích | `"443"` |
| `comm` | Tên process | `"curl"`, `"nginx"` |

**Lưu ý:**
- Tất cả các trường đều **optional**
- Chỉ events khớp **TẤT CẢ** các trường được chỉ định mới được trace (logic AND)
- Để trường rỗng (`""` hoặc bỏ qua) nếu không cần filter trường đó

## 🚀 Cách sử dụng

### 1. Tạo Session với Filter

#### Via API (cURL):
```bash
curl -X POST http://localhost:5000/api/sessions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -d '{
    "session_id": "my-filtered-session",
    "mode": "full",
    "trace_filter": {
      "src_ip": "10.20.0.2",
      "dst_port": "80"
    }
  }'
```

#### Via Python:
```python
import requests

token = "YOUR_ACCESS_TOKEN"
headers = {"Authorization": f"Bearer {token}"}

response = requests.post(
    "http://localhost:5000/api/sessions",
    json={
        "session_id": "my-filtered-session",
        "mode": "full",
        "trace_filter": {
            "src_ip": "10.20.0.2",
            "dst_port": "80"
        }
    },
    headers=headers
)
```

#### Via Frontend (JavaScript):
```javascript
const createFilteredSession = async () => {
  const response = await fetch('/api/sessions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${token}`
    },
    body: JSON.stringify({
      session_id: 'my-filtered-session',
      mode: 'full',
      trace_filter: {
        src_ip: '10.20.0.2',
        dst_port: '80',
        src_port: '',
        dst_ip: '',
        comm: ''
      }
    })
  });

  return await response.json();
};
```

### 2. Kiểm tra Stats

```bash
curl -X GET http://localhost:5000/api/sessions/my-filtered-session/stats \
  -H "Authorization: Bearer YOUR_TOKEN"
```

Response:
```json
{
  "session_id": "my-filtered-session",
  "mode": "full",
  "total_events": 1200,
  "filtered_events": 8800,
  "total_packets": 350,
  "filter_enabled": true,
  "trace_filter": {
    "src_ip": "10.20.0.2",
    "dst_port": "80",
    "src_port": "",
    "dst_ip": "",
    "comm": ""
  },
  ...
}
```

**Giải thích:**
- `total_events`: 1200 - Số events ĐÃ được xử lý (khớp filter)
- `filtered_events`: 8800 - Số events BỊ LỌC BỎ (không khớp filter)
- `filter_enabled`: true - Filter đang active
- `trace_filter`: Filter đang được áp dụng

## 💡 Các Use Case thực tế

### Use Case 1: Theo dõi SSH từ client cụ thể
**Mục tiêu:** Chỉ trace SSH traffic từ admin workstation

```json
{
  "trace_filter": {
    "src_ip": "192.168.1.100",
    "dst_port": "22"
  }
}
```

### Use Case 2: Debug ứng dụng cụ thể
**Mục tiêu:** Chỉ trace traffic của ứng dụng `nginx`

```json
{
  "trace_filter": {
    "comm": "nginx"
  }
}
```

### Use Case 3: Phân tích traffic HTTP giữa 2 hosts
**Mục tiêu:** Trace HTTP từ client → web server

```json
{
  "trace_filter": {
    "src_ip": "10.20.0.2",
    "dst_ip": "10.20.0.1",
    "dst_port": "80"
  }
}
```

### Use Case 4: Theo dõi communication từ port cụ thể
**Mục tiêu:** Trace traffic từ application server (port 8080)

```json
{
  "trace_filter": {
    "src_port": "8080"
  }
}
```

### Use Case 5: Không dùng filter (trace tất cả)
**Mục tiêu:** Trace toàn bộ traffic

```json
{
  "trace_filter": {}
}
```
hoặc đơn giản không truyền `trace_filter` trong request.

## 🔬 Test Script

Chạy script test để xem filter hoạt động:

```bash
cd /home/user/nft-tracer-app/tests
python3 test_realtime_filter.py
```

Script sẽ:
1. Đăng nhập vào hệ thống
2. Tạo filtered session với các filter khác nhau
3. Thu thập stats và hiển thị kết quả
4. Cho thấy hiệu quả của filter (bao nhiêu % events bị lọc)

## ⚙️ Cách hoạt động bên trong

### Flow diagram:

```
eBPF Event → RealtimeExtension → SessionStatsTracker
                                        ↓
                                  _matches_filter()
                                   /          \
                              Match?         No Match
                                ↓               ↓
                         Process Event    filtered_events++
                         Update Stats         (skip)
```

### Code flow:

1. **Tạo session** → Filter được lưu trong `SessionStatsTracker`
2. **Mỗi event** → Gọi `_matches_filter()` để kiểm tra
3. **Nếu match** → Xử lý và update statistics
4. **Nếu không match** → Bỏ qua, tăng counter `filtered_events`

### Performance impact:

- **Overhead nhỏ:** Chỉ có string comparison đơn giản
- **Giảm CPU:** Ít events cần xử lý → giảm tải CPU
- **Giảm memory:** Ít data cần lưu trong buffers
- **Tốc độ:** Filter được thực hiện trước khi parse chi tiết event

## 🐛 Troubleshooting

### Filter không hoạt động?

1. **Kiểm tra format:**
   - Port phải là string: `"80"` không phải `80`
   - IP phải đúng format: `"192.168.1.1"`
   - Process name phải khớp chính xác: `"curl"` không phải `"Curl"`

2. **Kiểm tra stats:**
   ```bash
   # Xem filter có active không
   curl http://localhost:5000/api/sessions/SESSION_ID/stats | jq '.filter_enabled'

   # Xem có events nào được process không
   curl http://localhost:5000/api/sessions/SESSION_ID/stats | jq '.total_events'
   ```

3. **Debug log:**
   ```bash
   # Backend sẽ log filter info khi session start
   sudo python3 backend/app.py
   # Tìm dòng: [Session] Started tracking for session: ... filter: {...}
   ```

### Không có packets nào match?

- Kiểm tra traffic có thực sự đi qua kernel không
- Thử bỏ một số filter field để mở rộng match
- Dùng `tcpdump` để verify traffic:
  ```bash
  sudo tcpdump -i any host 10.20.0.2 and port 80
  ```

## 📊 Best Practices

1. **Bắt đầu rộng, thu hẹp dần:**
   - Đầu tiên: chỉ filter theo IP hoặc port
   - Sau đó: thêm các field khác để chính xác hơn

2. **Monitor filtered_events:**
   - Nếu `filtered_events` quá cao → filter quá chặt
   - Nếu `filtered_events` = 0 → filter không có tác dụng

3. **Performance:**
   - Với traffic cao (>10K pps), nên dùng filter
   - Filter giúp giảm 70-90% events cần xử lý

4. **Debugging:**
   - Không dùng filter khi debugging tổng quát
   - Dùng filter khi đã xác định vấn đề ở đâu

## 🔗 Tài liệu liên quan

- [API Documentation](../README.md)
- [Full Trace Mode Guide](./FULL_TRACE_MODE.md)
- [Realtime Extension](../backend/realtime_extension.py)

## 📝 Changelog

- **2025-12-08**: Initial implementation of 5-tuple filtering for realtime sessions
  - Added filter support in SessionStatsTracker
  - Added filter parameter propagation from API to tracker
  - Added filter stats in API responses
