# 🔧 Troubleshooting: Realtime Metrics Not Showing

## 🐛 Issue

Backend logs show:
```
[MetricsBucketManager] ✓ Flushed bucket:
  Time: [2025-11-26T22:39:17 - 2025-11-26T22:39:31]
  Packets: 126
```

But frontend tab "Metrics" shows empty/no data.

## 🔍 Diagnostic Steps

### Step 0: Verify Table Exists (MOST COMMON ISSUE!)

**Check if the migration was run:**

```bash
python3 -c "
import sqlite3
conn = sqlite3.connect('backend/nft_tracer.db')
cursor = conn.cursor()
cursor.execute(\"SELECT name FROM sqlite_master WHERE type='table' AND name='realtime_timeseries_metrics'\")
exists = cursor.fetchone()
if exists:
    print('✅ Table exists')
else:
    print('❌ Table does NOT exist - run migration!')
conn.close()
"
```

**If table doesn't exist:**

```bash
# Create the table manually
python3 -c "
import sqlite3
conn = sqlite3.connect('backend/nft_tracer.db')
cursor = conn.cursor()
cursor.execute('''
    CREATE TABLE IF NOT EXISTS realtime_timeseries_metrics (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source VARCHAR(128) NOT NULL DEFAULT 'realtime_global',
        bucket_start_ts INTEGER NOT NULL,
        bucket_end_ts INTEGER NOT NULL,
        total_packets INTEGER NOT NULL DEFAULT 0,
        verdict_accept INTEGER NOT NULL DEFAULT 0,
        verdict_drop INTEGER NOT NULL DEFAULT 0,
        verdict_queue INTEGER NOT NULL DEFAULT 0,
        verdict_continue INTEGER NOT NULL DEFAULT 0,
        verdict_stolen INTEGER NOT NULL DEFAULT 0,
        verdict_break INTEGER NOT NULL DEFAULT 0,
        verdict_return INTEGER NOT NULL DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
    )
''')
cursor.execute('CREATE INDEX IF NOT EXISTS idx_source ON realtime_timeseries_metrics(source)')
cursor.execute('CREATE INDEX IF NOT EXISTS idx_bucket_start ON realtime_timeseries_metrics(bucket_start_ts)')
cursor.execute('CREATE INDEX IF NOT EXISTS idx_bucket_end ON realtime_timeseries_metrics(bucket_end_ts)')
conn.commit()
conn.close()
print('✅ Table created!')
"
```

Then **restart your backend** and try enabling/disabling trace again.

---

### Step 1: Verify Data in Database

Run this in your backend terminal:

```bash
cd backend
python3 debug_realtime_metrics.py
```

**Expected output:**
```
📊 Total realtime metrics buckets in DB: 1
✅ Latest 5 buckets:
1. Bucket ID: 1
   Source: realtime_global
   Time: 2025-11-26 22:39:17 → 22:39:31
   Packets: 126
```

**If you see "0 buckets":**
- Data was NOT committed to database
- Check backend logs for database errors
- Possible cause: SQLAlchemy transaction not committed

**Fix:**
Check if there are any errors in backend logs when flushing bucket. The commit might be failing silently.

### Step 2: Test API Directly

```bash
# Get JWT token first (login via web UI or API)
# Then test API:

curl -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  "http://localhost:5000/api/metrics/realtime/packets?range=24h"
```

**Expected response:**
```json
{
  "source": "realtime_tracer",
  "buckets": [
    {
      "start": "2025-11-26T22:39:17",
      "end": "2025-11-26T22:39:31",
      "total_packets": 126
    }
  ]
}
```

**If you see `"buckets": []`:**
- Time range issue (see Step 3)

**If you see 401 Unauthorized:**
- Frontend is not sending JWT token
- Check browser console for auth errors

### Step 3: Check Time Range

The bucket you created is at **22:39** (very recent).

Frontend default time range is **2h** (last 2 hours from NOW).

**Problem:** If current time is 22:40, and you query "last 2h", it should include 22:39. But if the query uses UTC and your local time is different, there might be a mismatch.

**Solution 1:** Change time range to 24h

In frontend, click "24h" button instead of "2h".

**Solution 2:** Check browser console

Open browser console (F12) and look for these logs:

```
[PacketVolumeChart] Using realtime tracer data  ← Good!
[PacketVolumeChart] Falling back to aggregation data  ← Means realtime API returned empty
```

### Step 4: Check Authentication

Frontend needs JWT token to call protected API.

**Debug:**
1. Open browser console (F12) → Network tab
2. Refresh Metrics page
3. Find request to `/api/metrics/realtime/packets`
4. Check:
   - Status code (should be 200, not 401)
   - Request headers (should have `Authorization: Bearer ...`)
   - Response body (should have `buckets` array)

**If 401 Unauthorized:**
- You're not logged in
- JWT token expired
- Login again

### Step 5: Check Frontend Logs

Open browser console and look for errors:

```javascript
// Good
[PacketVolumeChart] Using realtime tracer data

// Bad - means API returned empty buckets
[PacketVolumeChart] Falling back to aggregation data

// Bad - means API error
Error fetching packet metrics: ...
```

## 🔧 Common Fixes

### Fix 0: Table Doesn't Exist (MOST COMMON!)

**Symptoms:**
- Backend logs show "Flushed bucket"
- But absolutely no data in database (count = 0)
- Migration was never run

**Cause:**
Migration script was never executed to create the `realtime_timeseries_metrics` table.

**Solution:**

Run the quick fix above in Step 0, or use the proper migration script:

```bash
cd backend
python3 migrate_realtime_timeseries.py
```

**After creating the table, restart your backend!**

---

### Fix 1: Data Not in Database (Migration Was Run But No Data)

**Symptoms:**
- Backend logs show "Flushed bucket"
- But `debug_realtime_metrics.py` shows 0 buckets

**Cause:**
SQLAlchemy commit not happening or failing silently.

**Solution:**

Check `metrics_bucket_manager.py` line where we do `db.session.commit()`:

```python
def _flush_bucket(...):
    # ... create metric ...

    with app_context.app_context():
        metric = RealtimeTimeseriesMetric(...)
        db.session.add(metric)
        db.session.commit()  # ← Check if this is executing

        print(f"[DEBUG] Committed metric ID: {metric.id}")  # Add this line!
```

Add debug print AFTER commit to verify it actually saved.

### Fix 2: Time Range Mismatch

**Symptoms:**
- Data is in DB
- API returns empty buckets
- Frontend shows "no data"

**Cause:**
Query time range doesn't include your bucket time.

**Solution:**

**Option A:** Use wider time range

In `PacketVolumeChart.js`, change default:

```javascript
const [timeRange, setTimeRange] = useState('24h');  // Instead of '2h'
```

**Option B:** Debug the time range

Add console log in API:

```python
# In realtime_timeseries_api.py
@realtime_metrics_bp.route('/packets', methods=['GET'])
def get_realtime_packet_metrics(user=None):
    from_dt, to_dt = parse_time_range(from_param, to_param, range_param)

    print(f"[DEBUG] Querying range: {from_dt} to {to_dt}")
    print(f"[DEBUG] from_ts={from_ts}, to_ts={to_ts}")

    # Your bucket should be between these times!
```

### Fix 3: Authentication Issue

**Symptoms:**
- API returns 401 Unauthorized
- Frontend console shows auth errors

**Solution:**

1. Logout and login again
2. Check JWT token in browser localStorage:
   ```javascript
   // In browser console
   localStorage.getItem('token')
   ```

3. If null/expired, login again

### Fix 4: Frontend Not Calling Realtime API

**Symptoms:**
- Network tab doesn't show request to `/api/metrics/realtime/packets`
- Only shows request to `/api/metrics/packets` (old endpoint)

**Cause:**
Frontend code not updated or cached.

**Solution:**

1. Hard refresh: Ctrl+Shift+R (or Cmd+Shift+R on Mac)
2. Clear cache and reload
3. Check source code in browser DevTools → Sources tab

## 🎯 Quick Debug Commands

```bash
# 1. Check database
cd backend && python3 debug_realtime_metrics.py

# 2. Test API without auth (will fail but show error)
curl http://localhost:5000/api/metrics/realtime/status

# 3. Get JWT token (login first via web UI)
# Then in browser console:
localStorage.getItem('token')

# 4. Test API with auth
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:5000/api/metrics/realtime/packets?range=24h"

# 5. Check if table exists
sqlite3 backend/nft_tracer.db "SELECT COUNT(*) FROM realtime_timeseries_metrics;"
```

## 📋 Checklist

- [ ] **Table exists in database** (check Step 0 - MOST IMPORTANT!)
- [ ] Backend logs show "Flushed bucket" ✅ (you have this)
- [ ] Database has data (run `debug_realtime_metrics.py` or check with sqlite3)
- [ ] API returns data when called directly (test with curl)
- [ ] Frontend calls correct API (check Network tab)
- [ ] Frontend has valid JWT token (check localStorage)
- [ ] Time range includes your bucket time (try 24h instead of 2h)

## 🆘 Still Not Working?

Add this debug code to see exactly what's happening:

**In `metrics_bucket_manager.py`:**

```python
def _flush_bucket(self, bucket_start, bucket_end, current_stats, app_context):
    # ... existing code ...

    with app_context.app_context():
        metric = RealtimeTimeseriesMetric(...)

        print(f"[DEBUG] About to add metric to session")
        db.session.add(metric)

        print(f"[DEBUG] About to commit")
        db.session.commit()

        print(f"[DEBUG] Committed! Metric ID: {metric.id}")

        # Verify it's actually in DB
        verify = RealtimeTimeseriesMetric.query.get(metric.id)
        print(f"[DEBUG] Verification query: {verify}")
```

**In frontend `PacketVolumeChart.js`:**

```javascript
const fetchData = async () => {
  try {
    console.log('[DEBUG] Fetching from:', `${API_BASE}/metrics/realtime/packets`);
    console.log('[DEBUG] Time range:', timeRange);

    response = await axios.get(`${API_BASE}/metrics/realtime/packets`, {
      params: { range: timeRange }
    });

    console.log('[DEBUG] Response:', response.data);
    console.log('[DEBUG] Source:', response.data.source);
    console.log('[DEBUG] Buckets:', response.data.buckets);
    console.log('[DEBUG] Bucket count:', response.data.buckets?.length);
  } catch (err) {
    console.error('[DEBUG] Error:', err);
    console.error('[DEBUG] Error response:', err.response);
  }
};
```

Run these and share the output!

---

**Most likely cause:** Database commit issue or time range mismatch. Check with `debug_realtime_metrics.py` first!
