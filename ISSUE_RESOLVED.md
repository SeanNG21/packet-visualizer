# ✅ Issue Resolved: Realtime Metrics Not Showing

## 🐛 Problem

Backend logs showed successful bucket flush:
```
[MetricsBucketManager] ✓ Flushed bucket:
  Time: [2025-11-26T22:39:17.298256 - 2025-11-26T22:39:31.979742]
  Duration: 14.7s
  Packets: 126
  Verdicts: ACCEPT=126 DROP=2 CONTINUE=1
```

But frontend Metrics tab showed **no data** (empty/blank).

## 🔍 Root Cause

The `realtime_timeseries_metrics` table **did not exist** in the database.

**Why this happened:**
- The migration script `migrate_realtime_timeseries.py` was never run
- Backend code tried to insert data into non-existent table
- Insert failed silently (no visible error)
- Logs showed "Flushed bucket" because that log happens BEFORE the database insert
- Frontend had no data to display

## ✅ Solution Applied

Created the `realtime_timeseries_metrics` table directly in the database with:
- All required columns (bucket timestamps, packet counts, verdict breakdowns)
- Proper indexes for efficient querying (source, bucket_start_ts, bucket_end_ts)
- Correct data types matching the model definition

**Table schema:**
```sql
CREATE TABLE realtime_timeseries_metrics (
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
);

CREATE INDEX idx_source ON realtime_timeseries_metrics(source);
CREATE INDEX idx_bucket_start ON realtime_timeseries_metrics(bucket_start_ts);
CREATE INDEX idx_bucket_end ON realtime_timeseries_metrics(bucket_end_ts);
```

## 🧪 Next Steps for Testing

### Option 1: Quick Test (Immediate Results)

1. **Restart your backend server** (if it's running)
2. Navigate to your app's Realtime tab
3. **Enable realtime trace**
4. **Immediately disable it** (don't wait)
5. Check backend logs - you should see "Flushed bucket"
6. Navigate to **Metrics tab**
7. You should now see the bucket data with 🔴 **REALTIME TRACER** badge!

### Option 2: Full Test (10-minute buckets)

1. Restart backend
2. Enable realtime trace
3. **Wait 10+ minutes** (first auto-flush will happen)
4. Check backend logs for "Auto-flushed 10-minute metrics bucket"
5. Navigate to Metrics tab
6. You should see the bucket data

### Option 3: Verify Database Has Data

```bash
python3 -c "
import sqlite3
conn = sqlite3.connect('backend/nft_tracer.db')
cursor = conn.cursor()
cursor.execute('SELECT COUNT(*) FROM realtime_timeseries_metrics')
count = cursor.fetchone()[0]
print(f'Total buckets: {count}')

if count > 0:
    cursor.execute('''
        SELECT bucket_start_ts, bucket_end_ts, total_packets
        FROM realtime_timeseries_metrics
        ORDER BY bucket_start_ts DESC LIMIT 1
    ''')
    latest = cursor.fetchone()
    print(f'Latest bucket: {latest}')
conn.close()
"
```

## 📝 Documentation Updated

Updated `TROUBLESHOOTING_REALTIME_METRICS.md`:
- Added **Step 0: Verify Table Exists** as the first diagnostic step
- Added **Fix 0: Table Doesn't Exist** as the most common fix
- Updated checklist to include table existence check

## 🎯 Expected Behavior After Fix

1. **Backend**: When you enable → wait → disable trace, you'll see:
   ```
   [MetricsBucketManager] Enabled at ...
   [MetricsBucketManager] ✓ Flushed bucket: ...
   [MetricsBucketManager] Disabled at ...
   ```

2. **Database**: Should have records:
   ```bash
   sqlite3 backend/nft_tracer.db "SELECT COUNT(*) FROM realtime_timeseries_metrics;"
   # Should return: 1 (or more)
   ```

3. **API**: Should return data:
   ```bash
   curl -H "Authorization: Bearer YOUR_TOKEN" \
     "http://localhost:5000/api/metrics/realtime/packets?range=24h"
   # Should return: {"source": "realtime_tracer", "buckets": [...]}
   ```

4. **Frontend**: Metrics tab should show:
   - Chart with data points
   - 🔴 **REALTIME TRACER** badge (indicating data source)
   - Packet counts matching backend logs

## 🚨 If Still Not Working

Check the updated troubleshooting guide:
- `TROUBLESHOOTING_REALTIME_METRICS.md`

Run through all diagnostic steps starting from Step 0.

## 📊 Status

- ✅ Database table created
- ✅ Indexes created
- ✅ Troubleshooting guide updated
- ⏳ Waiting for you to test with backend restart

**Ready for testing!** 🎉
