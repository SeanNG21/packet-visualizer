#!/usr/bin/env python3
"""
Debug script to check realtime metrics in database
"""
import os
import sys
from flask import Flask
from models import db
from realtime_timeseries_models import RealtimeTimeseriesMetric
from datetime import datetime

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(__file__), 'nft_tracer.db')
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DB_PATH}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

with app.app_context():
    print("=" * 70)
    print("REALTIME METRICS DEBUG")
    print("=" * 70)

    # Query all realtime metrics
    metrics = RealtimeTimeseriesMetric.query.all()

    print(f'\n📊 Total realtime metrics buckets in DB: {len(metrics)}')

    if len(metrics) > 0:
        print('\n✅ Latest 5 buckets:')
        latest = RealtimeTimeseriesMetric.query.order_by(
            RealtimeTimeseriesMetric.bucket_start_ts.desc()
        ).limit(5).all()

        for i, m in enumerate(latest, 1):
            start = datetime.fromtimestamp(m.bucket_start_ts)
            end = datetime.fromtimestamp(m.bucket_end_ts)
            duration = m.bucket_end_ts - m.bucket_start_ts

            print(f'\n{i}. Bucket ID: {m.id}')
            print(f'   Source: {m.source}')
            print(f'   Time: {start.strftime("%Y-%m-%d %H:%M:%S")} → {end.strftime("%H:%M:%S")}')
            print(f'   Duration: {duration:.1f}s')
            print(f'   Packets: {m.total_packets}')
            print(f'   Verdicts: ACCEPT={m.verdict_accept} DROP={m.verdict_drop} CONTINUE={m.verdict_continue}')

        # Check time range
        oldest = RealtimeTimeseriesMetric.query.order_by(
            RealtimeTimeseriesMetric.bucket_start_ts.asc()
        ).first()

        oldest_time = datetime.fromtimestamp(oldest.bucket_start_ts)
        latest_time = datetime.fromtimestamp(latest[0].bucket_end_ts)

        print(f'\n⏰ Data Range:')
        print(f'   Oldest: {oldest_time.strftime("%Y-%m-%d %H:%M:%S")}')
        print(f'   Latest: {latest_time.strftime("%Y-%m-%d %H:%M:%S")}')
        print(f'   Span: {(latest[0].bucket_end_ts - oldest.bucket_start_ts) / 3600:.2f} hours')

    else:
        print('\n❌ No metrics found in database!')
        print('\nPossible causes:')
        print('1. Data not committed to DB (check for commit errors)')
        print('2. Wrong database file')
        print('3. Table not created (run migration)')

        # Check if table exists
        from sqlalchemy import inspect
        inspector = inspect(db.engine)
        tables = inspector.get_table_names()

        if 'realtime_timeseries_metrics' in tables:
            print('\n✅ Table exists but is empty')
        else:
            print('\n❌ Table does not exist! Run migration:')
            print('   python3 migrate_realtime_timeseries.py')

    print("\n" + "=" * 70)
