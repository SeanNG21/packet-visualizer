#!/bin/bash
#
# Quick wrapper script for sync_realtime_to_aggregator.py
# Usage:
#   ./sync-metrics.sh          - Run sync normally
#   ./sync-metrics.sh dry      - Dry run (preview only)
#   ./sync-metrics.sh check    - Check current database stats
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"

cd "$BACKEND_DIR"

case "${1:-run}" in
    dry|dry-run|--dry-run|-n)
        echo "🔍 Running in DRY RUN mode (no changes will be committed)"
        echo ""
        python3 sync_realtime_to_aggregator.py --dry-run
        ;;

    check|stats|status)
        echo "📊 Checking current database stats..."
        echo ""
        python3 -c "
from app import app
from metrics_models import PacketMetrics10m, VerdictMetrics10m
from realtime_timeseries_models import RealtimeTimeseriesMetric

with app.app_context():
    rt_count = RealtimeTimeseriesMetric.query.count()
    packet_count = PacketMetrics10m.query.count()
    verdict_count = VerdictMetrics10m.query.count()

    print('=' * 60)
    print('DATABASE STATS')
    print('=' * 60)
    print(f'Realtime metrics (source):        {rt_count:>5} buckets')
    print(f'PacketMetrics10m (destination):   {packet_count:>5} buckets')
    print(f'VerdictMetrics10m (destination):  {verdict_count:>5} buckets')
    print()

    if rt_count > 0:
        latest_rt = RealtimeTimeseriesMetric.query.order_by(
            RealtimeTimeseriesMetric.bucket_start_ts.desc()
        ).first()
        from datetime import datetime
        latest_time = datetime.fromtimestamp(latest_rt.bucket_start_ts)
        print(f'Latest realtime bucket: {latest_time} ({latest_rt.total_packets} packets)')

    if packet_count > 0:
        latest_packet = PacketMetrics10m.query.order_by(
            PacketMetrics10m.bucket_start.desc()
        ).first()
        print(f'Latest packet bucket:   {latest_packet.bucket_start} ({latest_packet.total_packets} packets)')

    print()
    if rt_count > packet_count:
        diff = rt_count - packet_count
        print(f'⚠️  {diff} realtime buckets not yet synced!')
        print(f'   Run: ./sync-metrics.sh')
    elif rt_count == packet_count and rt_count > 0:
        print(f'✅ All realtime buckets synced!')
    elif rt_count == 0:
        print(f'⚠️  No realtime data available. Enable/disable realtime trace first.')
    else:
        print(f'ℹ️  Databases in sync')
    print('=' * 60)
"
        ;;

    run|sync|--run)
        echo "🔄 Running sync (changes WILL be committed)..."
        echo ""
        python3 sync_realtime_to_aggregator.py
        ;;

    help|--help|-h)
        cat << EOF
Sync Realtime Metrics to Aggregator Tables

USAGE:
    ./sync-metrics.sh [command]

COMMANDS:
    (no args)    Run sync normally (commit to database)
    dry          Dry run - preview changes without committing
    check        Check current database statistics
    help         Show this help message

EXAMPLES:
    ./sync-metrics.sh           # Run sync
    ./sync-metrics.sh dry       # Preview only
    ./sync-metrics.sh check     # Show stats

For more info, see:
    - SYNC_QUICKSTART.md
    - SYNC_METRICS_GUIDE.md
EOF
        ;;

    *)
        echo "❌ Unknown command: $1"
        echo "Run './sync-metrics.sh help' for usage"
        exit 1
        ;;
esac
