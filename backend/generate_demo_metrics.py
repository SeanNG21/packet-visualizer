#!/usr/bin/env python3
"""
Demo Metrics Data Generator

Generates sample metrics data for testing the time-series dashboard.
This is useful for:
- Testing the UI without running real trace sessions
- Demonstrating the metrics feature
- Development and debugging

Usage:
    python3 generate_demo_metrics.py [--hours HOURS] [--pattern PATTERN]

Options:
    --hours HOURS     Number of hours of data to generate (default: 24)
    --pattern PATTERN Traffic pattern: normal, spike, decline, random (default: normal)
"""

import os
import sys
import random
import argparse
from datetime import datetime, timedelta
from flask import Flask

from models import db
from metrics_models import PacketMetrics10m, VerdictMetrics10m


def create_app():
    """Create Flask app with database configuration"""
    app = Flask(__name__)

    DB_PATH = os.path.join(os.path.dirname(__file__), "nft_tracer.db")
    app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DB_PATH}'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    db.init_app(app)

    return app


def generate_normal_pattern(base_value, variation=0.2):
    """Generate value with normal distribution around base_value"""
    variation_amount = base_value * variation
    return int(base_value + random.uniform(-variation_amount, variation_amount))


def generate_spike_pattern(base_value, bucket_index, spike_at):
    """Generate value with spike at specific bucket"""
    if bucket_index == spike_at:
        return int(base_value * 3)
    elif abs(bucket_index - spike_at) <= 1:
        return int(base_value * 1.5)
    else:
        return generate_normal_pattern(base_value, 0.15)


def generate_decline_pattern(base_value, bucket_index, total_buckets):
    """Generate value with declining trend"""
    decline_factor = 1 - (bucket_index / total_buckets * 0.7)
    return int(base_value * decline_factor * random.uniform(0.9, 1.1))


def generate_random_pattern(base_value):
    """Generate random value"""
    return random.randint(int(base_value * 0.3), int(base_value * 1.7))


def generate_demo_data(hours=24, pattern='normal'):
    """
    Generate demo metrics data

    Args:
        hours: Number of hours of historical data to generate
        pattern: Traffic pattern type (normal, spike, decline, random)
    """
    print(f"[*] Generating {hours} hours of demo data with '{pattern}' pattern...")

    app = create_app()

    with app.app_context():
        # Calculate time range
        now = datetime.utcnow()
        # Round to nearest 10 minutes
        now = now.replace(minute=(now.minute // 10) * 10, second=0, microsecond=0)

        total_buckets = hours * 6  # 6 buckets per hour (10 minutes each)

        # Base values
        base_packets = 350
        base_accept = 300
        base_drop = 20
        base_continue = 30

        # For spike pattern
        spike_at = total_buckets // 2 if pattern == 'spike' else None

        print(f"[*] Creating {total_buckets} metric buckets...")

        for i in range(total_buckets):
            # Calculate bucket times (going backwards from now)
            bucket_end = now - timedelta(minutes=i * 10)
            bucket_start = bucket_end - timedelta(minutes=10)

            # Skip if bucket already exists
            existing_packet = PacketMetrics10m.query.filter_by(bucket_start=bucket_start).first()
            if existing_packet:
                continue

            # Generate packet count based on pattern
            if pattern == 'normal':
                total_packets = generate_normal_pattern(base_packets, 0.3)
            elif pattern == 'spike':
                total_packets = generate_spike_pattern(base_packets, i, spike_at)
            elif pattern == 'decline':
                total_packets = generate_decline_pattern(base_packets, i, total_buckets)
            elif pattern == 'random':
                total_packets = generate_random_pattern(base_packets)
            else:
                total_packets = generate_normal_pattern(base_packets, 0.3)

            # Create packet metric
            packet_metric = PacketMetrics10m(
                bucket_start=bucket_start,
                bucket_end=bucket_end,
                total_packets=total_packets
            )
            db.session.add(packet_metric)

            # Generate verdict counts (proportional to packet count)
            ratio = total_packets / base_packets

            if pattern == 'normal':
                accept = int(generate_normal_pattern(base_accept, 0.2) * ratio)
                drop = int(generate_normal_pattern(base_drop, 0.4) * ratio)
                continue_count = int(generate_normal_pattern(base_continue, 0.3) * ratio)
            elif pattern == 'spike':
                # During spike, increase DROP rate
                if i == spike_at:
                    accept = int(base_accept * ratio * 0.7)
                    drop = int(base_drop * ratio * 3)
                    continue_count = int(base_continue * ratio * 1.5)
                else:
                    accept = int(base_accept * ratio)
                    drop = int(base_drop * ratio)
                    continue_count = int(base_continue * ratio)
            elif pattern == 'decline':
                decline_factor = 1 - (i / total_buckets * 0.7)
                accept = int(base_accept * ratio * decline_factor)
                drop = int(base_drop * ratio * decline_factor)
                continue_count = int(base_continue * ratio * decline_factor)
            else:
                accept = int(generate_random_pattern(base_accept) * ratio)
                drop = int(generate_random_pattern(base_drop) * ratio)
                continue_count = int(generate_random_pattern(base_continue) * ratio)

            # Ensure non-negative values
            accept = max(0, accept)
            drop = max(0, drop)
            continue_count = max(0, continue_count)

            # Random small values for other verdict types
            queue = random.randint(0, 5)
            break_count = random.randint(0, 2)
            return_count = random.randint(0, 3)

            # Create verdict metric
            verdict_metric = VerdictMetrics10m(
                bucket_start=bucket_start,
                bucket_end=bucket_end,
                accept_count=accept,
                drop_count=drop,
                continue_count=continue_count,
                queue_count=queue,
                break_count=break_count,
                return_count=return_count,
                jump_count=0,
                goto_count=0,
                stolen_count=0,
                repeat_count=0,
                stop_count=0
            )
            db.session.add(verdict_metric)

            if i % 10 == 0:
                print(f"[*] Progress: {i}/{total_buckets} buckets created...")

        # Commit all changes
        db.session.commit()

        print(f"[✓] Successfully generated {total_buckets} buckets of demo data")

        # Print summary
        print("\n" + "=" * 70)
        print("📊 Demo Data Summary")
        print("=" * 70)

        total_packet_metrics = PacketMetrics10m.query.count()
        total_verdict_metrics = VerdictMetrics10m.query.count()

        print(f"Packet metrics records: {total_packet_metrics}")
        print(f"Verdict metrics records: {total_verdict_metrics}")

        # Show latest bucket
        latest_packet = PacketMetrics10m.query.order_by(PacketMetrics10m.bucket_start.desc()).first()
        latest_verdict = VerdictMetrics10m.query.order_by(VerdictMetrics10m.bucket_start.desc()).first()

        if latest_packet and latest_verdict:
            print(f"\nLatest bucket: {latest_packet.bucket_start.isoformat()}")
            print(f"  - Total packets: {latest_packet.total_packets}")
            print(f"  - ACCEPT: {latest_verdict.accept_count}")
            print(f"  - DROP: {latest_verdict.drop_count}")
            print(f"  - CONTINUE: {latest_verdict.continue_count}")

        print("\n" + "=" * 70)
        print("✨ Demo data generation completed!")
        print("\nYou can now:")
        print("1. Start the web UI: cd frontend && npm start")
        print("2. Navigate to 'Metrics (10min)' tab")
        print("3. View the generated time-series charts")
        print("=" * 70)


def main():
    parser = argparse.ArgumentParser(
        description='Generate demo metrics data for NFT Tracer dashboard'
    )
    parser.add_argument(
        '--hours',
        type=int,
        default=24,
        help='Number of hours of data to generate (default: 24)'
    )
    parser.add_argument(
        '--pattern',
        choices=['normal', 'spike', 'decline', 'random'],
        default='normal',
        help='Traffic pattern type (default: normal)'
    )

    args = parser.parse_args()

    print("=" * 70)
    print("📊 NFT Tracer - Demo Metrics Data Generator")
    print("=" * 70)
    print(f"Configuration:")
    print(f"  - Hours: {args.hours}")
    print(f"  - Pattern: {args.pattern}")
    print("=" * 70)
    print()

    try:
        generate_demo_data(hours=args.hours, pattern=args.pattern)
    except Exception as e:
        print(f"\n[✗] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
