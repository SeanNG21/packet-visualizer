#!/usr/bin/env python3
"""
TEST 1: PACKET TRACING ACCURACY (ULTIMATE)
Uses capinfos for reliable packet counting from PCAP files
"""

import requests
import json
import time
import subprocess
import os
import sys
import socket
import traceback
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading

class SimpleHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"status": "ok"}')
    
    def log_message(self, format, *args):
        pass

class PacketTracingAccuracyUltimate:
    def __init__(self, nft_tracer_url="http://localhost:5000", 
                 local_server_port=8888,
                 tcpdump_iface="any",
                 work_dir="."):
        self.nft_url = nft_tracer_url
        self.local_server_port = local_server_port
        self.local_server_url = f"http://localhost:{local_server_port}"
        self.tcpdump_iface = tcpdump_iface
        self.work_dir = work_dir
        
        os.makedirs(work_dir, exist_ok=True)
        self.capture_file = os.path.join(work_dir, "reference_test.pcap")
        
        self.packets_sent = 0
        self.nft_packets_captured = 0
        self.tcpdump_packets = 0
        self.test_results = {}
        self.tcpdump_proc = None
        
    # ====================================================================
    # REALTIME MANAGEMENT
    # ====================================================================
    
    def enable_realtime(self):
        """Enable realtime monitoring"""
        try:
            print("  [*] Enabling realtime...")
            response = requests.post(
                f"{self.nft_url}/api/realtime/enable",
                timeout=5
            )
            
            if response.status_code == 200:
                print(f"  [✓] Realtime enabled")
                time.sleep(1)
                return True
            else:
                print(f"  [✗] Failed: {response.status_code}")
                return False
                
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return False
    
    def disable_realtime(self):
        """Disable realtime monitoring"""
        try:
            response = requests.post(
                f"{self.nft_url}/api/realtime/disable",
                timeout=5
            )
            return response.status_code == 200
        except:
            return True
    
    def reset_realtime(self):
        """Reset realtime counters"""
        try:
            response = requests.post(
                f"{self.nft_url}/api/realtime/reset",
                timeout=5
            )
            if response.status_code == 200:
                print(f"  [✓] Counters reset")
                return True
        except:
            pass
        return True
    
    # ====================================================================
    # VALIDATION
    # ====================================================================
    
    def check_backend_running(self):
        """Check backend"""
        try:
            print("  [*] Checking backend...")
            response = requests.get(
                f"{self.nft_url}/api/health",
                timeout=2
            )
            if response.status_code == 200:
                print(f"  [✓] Backend OK")
                return True
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return False
    
    def check_capinfos_available(self):
        """Check if capinfos is available"""
        try:
            print("  [*] Checking capinfos...")
            result = subprocess.run(["which", "capinfos"], capture_output=True, timeout=2)
            if result.returncode == 0:
                print(f"  [✓] capinfos available")
                return True
        except:
            pass
        
        print(f"  [!] capinfos not found, will use alternative method")
        return True  # Non-critical
    
    # ====================================================================
    # HTTP SERVER
    # ====================================================================
    
    def start_local_http_server(self):
        """Start HTTP server"""
        try:
            print(f"  [*] Starting HTTP server on port {self.local_server_port}...")
            server = HTTPServer(('localhost', self.local_server_port), SimpleHTTPHandler)
            self.http_server_proc = threading.Thread(target=server.serve_forever)
            self.http_server_proc.daemon = True
            self.http_server_proc.start()
            
            time.sleep(0.5)
            
            response = requests.get(self.local_server_url, timeout=1)
            print(f"  [✓] HTTP server started")
            return True
                
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return False
    
    # ====================================================================
    # TRAFFIC GENERATION
    # ====================================================================
    
    def generate_http_traffic(self, num_packets=50):
        """Generate HTTP traffic"""
        print(f"  [*] Generating {num_packets} HTTP requests...")
        
        successful = 0
        
        for i in range(num_packets):
            try:
                response = requests.get(self.local_server_url, timeout=2)
                if response.status_code == 200:
                    successful += 1
                
                if (i + 1) % 20 == 0:
                    print(f"      {i + 1}/{num_packets}")
                    
                time.sleep(0.05)
            except:
                pass
        
        self.packets_sent = successful
        print(f"  [✓] Sent {successful}/{num_packets} requests")
        return successful > 0
    
    # ====================================================================
    # TCPDUMP CAPTURE
    # ====================================================================
    
    def start_reference_capture(self):
        """Start tcpdump"""
        try:
            if os.path.exists(self.capture_file):
                os.remove(self.capture_file)
            
            print(f"  [*] Starting tcpdump...")
            print(f"      Output: {self.capture_file}")
            
            # Simpler tcpdump command - no filters initially
            cmd = [
                "sudo", "tcpdump",
                "-i", self.tcpdump_iface,
                "-w", self.capture_file,
                f"port {self.local_server_port}",
            ]
            
            self.tcpdump_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            time.sleep(2)
            
            # Check if still running
            if self.tcpdump_proc.poll() is not None:
                stdout, stderr = self.tcpdump_proc.communicate()
                print(f"  [✗] tcpdump exited!")
                print(f"      {stderr}")
                return False
            
            print(f"  [✓] tcpdump started (PID: {self.tcpdump_proc.pid})")
            return True
            
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return False
    
    def stop_reference_capture(self):
        """Stop tcpdump"""
        if not self.tcpdump_proc:
            return False
        
        try:
            print(f"  [*] Stopping tcpdump...")
            self.tcpdump_proc.terminate()
            
            try:
                self.tcpdump_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                print(f"  [!] Killing tcpdump...")
                self.tcpdump_proc.kill()
                self.tcpdump_proc.wait()
            
            print(f"  [✓] tcpdump stopped")
            
            time.sleep(1)
            
            # Check file
            if os.path.exists(self.capture_file):
                file_size = os.path.getsize(self.capture_file)
                if file_size > 0:
                    print(f"  [✓] PCAP file created: {file_size} bytes")
                    return True
                else:
                    print(f"  [✗] PCAP file is empty")
                    return False
            else:
                print(f"  [✗] PCAP file not found")
                return False
                
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return False
    
    def count_packets_capinfos(self):
        """Count packets using capinfos"""
        try:
            cmd = ["capinfos", "-c", self.capture_file]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            
            # Look for "Number of packets" line
            for line in result.stdout.split('\n'):
                if 'Number of packets' in line:
                    # Format: "Number of packets = 325"
                    parts = line.split('=')
                    if len(parts) > 1:
                        count_str = parts[1].strip()
                        count = int(count_str)
                        return count
            
            print(f"  [!] Could not find packet count in capinfos output")
            return 0
            
        except FileNotFoundError:
            print(f"  [!] capinfos not found, trying alternative method")
            return self.count_packets_tshark()
        except Exception as e:
            print(f"  [!] Error with capinfos: {e}")
            return self.count_packets_tshark()
    
    def count_packets_tshark(self):
        """Count packets using tshark (Wireshark)"""
        try:
            cmd = ["tshark", "-r", self.capture_file, "-c", "999999"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            
            lines = result.stdout.strip().split('\n')
            # Each line is one packet, last line might be empty
            count = len([l for l in lines if l.strip()])
            return count
            
        except FileNotFoundError:
            print(f"  [!] tshark not found either")
            return self.count_packets_tcpdump_fallback()
        except Exception as e:
            print(f"  [!] Error with tshark: {e}")
            return self.count_packets_tcpdump_fallback()
    
    def count_packets_tcpdump_fallback(self):
        """Fallback: Count packets using tcpdump"""
        try:
            print(f"  [*] Counting packets with tcpdump...")
            cmd = ["tcpdump", "-r", self.capture_file]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            
            output = result.stdout + result.stderr
            
            # Try to find the summary line
            lines = output.split('\n')
            for line in lines:
                if 'packets' in line.lower():
                    print(f"      {line}")
                    # Try to extract number
                    import re
                    match = re.search(r'(\d+)\s+packets?', line, re.IGNORECASE)
                    if match:
                        return int(match.group(1))
            
            # Fallback: count lines with ">" in them (packet data lines)
            packet_lines = [l for l in lines if '>' in l and l.strip()]
            if packet_lines:
                count = len(packet_lines)
                print(f"  [~] Estimated {count} packets from output lines")
                return count
            
            return 0
            
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return 0
    
    def analyze_pcap(self):
        """Analyze PCAP file - try multiple methods"""
        try:
            if not os.path.exists(self.capture_file):
                print(f"  [✗] PCAP file not found")
                return 0
            
            file_size = os.path.getsize(self.capture_file)
            if file_size == 0:
                print(f"  [✗] PCAP file is empty")
                return 0
            
            print(f"  [*] Analyzing PCAP ({file_size} bytes)...")
            
            # Try capinfos first (most reliable)
            count = self.count_packets_capinfos()
            
            if count > 0:
                print(f"  [✓] tcpdump: {count} packets")
                return count
            
            # If no count found, file might be corrupted
            print(f"  [!] PCAP file might be corrupted or empty")
            return 0
                
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return 0
    
    # ====================================================================
    # QUERY RESULTS
    # ====================================================================
    
    def get_nft_stats(self):
        """Get NFT Tracer statistics"""
        try:
            print(f"  [*] Querying NFT Tracer...")
            response = requests.get(
                f"{self.nft_url}/api/realtime/stats",
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                packets = data.get("total_packets", 0)
                pps = data.get("packets_per_second", 0)
                print(f"  [✓] NFT: {packets} packets ({pps} pps)")
                return packets
            else:
                print(f"  [✗] API returned {response.status_code}")
                return 0
                
        except Exception as e:
            print(f"  [✗] Error: {e}")
            return 0
    
    # ====================================================================
    # MAIN TEST
    # ====================================================================
    
    def run_test(self, num_packets=50):
        """Run full test"""
        print("\n" + "="*70)
        print("TEST 1: PACKET TRACING ACCURACY (ULTIMATE)")
        print("="*70 + "\n")
        
        try:
            # Phase 1
            print("Phase 1: Pre-flight Checks")
            print("-" * 70)
            
            if not self.check_backend_running():
                return None
            self.check_capinfos_available()
            
            print()
            
            # Phase 2
            print("Phase 2: Setup")
            print("-" * 70)
            
            if not self.start_local_http_server():
                return None
            if not self.enable_realtime():
                return None
            if not self.reset_realtime():
                return None
            
            time.sleep(1)
            print()
            
            # Phase 3
            print("Phase 3: Packet Capture")
            print("-" * 70)
            
            start_time = datetime.now()
            
            if not self.start_reference_capture():
                return None
            
            time.sleep(2)
            
            if not self.generate_http_traffic(num_packets):
                print("[!] Traffic generation had issues")
            
            time.sleep(2)
            
            if not self.stop_reference_capture():
                print("[!] PCAP capture failed")
                return None
            
            time.sleep(1)
            print()
            
            # Phase 4
            print("Phase 4: Analysis")
            print("-" * 70)
            
            self.nft_packets_captured = self.get_nft_stats()
            self.tcpdump_packets = self.analyze_pcap()
            
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            
            print()
            
            # Phase 5
            print("Phase 5: Results")
            print("-" * 70)
            
            # Calculate accuracy
            if self.tcpdump_packets > 0:
                accuracy = (self.nft_packets_captured / self.tcpdump_packets) * 100
                difference = abs(self.nft_packets_captured - self.tcpdump_packets)
                status = "PASS ✓" if accuracy >= 90 else ("WARN ⚠" if accuracy >= 80 else "FAIL ✗")
            else:
                accuracy = 0
                difference = 0
                status = "FAIL ✗"
            
            self.test_results = {
                "test_name": "Packet Tracing Accuracy (Ultimate)",
                "test_date": start_time.isoformat(),
                "duration_seconds": round(duration, 2),
                "packets_sent": self.packets_sent,
                "nft_tracer_captured": self.nft_packets_captured,
                "tcpdump_captured": self.tcpdump_packets,
                "accuracy_percentage": round(accuracy, 2),
                "absolute_difference": difference,
                "status": status,
                "api_endpoint": "/api/realtime/stats"
            }
            
            return self.test_results
        
        except Exception as e:
            print(f"\n[✗] ERROR: {type(e).__name__}: {e}")
            traceback.print_exc()
            return None
        
        finally:
            self.disable_realtime()
    
    def print_results(self):
        """Print results"""
        if not self.test_results:
            print("[✗] No results")
            return
        
        r = self.test_results
        
        print("\n" + "="*70)
        print("TEST RESULTS - ACCURACY")
        print("="*70)
        print()
        print(f"Status:                 {r['status']}")
        print(f"Accuracy:               {r['accuracy_percentage']:.2f}%")
        print()
        print(f"HTTP Requests Sent:     {r['packets_sent']}")
        print(f"NFT Tracer Captured:    {r['nft_tracer_captured']} packets")
        print(f"tcpdump Captured:       {r['tcpdump_captured']} packets")
        print(f"Difference:             {r['absolute_difference']} packets")
        print()
        print(f"Duration:               {r['duration_seconds']}s")
        print()
        print("="*70 + "\n")
    
    def save_results(self, filename="test_accuracy_results.json"):
        """Save results"""
        if not self.test_results:
            return False
        
        try:
            with open(filename, "w") as f:
                json.dump(self.test_results, f, indent=2)
            print(f"[✓] Results saved to {filename}\n")
            return True
        except Exception as e:
            print(f"[✗] Save failed: {e}")
            return False

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Ultimate accuracy test")
    parser.add_argument("-n", "--num-packets", type=int, default=50)
    parser.add_argument("-u", "--url", default="http://localhost:5000")
    parser.add_argument("-p", "--port", type=int, default=8888)
    parser.add_argument("-d", "--workdir", default=".")
    parser.add_argument("-o", "--output", default="test_accuracy_results.json")
    
    args = parser.parse_args()
    
    test = PacketTracingAccuracyUltimate(
        nft_tracer_url=args.url,
        local_server_port=args.port,
        work_dir=args.workdir
    )
    
    results = test.run_test(num_packets=args.num_packets)
    
    if results:
        test.print_results()
        test.save_results(args.output)
        print("✓ Test completed successfully!")
        sys.exit(0)
    else:
        print("\n✗ Test failed - see errors above")
        sys.exit(1)

if __name__ == "__main__":
    main()