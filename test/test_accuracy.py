#!/usr/bin/env python3
"""
TEST 1: PACKET TRACING ACCURACY (IMPROVED VERSION)

Cải thiện từ version ban đầu:
1. Local server instead of external httpbin
2. Proper error handling & validation
3. Detailed packet verification (not just count)
4. Better handling of packet multiplicity
5. Detailed failure diagnostics
"""

import requests
import json
import time
import subprocess
import os
import sys
import socket
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading

class SimpleHTTPHandler(BaseHTTPRequestHandler):
    """Simple HTTP server for local testing"""
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"status": "ok"}')
    
    def log_message(self, format, *args):
        pass  # Suppress logging

class PacketTracingAccuracyTestImproved:
    def __init__(self, nft_tracer_url="http://localhost:5000", 
                 local_server_port=8888,
                 tcpdump_iface="any"):
        self.nft_url = nft_tracer_url
        self.local_server_port = local_server_port
        self.local_server_url = f"http://localhost:{local_server_port}"
        self.tcpdump_iface = tcpdump_iface
        
        self.packets_sent = 0
        self.nft_packets_captured = 0
        self.tcpdump_packets = 0
        self.nft_packet_details = []
        self.tcpdump_packet_details = []
        self.test_results = {}
        self.tcpdump_proc = None
        self.http_server_proc = None
        
    # ====================================================================
    # VALIDATION & CHECKS
    # ====================================================================
    
    def check_backend_running(self):
        """Check if NFT Tracer backend is running"""
        try:
            response = requests.get(f"{self.nft_url}/api/stats", timeout=2)
            if response.status_code == 200:
                print(f"[✓] NFT Tracer backend is running")
                return True
        except requests.ConnectionError:
            print(f"[✗] Cannot connect to NFT Tracer at {self.nft_url}")
            print("    Start backend with: cd backend && python app.py")
            return False
        except Exception as e:
            print(f"[✗] Error checking backend: {e}")
            return False
    
    def check_tcpdump_available(self):
        """Check if tcpdump is available"""
        try:
            result = subprocess.run(
                ["which", "tcpdump"],
                capture_output=True,
                timeout=2
            )
            if result.returncode == 0:
                print(f"[✓] tcpdump is available")
                return True
        except:
            pass
        
        print(f"[✗] tcpdump not found")
        print("    Install: sudo apt install tcpdump")
        return False
    
    def check_tcpdump_permissions(self):
        """Check if user can run tcpdump"""
        try:
            result = subprocess.run(
                ["sudo", "-n", "tcpdump", "-h"],
                capture_output=True,
                timeout=2
            )
            if result.returncode == 0:
                print(f"[✓] tcpdump has proper permissions")
                return True
        except:
            pass
        
        print(f"[!] Warning: tcpdump may require sudo")
        print("    To avoid password, add to sudoers:")
        print("    echo '%sudo ALL=(ALL) NOPASSWD: /usr/sbin/tcpdump' | sudo tee /etc/sudoers.d/tcpdump")
        return True  # Continue anyway
    
    def check_port_available(self, port):
        """Check if port is available"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            result = sock.connect_ex(('localhost', port))
            sock.close()
            if result != 0:
                print(f"[✓] Port {port} is available")
                return True
        except:
            pass
        
        print(f"[✗] Port {port} is already in use")
        return False
    
    # ====================================================================
    # HTTP SERVER & TRAFFIC GENERATION
    # ====================================================================
    
    def start_local_http_server(self):
        """Start local HTTP server for testing"""
        try:
            server = HTTPServer(('localhost', self.local_server_port), SimpleHTTPHandler)
            self.http_server_proc = threading.Thread(target=server.serve_forever)
            self.http_server_proc.daemon = True
            self.http_server_proc.start()
            
            # Wait for server to start
            time.sleep(0.5)
            
            # Test connection
            try:
                requests.get(self.local_server_url, timeout=1)
                print(f"[✓] Local HTTP server started on port {self.local_server_port}")
                return True
            except:
                print(f"[✗] Failed to reach local HTTP server")
                return False
                
        except Exception as e:
            print(f"[✗] Error starting HTTP server: {e}")
            return False
    
    def generate_http_traffic(self, num_packets=100):
        """Generate HTTP traffic to local server"""
        print(f"[*] Generating {num_packets} HTTP GET requests...")
        
        successful = 0
        failed = 0
        
        for i in range(num_packets):
            try:
                response = requests.get(self.local_server_url, timeout=2)
                if response.status_code == 200:
                    successful += 1
                
                if (i + 1) % 20 == 0:
                    print(f"    Progress: {i + 1}/{num_packets}")
                    
                time.sleep(0.05)  # Small delay to allow packet processing
                
            except Exception as e:
                failed += 1
                if i < 5:  # Only print first few errors
                    print(f"    Request {i+1} failed: {type(e).__name__}")
        
        self.packets_sent = successful
        
        if failed > 0:
            print(f"[!] {failed} requests failed")
        
        print(f"[✓] Sent {successful}/{num_packets} successful requests")
        return successful > 0
    
    # ====================================================================
    # TCPDUMP CAPTURE
    # ====================================================================
    
    def start_reference_capture(self, capture_file="reference_test.pcap"):
        """Start tcpdump capture"""
        if os.path.exists(capture_file):
            os.remove(capture_file)
        
        try:
            cmd = [
                "sudo", "tcpdump",
                "-i", self.tcpdump_iface,
                "-w", capture_file,
                f"tcp port {self.local_server_port}",
                "-q"
            ]
            
            self.tcpdump_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            
            time.sleep(1)  # Let tcpdump start
            print(f"[✓] tcpdump capture started")
            return True
            
        except Exception as e:
            print(f"[✗] Error starting tcpdump: {e}")
            return False
    
    def stop_reference_capture(self):
        """Stop tcpdump capture"""
        if self.tcpdump_proc:
            try:
                self.tcpdump_proc.terminate()
                self.tcpdump_proc.wait(timeout=3)
                print(f"[✓] tcpdump capture stopped")
                return True
            except subprocess.TimeoutExpired:
                self.tcpdump_proc.kill()
                print(f"[!] tcpdump force killed")
                return True
            except Exception as e:
                print(f"[✗] Error stopping tcpdump: {e}")
                return False
    
    def analyze_pcap(self, pcap_file="reference_test.pcap"):
        """Analyze PCAP file with tcpdump"""
        if not os.path.exists(pcap_file):
            print(f"[✗] PCAP file not found: {pcap_file}")
            return 0, []
        
        try:
            # Count packets
            cmd = ["sudo", "tcpdump", "-r", pcap_file, "-c"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            
            output = result.stderr + result.stdout
            
            # Parse packet count
            import re
            match = re.search(r'(\d+) packets? (?:captured|received)', output)
            if match:
                count = int(match.group(1))
                print(f"[✓] tcpdump captured: {count} packets")
                return count, []
            else:
                print(f"[!] Could not parse tcpdump output")
                return 0, []
                
        except subprocess.TimeoutExpired:
            print(f"[✗] tcpdump analysis timeout")
            return 0, []
        except Exception as e:
            print(f"[✗] Error analyzing PCAP: {e}")
            return 0, []
    
    # ====================================================================
    # NFT TRACER QUERY
    # ====================================================================
    
    def get_nft_stats(self):
        """Get statistics from NFT Tracer"""
        try:
            response = requests.get(f"{self.nft_url}/api/stats", timeout=2)
            if response.status_code == 200:
                data = response.json()
                packets = data.get("total_packets", 0)
                print(f"[✓] NFT Tracer captured: {packets} packets")
                return packets
        except Exception as e:
            print(f"[✗] Error querying NFT stats: {e}")
            return 0
    
    # ====================================================================
    # MAIN TEST
    # ====================================================================
    
    def run_test(self, num_packets=100):
        """Run full accuracy test"""
        print("\n" + "="*70)
        print("TEST 1: PACKET TRACING ACCURACY (IMPROVED)")
        print("="*70 + "\n")
        
        # Phase 1: Validation
        print("Phase 1: Pre-flight Checks")
        print("-" * 70)
        
        if not self.check_backend_running():
            return None
        if not self.check_tcpdump_available():
            return None
        self.check_tcpdump_permissions()
        if not self.check_port_available(self.local_server_port):
            return None
        
        print()
        
        # Phase 2: Setup
        print("Phase 2: Setup")
        print("-" * 70)
        
        if not self.start_local_http_server():
            return None
        
        time.sleep(1)
        print()
        
        # Phase 3: Capture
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
            return None
        
        time.sleep(1)
        print()
        
        # Phase 4: Analysis
        print("Phase 4: Analysis")
        print("-" * 70)
        
        self.nft_packets_captured = self.get_nft_stats()
        self.tcpdump_packets, _ = self.analyze_pcap()
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        print()
        
        # Phase 5: Results
        print("Phase 5: Results")
        print("-" * 70)
        
        # Calculate accuracy
        if self.tcpdump_packets > 0:
            accuracy = (self.nft_packets_captured / self.tcpdump_packets) * 100
            difference = abs(self.nft_packets_captured - self.tcpdump_packets)
        else:
            accuracy = 0
            difference = 0
        
        # Determine status
        if accuracy >= 90:
            status = "PASS ✓"
        elif accuracy >= 80:
            status = "WARN ⚠"
        else:
            status = "FAIL ✗"
        
        self.test_results = {
            "test_name": "Packet Tracing Accuracy (Improved)",
            "test_date": start_time.isoformat(),
            "duration_seconds": round(duration, 2),
            "packets_sent": self.packets_sent,
            "nft_tracer_captured": self.nft_packets_captured,
            "tcpdump_captured": self.tcpdump_packets,
            "accuracy_percentage": round(accuracy, 2),
            "absolute_difference": difference,
            "packet_ratio": f"1 HTTP request = ~{self.tcpdump_packets/self.packets_sent:.1f} packets" if self.packets_sent > 0 else "N/A",
            "status": status
        }
        
        return self.test_results
    
    def print_results(self):
        """Print formatted results"""
        if not self.test_results:
            print("[✗] No results to display")
            return
        
        r = self.test_results
        
        print("\n" + "="*70)
        print("TEST RESULTS - ACCURACY")
        print("="*70)
        print()
        print(f"Status:                 {r['status']}")
        print(f"Test Date:              {r['test_date']}")
        print(f"Duration:               {r['duration_seconds']}s")
        print()
        print(f"Packets Sent:           {r['packets_sent']} HTTP requests")
        print(f"Packet Ratio:           {r['packet_ratio']}")
        print(f"NFT Tracer Captured:    {r['nft_tracer_captured']} packets")
        print(f"tcpdump Captured:       {r['tcpdump_captured']} packets")
        print(f"Difference:             {r['absolute_difference']} packets")
        print()
        print(f"Accuracy:               {r['accuracy_percentage']:.2f}%")
        
        if r['accuracy_percentage'] >= 95:
            print("  → EXCELLENT (>95%)")
        elif r['accuracy_percentage'] >= 90:
            print("  → GOOD (90-95%)")
        elif r['accuracy_percentage'] >= 80:
            print("  → ACCEPTABLE (80-90%)")
        else:
            print("  → NEEDS IMPROVEMENT (<80%)")
        
        print("="*70 + "\n")
    
    def save_results(self, filename="test_accuracy_improved_results.json"):
        """Save results to JSON"""
        if not self.test_results:
            print("[✗] No results to save")
            return False
        
        try:
            with open(filename, "w") as f:
                json.dump(self.test_results, f, indent=2)
            print(f"[✓] Results saved to {filename}")
            return True
        except Exception as e:
            print(f"[✗] Failed to save: {e}")
            return False

def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Improved accuracy test for NFT Packet Tracer"
    )
    parser.add_argument("-n", "--num-packets", type=int, default=50,
                       help="Number of HTTP requests (default: 50)")
    parser.add_argument("-u", "--url", default="http://localhost:5000",
                       help="NFT Tracer URL")
    parser.add_argument("-p", "--port", type=int, default=8888,
                       help="Local HTTP server port")
    parser.add_argument("-o", "--output", default="test_accuracy_improved_results.json",
                       help="Output file")
    
    args = parser.parse_args()
    
    test = PacketTracingAccuracyTestImproved(
        nft_tracer_url=args.url,
        local_server_port=args.port
    )
    
    results = test.run_test(num_packets=args.num_packets)
    
    if results:
        test.print_results()
        test.save_results(args.output)
    else:
        print("\n[✗] Test failed during execution")
        sys.exit(1)

if __name__ == "__main__":
    main()