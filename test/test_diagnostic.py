#!/usr/bin/env python3
"""
DEBUG VERSION - Shows detailed error messages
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

class DebugTest:
    def __init__(self):
        self.nft_url = "http://localhost:5000"
        self.local_server_port = 8888
        
    def test_backend(self):
        """Test backend connection"""
        print("\n[*] Testing Backend Connection...")
        print(f"    URL: {self.nft_url}")
        try:
            response = requests.get(f"{self.nft_url}/api/health", timeout=2)
            print(f"    Status Code: {response.status_code}")
            print(f"    Response: {response.text[:100]}")
            return response.status_code == 200
        except Exception as e:
            print(f"    ✗ Error: {e}")
            print(f"    Type: {type(e).__name__}")
            traceback.print_exc()
            return False
    
    def test_tcpdump(self):
        """Test tcpdump availability"""
        print("\n[*] Testing tcpdump...")
        try:
            result = subprocess.run(["which", "tcpdump"], capture_output=True, timeout=2)
            if result.returncode == 0:
                print(f"    ✓ tcpdump found at: {result.stdout.decode().strip()}")
                return True
            else:
                print(f"    ✗ tcpdump not found")
                return False
        except Exception as e:
            print(f"    ✗ Error: {e}")
            traceback.print_exc()
            return False
    
    def test_tcpdump_sudo(self):
        """Test tcpdump with sudo"""
        print("\n[*] Testing tcpdump with sudo...")
        try:
            result = subprocess.run(
                ["sudo", "-n", "tcpdump", "-h"],
                capture_output=True,
                timeout=2
            )
            if result.returncode == 0:
                print(f"    ✓ Can run tcpdump with sudo (no password)")
                return True
            else:
                print(f"    ⚠ tcpdump requires password or has issues")
                print(f"    Return code: {result.returncode}")
                print(f"    Stderr: {result.stderr.decode()[:200]}")
                return False
        except subprocess.TimeoutExpired:
            print(f"    ⚠ tcpdump timeout (might need password)")
            return False
        except Exception as e:
            print(f"    ✗ Error: {e}")
            traceback.print_exc()
            return False
    
    def test_port(self):
        """Test if port is available"""
        print(f"\n[*] Testing Port {self.local_server_port}...")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            result = sock.connect_ex(('localhost', self.local_server_port))
            sock.close()
            if result != 0:
                print(f"    ✓ Port {self.local_server_port} is available")
                return True
            else:
                print(f"    ✗ Port {self.local_server_port} is already in use")
                # Try to find what's using it
                try:
                    lsof_result = subprocess.run(
                        ["lsof", "-i", f":{self.local_server_port}"],
                        capture_output=True,
                        text=True,
                        timeout=2
                    )
                    print(f"    Process using port: {lsof_result.stdout}")
                except:
                    pass
                return False
        except Exception as e:
            print(f"    ✗ Error: {e}")
            traceback.print_exc()
            return False
    
    def run_all_checks(self):
        """Run all checks"""
        print("\n" + "="*70)
        print("DIAGNOSTIC TEST - Checking All Prerequisites")
        print("="*70)
        
        checks = {
            "Backend Connection": self.test_backend(),
            "tcpdump Available": self.test_tcpdump(),
            "tcpdump with sudo": self.test_tcpdump_sudo(),
            "Port Available": self.test_port(),
        }
        
        print("\n" + "="*70)
        print("SUMMARY")
        print("="*70)
        for check, result in checks.items():
            status = "✓ PASS" if result else "✗ FAIL"
            print(f"{check:.<40} {status}")
        
        all_pass = all(checks.values())
        print(f"\nOverall: {'✓ ALL CHECKS PASSED' if all_pass else '✗ SOME CHECKS FAILED'}")
        
        return all_pass

def main():
    print("\n" + "="*70)
    print("NFT TRACER - DIAGNOSTIC TEST")
    print("="*70)
    
    test = DebugTest()
    result = test.run_all_checks()
    
    if not result:
        print("\n" + "="*70)
        print("TROUBLESHOOTING SUGGESTIONS")
        print("="*70)
        print("""
1. If Backend Connection fails:
   → Make sure backend is running: sudo python3 app.py
   → Check if port 5000 is listening: lsof -i :5000
   → Try manually: curl http://localhost:5000/api/health

2. If tcpdump not available:
   → Install: sudo apt install tcpdump

3. If tcpdump requires password:
   → Add to sudoers (no password):
     sudo visudo
     Add line: %sudo ALL=(ALL) NOPASSWD: /usr/sbin/tcpdump

4. If Port 8888 is in use:
   → Kill process: lsof -i :8888 && kill -9 <PID>
   → Or use different port: python test_accuracy_IMPROVED.py --port 8889

5. Other issues:
   → Check Python version: python3 --version (need 3.7+)
   → Check pip packages: pip list | grep -E requests|websocket
   → Run with Python directly: python3 -c "import requests; print('OK')"
        """)
        return False
    else:
        print("\n✓ All prerequisites met! You can now run the test.")
        print("  Command: python test_accuracy_IMPROVED.py -n 50")
        return True

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)