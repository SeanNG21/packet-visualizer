#!/usr/bin/env python3
"""
EXPLORE NFT TRACER API
Discover available endpoints and their responses
"""

import requests
import json
import sys

def explore_api():
    """Explore all available API endpoints"""
    base_url = "http://localhost:5000"
    
    # Common endpoints to try
    endpoints = [
        # Stats
        "/api/stats",
        "/api/statistics",
        "/api/health",
        "/health",
        
        # Sessions
        "/api/sessions",
        "/sessions",
        
        # Packets
        "/api/packets",
        "/api/events",
        "/api/data",
        
        # Monitoring
        "/api/monitoring",
        "/api/monitoring/stats",
        
        # Realtime
        "/api/realtime",
        "/api/realtime/stats",
        
        # General
        "/api",
        "/",
    ]
    
    print("\n" + "="*70)
    print("EXPLORING NFT TRACER API")
    print("="*70 + "\n")
    
    print(f"Target: {base_url}\n")
    
    working_endpoints = []
    
    for endpoint in endpoints:
        full_url = base_url + endpoint
        try:
            print(f"[*] Trying: {endpoint}...", end=" ", flush=True)
            response = requests.get(full_url, timeout=2)
            
            if response.status_code == 200:
                print(f"✓ {response.status_code}")
                
                # Try to parse JSON
                try:
                    data = response.json()
                    print(f"    Format: JSON")
                    print(f"    Keys: {list(data.keys())}")
                    
                    # Pretty print first 200 chars
                    json_str = json.dumps(data, indent=2)[:200]
                    print(f"    Sample: {json_str}...")
                    
                    working_endpoints.append({
                        "endpoint": endpoint,
                        "status": response.status_code,
                        "data_type": "JSON",
                        "keys": list(data.keys()) if isinstance(data, dict) else "array"
                    })
                except:
                    print(f"    Format: Text")
                    print(f"    Sample: {response.text[:100]}...")
                    working_endpoints.append({
                        "endpoint": endpoint,
                        "status": response.status_code,
                        "data_type": "Text"
                    })
            else:
                print(f"✗ {response.status_code}")
                
        except requests.Timeout:
            print("✗ TIMEOUT")
        except requests.ConnectionError:
            print("✗ CONNECTION ERROR")
        except Exception as e:
            print(f"✗ {type(e).__name__}")
    
    print("\n" + "="*70)
    print("WORKING ENDPOINTS")
    print("="*70 + "\n")
    
    if working_endpoints:
        for ep in working_endpoints:
            print(f"✓ {ep['endpoint']}")
            print(f"  Status: {ep['status']}")
            print(f"  Type: {ep['data_type']}")
            if 'keys' in ep:
                print(f"  Keys: {ep['keys']}")
            print()
    else:
        print("No working endpoints found!")
        return
    
    # Now dive deeper into the most promising one
    print("\n" + "="*70)
    print("DETAILED EXPLORATION")
    print("="*70 + "\n")
    
    # Try to get more info
    promising = [ep for ep in working_endpoints if any(x in ep['endpoint'] for x in ['/health', '/api', '/sessions', '/stats'])]
    
    if promising:
        for ep in promising[:3]:  # Explore first 3
            endpoint = ep['endpoint']
            full_url = base_url + endpoint
            
            print(f"[*] Exploring: {endpoint}")
            print("-" * 70)
            
            try:
                response = requests.get(full_url, timeout=2)
                if response.status_code == 200:
                    try:
                        data = response.json()
                        # Pretty print full JSON
                        print(json.dumps(data, indent=2))
                    except:
                        print(response.text)
            except Exception as e:
                print(f"Error: {e}")
            
            print()

def check_specific_endpoints():
    """Check specific endpoints we know about"""
    base_url = "http://localhost:5000"
    
    print("\n" + "="*70)
    print("CHECKING SPECIFIC ENDPOINTS")
    print("="*70 + "\n")
    
    # From your startup message, these endpoints exist:
    specific = {
        "Health": "/api/health",
        "Sessions List": "/api/sessions",
        "Functions": "/api/functions",
        "Discover": "/api/discover",
        "Realtime Stats": "/api/realtime/stats",
    }
    
    for name, endpoint in specific.items():
        full_url = base_url + endpoint
        print(f"[*] {name}: {endpoint}")
        
        try:
            if endpoint == "/api/discover":
                # This might need POST
                response = requests.post(full_url, timeout=2)
            else:
                response = requests.get(full_url, timeout=2)
            
            if response.status_code in [200, 201]:
                print(f"    ✓ Status: {response.status_code}")
                try:
                    data = response.json()
                    print(f"    Response: {json.dumps(data, indent=6)[:300]}...")
                except:
                    print(f"    Response: {response.text[:300]}...")
            else:
                print(f"    ✗ Status: {response.status_code}")
                
        except Exception as e:
            print(f"    ✗ Error: {type(e).__name__}: {e}")
        
        print()

def main():
    print("""
╔════════════════════════════════════════════════════════════════════╗
║         NFT TRACER API EXPLORER                                   ║
║                                                                    ║
║ This script discovers available API endpoints and their formats   ║
║ to help fix the test scripts                                      ║
╚════════════════════════════════════════════════════════════════════╝
    """)
    
    try:
        # First check basic connectivity
        print("[*] Testing basic connectivity...")
        response = requests.get("http://localhost:5000", timeout=2)
        print(f"[✓] Backend is reachable (status: {response.status_code})\n")
    except:
        print("[✗] Cannot reach backend at http://localhost:5000")
        print("    Make sure it's running: sudo python3 app.py")
        sys.exit(1)
    
    # Explore endpoints
    check_specific_endpoints()
    explore_api()
    
    print("\n" + "="*70)
    print("RECOMMENDATIONS")
    print("="*70)
    print("""
Based on the exploration above:

1. If you see working endpoints, note their names
2. Update test scripts to use correct endpoint
3. Check the response format (keys and data structure)
4. For packet capture, you may need to use a different endpoint

Next step: Look at the responses above and identify:
- Which endpoint provides packet/statistics data
- What keys are available in the response
- What the correct data format is
    """)

if __name__ == "__main__":
    main()