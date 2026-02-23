#!/usr/bin/env python3

import requests
import sys

def test_routes():
    base_url = "http://localhost:8000"
    
    print("Testing if server is running and routes exist...")
    print("=" * 50)
    
    # Test main routes
    routes_to_test = [
        "/",
        "/dashboard", 
        "/profile",
        "/delete_account",
        "/change_password"
    ]
    
    for route in routes_to_test:
        try:
            response = requests.get(f"{base_url}{route}", timeout=5)
            print(f"GET {route}: {response.status_code}")
        except requests.exceptions.ConnectionError:
            print(f"❌ Server not running on {base_url}")
            print("Please start the server with: python main.py")
            return False
        except requests.exceptions.Timeout:
            print(f"⏰ Timeout for {route}")
        except Exception as e:
            print(f"❌ Error testing {route}: {e}")
    
    print("=" * 50)
    print("If you see 404 errors for /delete_account, the server needs restart!")
    return True

if __name__ == "__main__":
    test_routes()
