import requests
import time
from datetime import datetime

BASE_URL = "http://127.0.0.1:8000"

print("=" * 60)
print("XSS INJECTION TESTER")
print("Cyber Team - Response & Containment")
print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 60)

xss_payloads = [
    # Basic
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "<svg onload=alert('XSS')>",
    
    # Bypass attempts
    "<ScRiPt>alert('XSS')</sCrIpT>",
    "<script>alert`XSS`</script>",
    "javascript:alert('XSS')",
    
    # Cookie stealing
    "<script>alert(document.cookie)</script>",
    "<script>alert(localStorage)</script>",
    
    # Encoded
    "%3Cscript%3Ealert('XSS')%3C/script%3E",
    "&#60;script&#62;alert('XSS')&#60;/script&#62;",
    
    # Event based
    "<input onfocus=alert('XSS') autofocus>",
    "<body onload=alert('XSS')>",
    "<iframe src=javascript:alert('XSS')>",
    
    # Filter bypass
    "<scr<script>ipt>alert('XSS')</scr</script>ipt>",
    "<<SCRIPT>alert('XSS');//<</SCRIPT>",
]

results = {
    "vulnerable": [],
    "blocked": [],
    "server_error": []
}

# Test on login endpoint
print("\n🎯 Testing XSS on LOGIN endpoint:")
print("-" * 40)
for payload in xss_payloads:
    r = None
    try:
        r = requests.post(
            f"{BASE_URL}/v1/login",
            json={
                "email": payload,
                "password": payload,
                "influencer_code": "string"
            },
            timeout=5
        )

        if r.status_code == 200:
            results["vulnerable"].append(payload)
            print(f"🚨 VULNERABLE: {payload[:40]}")
        elif r.status_code == 500:
            results["server_error"].append(payload)
            print(f"🟠 SERVER ERROR: {payload[:40]}")
        elif r.status_code in [400, 401, 422]:
            results["blocked"].append(payload)
            print(f"✅ Blocked ({r.status_code}): {payload[:40]}")
        else:
            print(f"ℹ️  {r.status_code}: {payload[:40]}")

        # Check if payload reflected in response
        if r and payload in r.text:
            print(f"  ⚠️  REFLECTED in response!")
            results["vulnerable"].append(f"REFLECTED: {payload[:30]}")

    except Exception as e:
        print(f"❌ ERROR: {e}")
    time.sleep(0.2)

# Test on register endpoint
print("\n🎯 Testing XSS on REGISTER endpoint:")
print("-" * 40)
for payload in xss_payloads[:8]:
    try:
        r = requests.post(
            f"{BASE_URL}/v1/register",
            json={
                "email": f"test@test.com",
                "password": "Test123!",
                "username": payload,
                "influencer_code": "string"
            },
            timeout=5
        )

        if r.status_code in [200, 201]:
            results["vulnerable"].append(f"Register username: {payload[:30]}")
            print(f"🚨 XSS STORED in username: {payload[:40]}")
        elif r.status_code == 500:
            results["server_error"].append(payload)
            print(f"🟠 SERVER ERROR on register: {payload[:40]}")
        else:
            print(f"✅ Blocked ({r.status_code}): {payload[:40]}")

        if r and payload in r.text:
            print(f"  ⚠️  REFLECTED in response!")

    except Exception as e:
        print(f"❌ ERROR: {e}")
    time.sleep(0.2)

# Final Report
print("\n" + "=" * 60)
print("📋 XSS TEST REPORT")
print("=" * 60)
print(f"Total Payloads Tested: {len(xss_payloads)}")
print(f"🚨 Vulnerable:    {len(results['vulnerable'])}")
print(f"✅ Blocked:       {len(results['blocked'])}")
print(f"🟠 Server Errors: {len(results['server_error'])}")

if results["vulnerable"]:
    print("\n🚨 VULNERABILITIES FOUND:")
    for v in results["vulnerable"]:
        print(f"   • {v}")
else:
    print("\n✅ NO XSS VULNERABILITIES FOUND!")
    print("✅ All XSS payloads were blocked!")

# Stability check
r = requests.get(f"{BASE_URL}/v1/health")
print(f"\n✅ System Health: {r.status_code} - STILL RUNNING!")
print("=" * 60)
print("CYBER TEAM - Response & Containment")
print("=" * 60)