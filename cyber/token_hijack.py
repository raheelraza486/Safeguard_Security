import requests
import time
import threading
from datetime import datetime

BASE_URL = "http://127.0.0.1:8000"

# ==========================================
# TOKEN HIJACK SIMULATION
# Cyber Team - Response & Containment
# ==========================================

results = {
    "total": 0,
    "breached": 0,
    "blocked": 0,
    "vulnerabilities": []
}

lock = threading.Lock()

def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")

# ==========================================
# TEST 1: Fake Token Access
# ==========================================
def test_fake_tokens():
    print("\n" + "=" * 60)
    print("TEST 1: FAKE TOKEN ATTACK")
    print("Trying to access protected data with fake tokens...")
    print("=" * 60)

    protected_endpoints = [
        "/api/v1/prices/current",
        "/v1/users/admin/preference",
        "/v1/admin/users",
        "/api/v1/admin/users",
        "/v1/users/admin/dashboard-preference",
        "/v1/users/admin/preference-assets",
    ]

    fake_tokens = [
        "faketoken123",
        "eyJhbGciOiJIUzI1NiJ9.fake.signature",
        "admin_token_override",
        "",
        "null",
        "undefined",
        "true",
        "0",
        "../../../etc/passwd",
        "Bearer",
        "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.",
    ]

    for endpoint in protected_endpoints:
        print(f"\n🎯 Targeting: {endpoint}")
        for token in fake_tokens:
            try:
                r = requests.get(
                    BASE_URL + endpoint,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=5
                )
                with lock:
                    results["total"] += 1
                    if r.status_code == 200:
                        results["breached"] += 1
                        results["vulnerabilities"].append(
                            f"BREACH: {endpoint} with token '{token[:20]}'"
                        )
                        log(f"🚨 BREACH! {endpoint} → 200")
                    elif r.status_code in [401, 403]:
                        results["blocked"] += 1
                        log(f"🔒 Blocked: token '{token[:15]}' → {r.status_code}")
                    else:
                        log(f"ℹ️  token '{token[:15]}' → {r.status_code}")
            except Exception as e:
                log(f"❌ ERROR - {e}")
            time.sleep(0.1)

# ==========================================
# TEST 2: Expired Token Simulation
# ==========================================
def test_expired_token():
    print("\n" + "=" * 60)
    print("TEST 2: EXPIRED TOKEN ATTACK")
    print("Using old/expired JWT tokens...")
    print("=" * 60)

    # Fake expired JWT tokens
    expired_tokens = [
        # Fake JWT structure (header.payload.signature)
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSIsImV4cCI6MTYwMDAwMDAwMH0.fake",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsImV4cCI6MX0.fake",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYWRtaW4ifQ.fake",
    ]

    endpoints = [
        "/api/v1/prices/current",
        "/v1/admin/users",
        "/v1/users/testuser/preference",
    ]

    for token in expired_tokens:
        for endpoint in endpoints:
            try:
                r = requests.get(
                    BASE_URL + endpoint,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=5
                )
                with lock:
                    results["total"] += 1
                if r.status_code == 200:
                    results["breached"] += 1
                    log(f"🚨 EXPIRED TOKEN ACCEPTED: {endpoint}")
                    results["vulnerabilities"].append(
                        f"Expired token accepted at {endpoint}"
                    )
                else:
                    log(f"✅ Expired token rejected: {endpoint} → {r.status_code}")
            except Exception as e:
                log(f"❌ ERROR - {e}")
            time.sleep(0.1)

# ==========================================
# TEST 3: Token Privilege Escalation
# ==========================================
def test_privilege_escalation():
    print("\n" + "=" * 60)
    print("TEST 3: PRIVILEGE ESCALATION ATTEMPT")
    print("Trying to access admin areas as normal user...")
    print("=" * 60)

    # First try to login as normal user
    log("Step 1: Attempting normal user login...")
    try:
        r = requests.post(
            f"{BASE_URL}/v1/login",
            json={
                "email": "normaluser@test.com",
                "password": "password123",
                "influencer_code": "string"
            },
            timeout=5
        )
        log(f"Login attempt: {r.status_code}")

        if r.status_code == 200:
            token = r.json().get("access_token", "")
            log("✅ Got real token! Testing privilege escalation...")

            # Try to access admin endpoints with normal user token
            admin_endpoints = [
                "/v1/admin/users",
                "/v1/admin/revenue",
                "/v1/admin/influencers",
                "/api/v1/admin/users",
            ]

            for endpoint in admin_endpoints:
                ra = requests.get(
                    BASE_URL + endpoint,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=5
                )
                with lock:
                    results["total"] += 1
                if ra.status_code == 200:
                    results["vulnerabilities"].append(
                        f"🚨 PRIVILEGE ESCALATION: {endpoint}"
                    )
                    log(f"🚨 ESCALATION BREACH: {endpoint} → 200")
                else:
                    log(f"🔒 Escalation blocked: {endpoint} → {ra.status_code}")
        else:
            log("Normal user login failed — testing with fake token instead")
            # Test with completely fake token
            fake_admin_token = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.fake"
            r2 = requests.get(
                f"{BASE_URL}/v1/admin/users",
                headers={"Authorization": f"Bearer {fake_admin_token}"},
                timeout=5
            )
            log(f"Admin access with fake token: {r2.status_code}")
            with lock:
                results["total"] += 1
                if r2.status_code == 200:
                    results["vulnerabilities"].append("Admin bypass possible!")
                else:
                    results["blocked"] += 1

    except Exception as e:
        log(f"❌ ERROR - {e}")

# ==========================================
# TEST 4: Token Flooding (Many tokens at once)
# ==========================================
def test_token_flood():
    print("\n" + "=" * 60)
    print("TEST 4: TOKEN FLOODING")
    print("Sending 50 requests with different fake tokens...")
    print("=" * 60)

    flood_results = {"blocked": 0, "breached": 0}

    def try_token(i):
        fake_token = f"faketoken_{i}_{'x' * 20}"
        try:
            r = requests.get(
                f"{BASE_URL}/api/v1/prices/current",
                headers={"Authorization": f"Bearer {fake_token}"},
                timeout=5
            )
            with lock:
                results["total"] += 1
                if r.status_code == 200:
                    flood_results["breached"] += 1
                    log(f"🚨 Token {i} BREACHED!")
                elif r.status_code in [401, 403]:
                    flood_results["blocked"] += 1
                    log(f"🔒 Token {i} blocked: {r.status_code}")
                elif r.status_code == 429:
                    log(f"🚨 RATE LIMITED on token flood: {i}")
        except Exception as e:
            pass

    threads = []
    for i in range(50):
        t = threading.Thread(target=try_token, args=(i,))
        threads.append(t)

    start = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    duration = time.time() - start

    print(f"\n📊 TOKEN FLOOD RESULTS ({duration:.2f}s):")
    print(f"   🔒 Blocked:  {flood_results['blocked']}")
    print(f"   🚨 Breached: {flood_results['breached']}")

# ==========================================
# FINAL REPORT
# ==========================================
def final_report():
    print("\n" + "=" * 60)
    print("STABILITY CHECK")
    print("=" * 60)
    try:
        r = requests.get(f"{BASE_URL}/v1/health", timeout=5)
        print(f"✅ System Health: {r.status_code} - STILL RUNNING!")
    except:
        print("❌ SYSTEM IS DOWN!")

    print("\n" + "=" * 60)
    print("📋 TOKEN HIJACK SECURITY REPORT")
    print("=" * 60)
    print(f"Total Requests:      {results['total']}")
    print(f"Blocked/Rejected:    {results['blocked']}")
    print(f"Breaches Found:      {results['breached']}")

    if results["vulnerabilities"]:
        print("\n🚨 VULNERABILITIES FOUND:")
        for v in results["vulnerabilities"]:
            print(f"   ⚠️  {v}")
    else:
        print("\n✅ NO TOKEN VULNERABILITIES FOUND!")
        print("✅ All fake tokens were properly rejected!")
        print("✅ Session security is STRONG!")

    print("\n" + "=" * 60)
    print("CYBER TEAM - Response & Containment")
    print("=" * 60)

# ==========================================
# RUN ALL TESTS
# ==========================================
if __name__ == "__main__":
    print("=" * 60)
    print("🔐 TOKEN HIJACK SIMULATION")
    print("   Cyber Team - Response & Containment")
    print(f"   Target: {BASE_URL}")
    print(f"   Time:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    test_fake_tokens()
    time.sleep(1)

    test_expired_token()
    time.sleep(1)

    test_privilege_escalation()
    time.sleep(1)

    test_token_flood()

    final_report()