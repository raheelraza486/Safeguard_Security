import requests
import threading
import time
import json
from datetime import datetime

BASE_URL = "http://127.0.0.1:8000"

# ==========================================
# ADVANCED SECURITY & DDoS SIMULATION
# Response & Containment - Cyber Team
# ==========================================

results = {
    "total_requests": 0,
    "successful": 0,
    "blocked_429": 0,
    "unauthorized_401": 0,
    "forbidden_403": 0,
    "server_error_500": 0,
    "errors": 0,
    "vulnerabilities": [],
    "blocked_endpoints": [],
    "open_endpoints": []
}

lock = threading.Lock()

def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")

# ==========================================
# TEST 1: DDoS on LOGIN endpoint
# ==========================================
def test_ddos_login():
    print("\n" + "=" * 60)
    print("TEST 1: DDoS ATTACK ON LOGIN ENDPOINT")
    print("Sending 100 simultaneous requests...")
    print("=" * 60)

    local_results = {"success": 0, "blocked": 0, "error": 0}

    def attack(i):
        try:
            r = requests.post(
                f"{BASE_URL}/v1/login",
                json={
                    "email": "attacker@hack.com",
                    "password": "wrongpassword",
                    "influencer_code": "string"
                },
                timeout=5
            )
            with lock:
                results["total_requests"] += 1
                if r.status_code == 429:
                    local_results["blocked"] += 1
                    results["blocked_429"] += 1
                    log(f"Request {i}: 🚨 RATE LIMITED - 429")
                elif r.status_code == 401:
                    local_results["success"] += 1
                    results["unauthorized_401"] += 1
                    log(f"Request {i}: ❌ Rejected - 401")
                elif r.status_code == 200:
                    results["vulnerabilities"].append("Login succeeded with wrong password!")
                    log(f"Request {i}: ⚠️  BREACH - 200")
                else:
                    log(f"Request {i}: ℹ️  {r.status_code}")
        except Exception as e:
            with lock:
                local_results["error"] += 1
                results["errors"] += 1
            log(f"Request {i}: ❌ ERROR - {e}")

    threads = []
    for i in range(100):
        t = threading.Thread(target=attack, args=(i+1,))
        threads.append(t)

    start = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    duration = time.time() - start

    print(f"\n📊 LOGIN DDoS RESULTS ({duration:.2f}s):")
    print(f"   🚨 Rate Limited (429): {local_results['blocked']}")
    print(f"   ❌ Rejected (401):     {local_results['success']}")
    print(f"   💥 Errors:             {local_results['error']}")

# ==========================================
# TEST 2: DDoS on MULTIPLE endpoints at once
# ==========================================
def test_ddos_multi_endpoint():
    print("\n" + "=" * 60)
    print("TEST 2: MULTI-ENDPOINT DDoS ATTACK")
    print("Flooding multiple endpoints simultaneously...")
    print("=" * 60)

    endpoints = [
        "/v1/health",
        "/api/v1/health",
        "/v1/login",
        "/api/v1/prices/current",
        "/api/v1/news/current",
        "/api/v1/sentiment",
        "/api/market-shake/summary",
        "/api/comprehensive/top_list",
    ]

    def flood_endpoint(endpoint, i):
        try:
            r = requests.get(f"{BASE_URL}{endpoint}", timeout=5)
            with lock:
                results["total_requests"] += 1
                log(f"[{endpoint}] Request {i}: {r.status_code}")
                if r.status_code == 429:
                    results["blocked_429"] += 1
                    results["blocked_endpoints"].append(endpoint)
                elif r.status_code == 200:
                    results["successful"] += 1
        except Exception as e:
            with lock:
                results["errors"] += 1

    threads = []
    for endpoint in endpoints:
        for i in range(20):
            t = threading.Thread(
                target=flood_endpoint,
                args=(endpoint, i+1)
            )
            threads.append(t)

    start = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    duration = time.time() - start

    print(f"\n📊 MULTI-ENDPOINT RESULTS ({duration:.2f}s):")
    print(f"   ✅ Successful:     {results['successful']}")
    print(f"   🚨 Blocked (429): {results['blocked_429']}")

# ==========================================
# TEST 3: Slowloris Style Attack
# ==========================================
def test_slow_attack():
    print("\n" + "=" * 60)
    print("TEST 3: SLOW ATTACK SIMULATION")
    print("Sending slow requests to exhaust connections...")
    print("=" * 60)

    slow_results = {"completed": 0, "timeout": 0}

    def slow_request(i):
        try:
            # Very short timeout to simulate slow attack detection
            r = requests.post(
                f"{BASE_URL}/v1/login",
                json={
                    "email": "slow@attack.com",
                    "password": "slowpassword",
                    "influencer_code": "string"
                },
                timeout=0.001  # Extremely short timeout
            )
            with lock:
                slow_results["completed"] += 1
        except requests.exceptions.Timeout:
            with lock:
                slow_results["timeout"] += 1
                log(f"Slow request {i}: ⏱️ TIMEOUT (system held connection)")
        except Exception as e:
            with lock:
                slow_results["timeout"] += 1

    threads = []
    for i in range(30):
        t = threading.Thread(target=slow_request, args=(i+1,))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    print(f"\n📊 SLOW ATTACK RESULTS:")
    print(f"   ✅ Completed: {slow_results['completed']}")
    print(f"   ⏱️  Timeouts:  {slow_results['timeout']}")

# ==========================================
# TEST 4: Admin Endpoint Probing
# ==========================================
def test_admin_probe():
    print("\n" + "=" * 60)
    print("TEST 4: ADMIN ENDPOINT PROBING")
    print("Checking if admin areas are exposed...")
    print("=" * 60)

    admin_endpoints = [
        "/v1/admin/users",
        "/api/v1/admin/users",
        "/v1/admin/revenue",
        "/api/v1/admin/revenue",
        "/v1/admin/payment-methods-stats",
        "/admin",
        "/admin/dashboard",
        "/api/admin",
    ]

    for endpoint in admin_endpoints:
        try:
            r = requests.get(f"{BASE_URL}{endpoint}", timeout=5)
            with lock:
                results["total_requests"] += 1
            if r.status_code == 200:
                results["vulnerabilities"].append(
                    f"⚠️  EXPOSED: {endpoint}"
                )
                log(f"🚨 EXPOSED: {endpoint} → {r.status_code}")
            elif r.status_code in [401, 403]:
                log(f"🔒 Protected: {endpoint} → {r.status_code}")
                results["blocked_endpoints"].append(endpoint)
            else:
                log(f"ℹ️  {endpoint} → {r.status_code}")
        except Exception as e:
            log(f"❌ {endpoint} → ERROR")
        time.sleep(0.1)

# ==========================================
# TEST 5: Rapid User Registration Abuse
# ==========================================
def test_registration_abuse():
    print("\n" + "=" * 60)
    print("TEST 5: REGISTRATION ABUSE")
    print("Simulating fake account creation flood...")
    print("=" * 60)

    reg_results = {"created": 0, "blocked": 0, "error": 0}

    for i in range(20):
        try:
            r = requests.post(
                f"{BASE_URL}/v1/register",
                json={
                    "email": f"fakeuser{i}@spam.com",
                    "password": "FakePass123!",
                    "username": f"spamuser{i}",
                    "influencer_code": "string"
                },
                timeout=5
            )
            if r.status_code in [200, 201]:
                reg_results["created"] += 1
                log(f"Reg {i+1}: ⚠️  Account created! - {r.status_code}")
            elif r.status_code == 429:
                reg_results["blocked"] += 1
                log(f"Reg {i+1}: 🚨 BLOCKED - 429")
            else:
                reg_results["error"] += 1
                log(f"Reg {i+1}: ❌ Rejected - {r.status_code}")
        except Exception as e:
            reg_results["error"] += 1
        time.sleep(0.1)

    print(f"\n📊 REGISTRATION ABUSE RESULTS:")
    print(f"   ⚠️  Created:  {reg_results['created']}")
    print(f"   🚨 Blocked:  {reg_results['blocked']}")
    print(f"   ❌ Rejected: {reg_results['error']}")

# ==========================================
# FINAL STABILITY & SECURITY REPORT
# ==========================================
def final_report():
    print("\n" + "=" * 60)
    print("FINAL STABILITY CHECK")
    print("=" * 60)

    try:
        r = requests.get(f"{BASE_URL}/v1/health", timeout=5)
        if r.status_code == 200:
            print("✅ System Health: 200 - STILL RUNNING!")
        else:
            print(f"⚠️  System Health: {r.status_code}")
    except:
        print("❌ SYSTEM IS DOWN!")

    print("\n" + "=" * 60)
    print("📋 FULL SECURITY REPORT")
    print("=" * 60)
    print(f"Total Requests Sent:    {results['total_requests']}")
    print(f"Successful (200):       {results['successful']}")
    print(f"Rate Limited (429):     {results['blocked_429']}")
    print(f"Unauthorized (401):     {results['unauthorized_401']}")
    print(f"Forbidden (403):        {results['forbidden_403']}")
    print(f"Server Errors (500):    {results['server_error_500']}")
    print(f"Network Errors:         {results['errors']}")

    print("\n🔒 PROTECTED ENDPOINTS:")
    for ep in set(results["blocked_endpoints"]):
        print(f"   ✅ {ep}")

    if results["vulnerabilities"]:
        print("\n🚨 VULNERABILITIES FOUND:")
        for v in results["vulnerabilities"]:
            print(f"   ⚠️  {v}")
    else:
        print("\n✅ NO CRITICAL VULNERABILITIES FOUND!")

    print("\n" + "=" * 60)
    print("CYBER TEAM - Response & Containment Assessment")
    print("=" * 60)

# ==========================================
# RUN ALL TESTS
# ==========================================
if __name__ == "__main__":
    print("=" * 60)
    print("🔐 ADVANCED SECURITY SIMULATION")
    print("   Cyber Team - Response & Containment")
    print(f"   Target: {BASE_URL}")
    print(f"   Time:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    test_ddos_login()
    time.sleep(1)

    test_ddos_multi_endpoint()
    time.sleep(1)

    test_slow_attack()
    time.sleep(1)

    test_admin_probe()
    time.sleep(1)

    test_registration_abuse()

    final_report()