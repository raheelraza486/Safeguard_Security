import requests
import time

url_login = "http://127.0.0.1:8000/v1/login"
url_protected = "http://127.0.0.1:8000/api/v1/prices/current"

print("=" * 50)
print("ATTACK 1: BRUTE FORCE LOGIN")
print("=" * 50)

for i in range(30):
    try:
        r = requests.post(url_login, json={
            "email": "test@test.com",
            "password": "wrongpassword",
            "influencer_code": "string"
        })
        status = r.status_code
        print(f"Attempt {i+1}: {status} - {r.text[:80]}")

        if status == 429:
            print(f"\n🚨 BLOCKED at attempt {i+1}!")
            print("✅ Rate limiting is working!")
            break

    except Exception as e:
        print(f"Attempt {i+1}: ERROR - {e}")
    time.sleep(0.1)

print("\n" + "=" * 50)
print("ATTACK 2: FAKE SESSION TOKEN")
print("=" * 50)

fake_tokens = [
    "faketoken123",
    "Bearer abc.def.ghi",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake"
]

for token in fake_tokens:
    try:
        r = requests.get(url_protected, headers={
            "Authorization": f"Bearer {token}"
        })
        print(f"Fake token attempt: {r.status_code} - {r.text[:80]}")
    except Exception as e:
        print(f"ERROR - {e}")
    time.sleep(0.5)

print("\n" + "=" * 50)
print("ATTACK 3: SQL INJECTION ATTEMPT")
print("=" * 50)

sql_payloads = [
    "admin'--",
    "' OR 1=1--",
    "admin@test.com'; DROP TABLE users;--"
]

for payload in sql_payloads:
    try:
        r = requests.post(url_login, json={
            "email": payload,
            "password": "anything",
            "influencer_code": "string"
        })
        print(f"SQL Injection '{payload[:20]}': {r.status_code}")
    except Exception as e:
        print(f"ERROR - {e}")
    time.sleep(0.5)

print("\n" + "=" * 50)
print("STABILITY CHECK")
print("=" * 50)

try:
    r = requests.get("http://127.0.0.1:8000/v1/health")
    print(f"✅ System Health: {r.status_code} - STILL RUNNING!")
except:
    print("❌ System is down!")