import requests
import threading
import time
from datetime import datetime

BASE_URL = "http://127.0.0.1:8000"

# ==========================================
# ADVANCED ENDPOINT SCANNER
# Cyber Team - Response & Containment
# ==========================================

report = {
    "exposed": [],
    "protected": [],
    "not_found": [],
    "errors": [],
    "total_scanned": 0
}

lock = threading.Lock()

def log(level, msg):
    icons = {
        "EXPOSED":   "🚨",
        "PROTECTED": "🔒",
        "NOT_FOUND": "✅",
        "ERROR":     "❌",
        "INFO":      "ℹ️ ",
        "OK":        "✅"
    }
    icon = icons.get(level, "•")
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {icon} {msg}")

def scan(endpoint, method="get", body=None, headers=None):
    with lock:
        report["total_scanned"] += 1
    try:
        func = getattr(requests, method)
        kwargs = {"timeout": 5}
        if body:
            kwargs["json"] = body
        if headers:
            kwargs["headers"] = headers
        return func(BASE_URL + endpoint, **kwargs)
    except Exception as e:
        return None

# ==========================================
# SCAN 1: Common Hidden Paths
# ==========================================
def scan_hidden_paths():
    print("\n" + "=" * 60)
    print("SCAN 1: HIDDEN & SENSITIVE PATHS")
    print("Looking for exposed config/admin/secret pages...")
    print("=" * 60)

    hidden_paths = [
        # Config files
        "/.env",
        "/.env.local",
        "/.env.production",
        "/config.json",
        "/config.yaml",
        "/config.yml",
        "/settings.py",
        "/settings.json",
        "/appsettings.json",

        # Admin paths
        "/admin",
        "/admin/",
        "/admin/login",
        "/admin/dashboard",
        "/admin/users",
        "/admin/config",
        "/administrator",
        "/superadmin",
        "/manage",
        "/management",
        "/panel",
        "/control",
        "/controlpanel",
        "/cp",

        # Backup files
        "/backup",
        "/backup.sql",
        "/backup.zip",
        "/db_backup",
        "/dump.sql",
        "/database.sql",

        # Git/source exposure
        "/.git",
        "/.git/config",
        "/.git/HEAD",
        "/.gitignore",
        "/.github",

        # Debug/dev paths
        "/debug",
        "/debug/vars",
        "/test",
        "/testing",
        "/dev",
        "/development",
        "/staging",
        "/console",
        "/shell",

        # Common secret paths
        "/secret",
        "/secrets",
        "/private",
        "/internal",
        "/api/secret",
        "/api/private",
        "/api/internal",
        "/api/keys",
        "/api/tokens",
        "/api/credentials",
        "/api/passwords",
        "/api/env",
        "/api/config",
        "/api/debug",
        "/api/system",
        "/api/dump",

        # API documentation
        "/swagger",
        "/swagger-ui",
        "/swagger.json",
        "/openapi.json",
        "/api-docs",
        "/docs",
        "/redoc",

        # Common endpoints
        "/robots.txt",
        "/sitemap.xml",
        "/health",
        "/status",
        "/version",
        "/info",
        "/metrics",
        "/ping",
    ]

    for path in hidden_paths:
        r = scan(path)
        if r:
            if r.status_code == 200:
                report["exposed"].append({
                    "path": path,
                    "status": 200,
                    "size": len(r.text)
                })
                log("EXPOSED", f"FOUND OPEN: {path} (size: {len(r.text)} bytes)")
            elif r.status_code in [401, 403]:
                report["protected"].append(path)
                log("PROTECTED", f"Protected: {path} → {r.status_code}")
            elif r.status_code == 404:
                report["not_found"].append(path)
                log("NOT_FOUND", f"Safe (404): {path}")
            else:
                log("INFO", f"{path} → {r.status_code}")
        time.sleep(0.05)

# ==========================================
# SCAN 2: API Version Scanning
# ==========================================
def scan_api_versions():
    print("\n" + "=" * 60)
    print("SCAN 2: API VERSION SCANNING")
    print("Looking for old/deprecated API versions...")
    print("=" * 60)

    versions = ["v1", "v2", "v3", "v4", "v0",
                "v1.0", "v1.1", "v2.0", "beta", "alpha"]
    endpoints = [
        "/login",
        "/users",
        "/admin",
        "/health",
        "/config"
    ]

    for version in versions:
        for endpoint in endpoints:
            paths = [
                f"/{version}{endpoint}",
                f"/api/{version}{endpoint}",
            ]
            for path in paths:
                r = scan(path)
                if r and r.status_code == 200:
                    report["exposed"].append({
                        "path": path,
                        "status": 200,
                        "note": "Old API version exposed"
                    })
                    log("EXPOSED", f"OLD API VERSION FOUND: {path}")
                elif r and r.status_code not in [404, 405]:
                    log("INFO", f"{path} → {r.status_code}")
            time.sleep(0.05)

# ==========================================
# SCAN 3: Parameter Fuzzing
# ==========================================
def scan_parameter_fuzzing():
    print("\n" + "=" * 60)
    print("SCAN 3: PARAMETER FUZZING")
    print("Testing endpoints with unexpected parameters...")
    print("=" * 60)

    fuzz_params = [
        "?debug=true",
        "?admin=true",
        "?test=true",
        "?dev=true",
        "?root=true",
        "?bypass=true",
        "?override=true",
        "?superuser=1",
        "?role=admin",
        "?access=all",
        "?internal=true",
        "?secret=true",
        "?id=1",
        "?id=0",
        "?id=-1",
        "?id=999999",
        "?user=admin",
        "?username=admin",
    ]

    base_endpoints = [
        "/v1/health",
        "/api/v1/prices/current",
        "/v1/login",
        "/api/market-shake/summary",
    ]

    for endpoint in base_endpoints:
        print(f"\n  Fuzzing: {endpoint}")
        for param in fuzz_params:
            r = scan(endpoint + param)
            if r:
                if r.status_code == 200:
                    log("INFO", f"  Param works: {param} → 200")
                elif r.status_code == 500:
                    report["errors"].append(
                        f"Server error on {endpoint}{param}"
                    )
                    log("EXPOSED", f"  Server error: {param} → 500")
            time.sleep(0.05)

# ==========================================
# SCAN 4: Admin Endpoint Deep Scan
# ==========================================
def scan_admin_endpoints():
    print("\n" + "=" * 60)
    print("SCAN 4: ADMIN ENDPOINT DEEP SCAN")
    print("Checking all admin areas without auth...")
    print("=" * 60)

    admin_paths = [
        "/v1/admin/users",
        "/v1/admin/influencers",
        "/v1/admin/influencer-codes",
        "/v1/admin/revenue",
        "/v1/admin/revenue-report",
        "/v1/admin/payment-methods-stats",
        "/api/v1/admin/users",
        "/api/v1/admin/influencers",
        "/api/v1/admin/revenue",
    ]

    print("\n  Without any token:")
    for path in admin_paths:
        r = scan(path)
        if r:
            if r.status_code == 200:
                report["exposed"].append({
                    "path": path,
                    "status": 200,
                    "note": "ADMIN ENDPOINT NO AUTH REQUIRED!"
                })
                log("EXPOSED", f"CRITICAL: Admin no auth: {path}")
            elif r.status_code in [401, 403]:
                report["protected"].append(path)
                log("PROTECTED", f"Protected: {path} → {r.status_code}")
            else:
                log("INFO", f"{path} → {r.status_code}")
        time.sleep(0.1)

    print("\n  With fake admin token:")
    fake_token = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.fake"
    for path in admin_paths:
        r = scan(path, headers={
            "Authorization": f"Bearer {fake_token}"
        })
        if r:
            if r.status_code == 200:
                report["exposed"].append({
                    "path": path,
                    "status": 200,
                    "note": "Admin bypassed with fake token!"
                })
                log("EXPOSED", f"CRITICAL: Admin bypassed: {path}")
            else:
                log("PROTECTED", f"Fake token blocked: {path} → {r.status_code}")
        time.sleep(0.1)

# ==========================================
# SCAN 5: User Data Exposure
# ==========================================
def scan_user_data():
    print("\n" + "=" * 60)
    print("SCAN 5: USER DATA EXPOSURE")
    print("Checking if user data is accessible...")
    print("=" * 60)

    usernames = [
        "admin",
        "administrator",
        "root",
        "test",
        "user",
        "superuser",
        "guest",
        "demo",
        "api",
        "system"
    ]

    for username in usernames:
        paths = [
            f"/v1/users/{username}",
            f"/api/v1/users/{username}",
            f"/v1/users/{username}/preference",
            f"/v1/users/{username}/dashboard-preference",
        ]
        for path in paths:
            r = scan(path)
            if r:
                if r.status_code == 200:
                    report["exposed"].append({
                        "path": path,
                        "status": 200,
                        "note": f"User data exposed for: {username}"
                    })
                    log("EXPOSED", f"USER DATA EXPOSED: {path}")
                elif r.status_code in [401, 403]:
                    log("PROTECTED", f"Protected: {path}")
                else:
                    log("INFO", f"{path} → {r.status_code}")
            time.sleep(0.05)

# ==========================================
# SCAN 6: Payment Endpoint Exposure
# ==========================================
def scan_payment_endpoints():
    print("\n" + "=" * 60)
    print("SCAN 6: PAYMENT ENDPOINT SECURITY")
    print("Checking payment/billing endpoints...")
    print("=" * 60)

    payment_paths = [
        "/v1/plans",
        "/v1/stripe/create-checkout-session",
        "/v1/stripe/webhook",
        "/api/v1/plans",
        "/api/v1/stripe/webhook",
        "/api/billing/record-purchase",
    ]

    for path in payment_paths:
        r = scan(path)
        if r:
            if r.status_code == 200:
                log("EXPOSED", f"Payment endpoint open: {path}")
                report["exposed"].append({
                    "path": path,
                    "status": 200,
                    "note": "Payment endpoint accessible!"
                })
            elif r.status_code in [401, 403]:
                log("PROTECTED", f"Payment protected: {path} → {r.status_code}")
            else:
                log("INFO", f"{path} → {r.status_code}")
        time.sleep(0.1)

# ==========================================
# FINAL REPORT
# ==========================================
def final_report():
    print("\n" + "=" * 60)
    print("STABILITY CHECK")
    print("=" * 60)
    r = scan("/v1/health")
    if r and r.status_code == 200:
        log("OK", "System Health: 200 - STILL RUNNING!")
    else:
        log("EXPOSED", "SYSTEM MAY BE DOWN!")

    print("\n" + "=" * 60)
    print("📋 ENDPOINT SCANNER FULL REPORT")
    print("=" * 60)
    print(f"Total Endpoints Scanned: {report['total_scanned']}")
    print(f"🚨 Exposed:   {len(report['exposed'])}")
    print(f"🔒 Protected: {len(report['protected'])}")
    print(f"✅ Not Found: {len(report['not_found'])}")

    if report["exposed"]:
        print("\n🚨 EXPOSED ENDPOINTS (Need Immediate Attention):")
        for item in report["exposed"]:
            print(f"   • {item['path']} → {item.get('note', 'Open')}")
    else:
        print("\n✅ NO EXPOSED ENDPOINTS FOUND!")

    if report["errors"]:
        print("\n⚠️  SERVER ERRORS TRIGGERED:")
        for item in report["errors"]:
            print(f"   • {item}")

    total_issues = len(report["exposed"]) + len(report["errors"])
    print("\n" + "=" * 60)
    if total_issues == 0:
        print("✅ SYSTEM IS SECURE!")
        print("✅ All sensitive endpoints are protected!")
        print("✅ No hidden paths exposed!")
    else:
        print(f"🚨 {total_issues} ISSUES FOUND - Review needed!")

    print("=" * 60)
    print("CYBER TEAM - Response & Containment")
    print(f"Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

# ==========================================
# RUN ALL SCANS
# ==========================================
if __name__ == "__main__":
    print("=" * 60)
    print("🔍 ADVANCED ENDPOINT SCANNER")
    print("   Cyber Team - Response & Containment")
    print(f"   Target: {BASE_URL}")
    print(f"   Time:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    scan_hidden_paths()
    time.sleep(1)

    scan_api_versions()
    time.sleep(1)

    scan_parameter_fuzzing()
    time.sleep(1)

    scan_admin_endpoints()
    time.sleep(1)

    scan_user_data()
    time.sleep(1)

    scan_payment_endpoints()

    final_report()