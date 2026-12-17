import json
import os

import app as server
import mfa_module

# чистий стан
for f in (server.DB_FILE, server.AUDIT_FILE):
    if os.path.exists(f):
        os.remove(f)

client = server.app.test_client()

BASE = {
    "user": "alice",
    "ip": "192.168.1.10",
    "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
    "lang": "uk-UA",
    "tz": "Europe/Kyiv",
    "screen": "1920x1080",
}


def show(title, resp):
    print(f"\n=== {title} ===")
    print("HTTP", resp.status_code)
    print(json.dumps(resp.get_json(), ensure_ascii=False, indent=2))


show("1. Перший вхід (новий пристрій)", client.post("/login", json=BASE))

show("2. Повторний вхід (100%)", client.post("/login", json=BASE))

suspicious = dict(BASE, ip="203.0.113.77", lang="en-US")
show("3. Новий IP + мова (60%) -> MFA", client.post("/login", json=suspicious))

show("3б. Невірний код",
     client.post("/verify-device-code", json={"user": "alice", "code": "000000"}))

code = mfa_module._codes["alice"]["code"]
show("4. Правильний код -> пристрій підтверджено",
     client.post("/verify-device-code", json={"user": "alice", "code": code}))

show("5. Вхід з підтвердженого пристрою (100%, без MFA)",
     client.post("/login", json=suspicious))

print("\n=== audit.log ===")
with open(server.AUDIT_FILE, encoding="utf-8") as f:
    print(f.read())