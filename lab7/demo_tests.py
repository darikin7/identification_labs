import base64
import json
import time
from datetime import datetime, timedelta, timezone

import jwt
import requests

BASE = "http://127.0.0.1:8000"
import os
SECRET = os.environ.get("JWT_SECRET_KEY", "dev-only-change-me-please-use-32+bytes")


def show(title, resp):
    print(f"\n=== {title} ===")
    print(f"HTTP {resp.status_code}  {resp.text.strip()}")


def b64url(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def auth(token):
    return {"Authorization": f"Bearer {token}"}


show("1a. Реєстрація user", requests.post(f"{BASE}/register",
     json={"email": "user@test.com", "password": "secret123"}))
show("1b. Реєстрація admin", requests.post(f"{BASE}/register",
     json={"email": "admin@test.com", "password": "secret123", "role": "admin"}))

r = requests.post(f"{BASE}/login", json={"email": "user@test.com", "password": "secret123"})
show("2a. Логін user", r)
user_token = r.json()["access_token"]
r = requests.post(f"{BASE}/login", json={"email": "admin@test.com", "password": "secret123"})
admin_token = r.json()["access_token"]
show("2b. Логін з неправильним паролем", requests.post(f"{BASE}/login",
     json={"email": "user@test.com", "password": "wrong"}))

print("\nPayload токена user:", jwt.decode(user_token, options={"verify_signature": False}))

show("3. GET /me з валідним токеном", requests.get(f"{BASE}/me", headers=auth(user_token)))

show("4a. /me без токена", requests.get(f"{BASE}/me"))

h, p, s = user_token.split(".")
tampered_payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
tampered_payload["role"] = "admin"
tampered = f"{h}.{b64url(tampered_payload)}.{s}"
show("4b. Змінений токен (role -> admin, підпис старий)",
     requests.get(f"{BASE}/admin", headers=auth(tampered)))

now = datetime.now(timezone.utc)
expired = jwt.encode({"sub": "1", "email": "user@test.com", "role": "user",
                      "iat": now - timedelta(hours=2), "exp": now - timedelta(hours=1)},
                     SECRET, algorithm="HS256")
show("4c. Прострочений токен", requests.get(f"{BASE}/me", headers=auth(expired)))

show("4d. Неправильний формат заголовка (Token ...)",
     requests.get(f"{BASE}/me", headers={"Authorization": f"Token {user_token}"}))
show("4e. Заголовок без схеми",
     requests.get(f"{BASE}/me", headers={"Authorization": user_token}))

show("5a. /admin з токеном admin", requests.get(f"{BASE}/admin", headers=auth(admin_token)))
show("5b. /admin з токеном user -> 403", requests.get(f"{BASE}/admin", headers=auth(user_token)))

forged = jwt.encode({"sub": "2", "email": "admin@test.com", "role": "admin",
                     "iat": now, "exp": now + timedelta(hours=1)},
                    "wrong-secret-key-guessed-by-attacker-0123456789", algorithm="HS256")
show("6a. Підробка: токен підписаний чужим ключем", requests.get(f"{BASE}/admin", headers=auth(forged)))

none_token = f"{b64url({'alg': 'none', 'typ': 'JWT'})}.{b64url({'sub': '2', 'email': 'admin@test.com', 'role': 'admin', 'iat': int(time.time()), 'exp': int(time.time()) + 3600})}."
show("6b. Підробка: alg=none", requests.get(f"{BASE}/admin", headers=auth(none_token)))