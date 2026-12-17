import hashlib
import json
import os
import threading
from datetime import datetime

from flask import Flask, jsonify, request

from mfa_module import send_mfa_code, verify_mfa_code

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "devices.json")
AUDIT_FILE = os.path.join(BASE_DIR, "audit.log")

THRESHOLD = 80.0                                  # поріг довіри, %
FIELDS = ("ip", "ua", "lang", "tz", "screen")     # параметри відбитка

app = Flask(__name__)
_lock = threading.Lock()
_pending = {}  


# сховище
def load_db():
    if not os.path.exists(DB_FILE):
        return {"users": {}}
    with open(DB_FILE, encoding="utf-8") as f:
        return json.load(f)


def save_db(db):
    tmp = DB_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=2)
    os.replace(tmp, DB_FILE)


def audit(user, ip, similarity, result):
    sim = "-" if similarity is None else f"{similarity:.0f}%"
    line = (f"{datetime.now().isoformat(timespec='seconds')} | user={user} | "
            f"ip={ip} | similarity={sim} | result={result}\n")
    with open(AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(line)


def notify_new_device(user, device):
    print(f"[NOTIFY] {user}: спроба входу з нового пристрою "
          f"(IP {device['ip']}, мова {device['lang']}, екран {device['screen']})")


# fingerprint-логіка
def device_hash(device):
    """SHA256 від об'єднаних параметрів пристрою."""
    raw = "|".join(str(device.get(f, "")).strip().lower() for f in FIELDS)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def similarity(a, b):
    """Відсоток збігу ключових параметрів (0–100)."""
    matches = sum(
        1 for f in FIELDS
        if str(a.get(f, "")).strip().lower() == str(b.get(f, "")).strip().lower()
    )
    return matches / len(FIELDS) * 100


def best_similarity(device, trusted_devices):
    return max(similarity(device, t) for t in trusted_devices)


def build_device(data):
    device = {
        "ip": data.get("ip") or request.remote_addr or "",
        "ua": data.get("ua") or request.headers.get("User-Agent", ""),
        "lang": data.get("lang") or request.headers.get("Accept-Language", ""),
        "tz": data.get("tz", ""),
        "screen": data.get("screen", ""),
    }
    device["hash"] = device_hash(device)
    return device


def add_trusted(db, user, device):
    record = dict(device)
    record["added_at"] = datetime.now().isoformat(timespec="seconds")
    db["users"].setdefault(user, {"trusted_devices": []})
    db["users"][user]["trusted_devices"].append(record)


# ендпоїнти
@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    user = (data.get("user") or "").strip()
    if not user:
        return jsonify(error="Потрібне поле 'user'"), 400

    device = build_device(data)

    with _lock:
        db = load_db()

        if user not in db["users"] or not db["users"][user]["trusted_devices"]:
            add_trusted(db, user, device)
            save_db(db)
            audit(user, device["ip"], None, "new_user_device_added")
            return jsonify(status="new_device_added",
                           message="Перший вхід: пристрій додано до бази",
                           device_hash=device["hash"])

        trusted = db["users"][user]["trusted_devices"]
        sim = best_similarity(device, trusted)

        if sim >= THRESHOLD:
            audit(user, device["ip"], sim, "access_granted")
            return jsonify(status="access_granted",
                           message="Знайомий пристрій, вхід дозволено",
                           similarity=sim)

        _pending[user] = device
        send_mfa_code(user, purpose="device_verification")
        notify_new_device(user, device)
        audit(user, device["ip"], sim, "mfa_required")
        return jsonify(status="mfa_required",
                       message="Підозрілий пристрій. Введіть код з MFA "
                               "через /verify-device-code",
                       similarity=sim), 401


@app.post("/verify-device-code")
def verify_device_code():
    data = request.get_json(silent=True) or {}
    user = (data.get("user") or "").strip()
    code = str(data.get("code") or "").strip()
    if not user or not code:
        return jsonify(error="Потрібні поля 'user' і 'code'"), 400

    with _lock:
        device = _pending.get(user)
        if device is None:
            return jsonify(error="Немає пристрою, що очікує підтвердження"), 400

        if not verify_mfa_code(user, code):
            audit(user, device["ip"], None, "mfa_failed")
            return jsonify(status="rejected",
                           message="Код невірний або прострочений, вхід відхилено"), 403

        db = load_db()
        add_trusted(db, user, device)
        save_db(db)
        _pending.pop(user, None)
        audit(user, device["ip"], None, "device_trusted")
        return jsonify(status="device_verified",
                       message="Пристрій підтверджено",
                       device_hash=device["hash"])


@app.get("/stats/<user>")
def stats(user):
    """Дод. завдання: довірені пристрої користувача."""
    db = load_db()
    devices = db["users"].get(user, {}).get("trusted_devices", [])
    return jsonify(user=user, trusted_count=len(devices), devices=devices)


if __name__ == "__main__":
    app.run(debug=True, port=5000)