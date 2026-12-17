import os
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
import jwt
from flask import Flask, g, jsonify, request

app = Flask(__name__)

SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "dev-only-change-me-please-use-32+bytes")
ALGORITHM = "HS256"
TOKEN_LIFETIME_MINUTES = int(os.environ.get("JWT_LIFETIME_MIN", "15"))

USERS: dict[str, dict] = {}
_next_id = 1


def error(status: int, message: str):
    return jsonify({"error": message}), status


def create_token(user: dict, lifetime: timedelta | None = None) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]),
        "email": user["email"],
        "role": user["role"],
        "iat": now,
        "exp": now + (lifetime if lifetime is not None
                      else timedelta(minutes=TOKEN_LIFETIME_MINUTES)),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def token_required(view):

    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization")
        if not header:
            return error(401, "Missing Authorization header")

        parts = header.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return error(401, "Invalid Authorization header format. Use: Bearer <token>")

        token = parts[1]
        try:
            payload = jwt.decode(
                token,
                SECRET_KEY,
                algorithms=[ALGORITHM],
                options={"require": ["sub", "email", "role", "iat", "exp"]},
            )
        except jwt.ExpiredSignatureError:
            return error(401, "Token has expired")
        except jwt.InvalidSignatureError:
            return error(401, "Invalid token signature (token was modified or forged)")
        except jwt.InvalidTokenError as exc:
            return error(401, f"Invalid token: {exc}")

        user = next((u for u in USERS.values() if str(u["id"]) == payload["sub"]), None)
        if user is None:
            return error(401, "User no longer exists")

        g.user = user
        g.claims = payload
        return view(*args, **kwargs)

    return wrapper


def role_required(role: str):
    def decorator(view):
        @wraps(view)
        @token_required
        def wrapper(*args, **kwargs):
            if g.claims.get("role") != role:
                return error(403, "Forbidden: insufficient permissions")
            return view(*args, **kwargs)

        return wrapper

    return decorator


@app.post("/register")
def register():
    global _next_id
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if "@" not in email or len(password) < 6:
        return error(400, "Valid email and password (min 6 chars) are required")
    if email in USERS:
        return error(409, "User already exists")

    role = data.get("role", "user")
    if role not in ("user", "admin"):
        return error(400, "role must be 'user' or 'admin'")

    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    USERS[email] = {
        "id": _next_id,
        "email": email,
        "password_hash": password_hash,
        "role": role,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _next_id += 1
    return jsonify({"message": "User registered", "id": USERS[email]["id"],
                    "email": email, "role": role}), 201


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    user = USERS.get(email)
    if user is None or not bcrypt.checkpw(password.encode(), user["password_hash"]):
        return error(401, "Invalid email or password")

    return jsonify({"access_token": create_token(user), "token_type": "bearer"})


@app.get("/me")
@token_required
def me():
    u = g.user
    return jsonify({
        "id": u["id"],
        "email": u["email"],
        "role": u["role"],
        "created_at": u["created_at"],
        "token_expires_at": datetime.fromtimestamp(g.claims["exp"], timezone.utc).isoformat(),
    })


@app.get("/admin")
@role_required("admin")
def admin():
    return jsonify({"message": f"Welcome, admin {g.user['email']}!",
                    "total_users": len(USERS)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)