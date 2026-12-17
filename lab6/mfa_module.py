import hmac
import secrets
import time

CODE_TTL = 300      
MAX_ATTEMPTS = 5

_codes = {}         


def send_mfa_code(user, purpose="device_verification"):
    code = f"{secrets.randbelow(10**6):06d}"
    _codes[user] = {
        "code": code,
        "purpose": purpose,
        "expires": time.time() + CODE_TTL,
        "attempts": 0,
    }
    print(f"[MFA] Код для {user} ({purpose}): {code}")
    return True


def verify_mfa_code(user, code):
    rec = _codes.get(user)
    if rec is None:
        return False
    if time.time() > rec["expires"]:
        del _codes[user]
        return False
    rec["attempts"] += 1
    if rec["attempts"] > MAX_ATTEMPTS:
        del _codes[user]
        return False
    if hmac.compare_digest(rec["code"], str(code).strip()):
        del _codes[user]          # код одноразовий
        return True
    return False