import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys

ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT = 1, 2, 3
ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE, ACCESS_CHALLENGE = 4, 5, 11

CODE_NAMES = {
    ACCESS_REQUEST: "Access-Request", ACCESS_ACCEPT: "Access-Accept",
    ACCESS_REJECT: "Access-Reject", ACCOUNTING_REQUEST: "Accounting-Request",
    ACCOUNTING_RESPONSE: "Accounting-Response", ACCESS_CHALLENGE: "Access-Challenge",
}
ATTR_NAMES = {
    1: "User-Name", 2: "User-Password", 4: "NAS-IP-Address", 5: "NAS-Port",
    18: "Reply-Message", 40: "Acct-Status-Type", 44: "Acct-Session-Id",
    64: "Tunnel-Type", 65: "Tunnel-Medium-Type", 80: "Message-Authenticator",
    81: "Tunnel-Private-Group-Id",
}
ACCT_STATUS = {"start": 1, "stop": 2, "interim": 3}


# побудова пакета
def attr(attr_type: int, value: bytes) -> bytes:
    """Атрибут RADIUS = Type(1) | Length(1) | Value. Length включає 2 байти заголовка."""
    if len(value) > 253:
        raise ValueError("значення атрибута задовге")
    return struct.pack("!BB", attr_type, len(value) + 2) + value


def encrypt_password(password: bytes, secret: bytes, request_auth: bytes) -> bytes:
    """
    Приховування User-Password (RFC 2865, §5.2):
        b1 = MD5(secret + RequestAuthenticator);  c1 = p1 XOR b1
        b2 = MD5(secret + c1);                    c2 = p2 XOR b2 ...
    Пароль доповнюється нулями до кратності 16 байт. Саме тому shared secret критичний:
    без нього пароль з пакета не відновити.
    """
    password = password or b"\x00"
    if len(password) > 128:
        raise ValueError("пароль довший за 128 байт")
    password += b"\x00" * (-len(password) % 16)
    out, prev = b"", request_auth
    for i in range(0, len(password), 16):
        block = hashlib.md5(secret + prev).digest()
        prev = bytes(p ^ b for p, b in zip(password[i:i + 16], block))
        out += prev
    return out


def build_access_request(user: str, password: str, secret: bytes, ident: int, req_auth: bytes) -> bytes:
    attrs = (
        attr(1, user.encode())
        + attr(2, encrypt_password(password.encode(), secret, req_auth))
        + attr(4, socket.inet_aton("127.0.0.1"))   # NAS-IP-Address
        + attr(5, struct.pack("!I", 0))            # NAS-Port
    )
    ma_zero = attr(80, b"\x00" * 16)
    length = 20 + len(attrs) + len(ma_zero)
    header = struct.pack("!BBH", ACCESS_REQUEST, ident, length) + req_auth
    ma = hmac.new(secret, header + attrs + ma_zero, hashlib.md5).digest()
    return header + attrs + attr(80, ma)


def build_accounting_request(user: str, status: int, session: str, secret: bytes, ident: int) -> bytes:
    attrs = (
        attr(1, user.encode())
        + attr(40, struct.pack("!I", status))      # Acct-Status-Type
        + attr(44, session.encode())               # Acct-Session-Id
        + attr(4, socket.inet_aton("127.0.0.1"))
    )
    length = 20 + len(attrs)
    header = struct.pack("!BBH", ACCOUNTING_REQUEST, ident, length)
    # Request Authenticator для Accounting = MD5(Code+ID+Length + 16 нулів + Attrs + secret)
    req_auth = hashlib.md5(header + b"\x00" * 16 + attrs + secret).digest()
    return header + req_auth + attrs


# розбір / перевірка
def parse_attrs(data: bytes):
    pos, res = 0, []
    while pos + 2 <= len(data):
        t, l = data[pos], data[pos + 1]
        if l < 2 or pos + l > len(data):
            raise ValueError("пошкоджений атрибут")
        res.append((t, data[pos + 2:pos + l]))
        pos += l
    return res


def fmt_value(t: int, v: bytes) -> str:
    if t in (1, 18, 44, 81):
        return v.decode(errors="replace")
    if t == 4 and len(v) == 4:
        return socket.inet_ntoa(v)
    if t in (5, 40, 64, 65) and len(v) == 4:
        return str(struct.unpack("!I", v)[0])
    return v.hex()


def dump(title: str, pkt: bytes):
    code, ident, length = struct.unpack("!BBH", pkt[:4])
    print(f"--- {title} ({len(pkt)} байт) ---")
    print(f"  Code          = {code} ({CODE_NAMES.get(code, '?')})")
    print(f"  Identifier    = {ident}")
    print(f"  Length        = {length}")
    print(f"  Authenticator = {pkt[4:20].hex()}")
    for t, v in parse_attrs(pkt[20:length]):
        shown = "<зашифровано>" if t == 2 else fmt_value(t, v)
        print(f"  Attr {t:>3} {ATTR_NAMES.get(t, '?'):<24} len={len(v) + 2:<3} {shown}")
    print("  HEX:", pkt.hex())


def verify_response(resp: bytes, req_auth: bytes, secret: bytes) -> bool:
    """Response Authenticator = MD5(Code+ID+Length + RequestAuthenticator + Attrs + secret)."""
    code, ident, length = struct.unpack("!BBH", resp[:4])
    attrs = resp[20:length]
    expected = hashlib.md5(resp[:4] + req_auth + attrs + secret).digest()
    return hmac.compare_digest(expected, resp[4:20])


def verify_message_authenticator(resp: bytes, req_auth: bytes, secret: bytes):
    length = struct.unpack("!H", resp[2:4])[0]
    pos, attrs = 20, bytearray(resp[20:length])
    for t, v in parse_attrs(bytes(attrs)):
        if t == 80:
            idx = bytes(attrs).find(attr(80, v))
            attrs[idx + 2:idx + 18] = b"\x00" * 16
            mac = hmac.new(secret, resp[:4] + req_auth + bytes(attrs), hashlib.md5).digest()
            return hmac.compare_digest(mac, v)
    return None


# головна логіка
def main() -> int:
    ap = argparse.ArgumentParser(description="Мінімальний RADIUS-клієнт для ЛР №8")
    ap.add_argument("user")
    ap.add_argument("password", help="пароль (для --acct можна '-')")
    ap.add_argument("-s", "--server", default="127.0.0.1")
    ap.add_argument("-p", "--port", type=int, help="за замовчуванням 1812 (auth) або 1813 (acct)")
    ap.add_argument("-k", "--secret", default="testing123", help="shared secret")
    ap.add_argument("--acct", choices=ACCT_STATUS, help="надіслати Accounting-Request замість Access-Request")
    ap.add_argument("-t", "--timeout", type=float, default=3.0)
    ap.add_argument("-r", "--retries", type=int, default=3)
    ap.add_argument("-v", "--verbose", action="store_true", help="показати структуру пакетів")
    a = ap.parse_args()

    secret = a.secret.encode()
    port = a.port or (1813 if a.acct else 1812)
    ident = os.urandom(1)[0]
    req_auth = os.urandom(16)

    if a.acct:
        pkt = build_accounting_request(a.user, ACCT_STATUS[a.acct], "lab8-session-1", secret, ident)
        req_auth = pkt[4:20]
    else:
        pkt = build_access_request(a.user, a.password, secret, ident, req_auth)

    if a.verbose:
        dump("Запит", pkt)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(a.timeout)
    resp = None
    for attempt in range(1, a.retries + 1):
        sock.sendto(pkt, (a.server, port))
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            print(f"[спроба {attempt}/{a.retries}] немає відповіді за {a.timeout} с", file=sys.stderr)
            continue
        if len(data) >= 20 and data[1] == ident:
            resp = data
            break
    if resp is None:
        print("ПОМИЛКА: сервер не відповів. Типові причини: неправильний shared secret, "
              "клієнт (NAS) не доданий у clients.conf, порт 1812/1813 закритий.", file=sys.stderr)
        return 2

    if a.verbose:
        dump("Відповідь", resp)

    code = resp[0]
    if not verify_response(resp, req_auth, secret):
        print("ПОМИЛКА: Response Authenticator невірний — shared secret не збігається.", file=sys.stderr)
        return 2
    ma_ok = verify_message_authenticator(resp, req_auth, secret)
    if ma_ok is False:
        print("ПОПЕРЕДЖЕННЯ: Message-Authenticator у відповіді не пройшов перевірку.", file=sys.stderr)

    print(f"Результат: {CODE_NAMES.get(code, code)}")
    length = struct.unpack("!H", resp[2:4])[0]
    for t, v in parse_attrs(resp[20:length]):
        if t != 80:
            print(f"  {ATTR_NAMES.get(t, t)} = {fmt_value(t, v)}")
    return {ACCESS_ACCEPT: 0, ACCOUNTING_RESPONSE: 0, ACCESS_REJECT: 1}.get(code, 2)


if __name__ == "__main__":
    sys.exit(main())
