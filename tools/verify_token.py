"""
Offline check: is the Xiaomi cloud TOKEN really the Mi BLE login token?

Takes a real login exchange captured with btsnoop (two randoms and two HMACs)
and recomputes them with a candidate token. If they match, the token is the
right one and no registration is needed — you can simply log in.

The values below are an example capture; replace them with your own from
parse_btsnoop.py if you want to verify against your device.

Usage:  python verify_token.py <TOKEN_HEX>
"""
import sys

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ── from btsnoop: the login right after registration ──
APP_RANDOM = bytes.fromhex("29fc9b2e8459f003d55d6c9d902d636f")
DEV_RANDOM = bytes.fromhex("30d4349d3a0d0fbd2fa1f70fd968f4d9")
DEV_INFO   = bytes.fromhex("c9c32c6104d1189a9c5091d8036f2da76a89b453b61bc66574a5b1c21c6f13b5")
APP_INFO   = bytes.fromhex("2f5a86d33349f0c42702b600eda0656f960fe535207cd388f51822131904d9fd")


def hmac256(key, data):
    h = HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def check(token: bytes) -> bool:
    salt = APP_RANDOM + DEV_RANDOM
    salt_inv = DEV_RANDOM + APP_RANDOM

    derived = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
                   info=b"mible-login-info", backend=default_backend()).derive(token)
    dev_key, app_key = derived[0:16], derived[16:32]

    calc_app = hmac256(app_key, salt)
    calc_dev = hmac256(dev_key, salt_inv)

    ok_app = calc_app == APP_INFO
    ok_dev = calc_dev == DEV_INFO

    print(f"token: {token.hex()} ({len(token)} bytes)")
    print(f"  app HMAC:    {calc_app.hex()}")
    print(f"  from capture:{APP_INFO.hex()}   {'MATCH' if ok_app else 'no match'}")
    print(f"  device HMAC: {calc_dev.hex()}")
    print(f"  from capture:{DEV_INFO.hex()}   {'MATCH' if ok_dev else 'no match'}")
    return ok_app and ok_dev


if len(sys.argv) < 2:
    print(__doc__)
    sys.exit(1)

cands = []
for arg in sys.argv[1:]:
    h = arg.replace(":", "").replace(" ", "").strip()
    try:
        b = bytes.fromhex(h)
    except ValueError:
        print(f"skipping {arg!r}: not hex")
        continue
    cands.append(b)
    # in case the cloud hands back 16 bytes and only the first 12 are the token
    if len(b) > 12:
        cands.append(b[:12])

for c in cands:
    if check(c):
        print("\n*** TOKEN MATCHES — no registration needed, just log in ***")
        sys.exit(0)
    print()

print("no candidate matched")
