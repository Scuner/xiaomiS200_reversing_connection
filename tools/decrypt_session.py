"""
Work out the data-channel encryption scheme from a captured session.

Session keys are derived from the token plus the two randoms taken from the
btsnoop capture, so this runs entirely offline — no scale needed. It brute
forces where the counter and the IV sit inside the 12-byte nonce until AES-CCM
authenticates.

The answer for the S200 turned out to be:
    key = dev_key, 4-byte tag, no AAD,
    nonce = dev_iv(4) + zeros(4) + counter LE(2) + zeros(2)

Feed it dialog.txt produced by parse_btsnoop.py.
"""
import re

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TOKEN = bytes.fromhex("PUT_YOUR_TOKEN_HERE_24_HEX")
APP_RANDOM = bytes.fromhex("29fc9b2e8459f003d55d6c9d902d636f")
DEV_RANDOM = bytes.fromhex("30d4349d3a0d0fbd2fa1f70fd968f4d9")

salt = APP_RANDOM + DEV_RANDOM
derived = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
               info=b"mible-login-info", backend=default_backend()).derive(TOKEN)
DEV_KEY, APP_KEY = derived[0:16], derived[16:32]
DEV_IV, APP_IV = derived[32:36], derived[36:40]
print(f"dev_key={DEV_KEY.hex()} dev_iv={DEV_IV.hex()}")
print(f"app_key={APP_KEY.hex()} app_iv={APP_IV.hex()}\n")

# ── collect encrypted data-channel packets from the parsed dialogue ──
pkts = []
for line in open("dialog.txt", encoding="utf-8", errors="replace"):
    m = re.match(r"(<<<|>>>) h=0x0022 (?:NOTIFY|WRITE_CMD)\s+([0-9a-f]+)", line.strip())
    if not m:
        continue
    d = bytes.fromhex(m.group(2))
    if d[:3] == bytes.fromhex("000002") and len(d) > 6:
        cnt = int.from_bytes(d[4:6], "little")
        pkts.append((m.group(1), cnt, d[4:6], d[6:]))

print(f"encrypted packets from the scale: {len(pkts)}")
if not pkts:
    raise SystemExit("nothing to decrypt")
for a, c, _, ct in pkts[:3]:
    print(f"  {a} counter={c} ct={ct.hex()}")
print()


def nonces(iv: bytes, cnt_raw: bytes, cnt_int: int):
    """Every plausible way of laying an IV and a counter into 12 bytes."""
    encs = {
        "cnt2le": cnt_int.to_bytes(2, "little"),
        "cnt2be": cnt_int.to_bytes(2, "big"),
        "cnt4le": cnt_int.to_bytes(4, "little"),
        "cnt4be": cnt_int.to_bytes(4, "big"),
        "raw": cnt_raw,
    }
    for iv_off in (0, 4, 8):
        for ename, e in encs.items():
            for c_off in range(0, 13 - len(e)):
                if not (c_off + len(e) <= iv_off or iv_off + 4 <= c_off):
                    continue
                n = bytearray(12)
                n[iv_off:iv_off + 4] = iv
                n[c_off:c_off + len(e)] = e
                yield f"iv@{iv_off} {ename}@{c_off}", bytes(n)


AADS = {"none": None, "0x11": b"\x11", "empty": b""}

found = None
for key_name, key in (("dev_key", DEV_KEY), ("app_key", APP_KEY)):
    for iv_name, iv in (("dev_iv", DEV_IV), ("app_iv", APP_IV)):
        for label, nonce in nonces(iv, pkts[0][2], pkts[0][1]):
            for aad_name, aad in AADS.items():
                try:
                    pt = AESCCM(key, tag_length=4).decrypt(nonce, pkts[0][3], aad)
                except Exception:
                    continue
                print(f"*** MATCH: {key_name} + {iv_name} + {label} + aad={aad_name}")
                print(f"    plaintext: {pt.hex()}")
                found = (key, iv, label, aad)
                break
            if found:
                break
        if found:
            break
    if found:
        break

if not found:
    print("no scheme matched — widen the search space")
else:
    key, iv, label, aad = found
    print("\n=== decrypting the whole stream ===")
    for arrow, cnt, raw, ct in pkts:
        for lbl, nonce in nonces(iv, raw, cnt):
            if lbl != label:
                continue
            try:
                pt = AESCCM(key, tag_length=4).decrypt(nonce, ct, aad)
                printable = "".join(chr(b) if 32 <= b < 127 else "." for b in pt)
                print(f"{arrow} #{cnt:<4d} {pt.hex()}   |{printable}|")
            except Exception:
                print(f"{arrow} #{cnt:<4d} failed to decrypt")
