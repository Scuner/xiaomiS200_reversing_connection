"""
Read weight from a Xiaomi Smart Scale S200 directly over BLE.

Login uses the token from the Xiaomi cloud — no registration needed, and the
scale stays paired with Xiaomi Home and keeps working normally.

The protocol was captured from the Xiaomi Home app itself (btsnoop) and verified
on a live device. Data channel: AES-CCM, key dev_key, 4-byte tag, no AAD,
nonce = dev_iv(4) + zeros(4) + counter LE(2) + zeros(2).
"""
import asyncio
import sys

from bleak import BleakClient
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SCALE = "XX:XX:XX:XX:XX:XX"
TOKEN = bytes.fromhex("PUT_YOUR_TOKEN_HERE_24_HEX")

def u(h):
    return f"0000{h}-0000-1000-8000-00805f9b34fb"

UPNP, AVDTP = u("0010"), u("0019")
EXTRA = [u(h) for h in ("0005", "001a", "001b", "001c")]

CMD_LOGIN = bytes.fromhex("24000000")
RCV_RDY   = bytes.fromhex("00000101")
RCV_OK    = bytes.fromhex("00000100")
ACK_NEW   = bytes.fromhex("00000300")
LOGIN_OK  = bytes.fromhex("21000000")
LOGIN_ERR = bytes.fromhex("23000000")

APP_RANDOM = bytes.fromhex("29fc9b2e8459f003d55d6c9d902d636f")

q: asyncio.Queue = asyncio.Queue()
K = {}
VERBOSE = "-v" in sys.argv


def cb_for(uuid, label):
    def cb(_, data: bytearray):
        b = bytes(data)
        if VERBOSE:
            print(f"  <<< [{label}] {b.hex()}")
        q.put_nowait((uuid, label, b))
    return cb


async def recv(timeout=10.0):
    return await asyncio.wait_for(q.get(), timeout)


async def w(cl, uuid, data, note=""):
    if VERBOSE:
        print(f"  >>> [{uuid[4:8]}] {data.hex()}" + (f"   {note}" if note else ""))
    await cl.write_gatt_char(uuid, data, response=False)


async def recv_block(cl, expect=None, timeout=15.0):
    """
    Receive a block. The scale speaks two framing styles; support both:
      modern — 000002<type> + all data in one packet, ack with 00000300
      legacy — announce 000000<type><frames:2>, then 'NNNN + data' frames,
               acks 00000101 (ready) and 00000100 (received)
    """
    while True:
        uuid, label, d = await recv(timeout)

        if d[:3] == bytes.fromhex("000002"):
            typ, payload = d[3], d[4:]
            await w(cl, uuid, ACK_NEW, f"ack block 0x{typ:02x}")
            if expect is None or typ == expect:
                return uuid, typ, payload
            print(f"      (expected 0x{expect:02x}, got 0x{typ:02x})")

        elif len(d) == 6 and d[:3] == bytes.fromhex("000000"):
            typ, frames = d[3], d[4] + 0x100 * d[5]
            print(f"      announce: type 0x{typ:02x}, {frames} frame(s)")
            await w(cl, uuid, RCV_RDY, "ready")
            buf = b""
            while True:
                _, _, f = await recv(timeout)
                buf += f[2:]
                if f[0] + 0x100 * f[1] >= frames:
                    break
            await w(cl, uuid, RCV_OK, "received")
            if expect is None or typ == expect:
                return uuid, typ, buf
            print(f"      (expected 0x{expect:02x}, got 0x{typ:02x})")

        elif d in (RCV_OK, RCV_RDY):
            continue
        else:
            if d in (LOGIN_OK, LOGIN_ERR):
                q.put_nowait((uuid, label, d))
                return uuid, 0xFF, d


async def send_block(cl, type_byte, payload, timeout=15.0):
    """Send a block: announce 000000<type>0100, then one frame 0100 + data."""
    await w(cl, AVDTP, bytes([0, 0, 0, type_byte, 1, 0]), f"announce 0x{type_byte:02x}")
    _, _, d = await recv(timeout)
    if d != RCV_RDY:
        raise RuntimeError(f"expected RCV_RDY, got {d.hex()}")
    await w(cl, AVDTP, bytes([1, 0]) + payload, "data in one frame")
    _, _, d = await recv(timeout)
    if d != RCV_OK:
        raise RuntimeError(f"expected RCV_OK, got {d.hex()}")


def hmac256(key, data):
    h = HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def decrypt(payload):
    """payload = counter LE(2) + ciphertext. Returns plaintext or None."""
    if len(payload) < 7:
        return None
    cnt, ct = payload[:2], payload[2:]
    nonce = K["dev_iv"] + b"\x00" * 4 + cnt + b"\x00" * 2
    try:
        return AESCCM(K["dev_key"], tag_length=4).decrypt(nonce, ct, None)
    except Exception:
        return None


def parse(pt: bytes):
    """Pull weight and text fields out of a decrypted packet."""
    out = []
    # live weight: ... 02 30 <weight LE16>
    i = pt.find(b"\x02\x30")
    while i != -1:
        if i + 4 <= len(pt):
            raw = int.from_bytes(pt[i + 2:i + 4], "little")
            if 0 < raw < 30000:
                out.append(("weight", raw / 100.0))
        i = pt.find(b"\x02\x30", i + 1)
    # strings: <length> a0 <ascii>
    i = pt.find(b"\xa0")
    while i != -1:
        if i >= 1:
            ln = pt[i - 1]
            s = pt[i + 1:i + 1 + ln]
            if len(s) == ln and all(32 <= b < 127 for b in s):
                out.append(("text", s.decode()))
        i = pt.find(b"\xa0", i + 1)
    return out


async def session():
    def on_disc(_):
        print("  scale disconnected")

    async with BleakClient(SCALE, timeout=20, disconnected_callback=on_disc) as cl:
        print("connected, logging in...")
        await cl.start_notify(UPNP, cb_for(UPNP, "UPNP"))
        await cl.start_notify(AVDTP, cb_for(AVDTP, "AVDTP"))
        for x in EXTRA:
            try:
                await cl.start_notify(x, cb_for(x, x[4:8]))
            except Exception:
                pass

        await w(cl, UPNP, CMD_LOGIN, "CMD_LOGIN")
        await send_block(cl, 0x0B, APP_RANDOM)

        _, _, dev_random = await recv_block(cl, expect=0x0D)
        salt, salt_inv = APP_RANDOM + dev_random, dev_random + APP_RANDOM
        d = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
                 info=b"mible-login-info", backend=default_backend()).derive(TOKEN)
        K.update(dev_key=d[0:16], app_key=d[16:32], dev_iv=d[32:36], app_iv=d[36:40])

        _, _, dev_info = await recv_block(cl, expect=0x0C)
        if dev_info != hmac256(K["dev_key"], salt_inv):
            raise RuntimeError("device HMAC mismatch — wrong token")

        await send_block(cl, 0x0A, hmac256(K["app_key"], salt))

        while True:
            _, _, m = await recv(20.0)
            if m == LOGIN_OK:
                break
            if m == LOGIN_ERR:
                raise RuntimeError("login rejected")

        print("LOGGED IN. Step on the scale.\n")

        last = None
        while True:
            uuid, typ, payload = await recv_block(cl, timeout=180.0)
            pt = decrypt(payload)
            if pt is None:
                if VERBOSE:
                    print(f"  [{uuid[4:8]}] type 0x{typ:02x}: {payload.hex()}")
                continue
            if VERBOSE:
                print(f"  decrypted: {pt.hex()}")
            for kind, val in parse(pt):
                if kind == "weight":
                    if val != last:
                        last = val
                        print(f"  weight: {val:6.2f} kg")
                else:
                    if "," in val and val.count(",") >= 3:
                        f = val.split(",")
                        print(f"\n*** MEASUREMENT COMPLETE: {int(f[2]) / 100:.2f} kg "
                              f"(record {f[0]}, ts {f[-1]}) ***\n")
                    else:
                        print(f"  device: {val}")


async def runner():
    import time
    deadline = time.time() + 300
    while time.time() < deadline:
        while not q.empty():
            q.get_nowait()
        try:
            await session()
        except Exception as e:
            print(f"  !! {type(e).__name__}: {e}")
        await asyncio.sleep(2)


print("=== Xiaomi Scale S200 weight reader ===\n")
asyncio.run(runner())
