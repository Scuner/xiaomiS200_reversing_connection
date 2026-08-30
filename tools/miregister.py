"""
Standard Auth registration against a Xiaomi Smart Scale S200.

KEEP IN MIND: you almost certainly do not need this. The TOKEN from the Xiaomi
cloud is already the login token — use miscale.py instead. This script is kept
because it documents the dead end and the exact point where the S200 diverges
from every published implementation.

The key exchange completes fine, but writing the DID is refused: the modern
firmware wants CMD_AUTH before the DID and then an X.509 certificate block
(type 0x07) chained "Mijia Root -> Mijia Cloud", which we cannot forge.

Two modes:
  no flags   — PROBE: goes as far as the public key exchange and stops,
               changing NOTHING on the scale.
  --commit   — full attempt: sends the DID and the confirmation.
               May overwrite the Xiaomi Home pairing.
  --skip / --force / --patient — variants of the DID step that were tried.

Protocol reproduced from dnandha/miauth (AGPL); only the transport was moved
from bluepy (Linux) to bleak (Windows).
"""
import asyncio
import sys
import time

from bleak import BleakClient
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SCALE = "XX:XX:XX:XX:XX:XX"
UPNP  = "00000010-0000-1000-8000-00805f9b34fb"
AVDTP = "00000019-0000-1000-8000-00805f9b34fb"

CMD_GET_INFO  = bytes.fromhex("a2000000")
CMD_SET_KEY   = bytes.fromhex("15000000")
CMD_AUTH      = bytes.fromhex("13000000")
CMD_SEND_DATA = bytes.fromhex("000000030400")
CMD_SEND_DID  = bytes.fromhex("000000000200")

RCV_RDY  = bytes.fromhex("00000101")
RCV_OK   = bytes.fromhex("00000100")
RCV_TOUT = bytes.fromhex("000001050100")
RCV_ERR  = bytes.fromhex("000001050300")

CFM_REGISTER_OK  = bytes.fromhex("11000000")
CFM_REGISTER_ERR = bytes.fromhex("12000000")

AUTH_ERRORS = {
    bytes.fromhex("e0000000"): "not registered",
    bytes.fromhex("e1000000"): "ALREADY REGISTERED",
    bytes.fromhex("e2000000"): "repeat login",
    bytes.fromhex("e3000000"): "invalid OOB",
}

COMMIT = "--commit" in sys.argv
VARIANT = "normal"
for _v in ("skip", "force", "patient"):
    if f"--{_v}" in sys.argv:
        VARIANT = _v

q: asyncio.Queue = asyncio.Queue()
T0 = 0.0


def el():
    return f"{time.time() - T0:5.1f}s"


def mk_cb(label):
    def cb(_, data: bytearray):
        b = bytes(data)
        print(f"  <<< [{label}] {b.hex()}")
        q.put_nowait((label, b))
    return cb


async def recv(timeout=8.0):
    label, data = await asyncio.wait_for(q.get(), timeout)
    if data in AUTH_ERRORS:
        raise RuntimeError(f"scale returned an error: {AUTH_ERRORS[data]}")
    if data in (RCV_TOUT, RCV_ERR):
        raise RuntimeError(f"scale returned {data.hex()}")
    return data


async def send(cl, ch, data, what=""):
    print(f"  >>> [{'UPNP' if ch == UPNP else 'AVDTP'}] {data.hex()}" + (f"   {what}" if what else ""))
    await cl.write_gatt_char(ch, data, response=False)


async def recv_parcel(cl, first):
    """Receive a multi-frame block; `first` is the announce with the frame count."""
    expected = first[4] + 0x100 * first[5]
    print(f"      expecting {expected} frame(s)")
    await send(cl, AVDTP, RCV_RDY, "ready")
    buf = b""
    while True:
        d = await recv()
        frm = d[0] + 0x100 * d[1]
        buf += d[2:]
        if frm >= expected:
            await send(cl, AVDTP, RCV_OK, "received")
            return buf


async def write_chunks(cl, data):
    for i in range(0, len(data), 18):
        chunk = bytes([i // 18 + 1, 0]) + data[i:i + 18]
        await cl.write_gatt_char(AVDTP, chunk, response=False)
    print(f"      sent {len(data)} bytes")


async def send_parcel(cl, data):
    d = await recv()
    if d != RCV_RDY:
        raise RuntimeError(f"expected RCV_RDY, got {d.hex()}")
    await write_chunks(cl, data)
    d = await recv()
    if d != RCV_OK:
        raise RuntimeError(f"expected RCV_OK, got {d.hex()}")


async def send_parcel_retry(cl, announce, data, tries=4, timeout=15.0):
    """Same, with retries: the scale runs on batteries and dozes off."""
    for attempt in range(1, tries + 1):
        await send(cl, AVDTP, announce, f"announce (attempt {attempt})")
        try:
            d = await recv(timeout)
        except (asyncio.TimeoutError, TimeoutError):
            print(f"      no answer (connected={cl.is_connected}), retrying...")
            if not cl.is_connected:
                raise RuntimeError("the scale dropped us after the key exchange")
            continue
        if d != RCV_RDY:
            raise RuntimeError(f"expected RCV_RDY, got {d.hex()}")
        await write_chunks(cl, data)
        d = await recv(timeout)
        if d != RCV_OK:
            raise RuntimeError(f"expected RCV_OK, got {d.hex()}")
        return
    raise RuntimeError("the scale never answered the announce")


async def main():
    print("=== S200 Standard Auth registration ===")
    print("mode:", "FULL REGISTRATION (--commit)" if COMMIT else "PROBE (scale untouched)")
    print()

    def on_disc(_):
        print("  !!! THE SCALE CLOSED THE CONNECTION")

    async with BleakClient(SCALE, timeout=20, disconnected_callback=on_disc) as cl:
        print(f"connected [{el()}]\n")
        await cl.start_notify(UPNP, mk_cb("UPNP"))
        await cl.start_notify(AVDTP, mk_cb("AVDTP"))
        for h in ("0005", "001a", "001b", "001c"):
            try:
                await cl.start_notify(f"0000{h}-0000-1000-8000-00805f9b34fb", mk_cb(f"0x{h}"))
            except Exception:
                pass

        # 1. ask the device for its DID
        print(f"[1] requesting the device DID [{el()}]")
        await send(cl, UPNP, CMD_GET_INFO, "CMD_GET_INFO")
        first = await recv()
        if first[:4] != bytes.fromhex("00000000"):
            raise RuntimeError(f"unexpected reply: {first.hex()}")
        raw = await recv_parcel(cl, first)
        remote_info = raw[4:]
        print(f"      raw block: {raw.hex()}")
        print(f"      DID ({len(remote_info)} bytes): {remote_info.hex()}")
        try:
            print(f"      DID as text: {remote_info.rstrip(chr(0).encode()).decode()}")
        except Exception:
            pass
        if len(remote_info) != 20:
            print(f"      WARNING: expected 20 bytes, got {len(remote_info)}")

        # 2. ECDH public key exchange
        print(f"\n[2] public key exchange (SECP256R1) [{el()}]")
        priv = ec.generate_private_key(ec.SECP256R1(), default_backend())
        my_pub = priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]
        print(f"      our public key: {my_pub.hex()}")

        await send(cl, UPNP, CMD_SET_KEY, "CMD_SET_KEY")
        await send(cl, AVDTP, CMD_SEND_DATA, "about to send the key")
        await send_parcel(cl, my_pub)

        first = await recv()
        remote_key = await recv_parcel(cl, first)
        print(f"      scale key ({len(remote_key)} bytes): {remote_key.hex()}")

        # 3. derive
        print(f"\n[3] deriving the shared secret [{el()}]")
        shared = priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), b"\x04" + remote_key))
        derived = HKDF(algorithm=hashes.SHA256(), length=64, salt=None,
                       info=b"mible-setup-info", backend=default_backend()).derive(shared)
        token, bind_key, a = derived[0:12], derived[12:28], derived[28:44]
        print(f"      shared secret: {shared.hex()}")
        print(f"      TOKEN:    {token.hex()}")
        print(f"      BIND_KEY: {bind_key.hex()}")

        if not COMMIT:
            print("\n=== PROBE FINISHED SUCCESSFULLY ===")
            print("The scale completed the whole key exchange. Nothing was committed;")
            print("the scale is unchanged. To commit, pass --commit")
            return False

        # 4. commit the registration
        print(f"\n[4] committing the registration [{el()}]")
        did_ct = AESCCM(a, tag_length=4).encrypt(
            bytes(range(16, 28)), remote_info, b"devID")
        print(f"      encrypted DID: {did_ct.hex()}  (variant: {VARIANT})")

        if VARIANT == "patient":
            # one announce and a long wait: retries seem to reset the scale's state
            await send(cl, AVDTP, CMD_SEND_DID, "DID announce (once, waiting 45s)")
            d = await recv(45.0)
            print(f"      got: {d.hex()}")
            if d != RCV_RDY:
                raise RuntimeError(f"expected RCV_RDY, got {d.hex()}")
            await write_chunks(cl, did_ct)
            d = await recv(30.0)
            print(f"      reply to frames: {d.hex()}")
            if d != RCV_OK:
                raise RuntimeError(f"expected RCV_OK, got {d.hex()}")
        elif VARIANT == "skip":
            # the scale is already activated and knows its DID — do not write it
            print("      not sending the DID, going straight to confirmation")
        elif VARIANT == "force":
            # announce and push the frames without waiting for RCV_RDY
            await send(cl, AVDTP, CMD_SEND_DID, "DID announce")
            try:
                print(f"      reply to announce: {(await recv(3.0)).hex()}")
            except (asyncio.TimeoutError, TimeoutError):
                print("      no RCV_RDY — sending the frames anyway")
            await write_chunks(cl, did_ct)
            try:
                print(f"      reply to frames: {(await recv(5.0)).hex()}")
            except (asyncio.TimeoutError, TimeoutError):
                print("      no acknowledgement of the frames")
        else:
            await send_parcel_retry(cl, CMD_SEND_DID, did_ct, tries=2, timeout=5.0)

        await send(cl, UPNP, CMD_AUTH, "CMD_AUTH")
        d = await recv(10.0)
        if d == CFM_REGISTER_OK:
            print(f"\n=== REGISTRATION SUCCEEDED [{el()}] ===")
            with open("token.bin", "wb") as f:
                f.write(token)
            with open("bindkey.bin", "wb") as f:
                f.write(bind_key)
            print(f"TOKEN:    {token.hex()}")
            print(f"BIND_KEY: {bind_key.hex()}")
            print("saved to token.bin / bindkey.bin")
            return True
        elif d == CFM_REGISTER_ERR:
            print("\n=== REGISTRATION REJECTED by the scale ===")
        else:
            print(f"\n=== unexpected reply: {d.hex()} ===")
        return False


async def runner():
    global T0
    deadline = time.time() + 240
    n = 0
    while time.time() < deadline:
        n += 1
        while not q.empty():
            q.get_nowait()
        T0 = time.time()
        print(f"\n########## ATTEMPT {n} ##########")
        try:
            if await main():
                return
        except Exception as e:
            print(f"  !! {type(e).__name__}: {e}")
        await asyncio.sleep(1.5)
    print("\ntime is up, registration did not succeed")


asyncio.run(runner())
