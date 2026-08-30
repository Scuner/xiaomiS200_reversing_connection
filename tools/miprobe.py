"""
Harmless probe of the S200's Standard Auth state.

Changes nothing and re-pairs nothing: it only asks the scale for its state with
CMD_GET_INFO and prints whatever comes back. Useful as a first contact check.

Opcodes and characteristic roles come from dnandha/miauth.
"""
import asyncio

from bleak import BleakClient, BleakScanner

SCALE = "XX:XX:XX:XX:XX:XX"

UPNP  = "00000010-0000-1000-8000-00805f9b34fb"   # control point
AVDTP = "00000019-0000-1000-8000-00805f9b34fb"   # standard auth
EXTRA = [f"0000{h}-0000-1000-8000-00805f9b34fb" for h in ("0005", "001a", "001b", "001c")]

CMD_GET_INFO = bytes.fromhex("a2000000")

NAMES = {
    "a2000000": "CMD_GET_INFO",
    "15000000": "CMD_SET_KEY",
    "24000000": "CMD_LOGIN",
    "13000000": "CMD_AUTH",
    "00000101": "RCV_RDY",
    "00000100": "RCV_OK",
    "000001050100": "RCV_TOUT",
    "000001050300": "RCV_ERR",
    "11000000": "CFM_REGISTER_OK",
    "12000000": "CFM_REGISTER_ERR",
    "21000000": "CFM_LOGIN_OK",
    "23000000": "CFM_LOGIN_ERR",
    "e0000000": "ERROR: not registered",
    "e1000000": "ERROR: already registered",
    "e2000000": "ERROR: repeat login",
    "e3000000": "ERROR: invalid OOB",
}

log = []


def mk_cb(label):
    def cb(_, data: bytearray):
        h = bytes(data).hex()
        name = NAMES.get(h, "")
        print(f"  <<< [{label}] {h}" + (f"   = {name}" if name else ""), flush=True)
        log.append((label, h, name))
    return cb


async def main():
    print("looking for the scale...")
    dev = await BleakScanner.find_device_by_address(SCALE, timeout=25)
    if not dev:
        print("NOT FOUND. Bring the scale closer and step on it to wake it.")
        return
    print(f"found: {dev.name} / {dev.address}\nconnecting...")

    async with BleakClient(dev, timeout=30) as cl:
        print("connected.\n")

        for u, label in [(UPNP, "UPNP/0x0010"), (AVDTP, "AVDTP/0x0019")]:
            try:
                await cl.start_notify(u, mk_cb(label))
                print(f"subscribed to {label}: OK")
            except Exception as e:
                print(f"subscribe {label}: FAILED {type(e).__name__}: {e}")

        for u in EXTRA:
            short = u[4:8]
            try:
                await cl.start_notify(u, mk_cb(f"0x{short}"))
                print(f"subscribed to 0x{short}: OK")
            except Exception as e:
                print(f"subscribe 0x{short}: skipped ({type(e).__name__})")

        print(f"\n>>> sending CMD_GET_INFO ({CMD_GET_INFO.hex()}) to UPNP\n")
        await cl.write_gatt_char(UPNP, CMD_GET_INFO, response=False)

        print("listening for 25s (you can step on the scale)...\n")
        await asyncio.sleep(25)

    print(f"\n=== messages received: {len(log)} ===")
    for label, h, name in log:
        print(f"  [{label}] {h} {name}")
    if not log:
        print("  silence — the scale answered on neither UPNP nor AVDTP")


asyncio.run(main())
