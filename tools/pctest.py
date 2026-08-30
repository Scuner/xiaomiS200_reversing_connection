"""
Connect to the ESP32 running in DELIVER_BLE mode and verify it behaves like a
standard Bluetooth SIG weight scale: dump its GATT tree and receive indications.
"""
import asyncio
from bleak import BleakClient, BleakScanner

ADDR = "YY:YY:YY:YY:YY:YY"
WEIGHT_MEAS = "00002a9d-0000-1000-8000-00805f9b34fb"

got = []


def on_ind(_, data: bytearray):
    flags = data[0]
    raw = data[1] | (data[2] << 8)
    kg = raw * 0.005
    got.append(kg)
    print(f"  RECEIVED: {data.hex()}  ->  {kg:.2f} kg  (flags=0x{flags:02x})")


async def main():
    print("looking for the emulator...")
    dev = await BleakScanner.find_device_by_address(ADDR, timeout=15)
    if not dev:
        print("not found")
        return
    print(f"found: {dev.name} / {dev.address}\nconnecting...")

    async with BleakClient(dev) as cl:
        print("connected. services:")
        for s in cl.services:
            print(f"  SERVICE {s.uuid}")
            for c in s.characteristics:
                props = ",".join(c.properties)
                val = ""
                if "read" in c.properties:
                    try:
                        v = await cl.read_gatt_char(c)
                        val = f" = {v.hex()}"
                        if all(32 <= b < 127 for b in v) and v:
                            val += f' ("{v.decode()}")'
                    except Exception as e:
                        val = f" <read error: {type(e).__name__}>"
                print(f"    CHAR {c.uuid} [{props}]{val}")

        print("\nsubscribing to Weight Measurement, waiting 20s...")
        await cl.start_notify(WEIGHT_MEAS, on_ind)
        await asyncio.sleep(20)
        await cl.stop_notify(WEIGHT_MEAS)

    print(f"\nmeasurements received: {len(got)}")
    if got:
        print(f"values: {', '.join(f'{v:.2f}' for v in got)}")


asyncio.run(main())
