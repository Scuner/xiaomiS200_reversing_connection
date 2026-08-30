"""BLE scan from a PC: find the scale and/or the ESP32 bridge."""
import asyncio, sys
from bleak import BleakScanner

SECS = float(sys.argv[1]) if len(sys.argv) > 1 else 15
WANT = {
    "YY:YY:YY:YY:YY:YY": "*** our ESP32 (scale emulator) ***",
    "XX:XX:XX:XX:XX:XX": "*** Xiaomi Scale S200 ***",
}

found = {}


def cb(dev, adv):
    key = dev.address.upper()
    entry = (adv.local_name, tuple(sorted(adv.service_uuids)), adv.rssi)
    if found.get(key) == entry:
        return
    found[key] = entry
    tag = WANT.get(key, "")
    print(f"[{key}] rssi={adv.rssi:4d} name={adv.local_name!r} {tag}")
    if adv.service_uuids:
        print(f"    services: {', '.join(adv.service_uuids)}")
    if adv.manufacturer_data:
        for cid, data in adv.manufacturer_data.items():
            print(f"    manufacturer 0x{cid:04X}: {data.hex()}")
    if adv.service_data:
        for u, data in adv.service_data.items():
            print(f"    service data {u}: {data.hex()}")


async def main():
    print(f"scanning for {SECS:.0f}s...\n")
    scanner = BleakScanner(detection_callback=cb)
    await scanner.start()
    await asyncio.sleep(SECS)
    await scanner.stop()
    print(f"\ndevices seen: {len(found)}")
    for addr, tag in WANT.items():
        print(f"{tag}: {'FOUND' if addr in found else 'not found'}")


asyncio.run(main())
