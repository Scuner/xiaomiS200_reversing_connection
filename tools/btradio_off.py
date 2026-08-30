"""
Turn the Windows Bluetooth radio OFF.

Run this before letting the ESP32 talk to the scale: the scale accepts only one
client, and a PC with Bluetooth on will hold it and lock the bridge out.
"""
import asyncio
from winrt.windows.devices.radios import Radio, RadioKind, RadioState


async def main():
    status = await Radio.request_access_async()
    print("radio access:", status)
    for r in await Radio.get_radios_async():
        print(f"  {r.name!r} kind={r.kind} state={r.state}")
        if r.kind == RadioKind.BLUETOOTH and r.state != RadioState.OFF:
            res = await r.set_state_async(RadioState.OFF)
            print("    turning off ->", res)


asyncio.run(main())
