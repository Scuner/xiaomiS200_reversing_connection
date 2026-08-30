"""
Turn the Windows Bluetooth radio ON.

Handy because the scale accepts only one client: a PC with Bluetooth enabled
can steal the scale from the ESP32, so you end up toggling this a lot.
"""
import asyncio
from winrt.windows.devices.radios import Radio, RadioKind, RadioState


async def main():
    status = await Radio.request_access_async()
    print("radio access:", status)
    for r in await Radio.get_radios_async():
        print(f"  {r.name!r} kind={r.kind} state={r.state}")
        if r.kind == RadioKind.BLUETOOTH and r.state != RadioState.ON:
            res = await r.set_state_async(RadioState.ON)
            print("    turning on ->", res)


asyncio.run(main())
