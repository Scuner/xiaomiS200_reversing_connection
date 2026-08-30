# miscale-bridge

An ESP32 bridge between the **Xiaomi Smart Scale S200** and your phone.

This scale gives you nothing on its own: it has no standard BLE health profiles,
it does not broadcast weight in advertisements, and it only talks to Xiaomi Home —
which exports nowhere. Samsung Health, Google Health and openScale simply cannot
connect to it. That is not a misconfiguration, it is how the device is built.

This repo contains the reverse-engineered protocol and firmware that reads the
weight directly.

**The scale stays paired with Xiaomi Home and keeps working normally.** We do not
hijack the pairing and we do not factory-reset anything — we log in with the same
token the official app uses, and read alongside it.

## What's inside

| Directory | Contents |
|---|---|
| `docs/PROTOCOL.md` | full protocol write-up: login, framing, session encryption, measurement format |
| `firmware/` | ESP32 firmware (PlatformIO + Arduino + NimBLE) |
| `tools/` | Python scripts: read the scale from a PC, verify the token, parse btsnoop |
| `hardware/` | power options and wake-on-scale circuit |
| `android/` | receiver app that writes the weight into Health Connect |

## Quick start

**1. Get the token.** The scale must be paired in Xiaomi Home.

Grab [Xiaomi-cloud-tokens-extractor](https://github.com/PiotrMachowski/Xiaomi-cloud-tokens-extractor)
and run it (needs `requests`, `colorama`, `pillow`, `pycryptodome`):

```bash
python token_extractor.py
```

You need the `TOKEN` field (24 hex chars — this is the BLE login token) and `MAC`.
**The token changes every time the scale is re-paired.**

**2. Try it from a PC first** (needs Bluetooth on the machine):

```bash
pip install bleak cryptography
python tools/miscale.py
```

Step on the scale — live weight and the final record will appear in the console.

**3. Flash the firmware:**

```bash
cp firmware/src/config.h.example firmware/src/config.h
# fill in SCALE_MAC and MI_TOKEN_HEX
pio run -d firmware -t upload
```

## Delivery modes

Configured in `firmware/src/config.h`; several can be enabled at once.

* `DELIVER_SERIAL` — print to the console, for debugging.
* `DELIVER_WIFI` — JSON `POST` to your phone or a server. The main mode:
  Bluetooth on the phone is not needed at all.
* `DELIVER_BLE` — the ESP32 impersonates a standard `0x181D` weight scale.
  Works with apps that speak the Bluetooth SIG profile. Samsung Health does
  **not** list such devices under accessories — tested; it uses an allowlist.

## Limitations worth knowing up front

* The scale accepts **one client at a time**. Bluetooth enabled on a nearby PC
  or phone can steal the scale from the ESP32.
* **There is no history.** A missed weigh-in is gone: if the bridge was not on air
  at that moment, the value is lost. This drives the power design —
  see `hardware/README.md`.
* Body composition (fat, muscle, bone) is computed **by the app, not the scale**,
  from impedance. Only weight arrives over BLE.

## Credits

The analysis leaned on [miauth](https://github.com/dnandha/miauth),
[ATC_MiThermometer](https://github.com/atc1441/ATC_MiThermometer),
[xiaomi-ble](https://github.com/Bluetooth-Devices/xiaomi-ble) and
[Xiaomi-cloud-tokens-extractor](https://github.com/PiotrMachowski/Xiaomi-cloud-tokens-extractor).
None of them work with the S200 — the device is newer — but without them this
would have taken far longer.

## License

MIT.
