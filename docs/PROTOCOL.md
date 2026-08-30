# Xiaomi Smart Scale S200 protocol (MJTZC02YM / `xiaomi.scales.ms113`)

Reverse-engineered on a live device running firmware `2.1.2_0008.0010`. The
ground truth was captured from the Xiaomi Home app itself via the Android
Bluetooth HCI snoop log.

Nothing comparable exists publicly: every known implementation
([miauth](https://github.com/dnandha/miauth),
[atc1441](https://github.com/atc1441/ATC_MiThermometer),
[mi-standardauth](https://github.com/danielkucera/mi-standardauth))
targets 2019–2021 devices and **does not work on this scale**.

## Summary

* The scale **does not broadcast weight in advertisements** — only a static
  MiBeacon frame with no payload. The passive approach that all Home Assistant
  Xiaomi scale support is built on is a dead end for this revision.
* There are **no standard health services** (`0x181D`, `0x181B`). That is why
  Samsung Health, Google Fit and any third-party app cannot connect at all.
* Everything goes through the proprietary `0xFE95` service after a crypto handshake.
* **Registration is not needed.** The `TOKEN` field from the Xiaomi cloud (12 bytes)
  *is* the Mi BLE login token. Log in as the app does; the scale stays paired
  with Xiaomi Home.
* The scale accepts **one client at a time** and **keeps no history**: a missed
  measurement is lost, and a sleeping scale drops the connection.

## Layout

Advertising: MiBeacon v5, service data `0xFE95`, product id `0x45C9` / `0x4C04` /
`0x4DCB`, MAC prefix `D0:7B:6F`, name like `Xiaomi Scale S200 XXXX`.

GATT: only `0x1800`, `0x1801` and `0xFE95`. Inside `0xFE95`:

| Characteristic | Role |
|---|---|
| `0x0004` | firmware version (readable ASCII) |
| `0x0010` | control channel (UPNP) |
| `0x0016` | Secure Auth — **absent on the S200** |
| `0x0017` / `0x0018` | OTA control / data |
| `0x0019` | Standard Auth (AVDTP) |
| `0x001b` | encrypted data channel |

The absence of `0x0016` together with the presence of `0x0019` means Standard
Auth, which is confirmed by `auth_mode = 2` in the beacon's frame control field.

## Framing

Two styles; the device picks one based on the negotiated MTU. A client must
handle both.

**Legacy (small MTU).** Announce `00 00 00 <type> <frames:2>`, peer replies
`00 00 01 01` (ready), then frames `<index:2> + data`, finished with
`00 00 01 00` (received).

**Modern (large MTU).** The whole block arrives in a single packet
`00 00 02 <type> + data`, acknowledged with `00 00 03 00`.

The frame count in an announce is the **number of GATT writes**, not the number
of 18-byte chunks. At MTU 247 a 64-byte key goes out as one frame and the
announce says `01`.

Block types: `0x00` DID, `0x03` public key, `0x07` certificate,
`0x0a` app HMAC, `0x0b` app random, `0x0c` device HMAC, `0x0d` device random.

Commands written to `0x0010`: `a2000000` get info, `15000000` set key,
`13000000` confirm registration, `24000000` login.
Replies: `11000000` register OK, `12000000` register failed, `21000000` login OK,
`23000000` login rejected, `e0000000` not registered, `e1000000` already registered.

## Login (what you actually need)

```
→ 0x0010  24000000
→ 0x0019  block 0x0b: 16 random bytes from the app
← 0x0019  block 0x0d: 16 random bytes from the scale
← 0x0019  block 0x0c: 32-byte device HMAC
→ 0x0019  block 0x0a: 32-byte app HMAC
← 0x0010  21000000
```

Session keys:

```
salt     = app_random + dev_random
salt_inv = dev_random + app_random
derived  = HKDF-SHA256(token, salt, info="mible-login-info", 64 bytes)

dev_key = derived[0:16]    app_key = derived[16:32]
dev_iv  = derived[32:36]   app_iv  = derived[36:40]

device HMAC = HMAC-SHA256(dev_key, salt_inv)   ← verify this
app HMAC    = HMAC-SHA256(app_key, salt)       ← send this
```

The token comes from the Xiaomi cloud
([Xiaomi-cloud-tokens-extractor](https://github.com/PiotrMachowski/Xiaomi-cloud-tokens-extractor),
the `TOKEN` field) and **changes whenever the scale is re-paired**.

## Data channel

Characteristic `0x001b`. Block payload: `<counter LE:2> + ciphertext`.

```
AES-CCM, key = dev_key, 4-byte tag, no AAD
nonce = dev_iv(4) + 00 00 00 00 + counter LE(2) + 00 00
```

Inside is MIoT-style TLV:

* **live weight** — `02 30 <weight LE16>`, in hundredths of a kilogram;
* **strings** — `<length> a0 <ascii>`;
* **final record** — a string like `0,0,9070,2,1788023089`:
  field `[2]` is weight in hundredths of a kg, the last field is a Unix timestamp;
* **device info** — serial number, MAC and firmware version as separate strings.

## Registration (for completeness; not needed in practice)

After the ECDH exchange (SECP256R1) and
`HKDF-SHA256(shared, info="mible-setup-info", 64)`:

```
token    = derived[0:12]
bind_key = derived[12:28]   ← this is the beaconkey from the cloud
A        = derived[28:44]
did_ct   = AES-CCM(A, nonce=101112131415161718191a1b, aad="devID").encrypt(DID)
```

Order matters and differs from every public implementation: **`13000000` is
written to `0x0010` BEFORE the DID**, not after. Then comes block `0x07` — an
X.509 certificate chained "Mijia Root → Mijia Cloud". While the scale is paired,
registration is refused with `e1000000`.

## How the ground truth was captured

```bash
adb shell settings put global bluetooth_hci_log 1   # setprop is blocked by SELinux
adb shell svc bluetooth disable && adb shell svc bluetooth enable
# pair the scale in Xiaomi Home
adb bugreport report.zip                            # → FS/data/log/bt/btsnoop_hci.log
```

The `BTSNOOP_LOG_SUMMARY` section of `dumpsys bluetooth_manager` is a trimmed
summary **without ATT payloads** and is useless for this.
