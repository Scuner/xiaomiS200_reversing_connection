"""
Pull the BTSNOOP section out of `adb shell dumpsys bluetooth_manager`.

Note: on Samsung this section is a trimmed summary WITHOUT ATT payloads, so it
is not enough to recover the protocol. Kept here because it is a quick way to
confirm that snoop logging is actually running. For real work take a bugreport
and use parse_btsnoop.py.

The payload is base64, with a small vendor header in front of a zlib stream.
"""
import base64
import gzip
import re
import sys
import zlib

SRC = "dumpsys_bt.txt"
OUT = "btsnoop.log"

text = open(SRC, encoding="utf-8", errors="replace").read()

m = re.search(r"--- BEGIN:BTSNOOP_LOG_SUMMARY.*?---\n(.*?)--- END:BTSNOOP_LOG_SUMMARY",
              text, re.S)
if not m:
    print("BTSNOOP section not found")
    sys.exit(1)

body = "".join(m.group(1).split())
print(f"base64: {len(body)} chars")

raw = base64.b64decode(body + "=" * (-len(body) % 4))
print(f"after base64: {len(raw)} bytes")
print(f"first bytes: {raw[:16].hex()}  ascii={raw[:16]!r}")

data = raw
# Samsung puts its own header before the stream — find the zlib signature
zpos = -1
for i in range(0, min(64, len(raw) - 2)):
    if raw[i] == 0x78 and raw[i + 1] in (0x01, 0x9C, 0xDA, 0x5E):
        zpos = i
        break
if zpos >= 0:
    try:
        data = zlib.decompress(raw[zpos:])
        print(f"zlib from offset {zpos} -> {len(data)} bytes "
              f"(header: {raw[:zpos].hex()})")
        open(OUT, "wb").write(data)
        print(f"first bytes: {data[:16].hex()}  ascii={data[:16]!r}")
        print("FORMAT: real btsnoop" if data[:8] == b"btsnoop\x00"
              else "FORMAT: not btsnoop")
        sys.exit(0)
    except Exception as e:
        print(f"decompress from {zpos} failed: {e}")

if raw[:2] == b"\x1f\x8b":
    data = gzip.decompress(raw)
    print(f"gzip -> {len(data)} bytes")

open(OUT, "wb").write(data)
print(f"written to {OUT}")
print("FORMAT: real btsnoop" if data[:8] == b"btsnoop\x00" else "FORMAT: not btsnoop")
