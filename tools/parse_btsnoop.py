"""
Parse btsnoop_hci.log and pull out the exchange with the scale.

This is how the protocol was captured in the first place: run the real Xiaomi
Home pairing with the Android HCI snoop log enabled, take a bugreport, and read
the ATT traffic on characteristics 0x0010 / 0x0019 out of it.

    adb shell settings put global bluetooth_hci_log 1
    adb shell svc bluetooth disable && adb shell svc bluetooth enable
    # pair the scale in Xiaomi Home
    adb bugreport report.zip
"""
import struct
import zipfile

ZIP = r"bugreport.zip"
INNER = "FS/data/log/bt/btsnoop_hci.log"
OUT = r"btsnoop_hci.log"

with zipfile.ZipFile(ZIP) as z:
    raw = z.read(INNER)
open(OUT, "wb").write(raw)
print(f"extracted {len(raw)} bytes")

assert raw[:8] == b"btsnoop\x00", "not a btsnoop file"
ver, datalink = struct.unpack(">II", raw[8:16])
print(f"version {ver}, datalink {datalink}\n")

# ── records ──
pkts = []
off = 16
while off + 24 <= len(raw):
    olen, ilen, flags, drops, ts = struct.unpack(">IIIIq", raw[off:off + 24])
    off += 24
    body = raw[off:off + ilen]
    off += ilen
    if ilen == 0:
        continue
    # flags bit0: 1 = from controller (incoming), 0 = to controller (outgoing)
    pkts.append((ts, flags & 1, body))

print(f"packets: {len(pkts)}\n")

# ── reassemble ATT out of ACL ──
# H4: [type][handle+flags:2][acl_len:2][l2cap_len:2][cid:2][att...]
att = []
for ts, incoming, b in pkts:
    if not b or b[0] != 0x02 or len(b) < 9:
        continue
    handle_flags, acl_len = struct.unpack("<HH", b[1:5])
    conn = handle_flags & 0x0FFF
    pb = (handle_flags >> 12) & 0x3
    if pb == 0x01:      # continuation fragment
        continue
    l2_len, cid = struct.unpack("<HH", b[5:9])
    if cid != 0x0004:   # ATT
        continue
    att.append((ts, incoming, conn, b[9:9 + l2_len]))

print(f"ATT packets: {len(att)}\n")

OPS = {0x12: "WRITE_REQ", 0x52: "WRITE_CMD", 0x13: "WRITE_RSP",
       0x1B: "NOTIFY", 0x1D: "INDICATE", 0x1E: "CONFIRM",
       0x0A: "READ_REQ", 0x0B: "READ_RSP"}

# ── locate the handles carrying the Xiaomi dialogue ──
MARK = [bytes.fromhex(h) for h in
        ("a2000000", "15000000", "13000000", "24000000",
         "000000030400", "000000000200", "00000101", "00000100")]

interesting = set()
for ts, inc, conn, a in att:
    if len(a) < 3:
        continue
    payload = a[3:]
    if any(payload.startswith(m) for m in MARK) or b"blt." in payload:
        interesting.add((conn, struct.unpack("<H", a[1:3])[0]))

print("handles that look like the Xiaomi dialogue (conn, handle):")
for c, h in sorted(interesting):
    print(f"  conn=0x{c:03x} handle=0x{h:04x}")
print()

conns = {c for c, _ in interesting}
if not conns:
    print("dialogue not found — none of the markers appeared")
else:
    for ts, inc, conn, a in att:
        if conn not in conns or len(a) < 3:
            continue
        op = a[0]
        handle = struct.unpack("<H", a[1:3])[0]
        payload = a[3:]
        if op not in (0x12, 0x52, 0x1B, 0x1D):
            continue
        arrow = "<<<" if inc else ">>>"
        print(f"{arrow} h=0x{handle:04x} {OPS.get(op, hex(op)):9s} {payload.hex()}")
