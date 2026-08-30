"""Look for the Xiaomi auth exchange in a captured log by known markers."""
data = open("btsnoop.log", "rb").read()
print(f"log: {len(data)} bytes\n")

MARKERS = [
    ("scale DID (text)",  b"blt.X.XXXXXXXXXXXXX"),
    ("CMD_GET_INFO",      bytes.fromhex("a2000000")),
    ("CMD_SET_KEY",       bytes.fromhex("15000000")),
    ("CMD_AUTH",          bytes.fromhex("13000000")),
    ("CMD_LOGIN",         bytes.fromhex("24000000")),
    ("CMD_SEND_DATA",     bytes.fromhex("000000030400")),
    ("CMD_WR_DID",        bytes.fromhex("000000000200")),
    ("RCV_RDY",           bytes.fromhex("00000101")),
    ("RCV_OK",            bytes.fromhex("00000100")),
    ("REG_OK",            bytes.fromhex("11000000")),
    ("LOGIN_OK",          bytes.fromhex("21000000")),
    ("ERR_REGISTERED",    bytes.fromhex("e1000000")),
]

hits = {}
for name, pat in MARKERS:
    pos = []
    i = data.find(pat)
    while i != -1 and len(pos) < 40:
        pos.append(i)
        i = data.find(pat, i + 1)
    hits[name] = pos
    print(f"{name:20s} {len(pos):3d} hits" + (f"  first: {pos[:6]}" if pos else ""))

print()
key = "CMD_SET_KEY"
if hits.get(key):
    for p in hits[key][:3]:
        lo, hi = max(0, p - 48), min(len(data), p + 64)
        print(f"--- context around {key} @ {p} ---")
        print(data[lo:hi].hex(" "))
        print()
