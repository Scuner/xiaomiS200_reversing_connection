"""
Capture serial output from the ESP32 into a file.

Usage:  python capture.py COM13 120 out.log [--no-reset]

By default the board is reset when the port opens, so the log starts from boot.
Pass --no-reset to attach to a running board without disturbing it.
"""
import sys, time, serial

port = sys.argv[1] if len(sys.argv) > 1 else "COM13"
secs = float(sys.argv[2]) if len(sys.argv) > 2 else 120
out = sys.argv[3] if len(sys.argv) > 3 else "capture.log"
reset = "--no-reset" not in sys.argv

ser = None
deadline = time.time() + secs
with open(out, "w", encoding="utf-8", errors="replace") as f:
    while time.time() < deadline:
        if ser is None:
            try:
                ser = serial.Serial(port, 115200, timeout=0.5)
                if reset:
                    # ESP32-C3 reset over USB-Serial/JTAG: RTS drives EN
                    ser.dtr = False
                    ser.rts = True
                    time.sleep(0.15)
                    ser.rts = False
                    time.sleep(0.05)
                    ser.reset_input_buffer()
                    reset = False  # only on the first open
            except Exception:
                time.sleep(0.5)
                continue
        try:
            line = ser.readline()
        except Exception:
            try: ser.close()
            except Exception: pass
            ser = None
            continue
        if line:
            s = line.decode("utf-8", "replace").rstrip("\r\n")
            print(s, flush=True)
            f.write(s + "\n")
            f.flush()
print("=== capture finished ===", flush=True)
