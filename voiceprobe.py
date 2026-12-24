import os, sys, time
port = sys.argv[1] if len(sys.argv) > 1 else "ttyUSB0"
fd = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY)
try:
    os.write(fd, b"AT^CVOICE=?\r"); time.sleep(1.5)
    r = os.read(fd, 512).decode(errors="replace")
    os.write(fd, b"ATH\r"); time.sleep(0.3); os.read(fd, 256)
finally:
    os.close(fd)
print("possible" if "NOT SUPPORT" not in r else "unsupported")
