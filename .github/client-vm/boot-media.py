"""Acknowledge the Windows installation DVD's one-time boot prompt."""
import json
import pathlib
import socket
import sys
import time

storage = pathlib.Path(sys.argv[1])
console = storage / "pqc-results.log"
deadline = time.monotonic() + 240
while time.monotonic() < deadline:
    if console.exists():
        text = console.read_text(errors="replace")
        if any("starting Boot" in line and "DVD-ROM" in line for line in text.splitlines()):
            break
    time.sleep(0.2)
else:
    sys.exit("Windows installation media did not reach the UEFI DVD boot entry")

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connection.settimeout(5)
    connection.connect(str(storage / "qmp.sock"))
    with connection.makefile("rwb") as stream:
        def execute(command, **arguments):
            stream.write(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\r\n")
            stream.flush()
            for line in stream:
                response = json.loads(line)
                if "return" in response:
                    return
                if "error" in response:
                    raise RuntimeError(response["error"])
            raise RuntimeError("QEMU monitor closed")
        stream.readline()
        execute("qmp_capabilities")
        for _ in range(14):
            execute("human-monitor-command", **{"command-line": "sendkey ret 100"})
            time.sleep(0.25)
print("Acknowledged the UEFI installation media boot prompt")
