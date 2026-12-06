"""Capture a disposable VM's current display over its local QEMU socket."""
import json
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connection.settimeout(8)
    connection.connect(sys.argv[1])
    with connection.makefile("rwb") as stream:
        stream.readline()
        for request in (
            {"execute": "qmp_capabilities"},
            {"execute": "screendump", "arguments": {"filename": sys.argv[2]}},
        ):
            stream.write(json.dumps(request).encode() + b"\r\n")
            stream.flush()
            for line in stream:
                reply = json.loads(line)
                if "error" in reply:
                    raise RuntimeError(reply["error"])
                if "return" in reply:
                    break
            else:
                raise RuntimeError("QEMU monitor closed")
