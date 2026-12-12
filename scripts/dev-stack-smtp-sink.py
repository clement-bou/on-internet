#!/usr/bin/env python3
"""Local SMTP sink for the on-internet dev stack (#29, E6-S1).

Stdlib-only asyncio translation of the e2e harness sink (tests/e2e.rs
smtp_handle): the platform speaks plain SMTP to 127.0.0.1, magic links and
ops mail land here. Every captured message is appended to <mail-dir>/NNN.eml
and any http(s) link it carries is echoed to stdout (which the stack script
redirects to sink.log), so an operator can grab a magic link with:

    grep -ao 'http[^ ]*' /tmp/oi-dev-stack/mail/sink.log | tail -1

Usage: dev-stack-smtp-sink.py <port> <mail-dir>
"""

import asyncio
import quopri
import re
import sys
import time

LINK_RE = re.compile(r"https?://[^\s<>\"']+")


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, out_dir: str, counter: list) -> None:
    def reply(line: str) -> None:
        writer.write((line + "\r\n").encode())

    reply("220 dev-stack sink")
    await writer.drain()
    in_data = False
    body: list[str] = []
    while True:
        raw = await reader.readline()
        if not raw:
            break
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if in_data:
            if line == ".":
                in_data = False
                counter[0] += 1
                stamp = time.strftime("%Y%m%d-%H%M%S")
                path = f"{out_dir}/{stamp}-{counter[0]:04d}.eml"
                text = "\n".join(body) + "\n"
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"captured mail #{counter[0]} -> {path}", flush=True)
                # Magic links travel quoted-printable (=3D, soft line breaks):
                # decode before echoing so the printed link is usable as-is.
                try:
                    decoded = quopri.decodestring(text.encode()).decode(
                        "utf-8", "replace"
                    )
                except Exception:
                    decoded = text
                for link in LINK_RE.findall(decoded):
                    print(f"  link: {link}", flush=True)
                body = []
                reply("250 OK")
            else:
                # RFC 5321 dot-stuffing.
                body.append(line[1:] if line.startswith(".") else line)
            await writer.drain()
            continue
        up = line.upper()
        if up.startswith("EHLO") or up.startswith("HELO"):
            writer.write(b"250-dev-stack-sink\r\n250 8BITMIME\r\n")
        elif up.startswith("DATA"):
            in_data = True
            reply("354 end data with <CR><LF>.<CR><LF>")
        elif up.startswith("QUIT"):
            reply("221 bye")
            await writer.drain()
            break
        else:
            reply("250 OK")
        await writer.drain()
    writer.close()


async def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: dev-stack-smtp-sink.py <port> <mail-dir>")
    port = int(sys.argv[1])
    out_dir = sys.argv[2]
    counter = [0]
    server = await asyncio.start_server(
        lambda r, w: handle(r, w, out_dir, counter), "127.0.0.1", port
    )
    print(f"dev-stack SMTP sink listening on 127.0.0.1:{port}, mail -> {out_dir}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
