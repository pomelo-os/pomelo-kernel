#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
"""Talk to a running QEMU through its human monitor socket.

  qmon.py <socket> screenshot <out.png>   capture the virtual screen as PNG
  qmon.py <socket> type "<text>"          type text on the virtual keyboard (\\n = Enter)
  qmon.py <socket> key <name>             press one key or chord by QEMU name, e.g. ctrl-d, ctrl-z, ret
  qmon.py <socket> quit                   stop the virtual machine

Start QEMU with:  -monitor unix:<socket>,server,nowait
"""
import os
import socket
import struct
import sys
import tempfile
import time
import zlib

KEYS = {
    " ": "spc", "\n": "ret", "\t": "tab", "-": "minus", "=": "equal", "[": "bracket_left", "]": "bracket_right",
    ";": "semicolon", "'": "apostrophe", "`": "grave_accent", "\\": "backslash", ",": "comma", ".": "dot", "/": "slash",
}
SHIFTED = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
    "_": "minus", "+": "equal", "{": "bracket_left", "}": "bracket_right", ":": "semicolon", '"': "apostrophe",
    "~": "grave_accent", "|": "backslash", "<": "comma", ">": "dot", "?": "slash",
}


class Monitor:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(path)
        self.sock.settimeout(5)
        self._read_prompt()

    def _read_prompt(self):
        data = b""
        while not data.endswith(b"(qemu) "):
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return data

    def command(self, text):
        self.sock.sendall(text.encode() + b"\n")
        return self._read_prompt()


def ppm_to_png(ppm_path, png_path):
    with open(ppm_path, "rb") as f:
        data = f.read()
    # "P6\n<width> <height>\n<maxval>\n" followed by RGB triples.
    fields, pos = [], 0
    while len(fields) < 4:
        end = pos
        while data[end:end + 1] not in (b" ", b"\n", b"\t", b"\r"):
            end += 1
        if end > pos:
            fields.append(data[pos:end])
        pos = end + 1
    if fields[0] != b"P6" or fields[3] != b"255":
        sys.exit("qmon: unexpected screendump format")
    width, height = int(fields[1]), int(fields[2])
    pixels = data[pos:pos + width * height * 3]
    raw = b"".join(b"\0" + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
    with open(png_path, "wb") as f:
        f.write(png)
    return width, height


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    mon = Monitor(sys.argv[1])
    action = sys.argv[2]
    if action == "screenshot":
        out = sys.argv[3]
        with tempfile.TemporaryDirectory() as tmp:
            ppm = os.path.join(tmp, "screen.ppm")
            mon.command(f"screendump {ppm}")
            for _ in range(50):
                if os.path.exists(ppm) and os.path.getsize(ppm) > 16:
                    break
                time.sleep(0.1)
            width, height = ppm_to_png(ppm, out)
        print(f"{out}: {width}x{height}")
    elif action == "type":
        for ch in sys.argv[3].replace("\\n", "\n"):
            if ch in KEYS:
                key = KEYS[ch]
            elif ch in SHIFTED:
                key = "shift-" + SHIFTED[ch]
            elif ch.isupper():
                key = "shift-" + ch.lower()
            else:
                key = ch
            mon.command(f"sendkey {key}")
            time.sleep(0.06)
    elif action == "key":
        mon.command(f"sendkey {sys.argv[3]}")
    elif action == "quit":
        try:
            mon.command("quit")
        except OSError:
            pass
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
