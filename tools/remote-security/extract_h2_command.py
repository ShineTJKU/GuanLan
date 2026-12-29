"""Decode a captured HTTP/2 client connection and extract one remote-command request.

Uses the HPACK state from the connection preface (PRI * HTTP/2.0). You must attach the
TLS capture hook before the HTTP/2 connection starts, or reconnect while the hook is
active, otherwise the HPACK dynamic table state is incomplete.

Usage:
  python extract_h2_command.py capture.jsonl request.json \
      --path /remote/command --contains CMD_YOUR_COMMAND

The output contains sensitive headers/body and must never be committed.
"""
import argparse
import base64
import json
from collections import defaultdict

from hpack import Decoder

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def as_text(value):
    return value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else str(value)


def decode_connection(chunks, expected_path, contains):
    stream = b"".join(chunks)
    if not stream.startswith(PREFACE):
        return None
    data = stream[len(PREFACE):]
    offset = 0
    decoder = Decoder()
    headers = {}
    bodies = defaultdict(bytearray)
    pending_headers = None
    while offset + 9 <= len(data):
        length = int.from_bytes(data[offset:offset + 3], "big")
        typ = data[offset + 3]
        flags = data[offset + 4]
        sid = int.from_bytes(data[offset + 5:offset + 9], "big") & 0x7FFFFFFF
        if offset + 9 + length > len(data):
            break
        payload = data[offset + 9:offset + 9 + length]
        if typ == 1:
            p = payload
            if flags & 0x8:
                p = p[1:len(p) - p[0]]
            if flags & 0x20:
                p = p[5:]
            if flags & 0x4:
                headers[sid] = decoder.decode(p)
                pending_headers = None
            else:
                pending_headers = (sid, p)
        elif typ == 9 and pending_headers is not None:
            psid, first = pending_headers
            combined = first + payload
            if flags & 0x4:
                headers[psid] = decoder.decode(combined)
                pending_headers = None
            else:
                pending_headers = (psid, combined)
        elif typ == 0 and length:
            bodies[sid].extend(payload)
        offset += 9 + length
    for sid, header_list in headers.items():
        hdrs = {as_text(k).lower(): as_text(v) for k, v in header_list}
        body = bytes(bodies.get(sid, b""))
        if hdrs.get(":path") == expected_path and contains.encode() in body:
            return {
                "stream": sid,
                "method": hdrs.get(":method"),
                "url": "https://" + hdrs.get(":authority", "") + expected_path,
                "headers": hdrs,
                "body": body.decode("utf-8", "replace"),
            }
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture")
    ap.add_argument("out")
    ap.add_argument("--path", required=True)
    ap.add_argument("--contains", required=True)
    args = ap.parse_args()
    rows = [json.loads(line) for line in open(args.capture, encoding="utf-8") if line.strip()]
    by_ssl = defaultdict(list)
    for row in rows:
        if row.get("dir") == "write":
            by_ssl[row.get("ssl", "?")].append(base64.b64decode(row.get("b64", "")))
    for chunks in by_ssl.values():
        found = decode_connection(chunks, args.path, args.contains)
        if found:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(found, f, ensure_ascii=False, indent=2)
            print("found stream", found["stream"], "headers:", sorted(found["headers"]))
            print("body field names:", sorted(json.loads(found["body"]).keys()))
            return
    raise SystemExit("command request not found (capture may lack HPACK connection state)")


if __name__ == "__main__":
    main()
