"""Delayed replay test: second tap reuses the first tap's captured JSON body in place."""
import base64
import json
import os
import sys
import time

import frida

JS = r"""
function ascii(s) { const a = []; for (let i = 0; i < s.length; i++) a.push(s.charCodeAt(i)); return a; }
function findSeq(bytes, seq) {
  outer: for (let i = 0; i + seq.length <= bytes.length; i++) {
    for (let j = 0; j < seq.length; j++) if (bytes[i + j] !== seq[j]) continue outer;
    return i;
  }
  return -1;
}
const BODY_MARK = ascii('{"abilityName"');
const CMD = ascii('CMD_HORNS_FLASH_OPEN');
let savedBody = null, savedAt = 0, replayed = false, captured = false, hooks = 0;
for (const m of Process.enumerateModules().filter(function (x) { return x.name === 'libssl.so'; })) {
  let exps = [];
  try { exps = m.enumerateExports(); } catch (e) { try { exps = Module.enumerateExports(m.name); } catch (e2) {} }
  for (const e of exps) {
    if (e.name !== 'SSL_write' && e.name !== 'SSL_read') continue;
    hooks++;
    const isWrite = e.name === 'SSL_write';
    Interceptor.attach(e.address, {
      onEnter: function (args) {
        try {
          if (!isWrite) { this.isRead = true; this.buf = args[1]; return; }
          const len = args[2].toInt32();
          if (len < 20 || len > 65536) return;
          const raw = new Uint8Array(args[1].readByteArray(len));
          const mark = findSeq(raw, BODY_MARK);
          if (mark < 0 || findSeq(raw, CMD) < 0) return;
          const body = raw.slice(mark);
          if (!captured) {
            captured = true; savedAt = Date.now(); savedBody = body;
            send({type: 'captured', len: body.length, at: savedAt});
            return;
          }
          if (!replayed && savedBody && body.length === savedBody.length) {
            const elapsed = Date.now() - savedAt;
            if (elapsed < 25000) {
              send({type: 'ignored_too_soon', elapsedMs: elapsed});
              return;
            }
            args[1].add(mark).writeByteArray(Array.from(savedBody));
            replayed = true;
            send({type: 'replayed', elapsedMs: elapsed, len: savedBody.length});
          }
        } catch (e) {
          send({type: 'err', where: 'enter', error: String(e)});
        }
      },
      onLeave: function (retval) {
        try {
          if (!isWrite && this.isRead) {
            const r = retval.toInt32();
            if (r > 0 && r <= 65536) send({type: 'read', len: r}, this.buf.readByteArray(r));
          }
        } catch (e) {
          send({type: 'err', where: 'leave', error: String(e)});
        }
      }
    });
  }
}
send({type: 'ready', hooks: hooks});
"""


def main():
    pid = int(sys.argv[1])
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 75.0
    out_path = sys.argv[3] if len(sys.argv) > 3 else "work/frida/replay_body_swap.jsonl"
    out = open(out_path, "w", encoding="utf-8")
    device = frida.get_usb_device(timeout=15)
    session = device.attach(pid)

    def on_message(message, data):
        if message.get("type") == "send":
            p = message.get("payload", {})
            print("MSG", json.dumps(p, ensure_ascii=True)[:400], flush=True)
            if p.get("type") == "read":
                entry = dict(p)
                entry["b64"] = base64.b64encode(data or b"").decode("ascii")
                out.write(json.dumps(entry, ensure_ascii=True) + "\n")
                out.flush()
                preview = (data or b"")[:500].decode("utf-8", "replace").replace("\r", " ")
                if "cmd" in preview.lower() or "RCS003" in preview or "RCS008" in preview or "rtn_code" in preview or "statusCode" in preview:
                    print("READ", p.get("len"), repr(preview[:260]), flush=True)
            elif p.get("type") in ("captured", "replayed", "ignored_too_soon", "err"):
                out.write(json.dumps(p, ensure_ascii=True) + "\n")
                out.flush()
        else:
            print("EVENT", json.dumps(message, ensure_ascii=True)[:400], flush=True)

    script = session.create_script(JS)
    script.on("message", on_message)
    script.load()
    end = time.time() + seconds
    while time.time() < end:
        time.sleep(0.2)
    try:
        script.unload()
        session.detach()
    except Exception:
        pass
    out.close()
    os._exit(0)


if __name__ == "__main__":
    main()
