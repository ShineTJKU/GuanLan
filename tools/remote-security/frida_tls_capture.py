"""Minimal, defensive SSL_write/SSL_read capture (no thread enumeration)."""
import base64
import json
import os
import sys
import time

import frida

JS = r"""
function listExports(mod) {
  try { if (typeof mod.enumerateExports === 'function') return mod.enumerateExports(); } catch (e) {}
  try { return Module.enumerateExports(mod.name); } catch (e) { return []; }
}
function bytesToString(bytes) {
  let s = '';
  const n = Math.min(bytes.length, 4096);
  for (let i = 0; i < n; i++) s += String.fromCharCode(bytes[i]);
  return s;
}
function readAndSend(dir, mod, buf, len, ssl) {
  try {
    const n = Math.min(len, 65536);
    const data = buf.readByteArray(n);
    const bytes = new Uint8Array(data);
    send({type: 'call', dir: dir, mod: mod, ssl: ssl, len: len, preview: bytesToString(bytes)}, data);
  } catch (e) {
    send({type: 'err', where: 'send', error: String(e)});
  }
}
const mods = Process.enumerateModules().filter(function (m) { return m.name === 'libssl.so'; });
send({type: 'info', modules: mods.map(function (m) { return {name: m.name, path: m.path}; })});
let hooks = 0;
mods.forEach(function (m) {
  const exps = listExports(m);
  exps.forEach(function (e) {
    if (e.name !== 'SSL_write' && e.name !== 'SSL_read') return;
    hooks++;
    const isWrite = e.name === 'SSL_write';
    try {
      Interceptor.attach(e.address, {
        onEnter: function (args) {
          try {
            if (isWrite) {
              const len = args[2].toInt32();
              if (len > 0) readAndSend('write', m.name, args[1], len, args[0].toString());
            } else {
              this.buf = args[1];
              this.ssl = args[0].toString();
            }
          } catch (e) {
            send({type: 'err', where: 'enter', error: String(e)});
          }
        },
        onLeave: function (retval) {
          try {
            if (!isWrite) {
              const r = retval.toInt32();
              if (r > 0) readAndSend('read', m.name, this.buf, r, this.ssl);
            }
          } catch (e) {
            send({type: 'err', where: 'leave', error: String(e)});
          }
        }
      });
    } catch (e) {
      send({type: 'err', where: 'attach', error: String(e)});
    }
  });
});
send({type: 'ready', hooks: hooks});
"""


def main():
    pid = int(sys.argv[1])
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0
    out_path = sys.argv[3] if len(sys.argv) > 3 else "work/frida/capture.jsonl"
    device = frida.get_usb_device(timeout=15)
    session = device.attach(pid)
    out = open(out_path, "w", encoding="utf-8")

    def on_message(message, data):
        if message.get("type") == "send":
            p = message.get("payload", {})
            if p.get("type") == "ready":
                print("READY", p, flush=True)
            elif p.get("type") == "call":
                entry = dict(p)
                entry["b64"] = base64.b64encode(data or b"").decode("ascii")
                out.write(json.dumps(entry, ensure_ascii=True) + "\n")
                out.flush()
                print(p.get("dir"), "len", p.get("len"), "mod", p.get("mod"),
                      "preview", repr((p.get("preview") or "")[:180]), flush=True)
            else:
                print("MSG", json.dumps(p, ensure_ascii=True)[:500], flush=True)
        else:
            print("FRIDA_EVENT", json.dumps(message, ensure_ascii=True)[:500], flush=True)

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
