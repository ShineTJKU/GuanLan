"""In-app integrity test: mutate abilityName inside the remote command before TLS send."""
import base64
import json
import os
import sys
import time

import frida

JS = r"""
const PREFIX = [0x22,0x61,0x62,0x69,0x6c,0x69,0x74,0x79,0x4e,0x61,0x6d,0x65,0x22,0x3a,0x22]; // "abilityName":"
const VALUE_OLD = [0xe4,0xb8,0x80,0xe9,0x94,0xae,0xe5,0xaf,0xbb,0xe8,0xbd,0xa6]; // 一键寻车
const VALUE_NEW = [0xe6,0xb5,0x8b,0xe8,0xaf,0x95,0xe5,0xaf,0xbb,0xe8,0xbd,0xa6]; // 测试寻车
const SUFFIX = [0x22,0x2c,0x22,0x63,0x6f,0x6d,0x6d,0x61,0x6e,0x64,0x22,0x3a,0x22,0x43,0x4d,0x44,0x5f,0x48,0x4f,0x52,0x4e,0x53,0x5f,0x46,0x4c,0x41,0x53,0x48,0x5f,0x4f,0x50,0x45,0x4e,0x22]; // ","command":"CMD_HORNS_FLASH_OPEN"
const FROM = PREFIX.concat(VALUE_OLD).concat(SUFFIX);
const TO   = PREFIX.concat(VALUE_NEW).concat(SUFFIX);
function findSeq(bytes, seq) {
  outer: for (let i = 0; i + seq.length <= bytes.length; i++) {
    for (let j = 0; j < seq.length; j++) if (bytes[i + j] !== seq[j]) continue outer;
    return i;
  }
  return -1;
}
function listExports(mod) {
  try { if (typeof mod.enumerateExports === 'function') return mod.enumerateExports(); } catch (e) {}
  try { return Module.enumerateExports(mod.name); } catch (e) { return []; }
}
const mods = Process.enumerateModules().filter(function (m) { return m.name === 'libssl.so'; });
send({type: 'info', modules: mods.map(function (m) { return {name:m.name,path:m.path}; })});
let hooks = 0, mutated = 0;
mods.forEach(function (m) {
  listExports(m).forEach(function (e) {
    if (e.name !== 'SSL_write' && e.name !== 'SSL_read') return;
    hooks++;
    const isWrite = e.name === 'SSL_write';
    try {
      Interceptor.attach(e.address, {
        onEnter: function (args) {
          try {
            if (!isWrite) { this.buf = args[1]; this.isWrite = false; return; }
            this.isWrite = true;
            const len = args[2].toInt32();
            if (len <= 0 || len > 65536) return;
            const data = new Uint8Array(args[1].readByteArray(len));
            const pos = findSeq(data, FROM);
            if (pos >= 0 && mutated === 0) {
              for (let j = 0; j < TO.length; j++) data[pos + j] = TO[j];
              // Patch the outgoing plaintext buffer in place, only once.
              args[1].writeByteArray(Array.from(data));
              mutated++;
              send({type: 'tampered', len: len, offset: pos, count: mutated});
            }
          } catch (e) {
            send({type: 'err', where: 'enter', error: String(e)});
          }
        },
        onLeave: function (retval) {
          try {
            if (!this.isWrite) {
              const r = retval.toInt32();
              if (r > 0 && r <= 65536) {
                const d = this.buf.readByteArray(r);
                send({type: 'read', len: r}, d);
              }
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
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 25.0
    out_path = sys.argv[3] if len(sys.argv) > 3 else "work/frida/tamper_body.jsonl"
    device = frida.get_usb_device(timeout=15)
    session = device.attach(pid)
    out = open(out_path, "w", encoding="utf-8")

    def on_message(message, data):
        if message.get("type") == "send":
            p = message.get("payload", {})
            print("MSG", json.dumps(p, ensure_ascii=True)[:500], flush=True)
            if p.get("type") in ("tampered", "read", "err"):
                entry = dict(p)
                if data:
                    entry["b64"] = base64.b64encode(data).decode("ascii")
                    preview = data[:500].decode("utf-8", "replace").replace("\r", " ")
                    print("DATA", p.get("type"), "len", len(data), "preview", repr(preview[:240]), flush=True)
                out.write(json.dumps(entry, ensure_ascii=True) + "\n")
                out.flush()
        else:
            print("EVENT", json.dumps(message, ensure_ascii=True)[:500], flush=True)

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
