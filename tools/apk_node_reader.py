# -*- coding: utf-8 -*-
"""从安卓应用本地 SQLite 数据库解析节点条目（学习用途）。

这类应用的节点不写在安装包里，而是运行时下发后存入自己的数据库
（如 atom_profile_v1.db 的 proxy_entities 表，自定义二进制 Bean）。

流程：
    1. 拿到可调试版应用的本地数据目录（adb run-as 导出）
    2. 把 databases/xxx.db 路径传给本脚本解析
    3. 可选 --merge 并入本地节点库

节点凭据仅保存在本地，不随仓库上传。
"""
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

LIMIT_MS = 800
CORE = os.environ.get("SINGBOX_CORE", "")  # sing-box 内核路径，隧道探测时需要
NODES_FILE = os.environ.get("NODES_FILE", "")


class Reader:
    def __init__(self, buf):
        self.b = buf
        self.i = 0

    def i32(self):
        v = int.from_bytes(self.b[self.i:self.i + 4], "little")
        self.i += 4
        return v

    def u8(self):
        v = self.b[self.i]
        self.i += 1
        return v

    def st(self):
        out = []
        while self.i < len(self.b):
            c = self.b[self.i]
            self.i += 1
            out.append(chr(c & 0x7F))
            if c & 0x80:
                break
        return "".join(out)


def read_nodes(db_path):
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    out = []
    for r in con.execute("select * from proxy_entities"):
        r = dict(r)
        bean = [k for k in r if k.endswith("Bean") and r[k]]
        if not bean:
            continue
        bean = bean[0]
        rd = Reader(r[bean])
        rd.i32()                      # 协议标记
        host = rd.st()
        port = rd.i32()
        if bean != "hysteriaBean":
            continue
        rd.i32()                      # n 版本
        rd.i32()                      # B auth 类型
        password = rd.st()
        rd.i32()                      # C
        obfs = rd.st()
        sni = rd.st()
        rd.st()                       # A
        up = rd.i32()
        down = rd.i32()
        insecure = rd.u8()
        rd.st()                       # s 证书
        rd.i32()
        rd.i32()
        rd.u8()
        rd.i32()
        real_port = rd.st()
        try:
            port = int(real_port)
        except (TypeError, ValueError):
            pass
        out.append({"host": host, "port": port, "password": password, "obfs": obfs,
                    "sni": sni, "insecure": bool(insecure), "up": up, "down": down,
                    "ping_app": r.get("ping")})
    return out


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def singbox_cfg(n, port):
    out = {"type": "hysteria2", "tag": "proxy", "server": n["host"],
           "server_port": int(n["port"]), "password": n["password"],
           "tls": {"enabled": True, "server_name": n["sni"], "alpn": ["h3"],
                   "insecure": n["insecure"]}}
    if n["obfs"]:
        out["obfs"] = {"type": "salamander", "password": n["obfs"]}
    if n["up"]:
        out["up_mbps"] = n["up"]
    if n["down"]:
        out["down_mbps"] = n["down"]
    return {"log": {"level": "error"},
            "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                          "listen_port": port}],
            "outbounds": [out]}


def probe(n, rounds=3, timeout=6):
    """返回 (毫秒, 出口IP)；连不上返回 (None, None)。未配置内核时跳过隧道探测。"""
    if not CORE:
        return None, None
    port = free_port()
    tmp = os.path.join(tempfile.gettempdir(), "sb_probe.json")
    open(tmp, "w", encoding="utf-8").write(json.dumps(singbox_cfg(n, port)))
    p = subprocess.Popen([CORE, "run", "-c", tmp],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.7)
    best, exit_ip = None, None
    try:
        for _ in range(rounds):
            r = subprocess.run(["curl.exe", "-s", "--socks5-hostname",
                                "127.0.0.1:%d" % port, "-m", str(timeout), "-o", "NUL",
                                "-w", "%{time_total}",
                                "https://www.gstatic.com/generate_204"],
                               capture_output=True, text=True, timeout=timeout + 4)
            t = (r.stdout or "").strip()
            if t:
                best = int(float(t) * 1000) if best is None else min(best, int(float(t) * 1000))
                if exit_ip is None:
                    r2 = subprocess.run(["curl.exe", "-s", "--socks5-hostname",
                                         "127.0.0.1:%d" % port, "-m", str(timeout),
                                         "https://api.ip.sb/ip"],
                                        capture_output=True, text=True, timeout=timeout + 4)
                    ip = (r2.stdout or "").strip()
                    if re.match(r"^[0-9a-fA-F.:]+$", ip):
                        exit_ip = ip
    except Exception:
        pass
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
    return best, exit_ip


def merge(nodes):
    if not NODES_FILE or not os.path.isfile(NODES_FILE):
        print("未配置 NODES_FILE，跳过合并。")
        return
    cur = json.load(open(NODES_FILE, encoding="utf-8"))
    old = cur.get("nodes", [])
    have = {(n.get("host"), n.get("port")) for n in old}
    added = 0
    for i, n in enumerate(nodes, 1):
        if (n["host"], n["port"]) in have:
            continue
        old.append({"id": "hy2-%03d-%d" % (i, int(time.time()) % 10000),
                    "country": "", "name": n["host"], "proto": "hysteria2",
                    "host": n["host"], "port": n["port"], "password": n["password"],
                    "obfs": n["obfs"], "sni": n["sni"], "insecure": n["insecure"],
                    "up": n["up"], "down": n["down"], "ip": n["host"],
                    "exit": n.get("exit") or "", "ms": n.get("ms"), "dead": False,
                    "source": "apk"})
        added += 1
    json.dump({"updated": time.strftime("%Y-%m-%d %H:%M:%S"),
               "note": "APK 提取节点，<= %dms" % LIMIT_MS, "nodes": old},
              open(NODES_FILE, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("新增 %d 个，节点库共 %d 个" % (added, len(old)))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    db = sys.argv[1]
    nodes = read_nodes(db)
    print("解析到 %d 个节点，开始实测（>%dms 丢弃）..." % (len(nodes), LIMIT_MS))
    keep = []
    for i, n in enumerate(nodes, 1):
        ms, ip = probe(n)
        n["ms"], n["exit"] = ms, ip
        ok = ms is None or ms <= LIMIT_MS  # 无内核时不凭延迟剔除
        print("  %2d/%d %-16s:%-6s %s ms %s" % (i, len(nodes), n["host"], n["port"],
                                                ms if ms is not None else "×", ip or ""))
        if ok:
            keep.append(n)
    print("可用 %d 个" % len(keep))
    out = os.path.join(os.path.dirname(os.path.abspath(db)), "apk_nodes.json")
    json.dump(keep, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("已保存：", out)
    if "--merge" in sys.argv:
        merge(keep)


if __name__ == "__main__":
    main()
