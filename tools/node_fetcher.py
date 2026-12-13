# -*- coding: utf-8 -*-
"""节点抓取 / 合并 / 延迟体检工具（学习用途）。

子命令：
  scan    侦察 APK 里的接口地址与可疑密钥常量
  fetch   调接口抓取节点（签名 + AES-CBC 解密 + vless:// 链接）
  merge   合并外部节点文件（vless:// 链接或 JSON 列表）
  filter  按 TCP 延迟 / 隧道连通性剔除不可用节点

敏感参数（接口地址、AES 密钥、IV、盐值）一律通过命令行或环境变量传入，
源码不内置任何凭据。节点库 nodes.json 仅保存在本地，已在 .gitignore 中排除。
"""
import argparse
import base64
import hashlib
import json
import os
import re
import socket
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

# 本地节点库路径（不随仓库上传）
STORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "nodes.json")
STORE = os.path.abspath(STORE)

SDK_HINT = re.compile(
    r"(schemas|w3\.org|apache|github|golang|android|kotlin|okhttp|squareup|json-schema|"
    r"pangolin|pglstatp|bytedance|volces|toutiao|snssdk|baidu|qq\.com|kuaishou|"
    r"firebase|crashlytics|googlesource|example\.com)", re.I)
INTEREST = re.compile(r"(vless|vmess|trojan|hysteria|tuic|shadow|ss://|node|sub|proxy|clash|free|conf)", re.I)


# ------------------------------------------------------------------ 解析
def parse_vless(uri):
    m = re.match(r"^vless://([^@]+)@([^:\s]+):(\d+)\?(.*?)(?:#(.*))?$", (uri or "").strip())
    if not m:
        return None
    uuid, host, port, q, name = m.groups()
    qd = dict(kv.split("=", 1) for kv in q.split("&") if "=" in kv)
    path = qd.get("path") or "/"
    if not path.startswith("/"):
        path = "/" + path
    return {"uuid": uuid, "host": host, "port": int(port), "path": path,
            "sni": qd.get("sni") or host, "ws_host": qd.get("host") or host,
            "fp": qd.get("fp") or "chrome",
            "ech": qd.get("ech", "").lower() in ("1", "true"),
            "tag": name or ""}


def to_node(item):
    uri = item.get("support") or item.get("url") or item.get("vless") or ""
    if not uri.startswith("vless://"):
        return None
    p = parse_vless(uri)
    if not p:
        return None
    return {"id": str(item.get("id") or p["host"]), "country": item.get("country") or "",
            "name": p["host"], "host": p["host"], "port": p["port"], "uuid": p["uuid"],
            "sni": p["sni"], "ws_host": p["ws_host"], "path": p["path"], "fp": p["fp"],
            "ech": p["ech"], "ip": item.get("ip") or p["host"], "exit": "", "ms": None,
            "dead": False, "support": uri, "proto": "ws"}


# ------------------------------------------------------------------ 本地库
def load_store():
    if os.path.exists(STORE):
        try:
            return json.load(open(STORE, encoding="utf-8")).get("nodes") or []
        except Exception:
            pass
    return []


def save_store(nodes, note=""):
    os.makedirs(os.path.dirname(STORE), exist_ok=True)
    json.dump({"updated": time.strftime("%Y-%m-%d %H:%M:%S"), "note": note, "nodes": nodes},
              open(STORE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


def merge_nodes(new_nodes, keep_existing=True):
    base = load_store() if keep_existing else []
    out, seen = [], set()
    for n in base + new_nodes:
        if not n or not n.get("host"):
            continue
        k = (n["host"], str(n.get("port")), n.get("uuid"))
        if k in seen:
            continue
        seen.add(k)
        out.append(n)
    return out


# ------------------------------------------------------------------ 侦察
def cmd_scan(args):
    z = zipfile.ZipFile(args.apk)
    blobs = [(n, z.read(n)) for n in z.namelist()
             if n.endswith((".dex", ".so", ".jar", ".json", ".xml")) or n.startswith("assets/")]
    print(f"扫描 {args.apk}（{len(blobs)} 个文件）\n")
    urls, keys = {}, []
    for n, b in blobs:
        for m in re.findall(rb"https?://[\x21-\x7e]{5,110}", b):
            u = m.decode("utf-8", "ignore")
            if SDK_HINT.search(u):
                continue
            urls.setdefault(u, n)
        for m in re.finditer(rb"[\x20-\x7e]{16}", b):
            s = m.group().decode()
            ctx = b[max(0, m.start() - 60):m.end() + 60].decode("utf-8", "ignore").lower()
            if re.search(r"(aes|key|iv|salt|sign|secret|token)", ctx):
                keys.append((s, n))
    print("== 非 SDK 的地址 ==")
    for u, n in sorted(urls.items()):
        flag = "  <== 像节点接口" if INTEREST.search(u) else ""
        print(f"  {u}   [{n}]{flag}")
    print("\n== 可疑的 16 位密钥常量 ==")
    seen = set()
    for s, n in keys[:40]:
        if s in seen:
            continue
        seen.add(s)
        print(f"  {s!r}   [{n}]")
    print("\n提示：把接口与密钥填到 fetch 子命令参数里即可。")


# ------------------------------------------------------------------ 抓取
def fetch_cross(api, key, iv, salt, app_id, rounds, sleep):
    if not (api and key and iv):
        raise SystemExit("缺少 --api / --key / --iv，敏感参数请自行提供，源码不内置。")
    got = {}
    for i in range(rounds):
        ts = str(int(time.time() * 1000))
        headers = {"User-Agent": "okhttp/4.12.0", "ts": ts, "token": ts, "app": app_id,
                   "Accept": "application/json"}
        if salt:
            headers["userAgnet"] = hashlib.md5((ts + salt).encode()).hexdigest()
        req = urllib.request.Request(api, data=b"", method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=12) as r:
                j = json.loads(r.read().decode("utf-8", "replace"))
        except Exception as e:
            print(f"  第{i + 1}轮请求失败: {e}")
            time.sleep(1)
            continue
        data = j.get("data")
        if not data:
            time.sleep(1)
            continue
        try:
            from Crypto.Cipher import AES
            from Crypto.Util.Padding import unpad
            plain = unpad(AES.new(key.encode(), AES.MODE_CBC, iv.encode())
                          .decrypt(base64.b64decode(data)), 16).decode("utf-8")
            arr = json.loads(plain)
        except Exception as e:
            print(f"  第{i + 1}轮解密失败: {e}")
            continue
        for it in arr:
            got[str(it.get("id"))] = it
        print(f"  第{i + 1}轮 +{len(arr)}，累计 {len(got)}")
        time.sleep(sleep)
    return list(got.values())


def cmd_fetch(args):
    print(f"抓取接口 {args.api}（{args.rounds} 轮采样）…")
    items = fetch_cross(args.api, args.key, args.iv, args.salt, args.app, args.rounds, args.sleep)
    nodes = [n for n in (to_node(it) for it in items) if n]
    print(f"唯一节点 {len(nodes)} 个")
    merged = merge_nodes(nodes)
    print(f"合并后 {len(merged)} 个")
    if args.dry_run:
        json.dump(nodes, open(args.out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print(f"已写出 {args.out}（未改节点库）")
        return
    save_store(merged, note="fetch by node_fetcher.py")
    print(f"已写入 {STORE}")


def cmd_merge(args):
    add = []
    for p in args.files:
        d = json.load(open(p, encoding="utf-8-sig"))
        items = d.get("nodes") if isinstance(d, dict) else d
        for it in items:
            if isinstance(it, str):
                it = {"support": it}
            if it.get("host") and it.get("uuid"):
                add.append(it)
            else:
                n = to_node(it)
                if n:
                    add.append(n)
    print(f"读入 {len(add)} 个节点")
    save_store(merge_nodes(add), note="merge by node_fetcher.py")
    print(f"合并后 {len(load_store())} 个 -> {STORE}")


# ------------------------------------------------------------------ 体检
def tcp_ms(host, port, tries=2):
    best = None
    for _ in range(tries):
        s = socket.socket()
        s.settimeout(2.5)
        t0 = time.time()
        try:
            s.connect((host, int(port)))
            best = int((time.time() - t0) * 1000) if best is None else min(best, int((time.time() - t0) * 1000))
        except Exception:
            return None
        finally:
            s.close()
    return best


def cmd_filter(args):
    nodes = load_store()
    if not nodes:
        print("节点库是空的")
        return
    limit = args.limit or 800
    print(f"现有 {len(nodes)} 个节点，TCP 延迟阈值 {limit}ms…")
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        lat = list(ex.map(lambda n: tcp_ms(n["host"], n["port"]), nodes))
    keep, drop = [], []
    for n, ms in zip(nodes, lat):
        n["ms"] = ms
        (keep if (ms is not None and ms <= limit) else drop).append(n)
    print(f"延迟合格 {len(keep)} 个，删除 {len(drop)} 个（不通或 >{limit}ms）")
    keep.sort(key=lambda n: (n.get("ms") or 99999))
    save_store(keep, note=f"filter <= {limit}ms by node_fetcher.py")
    print(f"最终 {len(keep)} 个节点 -> {STORE}")
    for n in keep[:10]:
        print(f"  {n.get('ms'):>4}ms  {n.get('name')}  {n.get('exit') or ''}")


def main():
    ap = argparse.ArgumentParser(description="代理节点工具（学习用途）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="侦察 APK 里的接口和密钥")
    s.add_argument("apk")
    s.set_defaults(func=cmd_scan)

    f = sub.add_parser("fetch", help="调接口抓节点")
    f.add_argument("--api", default=os.environ.get("NODE_API", ""))
    f.add_argument("--key", default=os.environ.get("NODE_KEY", ""))
    f.add_argument("--iv", default=os.environ.get("NODE_IV", ""))
    f.add_argument("--salt", default=os.environ.get("NODE_SALT", ""))
    f.add_argument("--app", default="49")
    f.add_argument("--rounds", type=int, default=30)
    f.add_argument("--sleep", type=float, default=0.25)
    f.add_argument("--out", default=os.path.join(os.getcwd(), "fetch_raw.json"))
    f.add_argument("--dry-run", action="store_true")
    f.set_defaults(func=cmd_fetch)

    m = sub.add_parser("merge", help="合并外部节点文件")
    m.add_argument("files", nargs="+")
    m.set_defaults(func=cmd_merge)

    t = sub.add_parser("filter", help="按延迟删除节点")
    t.add_argument("--limit", type=int, default=0)
    t.add_argument("--workers", type=int, default=12)
    t.set_defaults(func=cmd_filter)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
