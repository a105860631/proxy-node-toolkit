# proxy-node-toolkit

个人学习用途的代理节点管理小工具集：节点抓取、合并、延迟体检，以及从安卓应用本地数据库解析节点。

> 仅用于学习网络协议与 Python 工程实践。请遵守当地法律法规与相关服务条款，不收集、不转发他人受保护的节点凭据。

## 目录

- `tools/node_fetcher.py` —— 节点抓取 / 合并 / 延迟体检（TCP 延迟 + 隧道出口 IP 校验）
- `tools/apk_node_reader.py` —— 从安卓应用的本地 SQLite 数据库解析节点条目

## 环境

- Python 3.10+
- 依赖：`pycryptodome`（AES 解密）、标准库 `socket / sqlite3 / zipfile / argparse / concurrent.futures`
- 隧道探测依赖本地 sing-box 内核（路径通过命令行参数或环境变量指定）

## 用法

### 1. 节点抓取（接口方式）

```bash
python tools/node_fetcher.py fetch \
  --api  "<接口地址>" \
  --key  "<16 位 AES 密钥>" \
  --iv   "<16 位 IV>" \
  --salt "<签名盐值>" \
  --app  "<应用标识>" \
  --rounds 30
```

参数均通过命令行传入，源码中不内置任何接口地址或密钥。

### 2. 合并外部节点文件

```bash
python tools/node_fetcher.py merge nodes_xxx.json
```

### 3. 体检：剔除超时 / 不通节点

```bash
python tools/node_fetcher.py filter --limit 800
python tools/node_fetcher.py filter --limit 800 --no-verify   # 只测 TCP 延迟，不跑隧道
```

### 4. 从 APK 提取的本地数据库解析节点

```bash
python tools/apk_node_reader.py <数据库目录>/databases/xxx.db [--merge]
```

## 节点数据格式

节点库为 JSON，顶层 `nodes` 数组，单条节点字段：

| 字段 | 说明 |
|---|---|
| `host` / `port` | 服务器地址与端口 |
| `proto` | `vless` / `reality` / `hysteria2` 等 |
| `uuid` / `password` | 节点凭据（仅保存在本地，不入库、不上传） |
| `sni` / `path` / `fp` / `ech` | 传输与 TLS 参数 |
| `ms` / `exit` / `dead` | 体检结果：延迟、出口 IP、是否不可用 |

## 说明

- 仓库**不包含**任何现成节点列表、节点凭据、可执行内核或打包产物；这些一律在 `.gitignore` 中排除。
- 抓取接口地址、AES 密钥、盐值等敏感参数由使用者在运行时通过参数或环境变量提供。
