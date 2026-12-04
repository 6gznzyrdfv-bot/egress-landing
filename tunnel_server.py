# -*- coding: utf-8 -*-
"""隧道服务端（跑在境外落点上）

两个部署位置任选其一：
    A. Cloudflare Worker  —— 用 tunnel-worker.js，本文件不需要
    B. 任意境外 VPS       —— 直接用本文件：python tunnel_server.py --port 8443 --token xxx

本文件同时用于本地自测：在本机起服务端 + 客户端，可完整验证协议，
不需要任何境外资源（此时出口仍是本机，只验证链路正确性）。

协议（自定义，仅两端使用，不追求兼容性）：
    1. WS 握手
    2. 客户端发文本帧 {"t":"conn","host":"www.google.com","port":443,"token":"..."}
    3. 服务端回 {"t":"ok"}，随后双向二进制帧即为原始 TCP 字节流
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

import aesgcm
import target_policy
import ws

# 本地自测跑在 Windows 控制台时也保证日志不乱码（服务器端 Linux 恒为 UTF-8，无副作用）
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

TOKEN = ""
CHUNK = 65536
# 目标白名单：仅本机自测（落点与目标都在 127.0.0.1）时由 --allow-target-cidr 填入。
# 生产模式下恒为空列表 —— 不校验目标的落点等于一台公开的 SSRF 跳板。
ALLOW_CIDRS: list = []


# 连接类异常视为正常终止（对端关闭 / Windows 下的 WinError 121、64）
# ValueError 覆盖 AES-GCM 认证失败（对端发来脏数据）
_LINK_ERRORS = (ConnectionResetError, BrokenPipeError, OSError,
                asyncio.IncompleteReadError, ValueError)


async def tcp_to_ws(tcp_reader: asyncio.StreamReader, ws_writer: asyncio.StreamWriter,
                    cipher=None) -> None:
    """目标站 -> 客户端；连接中断时正常退出，不向上抛异常"""
    try:
        while True:
            data = await tcp_reader.read(CHUNK)
            if not data:
                break
            ws_writer.write(ws.encode_frame(cipher.seal(data) if cipher else data, ws.OP_BIN, mask=False))
            await ws_writer.drain()
    except _LINK_ERRORS:
        pass


async def ws_to_tcp(ws_reader: asyncio.StreamReader, tcp_writer: asyncio.StreamWriter,
                    cipher=None, ws_writer: asyncio.StreamWriter | None = None) -> None:
    """客户端 -> 目标站；连接中断或解密失败时正常退出

    ws_writer 用于回 Pong：WS 规范要求收到 Ping 必须回 Pong，否则对端（客户端或
    中间 CDN）会按"链路无响应"处理，表现为周期性 8 秒首字节看门狗重连。
    """
    try:
        while True:
            opcode, payload = await ws.read_frame(ws_reader, expect_masked=True)
            if opcode == ws.OP_CLOSE:
                break
            if opcode == ws.OP_PING:
                # 控制帧不回显到目标站，只在 WS 层应答
                if ws_writer is not None:
                    ws_writer.write(ws.encode_frame(payload, ws.OP_PONG, mask=False))
                    await ws_writer.drain()
                continue
            if opcode == ws.OP_PONG:
                continue
            if cipher is not None and opcode in (ws.OP_TEXT, ws.OP_BIN):
                payload = cipher.unseal(payload)
            if payload:
                tcp_writer.write(payload)
                await tcp_writer.drain()
    except _LINK_ERRORS:
        pass


def _close(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        writer.close()
    except Exception:
        pass


async def send_text(writer: asyncio.StreamWriter, obj: dict, cipher=None) -> None:
    data = json.dumps(obj).encode()
    opcode = ws.OP_BIN if cipher is not None else ws.OP_TEXT
    writer.write(ws.encode_frame(cipher.seal(data) if cipher else data, opcode, mask=False))
    await writer.drain()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    tcp_reader = tcp_writer = None
    cipher = None
    try:
        ok, start_line = await ws.server_handshake(reader, writer, with_line=True)
        if not ok:
            # 非 WS 请求：给一个自检响应，Render / HF 的健康检查也走这里
            # crypto 字段用于远程核验落点是否用上了原生 AES（native 远比 python 快）
            body = ('{"ok":true,"service":"tunnel","crypto":"%s"}\n' % aesgcm.BACKEND).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            await writer.drain()
            return

        # 生产模式：必须有令牌，且只接受加密路径 /tunnel2。
        # 明文 /tunnel 曾用于兼容旧客户端，但它是"无认证 + 明文"的组合，
        # 一旦有人误用它，等于把出口开放给知道地址的任何人。
        parts = start_line.split(" ")
        req_path = parts[1] if len(parts) > 1 else ""
        if not TOKEN:
            await send_text(writer, {"t": "err", "msg": "TUNNEL_TOKEN 未配置，拒绝连接"})
            return
        if not req_path.rstrip("/").endswith("/tunnel2"):
            await send_text(writer, {"t": "err", "msg": "生产模式仅支持加密路径 /tunnel2"})
            return
        cipher = aesgcm.make_cipher(TOKEN)

        opcode, payload = await asyncio.wait_for(ws.read_frame(reader, expect_masked=True), timeout=20)
        if opcode not in (ws.OP_TEXT, ws.OP_BIN):
            return
        hello = json.loads((cipher.unseal(payload) if cipher else payload).decode() or "{}")

        # AEAD 校验通过即证明持有令牌，报文里不再重复携带令牌
        host = str(hello.get("host") or "")
        try:
            port = int(hello.get("port", 443))
        except (TypeError, ValueError):
            port = 0
        if not host or not (1 <= port <= 65535):
            await send_text(writer, {"t": "err", "msg": "invalid target"}, cipher)
            return

        tcp_writer = None
        try:
            # 隧道的关键动作：由落点替客户端发起真实 TCP 连接。
            # 三道校验：解析后逐个校验 → 只连已校验的数字 IP → 连上再复核 peername。
            candidates = await target_policy.resolve_public(host, port, allow_cidrs=ALLOW_CIDRS)
            last_error: Exception | None = None
            for target_ip in candidates:
                try:
                    tcp_reader, tcp_writer = await asyncio.wait_for(
                        asyncio.open_connection(target_ip, port), timeout=15)
                    target_policy.validate_peer(tcp_writer, ALLOW_CIDRS)
                    break
                except Exception as exc:
                    last_error = exc
                    _close(tcp_writer)
                    tcp_writer = None
            if tcp_writer is None:
                raise last_error or OSError("no reachable public address")
        except target_policy.TargetRejected as exc:
            print(f"[server] 拒绝目标 {host}:{port} -> {exc}", flush=True)
            await send_text(writer, {"t": "err", "msg": f"TargetRejected: {exc}"}, cipher)
            return
        except Exception as exc:
            await send_text(writer, {"t": "err", "msg": f"{type(exc).__name__}: {exc}"}, cipher)
            return

        await send_text(writer, {"t": "ok", "peer": f"{host}:{port}"}, cipher)

        up = asyncio.create_task(tcp_to_ws(tcp_reader, writer, cipher))
        down = asyncio.create_task(ws_to_tcp(reader, tcp_writer, cipher, writer))
        _, pending = await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
    except Exception:
        pass
    finally:
        _close(tcp_writer)
        _close(writer)


async def main() -> None:
    ap = argparse.ArgumentParser(description="隧道服务端（境外落点）")
    ap.add_argument("--listen", default="0.0.0.0", help="监听地址")
    # 云平台（Render / HF Spaces）通过 PORT 环境变量指定端口，命令行参数优先
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8443")))
    ap.add_argument("--token", default=os.environ.get("TUNNEL_TOKEN", ""), help="鉴权令牌，务必与客户端一致")
    # v1.13.4：无令牌模式默认不可用。仅为本机自测保留一条显式、且被 loopback 绑定的通路。
    ap.add_argument("--allow-insecure-local", action="store_true",
                    help="仅本机实验：允许无令牌启动，且 --listen 必须是回环地址")
    ap.add_argument("--allow-target-cidr", default="",
                    help="仅本机实验：放行指定目标网段（如 127.0.0.1/32），"
                         "必须与 --allow-insecure-local 同时使用")
    args = ap.parse_args()

    global TOKEN, ALLOW_CIDRS
    TOKEN = args.token

    # 监听地址必须是 IP 字面量：用主机名会引入一次解析，无法判断是否回环
    import ipaddress
    try:
        listen_ip = ipaddress.ip_address(args.listen)
    except ValueError:
        ap.error("--listen 必须使用 IP 字面量（如 0.0.0.0 / 127.0.0.1 / ::）")

    if not TOKEN:
        if not args.allow_insecure_local or not listen_ip.is_loopback:
            ap.error("生产模式必须设置 TUNNEL_TOKEN；无令牌仅允许 --allow-insecure-local + 回环监听")
        print("[warn] 无令牌本机实验模式已启用，勿用于任何非回环监听", file=sys.stderr)
    if TOKEN and not listen_ip.is_loopback and len(TOKEN) < 24:
        ap.error("非回环监听的 TUNNEL_TOKEN 至少 24 个字符")

    if args.allow_target_cidr:
        if not args.allow_insecure_local:
            ap.error("--allow-target-cidr 只能与 --allow-insecure-local 同时使用")
        ALLOW_CIDRS = target_policy.parse_cidrs(args.allow_target_cidr)
        print(f"[warn] 目标白名单已放宽：{[str(n) for n in ALLOW_CIDRS]}（仅限本机实验）",
              file=sys.stderr)

    server = await asyncio.start_server(handle, args.listen, args.port)
    print(f"[server] 监听 {args.listen}:{args.port}  鉴权={'开' if TOKEN else '关'}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[server] 已退出")
