# -*- coding: utf-8 -*-
"""落点出站目标校验（fail-closed）：拒绝一切非公网地址，降低 SSRF 与 DNS rebinding 风险。

为什么需要它：落点会"替客户端发起任意 TCP 连接"。若不校验目标，任何拿到令牌的人
（或任何能伪造 hello 帧的人）都能借出口访问 `127.0.0.1:22`、`169.254.169.254`
这类只在本机/内网可达的地址，而落点运行在云上，等于把云主机的元数据服务暴露出去。

调用顺序（三步都要做，缺一步都能被绕过）：
    1. resolve_public()  —— 解析域名，逐个校验 A/AAAA；字面量 IP 走同一套校验
    2. 用返回的**数字 IP**发起 connect —— 不用 hostname，避免"校验一次解析、连接另一次解析"
    3. 连接建立后 getpeername() 复核 —— 防御 DNS 记录在 1 与 2 之间被改写（TOCTOU）

白名单 allow_cidrs 只服务本机自测（落点与目标都在 127.0.0.1 上）：
生产模式下恒为空，且开关只在 `--allow-insecure-local` 生效时才被读取。
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket

# 主机名里出现这些字符一定不是合法 DNS 名，直接拒，不做二次解析
_BAD_HOST_CHARS = set("/\\?#@ \t\r\n")
_MAX_HOST_LEN = 253


class TargetRejected(ValueError):
    """目标不被允许：调用方应据此拒绝本次隧道请求，但不要关闭整条链路。"""


def parse_cidrs(text: str) -> list:
    """把 "127.0.0.1/32,::1/128" 解析成 ip_network 列表；任一条非法即抛错。"""
    nets = []
    for item in (text or "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise TargetRejected(f"无效的 CIDR: {item}") from exc
    return nets


def validate_ip(value: str, allow_cidrs=()) -> ipaddress._BaseAddress:
    """校验单个地址；非公网（含私网/环回/链路本地/保留/组播/未指定）一律拒绝。"""
    raw = str(value).split("%", 1)[0].strip().strip("[]")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise TargetRejected(f"invalid IP address: {value}") from exc

    # 显式白名单优先（仅本机自测会传；生产为空）
    for net in allow_cidrs:
        if ip.version == net.version and ip in net:
            return ip

    if (not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
        raise TargetRejected(f"non-public destination address: {ip}")
    return ip


async def resolve_public(host: str, port: int, timeout: float = 5.0,
                         allow_cidrs=()) -> list[str]:
    """返回**已逐个校验通过**的公网地址列表（去重、保序）。

    v1.14.0 调整：原实现"任一解析结果非法即整体拒绝"，理由是混合答案
    可能意味着投毒。实测发现这条规则会把正常域名打死——`www.google.com`
    的 AAAA 里含 `2001::1`（Teredo），Python 判定为非 global，于是整个域名
    被拒、隧道对 Google 完全不可用。

    现改为**过滤**：非公网地址一律丢弃，只对保留下来的地址建连；
    若一个都不剩才拒绝。SSRF 防线没有削弱——我们永远不会连到非法地址，
    而"全部非法"仍然被当作投毒/配置错误的信号。
    """
    host = str(host or "").strip().rstrip(".")
    if not host or len(host) > _MAX_HOST_LEN or any(c in host for c in _BAD_HOST_CHARS):
        raise TargetRejected("invalid hostname")

    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None:
        # 字面量 IP 是显式请求：直接校验，不适用"过滤"语义
        return [str(validate_ip(str(literal), allow_cidrs))]

    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=timeout)
    except asyncio.TimeoutError as exc:
        raise TargetRejected(f"DNS resolution timed out: {host}") from exc
    except Exception as exc:
        raise TargetRejected(f"DNS resolution failed: {type(exc).__name__}") from exc

    values = list(dict.fromkeys(info[4][0] for info in infos))
    if not values:
        raise TargetRejected("hostname has no addresses")

    allowed, dropped = [], []
    for value in values:
        try:
            allowed.append(str(validate_ip(value, allow_cidrs)))
        except TargetRejected:
            dropped.append(value)
    if not allowed:
        raise TargetRejected(f"no public address: {values}")
    return allowed


def validate_peer(writer, allow_cidrs=()) -> None:
    """连接建立后复核对端地址（第 3 步）。peername 不可得时不放行。"""
    peer = None
    try:
        peer = writer.get_extra_info("peername")
    except Exception:
        peer = None
    if not peer:
        raise TargetRejected("peername unavailable")
    validate_ip(str(peer[0]), allow_cidrs)
