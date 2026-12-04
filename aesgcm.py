"""
AES-128-GCM + HKDF-SHA256 —— 纯 Python 标准库实现（无第三方依赖）

用途：加密隧道 WS 帧，使「访问了哪个域名」与「令牌本身」对运营商和中间设备不可见。
密钥由令牌经 HKDF 派生，客户端与 Cloudflare Worker（WebCrypto）共用同一套参数，
因此两侧可以互通。

设计取舍：
- 只实现 AES 的加密方向。GCM 的 CTR 模式仅需块加密，无需解密与逆 S 盒。
- 块加密用 T 表（4×256 项），GHASH 用 16×256 项的表做乘法，避免逐位循环。
- 目标是纯 Python 下 1 MB/s 量级，远高于隧道实际 300 KB/s，足以不成为瓶颈。
"""

import hashlib
import hmac
import os
import struct

# 原生实现优先：OpenSSL(AES-NI) 实测 1800 MB/s，纯 Python 仅 0.8 MB/s（相差约 2250 倍）。
# 线格式完全一致（nonce || 密文 || tag），Worker 侧 WebCrypto 无需任何改动。
# 无 cryptography 的环境自动回退纯 Python，保证可移植性。
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM_NATIVE
    BACKEND = "native"
except ImportError:  # v1.13.3：只捕获「库不存在」。装了但损坏/动态库加载失败
    _AESGCM_NATIVE = None  # 必须显式报错，不能被悄悄降级成纯 Python 后端。
    BACKEND = "python"

# 排障/对照用开关：设 TUNNEL_CRYPTO=python 可强制回到纯 Python 实现，无需改文件
if os.environ.get("TUNNEL_CRYPTO", "").strip().lower() == "python":
    _AESGCM_NATIVE = None
    BACKEND = "python"

BLOCK = 16
NONCE_LEN = 12
TAG_LEN = 16

# 必须与 Worker 侧完全一致，否则派生出的密钥不同
HKDF_SALT = b"tunnel-v2/hkdf-salt"
HKDF_INFO = b"aes-128-gcm"
KEY_LEN = 16  # AES-128

SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(b: int) -> int:
    return ((b << 1) ^ 0x1B) & 0xFF if b & 0x80 else b << 1


# 加密用的四张 T 表（一次构建，进程内复用）
TE0, TE1, TE2, TE3 = [], [], [], []
for _x in range(256):
    _s = SBOX[_x]
    _s2 = _xtime(_s)
    _s3 = _s2 ^ _s
    TE0.append((_s2 << 24) | (_s << 16) | (_s << 8) | _s3)
    TE1.append((_s3 << 24) | (_s2 << 16) | (_s << 8) | _s)
    TE2.append((_s << 24) | (_s3 << 16) | (_s2 << 8) | _s)
    TE3.append((_s << 24) | (_s << 16) | (_s3 << 8) | _s2)
del _x, _s, _s2, _s3


class AES128:
    """仅实现块加密（GCM 的 CTR 模式只需要这一方向）"""

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("AES-128 需要 16 字节密钥")
        w = list(struct.unpack(">4I", key))
        for i in range(4, 44):
            t = w[i - 1]
            if i % 4 == 0:
                # RotWord + SubWord + Rcon
                t = ((SBOX[(t >> 16) & 0xFF] << 24) | (SBOX[(t >> 8) & 0xFF] << 16)
                     | (SBOX[t & 0xFF] << 8) | SBOX[(t >> 24) & 0xFF]) ^ (RCON[i // 4 - 1] << 24)
            w.append(w[i - 4] ^ t)
        self._rk = w

    def encrypt_block(self, block: bytes) -> bytes:
        rk = self._rk
        s0, s1, s2, s3 = struct.unpack(">4I", block)
        s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
        k = 4
        for _ in range(9):
            t0 = TE0[(s0 >> 24) & 0xFF] ^ TE1[(s1 >> 16) & 0xFF] ^ TE2[(s2 >> 8) & 0xFF] ^ TE3[s3 & 0xFF] ^ rk[k]
            t1 = TE0[(s1 >> 24) & 0xFF] ^ TE1[(s2 >> 16) & 0xFF] ^ TE2[(s3 >> 8) & 0xFF] ^ TE3[s0 & 0xFF] ^ rk[k + 1]
            t2 = TE0[(s2 >> 24) & 0xFF] ^ TE1[(s3 >> 16) & 0xFF] ^ TE2[(s0 >> 8) & 0xFF] ^ TE3[s1 & 0xFF] ^ rk[k + 2]
            t3 = TE0[(s3 >> 24) & 0xFF] ^ TE1[(s0 >> 16) & 0xFF] ^ TE2[(s1 >> 8) & 0xFF] ^ TE3[s2 & 0xFF] ^ rk[k + 3]
            s0, s1, s2, s3 = t0, t1, t2, t3
            k += 4
        # 末轮无 MixColumns，只做 SubBytes + ShiftRows
        o0 = (SBOX[(s0 >> 24) & 0xFF] << 24) | (SBOX[(s1 >> 16) & 0xFF] << 16) | (SBOX[(s2 >> 8) & 0xFF] << 8) | SBOX[s3 & 0xFF]
        o1 = (SBOX[(s1 >> 24) & 0xFF] << 24) | (SBOX[(s2 >> 16) & 0xFF] << 16) | (SBOX[(s3 >> 8) & 0xFF] << 8) | SBOX[s0 & 0xFF]
        o2 = (SBOX[(s2 >> 24) & 0xFF] << 24) | (SBOX[(s3 >> 16) & 0xFF] << 16) | (SBOX[(s0 >> 8) & 0xFF] << 8) | SBOX[s1 & 0xFF]
        o3 = (SBOX[(s3 >> 24) & 0xFF] << 24) | (SBOX[(s0 >> 16) & 0xFF] << 16) | (SBOX[(s1 >> 8) & 0xFF] << 8) | SBOX[s2 & 0xFF]
        return struct.pack(">4I", o0 ^ rk[40], o1 ^ rk[41], o2 ^ rk[42], o3 ^ rk[43])


# ---------------- GHASH（GF(2^128) 乘法） ----------------

_R = 0xE1 << 120


def _gf_mul(x: int, y: int) -> int:
    """无进位乘法，模 x^128 + x^7 + x^2 + x + 1；仅用于建表"""
    z = 0
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= x
        x = (x >> 1) ^ _R if x & 1 else x >> 1
    return z


def _build_ghtable(h: int) -> list[list[int]]:
    """
    为「乘以 H」建 16×256 的表：
    对 16 字节块里第 i 个字节取值为 v 时，贡献 = (v << (8*(15-i))) • H
    """
    table = [[0] * 256 for _ in range(16)]
    for i in range(16):
        shift = 8 * (15 - i)
        # 该字节位上的 8 个基向量
        pow8 = [_gf_mul(1 << (shift + b), h) for b in range(8)]
        col = table[i]
        for v in range(1, 256):
            lb = v & -v
            col[v] = col[v ^ lb] ^ pow8[lb.bit_length() - 1]
    return table


def _ghash_mul(y: int, table: list[list[int]]) -> int:
    """y • H，用 16 次查表替代 128 次移位"""
    return (table[0][(y >> 120) & 0xFF] ^ table[1][(y >> 112) & 0xFF]
            ^ table[2][(y >> 104) & 0xFF] ^ table[3][(y >> 96) & 0xFF]
            ^ table[4][(y >> 88) & 0xFF] ^ table[5][(y >> 80) & 0xFF]
            ^ table[6][(y >> 72) & 0xFF] ^ table[7][(y >> 64) & 0xFF]
            ^ table[8][(y >> 56) & 0xFF] ^ table[9][(y >> 48) & 0xFF]
            ^ table[10][(y >> 40) & 0xFF] ^ table[11][(y >> 32) & 0xFF]
            ^ table[12][(y >> 24) & 0xFF] ^ table[13][(y >> 16) & 0xFF]
            ^ table[14][(y >> 8) & 0xFF] ^ table[15][y & 0xFF])


def _ghash(table: list[list[int]], aad: bytes, ct: bytes) -> int:
    y = 0
    for off in range(0, len(aad) - len(aad) % 16, 16):
        y = _ghash_mul(y ^ int.from_bytes(aad[off:off + 16], "big"), table)
    if len(aad) % 16:
        tail = aad[-(len(aad) % 16):]
        y = _ghash_mul(y ^ int.from_bytes(tail + b"\x00" * (16 - len(tail)), "big"), table)
    for off in range(0, len(ct) - len(ct) % 16, 16):
        y = _ghash_mul(y ^ int.from_bytes(ct[off:off + 16], "big"), table)
    if len(ct) % 16:
        tail = ct[-(len(ct) % 16):]
        y = _ghash_mul(y ^ int.from_bytes(tail + b"\x00" * (16 - len(tail)), "big"), table)
    lens = (len(aad) * 8 << 64) | (len(ct) * 8)
    # 长度块同样是「先异或再乘 H」的一轮，不能多乘一次
    return _ghash_mul(y ^ lens, table)


# ---------------- GCM ----------------


def _ctr(aes: AES128, icb: bytes, data: bytes) -> bytes:
    """CTR 模式，只加密不校验；icb 为首个计数器块"""
    if not data:
        return b""
    ctr = int.from_bytes(icb, "big")
    out = bytearray()
    block = aes.encrypt_block
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        ks = block(ctr.to_bytes(16, "big"))
        out += (int.from_bytes(chunk, "big") ^ int.from_bytes(ks[:len(chunk)], "big")).to_bytes(len(chunk), "big")
        ctr = (ctr & ~0xFFFFFFFF) | ((ctr + 1) & 0xFFFFFFFF)  # 只递增低 32 位
    return bytes(out)


def _tag(aes: AES128, table, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    j0 = nonce + b"\x00\x00\x00\x01"
    return ((int.from_bytes(aes.encrypt_block(j0), "big") ^ _ghash(table, aad, ct))
            .to_bytes(16, "big"))


class Cipher:
    """一把密钥对应一个实例；建表只做一次，之后每帧复用"""

    def __init__(self, key: bytes):
        # 原生分支不建 T 表、不做 GF 乘法，握手与首帧都更快
        self._native = _AESGCM_NATIVE(key) if _AESGCM_NATIVE is not None else None
        if self._native is None:
            self.aes = AES128(key)
            self.table = _build_ghtable(int.from_bytes(self.aes.encrypt_block(b"\x00" * 16), "big"))

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """返回 nonce(12) || 密文 || tag(16)"""
        nonce = os.urandom(NONCE_LEN)
        if self._native is not None:
            # 必须逐帧独立 nonce：GCM 下重用 nonce 会直接毁掉机密性与完整性
            return nonce + self._native.encrypt(nonce, plaintext, aad or None)
        ct = _ctr(self.aes, nonce + b"\x00\x00\x00\x02", plaintext)
        return nonce + ct + _tag(self.aes, self.table, nonce, aad, ct)

    def unseal(self, blob: bytes, aad: bytes = b"") -> bytes:
        """校验失败抛 ValueError（AEAD 提供完整性，等同鉴权失败）"""
        if len(blob) < NONCE_LEN + TAG_LEN:
            raise ValueError("密文过短")
        nonce = blob[:NONCE_LEN]
        if self._native is not None:
            try:
                return self._native.decrypt(nonce, blob[NONCE_LEN:], aad or None)
            except Exception as exc:
                # 统一成 ValueError：上层按「认证失败」处理，不泄漏底层差异
                raise ValueError(f"认证失败（{type(exc).__name__}）") from None
        ct, tag = blob[NONCE_LEN:-TAG_LEN], blob[-TAG_LEN:]
        expect = _tag(self.aes, self.table, nonce, aad, ct)
        # 恒定时间比较，避免时序侧信道
        if not hmac.compare_digest(tag, expect):
            raise ValueError("认证失败（令牌不匹配或密文被篡改）")
        return _ctr(self.aes, nonce + b"\x00\x00\x00\x02", ct)


# ---------------- HKDF ----------------


def derive_key(token: str, salt: bytes = HKDF_SALT, info: bytes = HKDF_INFO, length: int = KEY_LEN) -> bytes:
    """HKDF-SHA256，参数须与 Worker 侧 WebCrypto 调用完全一致"""
    ikm = token.encode("utf-8")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def make_cipher(token: str) -> Cipher:
    return Cipher(derive_key(token))


# ---------------- 自检 ----------------


def selftest() -> bool:
    """NIST GCM 测试向量 + 往返校验；返回是否全部通过"""
    ok = True
    # 用例：K/P/IV 全零，期望 C 与 T 见 GCM 规范 Test Case 2
    k = b"\x00" * 16
    # NIST 向量固定用纯 Python 实现验证：即使当前生效的是 native 后端，
    # 也能顺带证明回退实现没被改坏。两条路径都要保活，否则换机到没装
    # cryptography 的机器上才会暴露问题。
    aes = AES128(k)
    table = _build_ghtable(int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big"))
    ct = _ctr(aes, b"\x00" * 12 + b"\x00\x00\x00\x02", b"\x00" * 16)
    tag = _tag(aes, table, b"\x00" * 12, b"", ct)
    exp_c = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
    exp_t = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")
    if ct != exp_c:
        print("  [FAIL] 密文与 NIST 向量不符")
        ok = False
    if tag != exp_t:
        print("  [FAIL] tag 与 NIST 向量不符")
        ok = False
    # 往返：用当前生效的后端（native 或纯 Python），验证真实运行路径
    c = Cipher(k)
    for size in (0, 1, 15, 16, 17, 1000, 65536):
        msg = os.urandom(size)
        blob = c.seal(msg)
        if c.unseal(blob) != msg:
            print(f"  [FAIL] {size} 字节往返失败")
            ok = False
    # 篡改必须被发现
    blob = bytearray(c.seal(b"hello"))
    blob[-1] ^= 0x01
    try:
        c.unseal(bytes(blob))
        print("  [FAIL] 篡改未被检出")
        ok = False
    except ValueError:
        pass
    # 错误密钥必须失败
    try:
        Cipher(b"\x01" * 16).unseal(c.seal(b"hello"))
        print("  [FAIL] 错误密钥未被拒绝")
        ok = False
    except ValueError:
        pass
    return ok


if __name__ == "__main__":
    import sys
    import time

    # selftest 只跑一次：它内部含 64KB 往返与篡改检测，重复调用纯属浪费
    passed = selftest()
    print(f"自检: {'通过' if passed else '失败'}  后端={BACKEND}")
    if not passed:
        sys.exit(1)

    # 吞吐量：决定是否成为隧道的瓶颈
    c = make_cipher("test-token")
    for size in (16 * 1024, 64 * 1024):
        data = os.urandom(size)
        t0 = time.perf_counter()
        n = 0
        while time.perf_counter() - t0 < 1.0:
            c.unseal(c.seal(data))
            n += 1
        mbps = n * size / (time.perf_counter() - t0) / 1024 / 1024
        print(f"  {size // 1024:>3} KB 往返: {mbps:.2f} MB/s")
