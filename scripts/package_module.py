#!/usr/bin/env python3
"""Atelier Sidecar Module & Host Packaging, Signing, Registry Generation, and Verification CLI.

Zero-dependency Python 3.10+ tooling (pure-Python RFC 8032 Ed25519; Zstandard via
Python stdlib `compression.zstd`, `zstandard` PyPI wheel, or `zstd` CLI).

Exact wire compatibility with `crates/atelier-modman/src/lib.rs` and
`crates/atelier-protocol/src/lib.rs`:
- Archive format: flat-root GNU tar compressed with Zstandard (`.tar.zst`),
  single executable entry `<binary_name>` with mode `0o755`, zero `..` / absolute paths.
- Digest: lowercase 64-char hex SHA-256 of the `.tar.zst` archive bytes.
- Signature: standard Base64-encoded 64-byte RFC 8032 Ed25519 signature computed over
  the **raw 32-byte SHA-256 digest** (`vk.verify(&digest_bytes, &sig)`).
- Registry manifest: `RegistryManifest` (`schema_version = 1`, RFC 3339 UTC `updated_at`,
  `modules` with `snake_case` `kind` & `permissions`, sorted target-triple `artifacts`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Protocol & Registry Constants (must match atelier-protocol & atelier-modman)
# ---------------------------------------------------------------------------

SCHEMA_VERSION = 1
DEFAULT_HOST_API = "^1.0"  # Matches HOST_API_MAJOR = 1, HOST_API_MINOR = 0
UNSIGNED_PLACEHOLDER = "unsigned-dry-run"

VALID_MODULE_KINDS = frozenset({"app", "db_driver", "plugin"})

# Exact snake_case serialization of atelier_protocol::PermissionScope
VALID_PERMISSION_SCOPES = frozenset(
    {
        "vault_ssh",
        "vault_db",
        "vault_rdp",
        "remote_ai",
        "network_outbound",
        "knowledge_dir",
        "local_shm",
    }
)

# Target triples recognized by atelier_modman::current_target_triple()
KNOWN_TARGETS = frozenset(
    {
        "x86_64-pc-windows-msvc",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
    }
)

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ModuleMetadata:
    id: str
    kind: str
    name: str
    description: str
    requires: tuple[str, ...]
    permissions: tuple[str, ...]
    host_api: str = DEFAULT_HOST_API


# Canonical 10-module catalog mirroring atelier_modman::builtin_preview_registry()
MODULE_CATALOG_ORDER: tuple[ModuleMetadata, ...] = (
    ModuleMetadata(
        id="mod-knowledge",
        kind="app",
        name="知识聚合 (Knowledge Hub)",
        description="多 Space Markdown 双链 / 微信·GitHub 采集 / RSS 全量落盘 / 5 色划线 / 远程 AI RAG",
        requires=(),
        permissions=("knowledge_dir", "network_outbound", "remote_ai"),
    ),
    ModuleMetadata(
        id="mod-ssh",
        kind="app",
        name="SSH & 4A 跳板机终端",
        description="平替 Xshell + FinalShell：4A/UGate Expect 穿透 / 多终端广播 / 双栏 SFTP / Zmodem / 隧道复用",
        requires=(),
        permissions=("vault_ssh", "network_outbound", "remote_ai"),
    ),
    ModuleMetadata(
        id="mod-db",
        kind="app",
        name="数据库工作室 (DB Studio)",
        description="融合 DBX + Navicat + DataGrip（零内置重驱动，驱动按需热下载）",
        requires=(),
        permissions=("vault_db", "remote_ai"),
    ),
    ModuleMetadata(
        id="mod-rdp",
        kind="app",
        name="RDP 远程桌面",
        description="纯 Rust IronRDP + Shared Memory 零拷贝帧流 + 系统客户端兜底",
        requires=(),
        permissions=("vault_rdp", "local_shm"),
    ),
    ModuleMetadata(
        id="drv-postgres",
        kind="db_driver",
        name="PostgreSQL 驱动包",
        description="PostgreSQL 12–17 异步驱动（游标分页 / 锁等待诊断 / 表设计器 DDL）",
        requires=("mod-db",),
        permissions=("vault_db", "network_outbound"),
    ),
    ModuleMetadata(
        id="drv-mysql",
        kind="db_driver",
        name="MySQL / MariaDB 驱动包",
        description="MySQL / MariaDB / TiDB 异步驱动（InnoDB 锁诊断 / 结构同步）",
        requires=("mod-db",),
        permissions=("vault_db", "network_outbound"),
    ),
    ModuleMetadata(
        id="drv-sqlite",
        kind="db_driver",
        name="SQLite 驱动包",
        description="本地 SQLite 零配置直连驱动",
        requires=("mod-db",),
        permissions=("vault_db",),
    ),
    ModuleMetadata(
        id="drv-redis",
        kind="db_driver",
        name="Redis 驱动包",
        description="SCAN 游标 Key-Space 树浏览器 + SLOWLOG / 非阻塞 BigKeys 扫描",
        requires=("mod-db",),
        permissions=("vault_db", "network_outbound"),
    ),
    ModuleMetadata(
        id="drv-clickhouse",
        kind="db_driver",
        name="ClickHouse 驱动包",
        description="列存流式查询 + MergeTree 分区/压缩比元数据 + KILL QUERY",
        requires=("mod-db",),
        permissions=("vault_db", "network_outbound"),
    ),
    ModuleMetadata(
        id="drv-mongodb",
        kind="db_driver",
        name="MongoDB 驱动包",
        description="三形态 BSON 文档视图 + 聚合管道分步预览 + 集合索引管理",
        requires=("mod-db",),
        permissions=("vault_db", "network_outbound"),
    ),
)

MODULE_CATALOG: dict[str, ModuleMetadata] = {m.id: m for m in MODULE_CATALOG_ORDER}

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (zero external dependencies)
# ---------------------------------------------------------------------------

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_2D = (2 * _ED_D) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int:
    if y >= _ED_P:
        raise ValueError("Ed25519 y-coordinate out of field range")
    y2 = (y * y) % _ED_P
    u = (y2 - 1) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
    v3 = (v * v * v) % _ED_P
    v7 = (v3 * v3 * v) % _ED_P
    x = (u * v3 * pow((u * v7) % _ED_P, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _ED_P:
        x = (x * _ED_I) % _ED_P
    else:
        raise ValueError("Ed25519 point does not lie on curve")
    if x == 0 and sign == 1:
        raise ValueError("Ed25519 invalid negative zero x-coordinate")
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
_ED_NEUTRAL = (0, 1, 1, 0)
_ED_BASE = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)

Point = tuple[int, int, int, int]


def _ed_point_add(p1: Point, p2: Point) -> Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * _ED_2D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return (
        (e * f) % _ED_P,
        (g * h) % _ED_P,
        (f * g) % _ED_P,
        (e * h) % _ED_P,
    )


def _ed_point_mul(scalar: int, point: Point) -> Point:
    acc = _ED_NEUTRAL
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, cur)
        cur = _ed_point_add(cur, cur)
        k >>= 1
    return acc


def _ed_point_equal(p1: Point, p2: Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _ED_P == 0 and (y1 * z2 - y2 * z1) % _ED_P == 0


def _ed_point_compress(point: Point) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _ED_P - 2, _ED_P)
    ax = (x * z_inv) % _ED_P
    ay = (y * z_inv) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_point_decompress(raw: bytes) -> Point:
    if len(raw) != 32:
        raise ValueError(f"Ed25519 encoded point must be 32 bytes, got {len(raw)}")
    encoded = int.from_bytes(raw, "little")
    sign = (encoded >> 255) & 1
    y = encoded & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    return (x, y, 1, (x * y) % _ED_P)


def _ed_expand_seed(seed: bytes) -> tuple[int, bytes, bytes]:
    if len(seed) != 32:
        raise ValueError(f"Ed25519 private seed must be 32 bytes, got {len(seed)}")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pubkey = _ed_point_compress(_ed_point_mul(a, _ED_BASE))
    return a, prefix, pubkey


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 verifying key from a 32-byte seed."""
    _, _, pubkey = _ed_expand_seed(seed)
    return pubkey


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign `message` with a 32-byte Ed25519 seed, returning a 64-byte RFC 8032 signature."""
    a, prefix, pubkey = _ed_expand_seed(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_bytes = _ed_point_compress(_ed_point_mul(r, _ED_BASE))
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little")
        % _ED_L
    )
    s = (r + k * a) % _ED_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature against a 32-byte verifying key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_point = _ed_point_decompress(public_key)
        r_point = _ed_point_decompress(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    k = (
        int.from_bytes(
            hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
        )
        % _ED_L
    )
    lhs = _ed_point_mul(s, _ED_BASE)
    rhs = _ed_point_add(r_point, _ed_point_mul(k, a_point))
    return _ed_point_equal(lhs, rhs)


def decode_private_seed_b64(key_b64: str) -> bytes:
    """Decode a Base64 Ed25519 private key (32-byte seed, or 64-byte seed||pubkey)."""
    cleaned = "".join(key_b64.split())
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("Invalid Base64 encoding for Ed25519 private key") from exc
    if len(raw) == 32:
        return raw
    if len(raw) == 64:
        seed, embedded_pub = raw[:32], raw[32:]
        if ed25519_public_key_from_seed(seed) != embedded_pub:
            raise ValueError(
                "64-byte Ed25519 private key has mismatched public key suffix"
            )
        return seed
    raise ValueError(
        f"Ed25519 private key must decode to 32 bytes (seed) or 64 bytes (seed||pubkey), got {len(raw)}"
    )


def decode_public_key_b64(key_b64: str) -> bytes:
    """Decode a Base64 32-byte Ed25519 verifying key (matching atelier-modman)."""
    cleaned = "".join(key_b64.split())
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("Invalid Base64 encoding for Ed25519 public key") from exc
    if len(raw) != 32:
        raise ValueError(
            f"Ed25519 public key must decode to 32 bytes, got {len(raw)}"
        )
    # Validate point lies on curve
    _ed_point_decompress(raw)
    return raw


# ---------------------------------------------------------------------------
# Zstandard compression/decompression (stdlib 3.14+, zstandard wheel, or CLI)
# ---------------------------------------------------------------------------


def _find_zstd_cli() -> str | None:
    found = shutil.which("zstd")
    if found:
        return found
    if os.name == "nt":
        candidates = (
            Path(r"C:\msys64\usr\bin\zstd.exe"),
            Path(r"C:\Program Files\Git\usr\bin\zstd.exe"),
            Path(r"C:\ProgramData\chocolatey\bin\zstd.exe"),
        )
        for cand in candidates:
            if cand.is_file():
                return str(cand)
    return None


def compress_zstd(data: bytes, level: int = 19) -> bytes:
    """Compress bytes into a Zstandard frame with known content size."""
    # 1. Python 3.14+ stdlib compression.zstd
    try:
        from compression import zstd as stdlib_zstd  # type: ignore[import-not-found]

        return stdlib_zstd.compress(data, level=level)
    except ImportError:
        pass

    # 2. PyPI `zstandard` package
    try:
        import zstandard  # type: ignore[import-not-found]

        cctx = zstandard.ZstdCompressor(level=level)
        return cctx.compress(data)
    except ImportError:
        pass

    # 3. `zstd` CLI (file-based so the frame header always records exact content size)
    zstd_cli = _find_zstd_cli()
    if zstd_cli:
        with tempfile.TemporaryDirectory(prefix="atelier-zstd-") as tmpdir:
            in_path = Path(tmpdir) / "payload.tar"
            out_path = Path(tmpdir) / "payload.tar.zst"
            in_path.write_bytes(data)
            subprocess.run(
                [zstd_cli, "-q", f"-{level}", "--force", "-o", str(out_path), str(in_path)],
                check=True,
            )
            return out_path.read_bytes()

    raise RuntimeError(
        "No Zstandard backend found. Install `zstandard` (`pip install zstandard`) "
        "or the `zstd` CLI (`brew install zstd` / `choco install zstandard`)."
    )


def decompress_zstd(data: bytes) -> bytes:
    """Decompress a Zstandard frame (supports streaming frames without content size)."""
    # 1. Python 3.14+ stdlib compression.zstd
    try:
        from compression import zstd as stdlib_zstd  # type: ignore[import-not-found]

        return stdlib_zstd.decompress(data)
    except ImportError:
        pass

    # 2. PyPI `zstandard` package
    try:
        import zstandard  # type: ignore[import-not-found]

        dctx = zstandard.ZstdDecompressor()
        with dctx.stream_reader(io.BytesIO(data)) as reader:
            return reader.read()
    except ImportError:
        pass

    # 3. `zstd` CLI
    zstd_cli = _find_zstd_cli()
    if zstd_cli:
        with tempfile.TemporaryDirectory(prefix="atelier-zstd-") as tmpdir:
            in_path = Path(tmpdir) / "payload.tar.zst"
            out_path = Path(tmpdir) / "payload.tar"
            in_path.write_bytes(data)
            subprocess.run(
                [zstd_cli, "-d", "-q", "--force", "-o", str(out_path), str(in_path)],
                check=True,
            )
            return out_path.read_bytes()

    raise RuntimeError(
        "No Zstandard backend found. Install `zstandard` (`pip install zstandard`) "
        "or the `zstd` CLI (`brew install zstd` / `choco install zstandard`)."
    )


# ---------------------------------------------------------------------------
# Safe Flat-Root Tar Archive Helpers (matching extract_tar_zst_safely)
# ---------------------------------------------------------------------------


def validate_flat_binary_name(binary_name: str) -> str:
    """Ensure binary_name is a single flat filename with no directory or traversal parts."""
    if not binary_name or binary_name in {".", ".."}:
        raise ValueError(f"Invalid binary_name: {binary_name!r}")
    if "/" in binary_name or "\\" in binary_name or ":" in binary_name:
        raise ValueError(
            f"binary_name must be a flat filename without path separators or drive letters: {binary_name!r}"
        )
    if Path(binary_name).name != binary_name:
        raise ValueError(f"Unsafe binary_name: {binary_name!r}")
    return binary_name


def build_flat_tar_zst(
    binary_path: Path,
    binary_name: str,
    zstd_level: int = 19,
    mtime: int = 0,
) -> tuple[bytes, int]:
    """Pack a single executable into a flat-root GNU `.tar.zst` archive (mode 0o755)."""
    validate_flat_binary_name(binary_name)
    if not binary_path.is_file():
        raise FileNotFoundError(f"Binary not found: {binary_path}")

    binary_bytes = binary_path.read_bytes()
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo(name=binary_name)
        info.size = len(binary_bytes)
        info.mode = 0o755
        info.mtime = mtime
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.type = tarfile.REGTYPE
        tf.addfile(info, io.BytesIO(binary_bytes))

    compressed = compress_zstd(tar_buf.getvalue(), level=zstd_level)
    return compressed, len(binary_bytes)


def inspect_tar_zst_safety(
    archive_bytes: bytes,
    expected_binary_name: str | None = None,
) -> list[str]:
    """Verify `.tar.zst` archive is Zip-Slip safe and contains expected flat-root binary."""
    tar_bytes = decompress_zstd(archive_bytes)
    names: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        members = tf.getmembers()
        if not members:
            raise ValueError("Archive is empty")
        for member in members:
            raw_name = member.name
            # Reject absolute paths, drive letters, backslashes, or parent traversal
            if (
                not raw_name
                or raw_name.startswith("/")
                or raw_name.startswith("\\")
                or "\\" in raw_name
                or re.match(r"^[A-Za-z]:", raw_name)
            ):
                raise ValueError(f"Unsafe archive path detected: {raw_name!r}")
            parts = raw_name.split("/")
            if any(part in {"", ".", ".."} for part in parts):
                raise ValueError(f"Unsafe archive path component in: {raw_name!r}")
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ValueError(
                    f"Disallowed special tar entry type for {raw_name!r}: {member.type!r}"
                )
            if not member.isreg():
                raise ValueError(f"Expected regular file entry, got {raw_name!r}")
            names.append(raw_name)

        if expected_binary_name is not None:
            if expected_binary_name not in names:
                raise ValueError(
                    f"Expected binary {expected_binary_name!r} missing from archive (found: {names})"
                )
            for member in members:
                if member.name == expected_binary_name:
                    if (member.mode & 0o777) != 0o755:
                        raise ValueError(
                            f"Expected executable mode 0o755 for {expected_binary_name!r}, "
                            f"got {oct(member.mode & 0o777)}"
                        )
    return names


# ---------------------------------------------------------------------------
# Subcommand Implementations
# ---------------------------------------------------------------------------


def _format_mb(num_bytes: int) -> str:
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def _utc_now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_rfc3339_utc(value: str) -> None:
    try:
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            raise ValueError("timestamp must include timezone offset or trailing 'Z'")
    except Exception as exc:
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}") from exc


def cmd_keygen(args: argparse.Namespace) -> int:
    if args.pubkey_from_private_env:
        priv_b64 = os.environ.get(args.pubkey_from_private_env, "").strip()
        if not priv_b64:
            print(
                f"Error: environment variable {args.pubkey_from_private_env} is unset or empty.",
                file=sys.stderr,
            )
            return 1
        seed = decode_private_seed_b64(priv_b64)
        pub_b64 = base64.b64encode(ed25519_public_key_from_seed(seed)).decode("ascii")
        print(pub_b64)
        return 0

    seed = os.urandom(32)
    pub = ed25519_public_key_from_seed(seed)
    priv_b64 = base64.b64encode(seed).decode("ascii")
    pub_b64 = base64.b64encode(pub).decode("ascii")

    if args.json:
        print(
            json.dumps(
                {
                    "private_key_b64": priv_b64,
                    "public_key_b64": pub_b64,
                },
                indent=2,
            )
        )
        return 0

    print("Generated Ed25519 release signing keypair (RFC 8032 / ed25519-dalek compatible):")
    print()
    print(f"  GitHub Secret (ATELIER_ED25519_PRIVATE_KEY_B64): {priv_b64}")
    print(f"  Host Public Key (official_public_key_b64):       {pub_b64}")
    print()
    print("Store the private key ONLY in GitHub Actions Secrets, never in git.")
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    module_id: str = args.module_id
    version: str = args.version
    target: str = args.target

    if not SEMVER_RE.match(version):
        raise ValueError(f"Invalid SemVer version: {version!r}")
    if target not in KNOWN_TARGETS and not args.allow_unknown_target:
        raise ValueError(
            f"Unknown target triple {target!r} (expected one of {sorted(KNOWN_TARGETS)})"
        )

    binary_path = Path(args.binary)
    binary_name = args.binary_name or binary_path.name
    validate_flat_binary_name(binary_name)

    archive_name = f"{module_id}-{target}.tar.zst"

    if args.url:
        download_url = args.url
    elif args.repo and args.tag:
        download_url = (
            f"https://github.com/{args.repo}/releases/download/{args.tag}/{archive_name}"
        )
    else:
        raise ValueError("Provide either --url or both --repo and --tag")

    archive_bytes, raw_binary_bytes = build_flat_tar_zst(
        binary_path=binary_path,
        binary_name=binary_name,
        zstd_level=args.zstd_level,
        mtime=args.mtime,
    )

    # Compute raw 32-byte SHA-256 digest and lowercase hex representation
    digest_bytes = hashlib.sha256(archive_bytes).digest()
    sha256_hex = digest_bytes.hex()

    # Resolve Ed25519 signing key
    priv_b64 = args.private_key_b64
    if not priv_b64 and args.private_key_env:
        priv_b64 = os.environ.get(args.private_key_env, "").strip()

    if priv_b64:
        seed = decode_private_seed_b64(priv_b64)
        # CRITICAL: Sign the raw 32-byte SHA-256 digest (matches atelier-modman vk.verify(&digest_bytes, &sig))
        sig_bytes = ed25519_sign(seed, digest_bytes)
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
        signed = True
    elif args.allow_unsigned:
        sig_b64 = UNSIGNED_PLACEHOLDER
        signed = False
        print(
            f"::warning::Signing key unavailable; writing unsigned dry-run metadata for {module_id} ({target}).",
            file=sys.stderr,
        )
    else:
        raise RuntimeError(
            f"Missing Ed25519 private key (set --private-key-b64 or env {args.private_key_env}). "
            "Pass --allow-unsigned only for non-publishing dry runs."
        )

    out_dir = Path(args.out_dir)
    archive_dir = Path(args.archive_dir) if args.archive_dir else out_dir
    meta_dir = Path(args.meta_dir) if args.meta_dir else out_dir
    archive_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)

    archive_path = archive_dir / archive_name
    archive_path.write_bytes(archive_bytes)

    meta_payload = {
        "module_id": module_id,
        "version": version,
        "target": target,
        "archive_name": archive_name,
        "raw_binary_bytes": raw_binary_bytes,
        "signed": signed,
        "artifact": {
            "url": download_url,
            "size_bytes": len(archive_bytes),
            "sha256": sha256_hex,
            "signature": sig_b64,
            "binary_name": binary_name,
        },
    }
    meta_path = meta_dir / f"{module_id}-{target}.meta.json"
    meta_path.write_text(
        json.dumps(meta_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(
        f"Packed {archive_name}: raw={_format_mb(raw_binary_bytes)}, "
        f"zst={_format_mb(len(archive_bytes))}, sha256={sha256_hex[:16]}..., "
        f"signed={signed}"
    )
    return 0


def cmd_pack_host(args: argparse.Namespace) -> int:
    version: str = args.version
    target: str = args.target
    binary_path = Path(args.binary)
    binary_name = args.binary_name or binary_path.name

    if not SEMVER_RE.match(version):
        raise ValueError(f"Invalid SemVer version: {version!r}")
    validate_flat_binary_name(binary_name)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    tar_zst_name = f"atelier-desktop-{version}-{target}.tar.zst"
    tar_zst_bytes, raw_bytes = build_flat_tar_zst(
        binary_path=binary_path,
        binary_name=binary_name,
        zstd_level=args.zstd_level,
        mtime=args.mtime,
    )
    tar_zst_path = out_dir / tar_zst_name
    tar_zst_path.write_bytes(tar_zst_bytes)

    checksum_lines: list[str] = [
        f"{hashlib.sha256(tar_zst_bytes).hexdigest()}  {tar_zst_name}"
    ]
    zip_size: int | None = None

    if args.also_zip:
        zip_name = f"atelier-desktop-{version}-{target}.zip"
        zip_path = out_dir / zip_name
        with zipfile.ZipFile(
            zip_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as zf:
            zinfo = zipfile.ZipInfo(filename=binary_name, date_time=(1980, 1, 1, 0, 0, 0))
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o100755 << 16
            zf.writestr(zinfo, binary_path.read_bytes())
        zip_bytes = zip_path.read_bytes()
        zip_size = len(zip_bytes)
        checksum_lines.append(f"{hashlib.sha256(zip_bytes).hexdigest()}  {zip_name}")

    checksum_path = out_dir / f"SHA256SUMS-host-{target}.txt"
    checksum_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    raw_mb = raw_bytes / (1024 * 1024)
    zst_mb = len(tar_zst_bytes) / (1024 * 1024)
    status = "OK"
    if raw_mb > args.max_mb:
        status = f"EXCEEDS HARD LIMIT ({args.max_mb:.1f} MiB)"
    elif raw_mb > args.warn_mb:
        status = f"OVER TARGET BUDGET ({args.warn_mb:.1f} MiB)"
        print(
            f"::warning::atelier-desktop ({target}) raw binary size {raw_mb:.2f} MiB "
            f"exceeds soft budget {args.warn_mb:.1f} MiB (compressed: {zst_mb:.2f} MiB).",
            file=sys.stderr,
        )

    print(
        f"Packed host {target}: raw={raw_mb:.2f} MiB, tar.zst={zst_mb:.2f} MiB"
        + (f", zip={zip_size / (1024 * 1024):.2f} MiB" if zip_size is not None else "")
        + f" [{status}]"
    )

    if args.summary_md:
        summary_path = Path(args.summary_md)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        zip_col = _format_mb(zip_size) if zip_size is not None else "—"
        with summary_path.open("a", encoding="utf-8") as fh:
            if summary_path.stat().st_size == 0:
                fh.write("### Host Binary Size Report (`atelier-desktop`)\n\n")
                fh.write(
                    "| Target | Raw Binary | `.tar.zst` | `.zip` | Budget Status |\n"
                )
                fh.write("| :--- | ---: | ---: | ---: | :--- |\n")
            fh.write(
                f"| `{target}` | {_format_mb(raw_bytes)} | {_format_mb(len(tar_zst_bytes))} | {zip_col} | {status} |\n"
            )

    if raw_mb > args.max_mb:
        print(
            f"::error::atelier-desktop ({target}) raw binary size {raw_mb:.2f} MiB "
            f"exceeds maximum allowed limit {args.max_mb:.1f} MiB.",
            file=sys.stderr,
        )
        return 1

    return 0


def cmd_build_registry(args: argparse.Namespace) -> int:
    meta_files: list[Path] = []
    if args.meta_dir:
        meta_dir = Path(args.meta_dir)
        if not meta_dir.is_dir():
            raise FileNotFoundError(f"Metadata directory not found: {meta_dir}")
        meta_files.extend(sorted(meta_dir.rglob("*.meta.json")))
    if args.meta:
        meta_files.extend(Path(p) for p in args.meta)

    if not meta_files:
        raise ValueError("No *.meta.json files found to build registry.json")

    updated_at = args.updated_at or _utc_now_rfc3339()
    _validate_rfc3339_utc(updated_at)

    # Optional existing registry for incremental/partial module releases
    existing_modules: dict[str, dict[str, Any]] = {}
    if args.merge_existing:
        existing_path = Path(args.merge_existing)
        if existing_path.is_file():
            existing_data = json.loads(existing_path.read_text(encoding="utf-8"))
            for mod in existing_data.get("modules", []):
                existing_modules[mod["id"]] = mod

    grouped: dict[str, dict[str, Any]] = {}
    raw_sizes: dict[tuple[str, str], int] = {}
    sha_lines: list[tuple[str, str]] = []

    for mf in meta_files:
        data = json.loads(mf.read_text(encoding="utf-8"))
        mod_id = data["module_id"]
        if mod_id not in MODULE_CATALOG:
            raise ValueError(f"Unknown module_id {mod_id!r} in {mf}")

        version = args.version or data["version"]
        if not SEMVER_RE.match(version):
            raise ValueError(f"Invalid SemVer version {version!r} for {mod_id}")

        target = data["target"]
        artifact = data["artifact"]
        clean_artifact = {
            "url": str(artifact["url"]),
            "size_bytes": int(artifact["size_bytes"]),
            "sha256": str(artifact["sha256"]).lower(),
            "signature": str(artifact["signature"]),
            "binary_name": validate_flat_binary_name(str(artifact["binary_name"])),
        }

        if not SHA256_HEX_RE.match(clean_artifact["sha256"]):
            raise ValueError(
                f"Invalid sha256 {clean_artifact['sha256']!r} in {mf}"
            )

        entry = grouped.setdefault(
            mod_id,
            {
                "version": version,
                "artifacts": {},
            },
        )
        if entry["version"] != version:
            raise ValueError(
                f"Conflicting versions for {mod_id}: {entry['version']} vs {version}"
            )
        if target in entry["artifacts"]:
            raise ValueError(f"Duplicate artifact entry for {mod_id} ({target})")

        entry["artifacts"][target] = clean_artifact
        archive_name = data.get("archive_name") or f"{mod_id}-{target}.tar.zst"
        sha_lines.append((archive_name, clean_artifact["sha256"]))
        if "raw_binary_bytes" in data:
            raw_sizes[(mod_id, target)] = int(data["raw_binary_bytes"])

    # Merge with existing modules when --merge-existing is used
    modules_by_id: dict[str, dict[str, Any]] = dict(existing_modules)
    for mod_id, entry in grouped.items():
        spec = MODULE_CATALOG[mod_id]
        sorted_artifacts = {
            t: entry["artifacts"][t] for t in sorted(entry["artifacts"].keys())
        }
        modules_by_id[mod_id] = {
            "id": spec.id,
            "kind": spec.kind,
            "name": spec.name,
            "version": entry["version"],
            "host_api": args.host_api or spec.host_api,
            "description": spec.description,
            "requires": list(spec.requires),
            "permissions": list(spec.permissions),
            "artifacts": sorted_artifacts,
        }

    if not args.allow_partial:
        missing = [m.id for m in MODULE_CATALOG_ORDER if m.id not in modules_by_id]
        if missing:
            raise ValueError(
                f"Incomplete registry: missing catalog modules {missing}. "
                "Pass --allow-partial to build a subset."
            )

    # Emit modules in deterministic canonical catalog order
    ordered_modules = [
        modules_by_id[m.id] for m in MODULE_CATALOG_ORDER if m.id in modules_by_id
    ]

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "updated_at": updated_at,
        "modules": ordered_modules,
    }

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if args.sha256sums:
        sha_path = Path(args.sha256sums)
        sha_path.parent.mkdir(parents=True, exist_ok=True)
        unique_lines = sorted(set(sha_lines), key=lambda pair: pair[0])
        sha_path.write_text(
            "\n".join(f"{digest}  {fname}" for fname, digest in unique_lines) + "\n",
            encoding="utf-8",
        )

    if args.summary_md:
        summary_path = Path(args.summary_md)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            f"### Atelier Module Registry Summary (`schema_version = {SCHEMA_VERSION}`)",
            "",
            f"- **Updated at**: `{updated_at}`",
            f"- **Modules**: `{len(ordered_modules)}`",
            "",
            "| Module | Kind | Version | Target | Raw Binary | `.tar.zst` | Signed |",
            "| :--- | :--- | :--- | :--- | ---: | ---: | :---: |",
        ]
        for mod in ordered_modules:
            for target, art in mod["artifacts"].items():
                raw_b = raw_sizes.get((mod["id"], target))
                raw_col = _format_mb(raw_b) if raw_b is not None else "—"
                signed_col = (
                    "no (dry-run)"
                    if art["signature"] == UNSIGNED_PLACEHOLDER
                    else "Ed25519"
                )
                lines.append(
                    f"| `{mod['id']}` | `{mod['kind']}` | `{mod['version']}` | "
                    f"`{target}` | {raw_col} | {_format_mb(art['size_bytes'])} | {signed_col} |"
                )
        summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(
        f"Built {output_path} with {len(ordered_modules)} modules "
        f"({sum(len(m['artifacts']) for m in ordered_modules)} platform artifacts)."
    )
    return 0


def validate_registry_schema(manifest: dict[str, Any]) -> None:
    """Validate JSON structure matches `atelier_modman::RegistryManifest` 100%."""
    if not isinstance(manifest, dict):
        raise ValueError("registry.json root must be a JSON object")

    expected_top = {"schema_version", "updated_at", "modules"}
    if set(manifest.keys()) != expected_top:
        raise ValueError(
            f"Unexpected top-level keys in registry.json: {sorted(manifest.keys())}"
        )

    if manifest["schema_version"] != SCHEMA_VERSION:
        raise ValueError(
            f"schema_version must be {SCHEMA_VERSION}, got {manifest['schema_version']!r}"
        )

    if not isinstance(manifest["updated_at"], str):
        raise ValueError("updated_at must be an RFC 3339 string")
    _validate_rfc3339_utc(manifest["updated_at"])

    modules = manifest["modules"]
    if not isinstance(modules, list) or not modules:
        raise ValueError("modules must be a non-empty list")

    seen_ids: set[str] = set()
    req_edges: dict[str, list[str]] = {}

    for mod in modules:
        if not isinstance(mod, dict):
            raise ValueError("Each module entry must be a JSON object")
        expected_mod_keys = {
            "id",
            "kind",
            "name",
            "version",
            "host_api",
            "description",
            "requires",
            "permissions",
            "artifacts",
        }
        missing = expected_mod_keys - set(mod.keys())
        extra = set(mod.keys()) - expected_mod_keys
        if missing or extra:
            raise ValueError(
                f"Module {mod.get('id')!r} schema mismatch (missing={missing}, extra={extra})"
            )

        mod_id = mod["id"]
        if not isinstance(mod_id, str) or not mod_id:
            raise ValueError("Module id must be a non-empty string")
        if mod_id in seen_ids:
            raise ValueError(f"Duplicate module id: {mod_id!r}")
        seen_ids.add(mod_id)

        if mod["kind"] not in VALID_MODULE_KINDS:
            raise ValueError(f"Invalid ModuleKind {mod['kind']!r} in {mod_id}")
        if not isinstance(mod["name"], str) or not mod["name"]:
            raise ValueError(f"Invalid name in {mod_id}")
        if not isinstance(mod["version"], str) or not SEMVER_RE.match(mod["version"]):
            raise ValueError(f"Invalid SemVer version {mod['version']!r} in {mod_id}")
        if not isinstance(mod["host_api"], str) or not mod["host_api"].strip():
            raise ValueError(f"Invalid host_api in {mod_id}")
        if not isinstance(mod["description"], str):
            raise ValueError(f"Invalid description in {mod_id}")

        if not isinstance(mod["requires"], list) or not all(
            isinstance(r, str) for r in mod["requires"]
        ):
            raise ValueError(f"Invalid requires list in {mod_id}")
        req_edges[mod_id] = list(mod["requires"])

        if not isinstance(mod["permissions"], list) or not all(
            p in VALID_PERMISSION_SCOPES for p in mod["permissions"]
        ):
            raise ValueError(
                f"Invalid PermissionScope entries in {mod_id}: {mod['permissions']!r}"
            )

        artifacts = mod["artifacts"]
        if not isinstance(artifacts, dict) or not artifacts:
            raise ValueError(f"Module {mod_id} must define at least one platform artifact")

        expected_art_keys = {"url", "size_bytes", "sha256", "signature", "binary_name"}
        for target, art in artifacts.items():
            if not isinstance(target, str) or not target:
                raise ValueError(f"Invalid target key in {mod_id}")
            if not isinstance(art, dict) or set(art.keys()) != expected_art_keys:
                raise ValueError(
                    f"PlatformArtifact schema mismatch for {mod_id} ({target}): {art!r}"
                )
            if not isinstance(art["url"], str) or not art["url"].startswith(
                ("https://", "http://")
            ):
                raise ValueError(f"Invalid artifact url for {mod_id} ({target})")
            if not isinstance(art["size_bytes"], int) or art["size_bytes"] <= 0:
                raise ValueError(
                    f"Invalid artifact size_bytes for {mod_id} ({target}): {art['size_bytes']!r}"
                )
            if not isinstance(art["sha256"], str) or not SHA256_HEX_RE.match(
                art["sha256"]
            ):
                raise ValueError(
                    f"Invalid lowercase hex sha256 for {mod_id} ({target}): {art['sha256']!r}"
                )
            if not isinstance(art["signature"], str) or not art["signature"]:
                raise ValueError(f"Empty signature for {mod_id} ({target})")
            validate_flat_binary_name(str(art["binary_name"]))

    # Ensure `requires` graph has no cycles
    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str) -> None:
        if node in visited:
            return
        if node in visiting:
            raise ValueError(f"Cyclic requires dependency detected at {node!r}")
        visiting.add(node)
        for dep in req_edges.get(node, ()):
            if dep in req_edges:
                dfs(dep)
        visiting.remove(node)
        visited.add(node)

    for mid in req_edges:
        dfs(mid)


def cmd_verify(args: argparse.Namespace) -> int:
    registry_path = Path(args.registry)
    manifest = json.loads(registry_path.read_text(encoding="utf-8"))
    validate_registry_schema(manifest)

    pub_key_bytes: bytes | None = None
    if args.public_key_b64:
        pub_key_bytes = decode_public_key_b64(args.public_key_b64)
    elif args.public_key_env and os.environ.get(args.public_key_env, "").strip():
        pub_key_bytes = decode_public_key_b64(os.environ[args.public_key_env])
    elif (
        args.derive_pubkey_from_private_env
        and os.environ.get(args.derive_pubkey_from_private_env, "").strip()
    ):
        seed = decode_private_seed_b64(
            os.environ[args.derive_pubkey_from_private_env]
        )
        pub_key_bytes = ed25519_public_key_from_seed(seed)

    if args.require_signature and pub_key_bytes is None:
        raise RuntimeError(
            "--require-signature set, but no Ed25519 public key (or private key env) was supplied."
        )

    artifacts_dir = Path(args.artifacts_dir) if args.artifacts_dir else None
    verified_artifacts = 0
    verified_signatures = 0

    for mod in manifest["modules"]:
        mod_id = mod["id"]
        for target, art in mod["artifacts"].items():
            digest_bytes = bytes.fromhex(art["sha256"])

            if artifacts_dir is not None:
                archive_name = art["url"].rsplit("/", 1)[-1]
                archive_path = artifacts_dir / archive_name
                if not archive_path.is_file():
                    raise FileNotFoundError(
                        f"Missing archive for {mod_id} ({target}): {archive_path}"
                    )
                archive_bytes = archive_path.read_bytes()
                if len(archive_bytes) != art["size_bytes"]:
                    raise ValueError(
                        f"Size mismatch for {archive_name}: "
                        f"manifest={art['size_bytes']}, actual={len(archive_bytes)}"
                    )
                actual_sha = hashlib.sha256(archive_bytes).hexdigest()
                if actual_sha != art["sha256"]:
                    raise ValueError(
                        f"SHA-256 mismatch for {archive_name}: "
                        f"manifest={art['sha256']}, actual={actual_sha}"
                    )
                inspect_tar_zst_safety(
                    archive_bytes, expected_binary_name=art["binary_name"]
                )

            if pub_key_bytes is not None:
                try:
                    sig_bytes = base64.b64decode(art["signature"], validate=True)
                except Exception as exc:
                    raise ValueError(
                        f"Invalid Base64 signature for {mod_id} ({target})"
                    ) from exc
                if not ed25519_verify(pub_key_bytes, digest_bytes, sig_bytes):
                    raise ValueError(
                        f"Ed25519 signature verification FAILED for {mod_id} ({target})"
                    )
                verified_signatures += 1

            verified_artifacts += 1

    print(
        f"Verified {registry_path}: {len(manifest['modules'])} modules, "
        f"{verified_artifacts} artifacts"
        + (f", {verified_signatures} Ed25519 signatures OK" if pub_key_bytes else "")
        + (", local .tar.zst archives + Zip-Slip safety OK" if artifacts_dir else "")
        + "."
    )
    return 0


# ---------------------------------------------------------------------------
# CLI Argument Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="package_module.py",
        description="Atelier Sidecar & Host packaging, Ed25519 signing, registry builder, and verifier.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_key = sub.add_parser(
        "keygen",
        help="Generate an Ed25519 release signing keypair (or derive public key from private key env).",
    )
    p_key.add_argument("--json", action="store_true", help="Output keypair as JSON.")
    p_key.add_argument(
        "--pubkey-from-private-env",
        default=None,
        help="Read Base64 private key from this env var and print its Base64 32-byte public key.",
    )
    p_key.set_defaults(func=cmd_keygen)

    # pack
    p_pack = sub.add_parser(
        "pack",
        help="Package a compiled sidecar binary into a flat-root `.tar.zst`, hash, sign, and emit `.meta.json`.",
    )
    p_pack.add_argument("--module-id", required=True, help="Module ID (e.g. mod-ssh, drv-sqlite).")
    p_pack.add_argument("--version", required=True, help="SemVer version (e.g. 0.1.0).")
    p_pack.add_argument("--target", required=True, help="Rust target triple (e.g. aarch64-apple-darwin).")
    p_pack.add_argument("--binary", required=True, help="Path to compiled executable.")
    p_pack.add_argument("--binary-name", default=None, help="Executable filename inside archive.")
    p_pack.add_argument("--url", default=None, help="Explicit download URL for the archive.")
    p_pack.add_argument("--repo", default=None, help="GitHub repository (`owner/repo`) for URL construction.")
    p_pack.add_argument("--tag", default=None, help="GitHub release tag for URL construction.")
    p_pack.add_argument("--out-dir", required=True, help="Default output directory for archive and metadata.")
    p_pack.add_argument("--archive-dir", default=None, help="Optional separate directory for `.tar.zst`.")
    p_pack.add_argument("--meta-dir", default=None, help="Optional separate directory for `.meta.json`.")
    p_pack.add_argument("--private-key-b64", default=None, help="Base64 Ed25519 private seed.")
    p_pack.add_argument(
        "--private-key-env",
        default="ATELIER_ED25519_PRIVATE_KEY_B64",
        help="Env var holding Base64 Ed25519 private seed (default: ATELIER_ED25519_PRIVATE_KEY_B64).",
    )
    p_pack.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Allow dry-run packaging without an Ed25519 private key.",
    )
    p_pack.add_argument(
        "--allow-unknown-target",
        action="store_true",
        help="Allow target triples outside KNOWN_TARGETS.",
    )
    p_pack.add_argument("--zstd-level", type=int, default=19, help="Zstandard compression level (default: 19).")
    p_pack.add_argument("--mtime", type=int, default=0, help="Deterministic tar entry mtime (default: 0).")
    p_pack.set_defaults(func=cmd_pack)

    # pack-host
    p_host = sub.add_parser(
        "pack-host",
        help="Package `atelier-desktop` host binary into `.tar.zst` (+ optional `.zip`), checksum, and check size budget.",
    )
    p_host.add_argument("--version", required=True, help="SemVer version (e.g. 0.1.0).")
    p_host.add_argument("--target", required=True, help="Rust target triple.")
    p_host.add_argument("--binary", required=True, help="Path to compiled `atelier-desktop` binary.")
    p_host.add_argument("--binary-name", default=None, help="Executable filename inside archive.")
    p_host.add_argument("--out-dir", required=True, help="Output directory.")
    p_host.add_argument("--also-zip", action="store_true", help="Also emit a `.zip` archive (for Windows).")
    p_host.add_argument(
        "--warn-mb",
        type=float,
        default=25.0,
        help="Soft raw-binary size budget in MiB (emits warning above threshold; default: 25.0).",
    )
    p_host.add_argument(
        "--max-mb",
        type=float,
        default=100.0,
        help="Hard raw-binary size ceiling in MiB (fails above threshold; default: 100.0).",
    )
    p_host.add_argument("--summary-md", default=None, help="Append Markdown size report table to this file.")
    p_host.add_argument("--zstd-level", type=int, default=19, help="Zstandard compression level (default: 19).")
    p_host.add_argument("--mtime", type=int, default=0, help="Deterministic tar entry mtime (default: 0).")
    p_host.set_defaults(func=cmd_pack_host)

    # build-registry
    p_reg = sub.add_parser(
        "build-registry",
        help="Aggregate per-target `.meta.json` files into `registry.json` matching `atelier-modman`.",
    )
    p_reg.add_argument("--meta-dir", default=None, help="Directory to recursively scan for `*.meta.json`.")
    p_reg.add_argument("--meta", nargs="*", default=None, help="Explicit list of `.meta.json` files.")
    p_reg.add_argument("--output", required=True, help="Path to write `registry.json`.")
    p_reg.add_argument("--version", default=None, help="Optional version override for all built modules.")
    p_reg.add_argument(
        "--host-api",
        default=DEFAULT_HOST_API,
        help=f"SemVer host_api requirement (default: {DEFAULT_HOST_API}).",
    )
    p_reg.add_argument("--updated-at", default=None, help="Explicit RFC 3339 UTC timestamp.")
    p_reg.add_argument(
        "--merge-existing",
        default=None,
        help="Optional existing `registry.json` whose unaffected modules are preserved.",
    )
    p_reg.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow building a registry containing a subset of the 10 catalog modules.",
    )
    p_reg.add_argument("--sha256sums", default=None, help="Optional path to write `SHA256SUMS.txt`.")
    p_reg.add_argument("--summary-md", default=None, help="Optional path to write Markdown release summary.")
    p_reg.set_defaults(func=cmd_build_registry)

    # verify
    p_ver = sub.add_parser(
        "verify",
        help="Validate `registry.json` schema, `.tar.zst` archives (SHA-256 + Zip-Slip), and Ed25519 signatures.",
    )
    p_ver.add_argument("--registry", required=True, help="Path to `registry.json`.")
    p_ver.add_argument(
        "--artifacts-dir",
        default=None,
        help="Optional directory holding `.tar.zst` files for disk size/SHA-256/Zip-Slip checks.",
    )
    p_ver.add_argument("--public-key-b64", default=None, help="Base64 32-byte Ed25519 public verifying key.")
    p_ver.add_argument("--public-key-env", default=None, help="Env var holding Base64 32-byte public key.")
    p_ver.add_argument(
        "--derive-pubkey-from-private-env",
        default=None,
        help="Env var holding Base64 Ed25519 private key from which to derive the verifying public key.",
    )
    p_ver.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail if no public key is provided or any signature fails verification.",
    )
    p_ver.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
