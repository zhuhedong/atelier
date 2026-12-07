#!/usr/bin/env python3
"""Unit and end-to-end tests for `scripts/package_module.py`."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

# Allow running both via `python3 -m unittest discover -s scripts` and directly
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import package_module as pm  # noqa: E402


# Official RFC 8032 Section 7.1 Ed25519 test vectors
RFC8032_VECTORS = (
    (
        "TEST 1 (empty message)",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "TEST 2 (1-byte message)",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "TEST 3 (2-byte message)",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
)


class Ed25519Tests(unittest.TestCase):
    def test_base_point_coordinates_match_rfc8032(self) -> None:
        self.assertEqual(
            pm._ED_BX,
            15112221349535400772501151409588531511454012693041857206046113283949847762202,
        )
        self.assertEqual(
            pm._ED_BY,
            46316835694926478169428394003475163141307993866256225615783033603165251855960,
        )

    def test_rfc8032_section_7_1_vectors(self) -> None:
        for label, seed_hex, pub_hex, msg_hex, sig_hex in RFC8032_VECTORS:
            with self.subTest(label=label):
                seed = bytes.fromhex(seed_hex)
                expected_pub = bytes.fromhex(pub_hex)
                msg = bytes.fromhex(msg_hex)
                expected_sig = bytes.fromhex(sig_hex)

                derived_pub = pm.ed25519_public_key_from_seed(seed)
                self.assertEqual(derived_pub, expected_pub)

                sig = pm.ed25519_sign(seed, msg)
                self.assertEqual(sig, expected_sig)
                self.assertTrue(pm.ed25519_verify(expected_pub, msg, sig))

                # Tampered message must fail
                self.assertFalse(pm.ed25519_verify(expected_pub, msg + b"\x00", sig))

                # Tampered signature bit must fail
                bad_sig = bytearray(sig)
                bad_sig[0] ^= 0x01
                self.assertFalse(pm.ed25519_verify(expected_pub, msg, bytes(bad_sig)))

                # Non-canonical scalar S >= L must fail
                s_val = int.from_bytes(sig[32:], "little")
                non_canonical = sig[:32] + (s_val + pm._ED_L).to_bytes(32, "little")
                self.assertFalse(pm.ed25519_verify(expected_pub, msg, non_canonical))

    def test_key_decoding_formats(self) -> None:
        seed = bytes.fromhex(RFC8032_VECTORS[0][1])
        pub = bytes.fromhex(RFC8032_VECTORS[0][2])

        # 32-byte raw seed Base64
        self.assertEqual(
            pm.decode_private_seed_b64(base64.b64encode(seed).decode("ascii")),
            seed,
        )
        # 64-byte NaCl-style seed||pubkey Base64
        self.assertEqual(
            pm.decode_private_seed_b64(base64.b64encode(seed + pub).decode("ascii")),
            seed,
        )
        # Mismatched 64-byte key must fail
        with self.assertRaises(ValueError):
            pm.decode_private_seed_b64(
                base64.b64encode(seed + bytes(32)).decode("ascii")
            )
        # Wrong length must fail
        with self.assertRaises(ValueError):
            pm.decode_private_seed_b64(base64.b64encode(b"too-short").decode("ascii"))

    def test_openssl_interop_when_available(self) -> None:
        """Cross-check Ed25519 signature against OpenSSL CLI when available."""
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl CLI not installed")

        ver = subprocess.run([openssl, "version"], capture_output=True, text=True)
        if "LibreSSL" in ver.stdout:
            self.skipTest("LibreSSL pkeyutl does not support Ed25519 -rawin")

        seed = os.urandom(32)
        pub = pm.ed25519_public_key_from_seed(seed)
        digest = hashlib.sha256(b"atelier-openssl-interop-payload").digest()
        sig = pm.ed25519_sign(seed, digest)

        # Standard RFC 8410 Ed25519 SubjectPublicKeyInfo DER prefix (12 bytes) + 32-byte pubkey
        spki_der = bytes.fromhex("302a300506032b6570032100") + pub
        with tempfile.TemporaryDirectory(prefix="atelier-openssl-") as tmp:
            pub_der = Path(tmp) / "pub.der"
            msg_file = Path(tmp) / "digest.bin"
            sig_file = Path(tmp) / "digest.sig"
            pub_der.write_bytes(spki_der)
            msg_file.write_bytes(digest)
            sig_file.write_bytes(sig)

            res = subprocess.run(
                [
                    openssl,
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-keyform",
                    "DER",
                    "-inkey",
                    str(pub_der),
                    "-rawin",
                    "-in",
                    str(msg_file),
                    "-sigfile",
                    str(sig_file),
                ],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0 and "rawin" in res.stderr:
                self.skipTest("Installed OpenSSL does not support pkeyutl -rawin")
            self.assertEqual(
                res.returncode,
                0,
                f"OpenSSL failed to verify Ed25519 signature: {res.stdout} {res.stderr}",
            )


class ZipSlipSafetyTests(unittest.TestCase):
    def _make_tar_zst(self, entries: list[tuple[str, bytes, int, bytes]]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for name, payload, mode, ftype in entries:
                info = tarfile.TarInfo(name=name)
                info.type = ftype
                info.mode = mode
                if ftype == tarfile.REGTYPE:
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                else:
                    info.linkname = "target"
                    tf.addfile(info)
        return pm.compress_zstd(buf.getvalue(), level=3)

    def test_rejects_parent_traversal_and_absolute_paths(self) -> None:
        for bad_name in ("../mod-ssh", "/usr/bin/mod-ssh", "a/../mod-ssh", r"..\mod-ssh"):
            with self.subTest(bad_name=bad_name):
                archive = self._make_tar_zst([(bad_name, b"evil", 0o755, tarfile.REGTYPE)])
                with self.assertRaises(ValueError):
                    pm.inspect_tar_zst_safety(archive)

    def test_rejects_symlinks_and_non_executable_mode(self) -> None:
        sym_archive = self._make_tar_zst([("mod-ssh", b"", 0o755, tarfile.SYMTYPE)])
        with self.assertRaises(ValueError):
            pm.inspect_tar_zst_safety(sym_archive, expected_binary_name="mod-ssh")

        non_exec_archive = self._make_tar_zst([("mod-ssh", b"elf", 0o644, tarfile.REGTYPE)])
        with self.assertRaises(ValueError):
            pm.inspect_tar_zst_safety(non_exec_archive, expected_binary_name="mod-ssh")


class EndToEndPipelineTests(unittest.TestCase):
    def test_keygen_pack_build_registry_verify_all_10_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="atelier-e2e-") as tmp:
            root = Path(tmp)
            bins_dir = root / "bins"
            archives_dir = root / "dist" / "archives"
            meta_dir = root / "dist" / "meta"
            out_dir = root / "release"
            bins_dir.mkdir(parents=True)

            # 1. Keygen via CLI (--json)
            key_proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "package_module.py"), "keygen", "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            keys = json.loads(key_proc.stdout)
            priv_b64 = keys["private_key_b64"]
            pub_b64 = keys["public_key_b64"]

            # Also verify --pubkey-from-private-env derives exact same public key
            with mock.patch.dict(os.environ, {"TEST_ED25519_PRIV": priv_b64}):
                derived_proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS_DIR / "package_module.py"),
                        "keygen",
                        "--pubkey-from-private-env",
                        "TEST_ED25519_PRIV",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
            self.assertEqual(derived_proc.stdout.strip(), pub_b64)

            # 2. Pack all 10 catalog modules across Windows + macOS arm64 + macOS x64
            targets = (
                ("x86_64-pc-windows-msvc", ".exe"),
                ("aarch64-apple-darwin", ""),
                ("x86_64-apple-darwin", ""),
            )
            for mod in pm.MODULE_CATALOG_ORDER:
                for target, ext in targets:
                    bin_name = f"{mod.id}{ext}"
                    bin_path = bins_dir / target / bin_name
                    bin_path.parent.mkdir(parents=True, exist_ok=True)
                    bin_path.write_bytes(f"binary:{mod.id}:{target}".encode("utf-8") * 64)

                    rc = pm.main(
                        [
                            "pack",
                            "--module-id",
                            mod.id,
                            "--version",
                            "0.1.0",
                            "--target",
                            target,
                            "--binary",
                            str(bin_path),
                            "--repo",
                            "zhuhedong/atelier",
                            "--tag",
                            "v0.1.0",
                            "--out-dir",
                            str(root / "dist"),
                            "--archive-dir",
                            str(archives_dir),
                            "--meta-dir",
                            str(meta_dir),
                            "--private-key-b64",
                            priv_b64,
                            "--zstd-level",
                            "3",
                        ]
                    )
                    self.assertEqual(rc, 0)

            # 3. Build registry.json + SHA256SUMS.txt + summary.md
            registry_path = out_dir / "registry.json"
            sha_path = out_dir / "SHA256SUMS.txt"
            summary_path = out_dir / "summary.md"
            rc = pm.main(
                [
                    "build-registry",
                    "--meta-dir",
                    str(meta_dir),
                    "--output",
                    str(registry_path),
                    "--host-api",
                    "^1.0",
                    "--updated-at",
                    "2026-12-06T16:30:00Z",
                    "--sha256sums",
                    str(sha_path),
                    "--summary-md",
                    str(summary_path),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(registry_path.is_file())
            self.assertTrue(sha_path.is_file())
            self.assertTrue(summary_path.is_file())

            # Validate exact atelier-modman serde schema
            manifest = json.loads(registry_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["updated_at"], "2026-12-06T16:30:00Z")
            self.assertEqual(len(manifest["modules"]), 10)
            self.assertEqual(
                [m["id"] for m in manifest["modules"]],
                [m.id for m in pm.MODULE_CATALOG_ORDER],
            )

            # Verify every module matches Rust enum serde representations
            for mod in manifest["modules"]:
                self.assertIn(mod["kind"], pm.VALID_MODULE_KINDS)
                for perm in mod["permissions"]:
                    self.assertIn(perm, pm.VALID_PERMISSION_SCOPES)
                if mod["kind"] == "db_driver":
                    self.assertEqual(mod["requires"], ["mod-db"])
                else:
                    self.assertEqual(mod["requires"], [])
                self.assertEqual(
                    list(mod["artifacts"].keys()),
                    [
                        "aarch64-apple-darwin",
                        "x86_64-apple-darwin",
                        "x86_64-pc-windows-msvc",
                    ],
                )
                # Verify signature is over RAW 32-byte SHA-256 digest (NOT ASCII hex!)
                art = mod["artifacts"]["aarch64-apple-darwin"]
                raw_digest = bytes.fromhex(art["sha256"])
                sig_bytes = base64.b64decode(art["signature"])
                pub_bytes = base64.b64decode(pub_b64)
                self.assertTrue(pm.ed25519_verify(pub_bytes, raw_digest, sig_bytes))
                self.assertFalse(
                    pm.ed25519_verify(pub_bytes, art["sha256"].encode("ascii"), sig_bytes)
                )

            # Verify SHA256SUMS has all 30 lines (10 modules x 3 targets)
            sha_lines = [
                line for line in sha_path.read_text(encoding="utf-8").splitlines() if line
            ]
            self.assertEqual(len(sha_lines), 30)

            # 4. Verify registry + all 30 archives + Ed25519 signatures (both --public-key-b64 and --derive-pubkey-from-private-env)
            rc = pm.main(
                [
                    "verify",
                    "--registry",
                    str(registry_path),
                    "--artifacts-dir",
                    str(archives_dir),
                    "--public-key-b64",
                    pub_b64,
                    "--require-signature",
                ]
            )
            self.assertEqual(rc, 0)

            with mock.patch.dict(os.environ, {"ATELIER_ED25519_PRIVATE_KEY_B64": priv_b64}):
                rc_env = pm.main(
                    [
                        "verify",
                        "--registry",
                        str(registry_path),
                        "--artifacts-dir",
                        str(archives_dir),
                        "--derive-pubkey-from-private-env",
                        "ATELIER_ED25519_PRIVATE_KEY_B64",
                        "--require-signature",
                    ]
                )
            self.assertEqual(rc_env, 0)

            # 4b. Verify --merge-existing preserves unaffected modules while updating a single module
            updated_bin = bins_dir / "aarch64-apple-darwin" / "mod-ssh"
            updated_bin.write_bytes(b"binary:mod-ssh:v0.2.0" * 64)
            merge_meta_dir = root / "merge-meta"
            rc_pack_v2 = pm.main(
                [
                    "pack",
                    "--module-id",
                    "mod-ssh",
                    "--version",
                    "0.2.0",
                    "--target",
                    "aarch64-apple-darwin",
                    "--binary",
                    str(updated_bin),
                    "--repo",
                    "zhuhedong/atelier",
                    "--tag",
                    "modules-v0.2.0",
                    "--out-dir",
                    str(root / "merge-out"),
                    "--meta-dir",
                    str(merge_meta_dir),
                    "--private-key-b64",
                    priv_b64,
                    "--zstd-level",
                    "3",
                ]
            )
            self.assertEqual(rc_pack_v2, 0)
            merged_reg = out_dir / "registry-merged.json"
            rc_merge = pm.main(
                [
                    "build-registry",
                    "--meta-dir",
                    str(merge_meta_dir),
                    "--merge-existing",
                    str(registry_path),
                    "--output",
                    str(merged_reg),
                ]
            )
            self.assertEqual(rc_merge, 0)
            merged_data = json.loads(merged_reg.read_text(encoding="utf-8"))
            self.assertEqual(len(merged_data["modules"]), 10)
            versions_by_id = {m["id"]: m["version"] for m in merged_data["modules"]}
            self.assertEqual(versions_by_id["mod-ssh"], "0.2.0")
            self.assertEqual(versions_by_id["mod-knowledge"], "0.1.0")
            self.assertEqual(versions_by_id["drv-sqlite"], "0.1.0")

            # 5. Wrong public key must fail verify
            wrong_pub = base64.b64encode(
                pm.ed25519_public_key_from_seed(os.urandom(32))
            ).decode("ascii")
            rc_wrong = pm.main(
                [
                    "verify",
                    "--registry",
                    str(registry_path),
                    "--artifacts-dir",
                    str(archives_dir),
                    "--public-key-b64",
                    wrong_pub,
                    "--require-signature",
                ]
            )
            self.assertNotEqual(rc_wrong, 0)

            # 6. Tampering an archive on disk must fail verify
            tampered = archives_dir / "mod-ssh-aarch64-apple-darwin.tar.zst"
            orig = tampered.read_bytes()
            tampered.write_bytes(orig[:-1] + bytes([orig[-1] ^ 0xFF]))
            rc_tampered = pm.main(
                [
                    "verify",
                    "--registry",
                    str(registry_path),
                    "--artifacts-dir",
                    str(archives_dir),
                    "--public-key-b64",
                    pub_b64,
                    "--require-signature",
                ]
            )
            self.assertNotEqual(rc_tampered, 0)

    def test_unsigned_dry_run_vs_strict_signing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="atelier-dry-") as tmp:
            root = Path(tmp)
            bin_path = root / "mod-ssh"
            bin_path.write_bytes(b"fake-ssh-binary")

            # Without key & without --allow-unsigned -> must fail
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ATELIER_ED25519_PRIVATE_KEY_B64", None)
                rc_fail = pm.main(
                    [
                        "pack",
                        "--module-id",
                        "mod-ssh",
                        "--version",
                        "0.1.0",
                        "--target",
                        "aarch64-apple-darwin",
                        "--binary",
                        str(bin_path),
                        "--repo",
                        "zhuhedong/atelier",
                        "--tag",
                        "modules-v0.1.0",
                        "--out-dir",
                        str(root / "out"),
                    ]
                )
                self.assertNotEqual(rc_fail, 0)

                # With --allow-unsigned -> succeeds and produces valid dry-run metadata
                rc_ok = pm.main(
                    [
                        "pack",
                        "--module-id",
                        "mod-ssh",
                        "--version",
                        "0.1.0",
                        "--target",
                        "aarch64-apple-darwin",
                        "--binary",
                        str(bin_path),
                        "--repo",
                        "zhuhedong/atelier",
                        "--tag",
                        "modules-v0.1.0",
                        "--out-dir",
                        str(root / "out"),
                        "--allow-unsigned",
                        "--zstd-level",
                        "3",
                    ]
                )
                self.assertEqual(rc_ok, 0)

            reg = root / "registry.json"
            rc_reg = pm.main(
                [
                    "build-registry",
                    "--meta-dir",
                    str(root / "out"),
                    "--output",
                    str(reg),
                    "--allow-partial",
                ]
            )
            self.assertEqual(rc_reg, 0)

            # Verify without --require-signature succeeds (checks schema + sha256 + Zip-Slip)
            rc_ver = pm.main(
                [
                    "verify",
                    "--registry",
                    str(reg),
                    "--artifacts-dir",
                    str(root / "out"),
                ]
            )
            self.assertEqual(rc_ver, 0)

            # Verify WITH --require-signature fails cleanly
            rc_ver_req = pm.main(
                [
                    "verify",
                    "--registry",
                    str(reg),
                    "--artifacts-dir",
                    str(root / "out"),
                    "--require-signature",
                ]
            )
            self.assertNotEqual(rc_ver_req, 0)

    def test_pack_host_tar_zst_zip_and_size_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="atelier-host-") as tmp:
            root = Path(tmp)
            bin_path = root / "atelier-desktop.exe"
            bin_path.write_bytes(b"MZ" + b"\x00" * (128 * 1024))
            summary = root / "summary.md"

            rc = pm.main(
                [
                    "pack-host",
                    "--version",
                    "0.1.0",
                    "--target",
                    "x86_64-pc-windows-msvc",
                    "--binary",
                    str(bin_path),
                    "--out-dir",
                    str(root / "dist"),
                    "--also-zip",
                    "--warn-mb",
                    "25.0",
                    "--max-mb",
                    "100.0",
                    "--summary-md",
                    str(summary),
                    "--zstd-level",
                    "3",
                ]
            )
            self.assertEqual(rc, 0)

            zst_path = root / "dist" / "atelier-desktop-0.1.0-x86_64-pc-windows-msvc.tar.zst"
            zip_path = root / "dist" / "atelier-desktop-0.1.0-x86_64-pc-windows-msvc.zip"
            sha_path = root / "dist" / "SHA256SUMS-host-x86_64-pc-windows-msvc.txt"

            self.assertTrue(zst_path.is_file())
            self.assertTrue(zip_path.is_file())
            self.assertTrue(sha_path.is_file())
            self.assertIn("atelier-desktop.exe", pm.inspect_tar_zst_safety(zst_path.read_bytes(), "atelier-desktop.exe"))

            with zipfile.ZipFile(zip_path, "r") as zf:
                self.assertEqual(zf.namelist(), ["atelier-desktop.exe"])

            self.assertIn("x86_64-pc-windows-msvc", summary.read_text(encoding="utf-8"))

            # Hard size limit exceeded must return non-zero
            rc_too_big = pm.main(
                [
                    "pack-host",
                    "--version",
                    "0.1.0",
                    "--target",
                    "x86_64-pc-windows-msvc",
                    "--binary",
                    str(bin_path),
                    "--out-dir",
                    str(root / "dist2"),
                    "--max-mb",
                    "0.05",
                    "--zstd-level",
                    "3",
                ]
            )
            self.assertNotEqual(rc_too_big, 0)

    def test_catalog_matches_workspace_crates(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        cargo_toml = repo_root / "Cargo.toml"
        if not cargo_toml.is_file():
            self.skipTest("Root Cargo.toml not found")
        text = cargo_toml.read_text(encoding="utf-8")
        for mod in pm.MODULE_CATALOG_ORDER:
            expected_path = (
                f"crates/drivers/{mod.id}"
                if mod.kind == "db_driver"
                else f"crates/{mod.id}"
            )
            self.assertIn(
                f'"{expected_path}"',
                text,
                f"Catalog module {mod.id} missing from workspace Cargo.toml",
            )


if __name__ == "__main__":
    unittest.main()
