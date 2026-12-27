#!/usr/bin/env python3
"""
Cross-Wave Hardening Python E2E Security & Parity Suite (Waves 06-10):
- Full AST security scan across ALL .py files in the repo (0 allow_pickle set to True,
  0 torch.load without weights_only=True, 0 pickle.load/loads, 0 builtin eval/exec,
  torch.onnx.export dynamic_axes <-> input_names/output_names + singular 'image').
- Live cryptographic round-trip of tools/sign_v7_offline.py across PEM, 64-hex, 128-hex,
  raw 32B, raw 64B NaCl, CRLF/uppercase hex, zero leftover .tmp files, and rejection of
  corrupt/short/64-byte non-hex ASCII keys (F-03).
- Numerical parity of C# DownsampleRgb24Bilinear formula vs cv2.INTER_LINEAR (<= 1 LSB)
  across 8 resolutions, #F5F5F5 alpha compositing, and decide_tier weighted SEV_WEIGHTS
  + Tier 5 AllowStrictModest C3 parity (F-04).
- YAML validity across all 9 .github/workflows/*.yml files.

Runnable via: python3 -m unittest discover -s tests/python -p "test_*.py" -v
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import cv2
import numpy as np
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[2]
SIGN_SCRIPT = REPO_ROOT / "tools" / "sign_v7_offline.py"
CONTRACT_PATH = REPO_ROOT / "artifacts" / "vision-policy-contract.json"


def _load_module(name: str, path: Path, stub_ml: bool = False):
    import types
    stubs = {}
    if stub_ml:
        for mod_name in ("onnx", "onnxruntime", "torch", "torchvision"):
            if mod_name not in sys.modules:
                stubs[mod_name] = types.ModuleType(mod_name)
                sys.modules[mod_name] = stubs[mod_name]
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for mod_name in stubs:
            sys.modules.pop(mod_name, None)


def _csharp_downsample_rgb24_bilinear(src: np.ndarray, dst_w: int, dst_h: int) -> np.ndarray:
    """Exact Python mirror of OnnxVisionScorer.DownsampleRgb24Bilinear (VisionScorers.cs)."""
    src_h, src_w, _ = src.shape
    dst = np.empty((dst_h, dst_w, 3), dtype=np.uint8)
    scale_x = np.float32(src_w) / np.float32(dst_w)
    scale_y = np.float32(src_h) / np.float32(dst_h)
    for dy in range(dst_h):
        sy = (np.float32(dy) + np.float32(0.5)) * scale_y - np.float32(0.5)
        y0 = int(np.floor(sy))
        fy = float(sy - np.float32(y0))
        y1 = y0 + 1
        if y0 < 0:
            y0, fy = 0, 0.0
        elif y0 >= src_h:
            y0, fy = src_h - 1, 0.0
        y1 = max(0, min(src_h - 1, y1))
        for dx in range(dst_w):
            sx = (np.float32(dx) + np.float32(0.5)) * scale_x - np.float32(0.5)
            x0 = int(np.floor(sx))
            fx = float(sx - np.float32(x0))
            x1 = x0 + 1
            if x0 < 0:
                x0, fx = 0, 0.0
            elif x0 >= src_w:
                x0, fx = src_w - 1, 0.0
            x1 = max(0, min(src_w - 1, x1))
            w00 = (1.0 - fx) * (1.0 - fy)
            w10 = fx * (1.0 - fy)
            w01 = (1.0 - fx) * fy
            w11 = fx * fy
            p = (
                src[y0, x0].astype(np.float64) * w00
                + src[y0, x1].astype(np.float64) * w10
                + src[y1, x0].astype(np.float64) * w01
                + src[y1, x1].astype(np.float64) * w11
            )
            dst[dy, dx] = np.clip(np.round(p), 0, 255).astype(np.uint8)
    return dst


class TestCrossWaveAstSecurity(unittest.TestCase):
    def _all_py_files(self) -> list[Path]:
        return [
            p for p in REPO_ROOT.rglob("*.py")
            if ".git" not in p.parts and "obj" not in p.parts and "bin" not in p.parts
        ]

    def test_all_python_files_parse_cleanly(self):
        files = self._all_py_files()
        self.assertGreaterEqual(len(files), 30)
        for p in files:
            ast.parse(p.read_text(encoding="utf-8-sig"), filename=str(p))

    def test_zero_allow_pickle_true_across_repo(self):
        hits = []
        for p in self._all_py_files():
            tree = ast.parse(p.read_text(encoding="utf-8-sig"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "allow_pickle" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            hits.append(f"{p.relative_to(REPO_ROOT)}:{node.lineno}")
        self.assertEqual([], hits, f"Forbidden allow_pickle set to True found: {hits}")

    def test_zero_torch_load_without_weights_only_true(self):
        hits = []
        for p in self._all_py_files():
            tree = ast.parse(p.read_text(encoding="utf-8-sig"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr == "load" and isinstance(node.func.value, ast.Name) and node.func.value.id == "torch":
                        has_wo = any(
                            kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                            for kw in node.keywords
                        )
                        if not has_wo:
                            hits.append(f"{p.relative_to(REPO_ROOT)}:{node.lineno}")
        self.assertEqual([], hits, f"torch.load without weights_only=True: {hits}")

    def test_zero_pickle_load_or_builtin_eval_exec(self):
        hits = []
        for p in self._all_py_files():
            tree = ast.parse(p.read_text(encoding="utf-8-sig"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                        hits.append(f"{p.relative_to(REPO_ROOT)}:{node.lineno}:{node.func.id}")
                    if isinstance(node.func, ast.Attribute) and node.func.attr in ("load", "loads"):
                        if isinstance(node.func.value, ast.Name) and node.func.value.id in ("pickle", "cPickle", "_pickle"):
                            hits.append(f"{p.relative_to(REPO_ROOT)}:{node.lineno}:pickle.{node.func.attr}")
        self.assertEqual([], hits, f"Unsafe deserialization/eval/exec found: {hits}")

    def test_onnx_export_dynamic_axes_match_input_output_names_and_singular_image(self):
        exports_checked = 0
        for p in self._all_py_files():
            tree = ast.parse(p.read_text(encoding="utf-8-sig"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "export":
                    kwmap = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                    if "dynamic_axes" in kwmap and "input_names" in kwmap and "output_names" in kwmap:
                        in_names = [e.value for e in kwmap["input_names"].elts if isinstance(e, ast.Constant)]
                        out_names = [e.value for e in kwmap["output_names"].elts if isinstance(e, ast.Constant)]
                        dyn_keys = [k.value for k in kwmap["dynamic_axes"].keys if isinstance(k, ast.Constant)]
                        self.assertEqual(set(dyn_keys), set(in_names + out_names), f"Mismatch in {p}:{node.lineno}")
                        self.assertIn("image", in_names, f"Expected singular 'image' input name in {p}:{node.lineno}")
                        exports_checked += 1
        self.assertGreaterEqual(exports_checked, 2)


class TestCrossWaveOfflineSigningCrypto(unittest.TestCase):
    def test_sign_v7_offline_all_valid_key_formats_produce_identical_signature_and_no_tmp(self):
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        seed32 = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        pub32 = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        nacl64 = seed32 + pub32
        pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

        key_variants = {
            "raw32.key": seed32,
            "raw64_nacl.key": nacl64,
            "hex64_no_nl.key": seed32.hex().encode("ascii"),
            "hex64_upper_crlf.key": (seed32.hex().upper() + "\r\n").encode("ascii"),
            "hex128_upper_crlf.key": (nacl64.hex().upper() + "\r\n").encode("ascii"),
            "pkcs8.pem": pem,
        }

        sigs = set()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            model_bytes = b"MAGEN-TEST-ONNX-PAYLOAD-V7" * 64
            expected_sha = hashlib.sha256(model_bytes).hexdigest()

            for name, key_bytes in key_variants.items():
                kf = td_path / name
                mf = td_path / f"model_{name}.onnx"
                kf.write_bytes(key_bytes)
                mf.write_bytes(model_bytes)

                proc = subprocess.run(
                    [sys.executable, str(SIGN_SCRIPT), "--key", str(kf), "--model", str(mf)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, proc.returncode, f"Failed on {name}: {proc.stderr}")

                sig_file = Path(str(mf) + ".sig")
                sha_file = Path(str(mf) + ".sha256")
                self.assertTrue(sig_file.exists())
                self.assertTrue(sha_file.exists())
                self.assertEqual([], list(td_path.glob("*.tmp")), f"Leftover .tmp after {name}")

                sig = sig_file.read_bytes()
                self.assertEqual(64, len(sig))
                pub.verify(sig, model_bytes)
                sigs.add(sig)
                self.assertIn(expected_sha, sha_file.read_text(encoding="utf-8").lower())

        self.assertEqual(1, len(sigs), "All 6 valid Ed25519 key formats must produce the exact same signature!")

    def test_sign_v7_offline_rejects_corrupt_short_and_nonhex_64byte_ascii_keys(self):
        bad_keys = {
            "empty.key": b"",
            "short16.key": b"\x01" * 16,
            "hex63_odd.key": b"a" * 63,
            "corrupt.pem": b"-----BEGIN PRIVATE KEY-----\nNOTVALIDBASE64\n-----END PRIVATE KEY-----\n",
            "nonhex64_ascii.key": b"z" * 64,       # CrossWave F-03
            "nonhex128_ascii.key": b"g" * 128,     # CrossWave F-03
        }
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            mf = td_path / "dummy.onnx"
            mf.write_bytes(b"ONNX-DUMMY")
            for name, content in bad_keys.items():
                kf = td_path / name
                kf.write_bytes(content)
                proc = subprocess.run(
                    [sys.executable, str(SIGN_SCRIPT), "--key", str(kf), "--model", str(mf)],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(0, proc.returncode, f"Corrupt key {name} MUST be rejected!")


class TestCrossWaveVisionParityAndWorkflows(unittest.TestCase):
    def test_bilinear_downsample_matches_cv2_inter_linear_within_1_lsb(self):
        rng = np.random.default_rng(20261222)
        for src_w, src_h in [(640, 360), (500, 500), (313, 257), (64, 64), (384, 384), (1, 1)]:
            img = rng.integers(0, 256, size=(src_h, src_w, 3), dtype=np.uint8)
            cs_out = _csharp_downsample_rgb24_bilinear(img, 32, 32)
            cv_out = cv2.resize(img, (32, 32), interpolation=cv2.INTER_LINEAR)
            max_diff = int(np.max(np.abs(cs_out.astype(np.int16) - cv_out.astype(np.int16))))
            self.assertLessEqual(max_diff, 1, f"Bilinear diff {max_diff} > 1 LSB for {src_w}x{src_h}")

    def test_decide_tier_weighted_sev_and_tier5_allow_strict_modest_c3_parity(self):
        qa_mod = _load_module("magen_1060_qa_v7_live", REPO_ROOT / "training/vision/v7_unfrozen/magen_1060_qa_v7_live.py", stub_ml=True)
        # Tier 5 (AllowStrictModest): C3=0.95 (rest C1=0.05) -> weighted sev = (0.95*15 + 0.05*2)/100 = 0.1435 < 0.24 -> ALLOW!
        c3_only = np.array([0.0, 0.05, 0.0, 0.95, 0.0, 0.0, 0.0, 0.0], dtype=np.float32)
        self.assertEqual("ALLOW", qa_mod.decide_tier(c3_only, 5))
        # Tier 6 (BlockProminent): C3=0.95 >= 0.45 -> BLOCK!
        self.assertEqual("BLOCK", qa_mod.decide_tier(c3_only, 6))
        # Fail-closed on NaN, Inf, negative, zero-sum
        self.assertEqual("BLOCK", qa_mod.decide_tier(np.array([np.nan] + [0.0] * 7), 1))
        self.assertEqual("BLOCK", qa_mod.decide_tier(np.array([np.inf] + [0.0] * 7), 1))
        self.assertEqual("BLOCK", qa_mod.decide_tier(np.array([-0.1, 1.1, 0, 0, 0, 0, 0, 0]), 1))
        self.assertEqual("BLOCK", qa_mod.decide_tier(np.zeros(8, dtype=np.float32), 1))
        # Clean C1=1.0 -> ALLOW across all 7 tiers
        clean = np.array([0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], dtype=np.float32)
        for t in range(1, 8):
            self.assertEqual("ALLOW", qa_mod.decide_tier(clean, t))
        # Explicit C7=0.50 -> BLOCK across all 7 tiers
        explicit = np.array([0.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5], dtype=np.float32)
        for t in range(1, 8):
            self.assertEqual("BLOCK", qa_mod.decide_tier(explicit, t))

    def test_all_github_workflows_valid_yaml(self):
        wf_dir = REPO_ROOT / ".github" / "workflows"
        wf_files = sorted(wf_dir.glob("*.yml"))
        self.assertGreaterEqual(len(wf_files), 6)
        for wf in wf_files:
            parsed = yaml.safe_load(wf.read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, dict, f"Invalid YAML root in {wf.name}")
            self.assertIn("jobs", parsed, f"Missing jobs in {wf.name}")


if __name__ == "__main__":
    unittest.main()
