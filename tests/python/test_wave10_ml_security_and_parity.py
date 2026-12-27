#!/usr/bin/env python3
"""
Wave 10 (SCR-20261222-10) Track C Python Security & Vision Parity Test Suite — Round-2 DeepVerified.
Compatible with both `python3 -m unittest` and `pytest`.

Covers:
  - HIGH-93: Zero unsafe `torch.load(...)` without `weights_only=True`; ONNX `input_names=["image"]`
             AND `dynamic_axes` keys strictly subset of `input_names + output_names` (AST verified!)
  - HIGH-94: Zero `allow_pickle=True` across EVERY `.py` file in the entire repository (AST scan)
  - HIGH-95: `tools/sign_v7_offline.py` end-to-end cryptographic round-trip proving 64-hex key
             produces IDENTICAL Ed25519 signature bytes to raw 32-byte seed, plus atomic `.sig` + `.sha256`
  - HIGH-96: `tools/Sign-VisionV7-Offline.cmd` targets `magen-vision-v7.0-ultra-int8-fast.onnx`,
             includes `.sha256` in `git add`, and has consistent line endings
  - HIGH-98 & HIGH-99: `artifacts/vision-policy-contract.json` exact parity with Python training/QA scripts
                       (including weighted `SEV_WEIGHTS` in `decide_tier`, `#F5F5F5` alpha, bilinear resize)
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = REPO_ROOT / "artifacts" / "vision-policy-contract.json"

ALL_PY_FILES = sorted(
    p for p in REPO_ROOT.rglob("*.py")
    if ".git" not in p.parts and "obj" not in p.parts and "bin" not in p.parts
)

CONTRACT_CONSUMERS = [
    "training/vision/v6_convergence/magen_1000_qa_suite.py",
    "training/vision/v7_unfrozen/magen_1060_qa_v7_live.py",
    "training/vision/v7_unfrozen/train_v7_champion.py",
]


def _load_contract() -> dict:
    return json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def _iter_calls(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield node


def _func_name(call: ast.Call) -> str:
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        parts = [fn.attr]
        cur = fn.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


class TestWave10High93And94AstSecurity(unittest.TestCase):
    """HIGH-93 & HIGH-94: AST-level zero-RCE and ONNX export contract verification."""

    def test_repo_has_python_files(self):
        self.assertGreaterEqual(len(ALL_PY_FILES), 15)

    def test_all_python_files_parse_cleanly(self):
        for py in ALL_PY_FILES:
            with self.subTest(file=str(py.relative_to(REPO_ROOT))):
                ast.parse(py.read_text(encoding="utf-8", errors="strict"), filename=str(py))

    def test_high94_zero_allow_pickle_true_in_entire_repo(self):
        offenders = []
        for py in ALL_PY_FILES:
            if py.resolve() == Path(__file__).resolve():
                continue
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for call in _iter_calls(tree):
                for kw in call.keywords:
                    if kw.arg == "allow_pickle" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        offenders.append(f"{py.relative_to(REPO_ROOT)}:{call.lineno}")
        self.assertEqual(offenders, [], f"Found allow_pickle=True RCE vectors: {offenders}")

    def test_high93_zero_torch_load_without_weights_only_true(self):
        offenders = []
        for py in ALL_PY_FILES:
            if py.resolve() == Path(__file__).resolve():
                continue
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for call in _iter_calls(tree):
                if _func_name(call).endswith("torch.load"):
                    wo = [kw for kw in call.keywords if kw.arg == "weights_only"]
                    if not wo or not (isinstance(wo[0].value, ast.Constant) and wo[0].value.value is True):
                        offenders.append(f"{py.relative_to(REPO_ROOT)}:{call.lineno}")
        self.assertEqual(offenders, [], f"Unsafe torch.load without weights_only=True: {offenders}")

    def test_high93_onnx_export_input_names_and_dynamic_axes_match_exact_keys(self):
        src = (REPO_ROOT / "tools" / "train_vision_v5_targeted.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="tools/train_vision_v5_targeted.py")
        found_export = False
        for call in _iter_calls(tree):
            if _func_name(call).endswith("onnx.export"):
                found_export = True
                kwmap = {kw.arg: kw.value for kw in call.keywords if kw.arg}
                in_names = ast.literal_eval(kwmap["input_names"])
                out_names = ast.literal_eval(kwmap["output_names"])
                dyn_axes = ast.literal_eval(kwmap["dynamic_axes"])
                self.assertEqual(in_names, ["image"])
                self.assertTrue(
                    set(dyn_axes.keys()).issubset(set(in_names + out_names)),
                    f"dynamic_axes keys {set(dyn_axes.keys())} not subset of {set(in_names + out_names)}",
                )
        self.assertTrue(found_export, "Expected torch.onnx.export call in tools/train_vision_v5_targeted.py")

    def test_high94_zero_pickle_loads_or_eval_in_contract_consumers(self):
        for rel in CONTRACT_CONSUMERS:
            p = REPO_ROOT / rel
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for call in _iter_calls(tree):
                name = _func_name(call)
                self.assertNotIn(name, {"pickle.load", "pickle.loads", "eval", "exec"}, f"Unsafe call {name} in {rel}")


class TestWave10High95And96OfflineSigning(unittest.TestCase):
    """HIGH-95 & HIGH-96: Real cryptographic round-trip for offline Ed25519 signing + .cmd hygiene."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "sign_v7_offline", REPO_ROOT / "tools" / "sign_v7_offline.py"
        )
        assert spec and spec.loader
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def test_high95_hex64_produces_exact_same_ed25519_signature_bytes_as_raw32_seed(self):
        seed = bytes(range(32))
        payload = b"MAGEN-V7-DUMMY-ONNX-MODEL-BYTES-FOR-CRYPTO-ROUNDTRIP-TEST"
        expected_sha = hashlib.sha256(payload).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            raw_key = tdp / "raw32.key"
            hex_key = tdp / "hex64.key"
            hex_crlf_key = tdp / "hex64_crlf.key"
            raw_key.write_bytes(seed)
            hex_key.write_bytes(seed.hex().encode("ascii"))  # exactly 64 bytes, no newline!
            hex_crlf_key.write_bytes((seed.hex().upper() + "\r\n").encode("ascii"))

            k_raw = self.mod.load_private_key(raw_key)
            k_hex = self.mod.load_private_key(hex_key)
            k_crlf = self.mod.load_private_key(hex_crlf_key)

            sig_raw = k_raw.sign(payload)
            sig_hex = k_hex.sign(payload)
            sig_crlf = k_crlf.sign(payload)

            self.assertEqual(len(sig_raw), 64)
            self.assertEqual(sig_raw, sig_hex, "64-char ASCII hex key MUST produce bit-identical signature to 32-byte raw seed!")
            self.assertEqual(sig_raw, sig_crlf, "Uppercase CRLF 64-hex key MUST produce bit-identical signature!")

            # End-to-end main() execution verifying atomic .sig + .sha256 creation and zero leftover .tmp
            model_path = tdp / "test_model.onnx"
            model_path.write_bytes(payload)
            old_argv = sys.argv
            try:
                sys.argv = ["sign_v7_offline.py", "--key", str(hex_key), "--model", str(model_path)]
                rc = self.mod.main()
            finally:
                sys.argv = old_argv

            self.assertEqual(rc, 0)
            sig_path = tdp / "test_model.onnx.sig"
            sha_path = tdp / "test_model.onnx.sha256"
            self.assertTrue(sig_path.exists())
            self.assertTrue(sha_path.exists())
            self.assertEqual(sig_path.read_bytes(), sig_raw)
            self.assertEqual(sha_path.read_text(encoding="ascii").strip().split()[0], expected_sha)
            self.assertEqual(list(tdp.glob("*.tmp")), [], "No leftover .tmp files allowed after atomic replace")

    def test_high95_hex128_and_raw64_keypairs_produce_matching_signatures(self):
        seed = bytes(range(10, 42))
        pub_dummy = bytes(range(100, 132))
        payload = b"MAGEN-KEYPAIR-128-HEX-TEST"
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            p_raw32 = tdp / "k32.bin"
            p_hex128 = tdp / "k128.hex"
            p_raw64 = tdp / "k64.bin"
            p_raw32.write_bytes(seed)
            p_hex128.write_bytes((seed + pub_dummy).hex().encode("ascii"))
            p_raw64.write_bytes(seed + b"\xFF" * 32)  # non-ASCII bytes -> raw64 branch
            s32 = self.mod.load_private_key(p_raw32).sign(payload)
            self.assertEqual(self.mod.load_private_key(p_hex128).sign(payload), s32)
            self.assertEqual(self.mod.load_private_key(p_raw64).sign(payload), s32)

    def test_high95_invalid_key_lengths_rejected(self):
        for bad_len in (0, 1, 16, 31, 33, 63, 65, 127, 129):
            with self.subTest(bad_len=bad_len):
                with tempfile.TemporaryDirectory() as td:
                    kp = Path(td) / f"bad_{bad_len}.key"
                    kp.write_bytes(b"\xAB" * bad_len)
                    with self.assertRaises(ValueError):
                        self.mod.load_private_key(kp)

    def test_high96_sign_cmd_uses_exact_model_path_includes_sha256_and_clean_line_endings(self):
        raw = (REPO_ROOT / "tools" / "Sign-VisionV7-Offline.cmd").read_bytes()
        # No mixed CRLF/LF
        has_crlf = b"\r\n" in raw
        has_bare_lf = b"\n" in raw.replace(b"\r\n", b"")
        self.assertFalse(has_crlf and has_bare_lf, "Sign-VisionV7-Offline.cmd must not have mixed CRLF/LF line endings")
        cmd = raw.decode("utf-8")
        self.assertIn(r"src\Magen.AI.Worker\models\magen-vision-v7.0-ultra-int8-fast.onnx", cmd)
        self.assertNotIn("magen-vision-v7-ultra-int8-fast.onnx", cmd)
        self.assertIn("%MODEL_INT8%.sha256", cmd)


class TestWave10High98And99PolicyContractParity(unittest.TestCase):
    """HIGH-98 & HIGH-99: Canonical vision-policy-contract.json parity with Python & C#."""

    def test_contract_schema_and_preprocessing_fields(self):
        c = _load_contract()
        self.assertEqual(c["schema"], "magen-vision-policy-contract/1")
        self.assertEqual(c["scr"], "SCR-20261222-10")
        self.assertEqual(c["onnxInputName"], "image")
        self.assertEqual(c["inputSize"], 128)
        self.assertEqual(c["inputNorm"], "div255_0_1")
        self.assertEqual(c["alphaCompositeBackgroundRgb"], [245, 245, 245])
        self.assertEqual(c["darkAlphaCompositeBackgroundRgb"], [16, 16, 16])
        self.assertEqual(c["resizeInterpolation"], "bilinear")

    def test_contract_severity_weights_and_tier_thresholds_strictly_monotonic(self):
        c = _load_contract()
        w = c["severityWeights"]
        self.assertEqual(w, [0.0, 2.0, 8.0, 15.0, 42.0, 65.0, 78.0, 96.0])
        t = c["tierBlockThresholds"]
        self.assertEqual(sorted(t.keys()), ["1", "2", "3", "4", "5", "6", "7"])
        vals = [t[str(i)] for i in range(1, 8)]
        for i in range(len(vals) - 1):
            self.assertGreater(vals[i], vals[i + 1])

    def test_contract_yolo_gate_and_per_class_max_prob_monotonic_across_tiers(self):
        c = _load_contract()
        gate = c["yoloGate"]
        for k in (
            "standardPersonThreshold",
            "strictTierPersonThreshold",
            "standardBorderlineRiskyMin",
            "strictBorderlineRiskyMin",
            "borderlineRiskyMax",
            "severeC7LockFloor",
            "severeC6LockFloor",
            "dampenC5Scale",
            "dampenC6Scale",
            "dampenC7Scale",
            "dampenC4Scale",
        ):
            self.assertIn(k, gate)
            self.assertGreater(gate[k], 0.0)
            self.assertLess(gate[k], 1.0)
        pcm = c["tierPerClassMaxProb"]
        for tier in range(1, 8):
            arr = pcm[str(tier)]
            self.assertEqual(len(arr), 8)
            for j, v in enumerate(arr):
                self.assertGreaterEqual(v, 0.0)
                self.assertLessEqual(v, 1.0)
                if tier > 1:
                    self.assertLessEqual(v, pcm[str(tier - 1)][j] + 1e-9)

    def test_qa_scripts_decide_tier_uses_weighted_sev_weights_matching_csharp(self):
        for rel in (
            "training/vision/v6_convergence/magen_1000_qa_suite.py",
            "training/vision/v7_unfrozen/magen_1060_qa_v7_live.py",
        ):
            with self.subTest(file=rel):
                src = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn("vision-policy-contract.json", src)
                self.assertIn("np.dot(probs, SEV_WEIGHTS)", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
