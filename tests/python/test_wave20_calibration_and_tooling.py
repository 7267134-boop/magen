"""Wave 20 Python tooling verification suite (SCR-20261226-20): MED-131, 132, 133, 136, 137, 139."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "training"))

from prepare_dataset import normalize_text


def test_med136_normalize_text_matches_wordpiece_contract() -> None:
    # Fullwidth NFKC folding
    assert normalize_text("ｃａｓｉｎｏ") == "casino"
    # Zero-width format characters stripped
    assert normalize_text("ca\u200bsi\u200cno\ufeff") == "casino"
    # Hebrew Niqqud/cantillation stripped cleanly
    assert normalize_text("שָׁלוֹם\u0591") == "שלום"
    # Latin combining accents stripped + whitespace collapsed
    assert normalize_text("  Café   Test  ") == "cafe test"


def test_med131_132_calibration_optimizer_uses_y_tr_and_v2_schema() -> None:
    src = (REPO_ROOT / "tools" / "run_vision_v5_calibration_rounds.py").read_text(encoding="utf-8")
    assert "y_bin = (y_tr >= 5)" in src
    assert "safe_shift_pen" in src
    assert '"$schema": "magen-modesty-calibration/2"' in src
    assert '"perClassMaxProb"' in src
    assert 'Path("/tmp/' not in src


def test_med133_qa_suites_remove_hardcoded_paths_and_fake_checks() -> None:
    for rel in (
        "training/vision/v6_convergence/magen_1000_qa_suite.py",
        "training/vision/v7_unfrozen/magen_1060_qa_v7_live.py",
    ):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "/working_dir/c_f1481b96df7d353b/work" not in txt
        assert "float(cb_cur[6]) >= 0.0 and float(cb_cur[7]) >= 0.0" in txt
        assert "def _has_balanced_braces(" in txt
    q1000 = (REPO_ROOT / "training/vision/v6_convergence/magen_1000_qa_suite.py").read_text(encoding="utf-8")
    assert 'rec.check(S2, f"VID-EDG-BAD-{i:02d}", True)' not in q1000


def test_med137_legacy_trainers_have_actionable_import_guard() -> None:
    for rel in (
        "training/vision/v5_cpu/step3_pareto_champion_v52.py",
        "training/vision/v6_convergence/train_v6_pareto_convergence.py",
    ):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "except ModuleNotFoundError" in txt


def test_med139_generate_recovery_keypair_refuses_unencrypted_by_default() -> None:
    script = REPO_ROOT / "tools" / "generate_recovery_keypair.py"
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ)
        env.pop("MAGEN_RECOVERY_KEY_PASSPHRASE", None)
        res = subprocess.run(
            [sys.executable, str(script), "--out-dir", tmp],
            env=env,
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0
        assert "Refusing to write unencrypted private key" in (res.stderr + res.stdout)
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "generated_keys/" in gitignore
    assert "recovery_private.pem" in gitignore
