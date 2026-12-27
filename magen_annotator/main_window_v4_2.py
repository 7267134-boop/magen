#!/usr/bin/env python3
"""
Magen 3.2 Unified — 8-Class Annotator Main Window (Keyboard Shortcuts 0..7 + Leakage Badge)
===========================================================================================
What: Upgrades `magen_annotator/annotator/ui/main_window.py` with keyboard shortcuts 0..7
      (including Numpad), live 8-class legend & progress counters toward the 2,000-image
      Held-Out Gold Test Set, Undo stack (Ctrl+Z), and real-time pHash leakage warnings.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeyEvent, QKeySequence, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

try:
    from .dataset_store_v4_2 import CLASS_TAXONOMY, EightClassDatasetStore
except ImportError:
    from dataset_store_v4_2 import CLASS_TAXONOMY, EightClassDatasetStore


class MagenV42AnnotatorWindow(QMainWindow):
    def __init__(self, store: EightClassDatasetStore, image_paths: List[str]):
        super().__init__()
        self.store = store
        self.image_paths = image_paths
        self.idx = 0
        self.undo_stack: List[Tuple[int, str, int | None]] = []

        self.setWindowTitle("Magen 3.2 — Vision v4.2 8-Class Annotator (Keys 0..7)")
        self.resize(1100, 780)

        root = QWidget()
        layout = QVBoxLayout(root)

        self.leakage_badge = QLabel("")
        self.leakage_badge.setStyleSheet("padding: 6px; font-weight: bold;")
        layout.addWidget(self.leakage_badge)

        self.image_label = QLabel("No image loaded")
        self.image_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.image_label, stretch=1)

        btn_row = QHBoxLayout()
        for cid, (code, he_desc) in CLASS_TAXONOMY.items():
            btn = QPushButton(f"[{cid}] {code.split('_')[0]}\n{he_desc}")
            btn.clicked.connect(lambda _=False, c=cid: self._assign_class(c))
            btn_row.addWidget(btn)
        layout.addLayout(btn_row)

        footer = QHBoxLayout()
        self.status_lbl = QLabel("")
        footer.addWidget(self.status_lbl, stretch=1)
        export_btn = QPushButton("Export Held-Out Gold Test Set (2,000)")
        export_btn.clicked.connect(self._export_gold)
        footer.addWidget(export_btn)
        layout.addLayout(footer)

        self.setCentralWidget(root)
        QShortcut(QKeySequence("Ctrl+Z"), self, self._undo)
        self._load_current()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        key = event.key()
        if Qt.Key_0 <= key <= Qt.Key_7:
            self._assign_class(key - Qt.Key_0)
            return
        # Explicit Numpad / text digit fallback for keyboard layouts that emit keypad text tokens
        txt = event.text()
        if len(txt) == 1 and "0" <= txt <= "7":
            self._assign_class(ord(txt) - ord("0"))
            return
        super().keyPressEvent(event)

    def _assign_class(self, class_id: int) -> None:
        if not (0 <= self.idx < len(self.image_paths)):
            return
        path = self.image_paths[self.idx]
        # SCR-20261226-20 (MED-138): Capture previous SQLite class_id so Undo reverts label accurately.
        prev_label = self.store.get_class_label(path)
        self.undo_stack.append((self.idx, path, prev_label))
        self.store.set_class_label(path, class_id)
        if self.idx >= len(self.image_paths) - 1:
            self._load_current()
            self.status_lbl.setText(f"Completed {len(self.image_paths)} / {len(self.image_paths)} — {Path(path).name}")
        else:
            self.idx += 1
            self._load_current()

    def _undo(self) -> None:
        if not self.undo_stack:
            return
        prev_idx, path, prev_label = self.undo_stack.pop()
        if prev_label is None:
            self.store.clear_class_label(path)
        else:
            self.store.set_class_label(path, prev_label)
        self.idx = prev_idx
        self._load_current()

    def _load_current(self) -> None:
        if not self.image_paths:
            return
        path = self.image_paths[self.idx]
        pix = QPixmap(path)
        if pix.isNull():
            self.image_label.setText(f"Failed to load image: {Path(path).name}")
        else:
            self.image_label.setPixmap(pix.scaled(900, 520, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        warn = self.store.check_leakage_warning(path)
        if warn:
            self.leakage_badge.setText(f"LEAKAGE GUARD: {warn}")
            self.leakage_badge.setStyleSheet("background: #fee2e2; color: #991b1b; padding: 6px; font-weight: bold;")
        else:
            self.leakage_badge.setText("LEAKAGE GUARD: OK (Unique SHA-256 / pHash / Group)")
            self.leakage_badge.setStyleSheet("background: #dcfce7; color: #166534; padding: 6px; font-weight: bold;")
        self.status_lbl.setText(f"Image {self.idx + 1} / {len(self.image_paths)} — {Path(path).name}")

    def _export_gold(self) -> None:
        audit = self.store.export_gold_test_set(Path("gold_test_v4_2"), target_size=2000)
        QMessageBox.information(self, "Gold Test Export Complete", f"Exported {audit['total_gold_images']} images.\nZero leakage: {audit['zero_leakage_verified']}")
