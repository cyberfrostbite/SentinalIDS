"""
ids/ml/anomaly_detector.py — MLAnomalyDetector
IsolationForest-based anomaly detector with background retraining,
model persistence, and human-readable explanations.
"""

from __future__ import annotations

import os
import pickle
import threading
from collections import deque
from typing import Optional

import numpy as np
from sklearn.ensemble import IsolationForest


class MLAnomalyDetector:
    MODEL_PATH = "sentinelids_model.pkl"
    BUFFER_MAX = 200_000
    RETRAIN_TRIGGER = 200_000   # initial training threshold
    RETRAIN_INTERVAL = 5_000    # incremental retrain every N samples

    # Feature names aligned with FeatureExtractor output
    FEATURE_NAMES = [
        "packets/sec",
        "avg packet size (bytes)",
        "unique dst ports",
        "SYN ratio",
        "avg inter-arrival (ms)",
    ]

    def __init__(self) -> None:
        self.model = IsolationForest(
            contamination=0.005,
            n_estimators=100,
            random_state=42,
        )
        self.buffer: deque = deque(maxlen=self.BUFFER_MAX)
        self.trained: bool = False
        self._lock = threading.Lock()
        self.last_retrain_sample_count: int = 0

    # ------------------------------------------------------------------
    def update(self, features: np.ndarray, src_ip: str) -> Optional[dict]:
        """Append features to buffer, trigger retraining, and score if trained."""
        self.buffer.append(features)
        buf_len = len(self.buffer)

        # Periodically save buffer so we don't lose baseline on sudden exit
        if not self.trained and buf_len % 5000 == 0:
            threading.Thread(target=self.save_model, daemon=True, name="MLSave").start()

        if buf_len >= self.RETRAIN_TRIGGER and not self.trained:
            self._train()
        elif self.trained and (buf_len - self.last_retrain_sample_count) >= self.RETRAIN_INTERVAL:
            threading.Thread(target=self._train, daemon=True, name="MLRetrain").start()

        if self.trained:
            with self._lock:
                try:
                    score: float = float(self.model.decision_function([features])[0])
                    pred: int = int(self.model.predict([features])[0])
                except Exception:
                    return None

            if pred == -1:
                explanation = self._explain(features)
                return {
                    "type": "ML_ANOMALY",
                    "src_ip": src_ip,
                    "details": (
                        f"Anomalous traffic pattern — Isolation Forest score: {score:.3f}\n"
                        f"{explanation}"
                    ),
                    "is_ml": True,
                }
        return None

    # ------------------------------------------------------------------
    def _train(self) -> None:
        """Fit IsolationForest on current buffer snapshot (thread-safe)."""
        with self._lock:
            if len(self.buffer) < 10:
                return
            data = np.array(list(self.buffer), dtype=np.float32)
            try:
                self.model.fit(data)
                self.trained = True
                self.last_retrain_sample_count = len(self.buffer)
                print(f"[ML] Model trained on {len(data)} samples.")
            except Exception as exc:
                print(f"[ML] Training failed: {exc}")
                return
        self.save_model()

    # ------------------------------------------------------------------
    def save_model(self) -> None:
        """Persist model, buffer, and trained flag to disk."""
        try:
            with self._lock:
                payload = {
                    "model": self.model,
                    "buffer": list(self.buffer),  # Snapshot to prevent mutation error during pickle
                    "trained": self.trained,
                }
            with open(self.MODEL_PATH, "wb") as fh:
                pickle.dump(payload, fh, protocol=pickle.HIGHEST_PROTOCOL)
            print(f"[ML] Model saved to {self.MODEL_PATH}")
        except Exception as exc:
            print(f"[ML] Save failed: {exc}")

    # ------------------------------------------------------------------
    def load_model(self) -> None:
        """Restore persisted model from disk if it exists."""
        if not os.path.exists(self.MODEL_PATH):
            return
        try:
            with open(self.MODEL_PATH, "rb") as fh:
                payload = pickle.load(fh)
            with self._lock:
                self.model = payload["model"]
                self.buffer = deque(payload["buffer"], maxlen=self.BUFFER_MAX)
                self.trained = payload["trained"]
            print(f"[ML] Model loaded from disk ({len(self.buffer)} samples in buffer).")
        except Exception as exc:
            print(f"[ML] Load failed: {exc}")

    # ------------------------------------------------------------------
    def _explain(self, features: np.ndarray) -> str:
        """Compare each feature against buffer percentiles and return a readable string."""
        if len(self.buffer) < 10:
            return "Insufficient baseline data for explanation."

        try:
            buf_array = np.array(list(self.buffer), dtype=np.float32)
            p50 = np.percentile(buf_array, 50, axis=0)
            p95 = np.percentile(buf_array, 95, axis=0)

            parts: list[str] = []
            labels = [
                ("packets/sec",           features[0], p50[0], p95[0], "High"),
                ("avg pkt size (B)",       features[1], p50[1], p95[1], "Large"),
                ("unique dst ports",       features[2], p50[2], p95[2], "High"),
                ("SYN ratio",              features[3], p50[3], p95[3], "High"),
                ("avg inter-arrival (ms)", features[4], p50[4], p95[4], "Low"),
            ]

            for name, val, med, p95v, direction in labels:
                if p95v > 0 and val > p95v * 1.5:
                    parts.append(f"{direction} {name} ({val:.1f} vs baseline {med:.1f})")
                elif name == "avg inter-arrival (ms)" and med > 0 and val < med * 0.1:
                    parts.append(f"Low {name} ({val:.1f}ms vs baseline {med:.1f}ms)")

            if not parts:
                parts.append(
                    f"Combined anomaly — scores: "
                    + ", ".join(f"{n}={v:.2f}" for n, v in zip(self.FEATURE_NAMES, features))
                )

            return "; ".join(parts)
        except Exception:
            return "Explanation unavailable."

    # ------------------------------------------------------------------
    @property
    def sample_count(self) -> int:
        return len(self.buffer)

    @property
    def training_pct(self) -> float:
        return min(100.0, len(self.buffer) / self.RETRAIN_TRIGGER * 100)
