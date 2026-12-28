"""Prédiction CatBoost des flux générés en direct (Phases 3 et 4)."""
from __future__ import annotations

import threading
from collections import deque
from typing import Iterable

import pandas as pd

if __package__:
    from .live_features import (
        CICFlowFeatureGenerator,
        CICPacketMetadata,
        EXTRA_FEATURE_COLUMNS,
        FEATURE_COLUMNS,
        FlowRecord,
        FlowRecordReason,
    )
else:
    from live_features import (
        CICFlowFeatureGenerator,
        CICPacketMetadata,
        EXTRA_FEATURE_COLUMNS,
        FEATURE_COLUMNS,
        FlowRecord,
        FlowRecordReason,
    )

__all__ = [
    "LiveDetectionError",
    "LiveFlowProcessor",
    "RESULT_COLUMNS",
]

META_COLUMNS = [
    "Flow ID",
    "Src IP",
    "Src Port",
    "Dst IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Reason",
]
PREDICTION_COLUMNS = [
    "prediction",
    "label",
    "malicious_probability",
    "confidence",
]
RESULT_COLUMNS = (
    META_COLUMNS
    + PREDICTION_COLUMNS
    + [c for c in FEATURE_COLUMNS if c != "Destination Port"]
    + EXTRA_FEATURE_COLUMNS
)


class LiveDetectionError(RuntimeError):
    """Erreur de prédiction pendant le traitement de flux en direct."""


class LiveFlowProcessor:
    """Transforme les paquets en flux, applique le modèle et borne les résultats."""

    def __init__(
        self,
        detector: object,
        *,
        flow_timeout: float = 120.0,
        activity_timeout: float = 5.0,
        max_active_flows: int = 10_000,
        max_results: int = 1_000,
        flow_generator: CICFlowFeatureGenerator | None = None,
    ) -> None:
        if flow_generator is not None and not isinstance(
            flow_generator, CICFlowFeatureGenerator
        ):
            raise TypeError("flow_generator doit être un CICFlowFeatureGenerator.")
        if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results <= 0:
            raise ValueError("max_results doit être un entier strictement positif.")
        self._detector = detector
        self._model_features = list(getattr(detector, "features", FEATURE_COLUMNS))
        if not set(self._model_features).issubset(set(FEATURE_COLUMNS)):
            missing = sorted(set(self._model_features) - set(FEATURE_COLUMNS))
            raise ValueError(
                "Le détecteur attend des caractéristiques non générables en direct : "
                + ", ".join(missing[:10])
            )
        self._generator = flow_generator or CICFlowFeatureGenerator(
            flow_timeout=flow_timeout,
            activity_timeout=activity_timeout,
            max_active_flows=max_active_flows,
        )
        self._max_results = int(max_results)
        self._lock = threading.RLock()
        self._results: deque[dict[str, object]] = deque(maxlen=self._max_results)
        self._flows_predicted = 0
        self._malicious = 0
        self._benign = 0
        self._warnings_count = 0
        self._last_warnings: list[str] = []
        self._prediction_errors = 0
        self._last_error: str | None = None

    @property
    def model_features(self) -> list[str]:
        return list(self._model_features)

    @property
    def flow_generator(self) -> CICFlowFeatureGenerator:
        return self._generator

    def reset(self) -> None:
        with self._lock:
            self._generator.reset()
            self._results.clear()
            self._flows_predicted = 0
            self._malicious = 0
            self._benign = 0
            self._warnings_count = 0
            self._last_warnings = []
            self._prediction_errors = 0
            self._last_error = None

    def process_packets(self, packets: Iterable[CICPacketMetadata]) -> pd.DataFrame:
        with self._lock:
            emitted = self._generator.ingest_packets(packets)
            return self._predict_records_locked(emitted)

    def expire(self, now_us: int | None = None) -> pd.DataFrame:
        with self._lock:
            emitted = self._generator.expire(now_us)
            return self._predict_records_locked(emitted)

    def flush(self) -> pd.DataFrame:
        with self._lock:
            emitted = self._generator.flush()
            return self._predict_records_locked(emitted)

    def predict_records(self, records: Iterable[FlowRecord]) -> pd.DataFrame:
        with self._lock:
            record_list = list(records)
            for record in record_list:
                if not isinstance(record, FlowRecord):
                    raise TypeError("Chaque élément doit être un FlowRecord.")
            return self._predict_records_locked(record_list)

    def _empty_results_frame(self) -> pd.DataFrame:
        return pd.DataFrame(columns=RESULT_COLUMNS)

    def _predict_records_locked(self, records: list[FlowRecord]) -> pd.DataFrame:
        if not records:
            return self._empty_results_frame()
        rows = []
        for record in records:
            row = record.to_row()
            row["Reason"] = record.reason.value
            rows.append(row)
        frame = pd.DataFrame(rows)
        try:
            predictions, warnings = self._detector.predict(frame)
        except Exception as error:
            self._prediction_errors += 1
            self._last_error = str(error)
            raise LiveDetectionError(f"Échec de prédiction des flux en direct : {error}") from error

        predictions = predictions.reset_index(drop=True)
        frame = frame.reset_index(drop=True)
        for column in PREDICTION_COLUMNS:
            frame[column] = predictions[column]
        frame = frame[RESULT_COLUMNS]
        result_rows = frame.to_dict("records")
        self._results.extend(result_rows)
        count = len(frame)
        malicious = int((frame["label"] == 1).sum())
        self._flows_predicted += count
        self._malicious += malicious
        self._benign += count - malicious
        if warnings:
            self._warnings_count += len(warnings)
            self._last_warnings = list(warnings)[-10:]
        self._last_error = None
        return frame

    def get_results(self, *, limit: int | None = None, newest_first: bool = False) -> pd.DataFrame:
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 0
        ):
            raise ValueError("limit doit être un entier positif ou nul.")
        with self._lock:
            rows = list(self._results)
        if limit is not None:
            rows = rows[-limit:] if limit else []
        if newest_first:
            rows = list(reversed(rows))
        if not rows:
            return self._empty_results_frame()
        return pd.DataFrame(rows, columns=RESULT_COLUMNS)

    def get_statistics(self) -> dict[str, object]:
        with self._lock:
            generator_stats = self._generator.get_statistics()
            return {
                **generator_stats,
                "flows_predicted": self._flows_predicted,
                "malicious_flows": self._malicious,
                "benign_flows": self._benign,
                "results_buffered": len(self._results),
                "max_results": self._max_results,
                "warnings_count": self._warnings_count,
                "last_warnings": list(self._last_warnings),
                "prediction_errors": self._prediction_errors,
                "last_error": self._last_error,
            }
