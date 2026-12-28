"""Tests du processeur de prédiction en direct (Phases 3 et 4)."""
from __future__ import annotations

import math

import numpy as np
import pandas as pd
import pytest
from conftest import FEATURES

from live_detection import (
    RESULT_COLUMNS,
    LiveDetectionError,
    LiveFlowProcessor,
)
from live_features import CICFlowFeatureGenerator, CICPacketMetadata, FEATURE_COLUMNS


class StubDetector:
    features = FEATURES

    def __init__(self, *, error=None, warnings=None, threshold=200_000):
        self.calls = 0
        self.frames = []
        self.error = error
        self.warnings = warnings
        self.threshold = threshold

    def predict(self, data):
        self.calls += 1
        self.frames.append(data.copy())
        if self.error is not None:
            raise self.error
        labels = (data["Flow Duration"] >= self.threshold).astype(int).to_numpy()
        probability = np.where(labels == 1, 0.9, 0.1)
        results = pd.DataFrame(
            {
                "prediction": np.where(labels == 1, "Malicious", "Benign"),
                "label": labels,
                "malicious_probability": probability,
                "confidence": np.where(labels == 1, probability, 1 - probability),
            }
        )
        return results, list(self.warnings or [])


def packet(ts=1_000_000, *, src="10.0.0.1", payload=0, flags=0):
    return CICPacketMetadata(
        ts,
        src,
        "8.8.8.8",
        50000,
        443,
        6,
        payload,
        20,
        1000,
        flags,
    )


def emit_flow(processor, *, src="10.0.0.1", start=1_000_000, duration=100):
    packets = [
        packet(start, src=src),
        packet(start + duration, src=src),
    ]
    return processor.process_packets(packets)


def test_flux_complet_produit_une_prediction_et_toutes_les_colonnes():
    detector = StubDetector()
    processor = LiveFlowProcessor(detector)

    assert emit_flow(processor).empty
    results = processor.flush()

    assert detector.calls == 1
    assert len(results) == 1
    assert list(results.columns) == RESULT_COLUMNS
    assert set(FEATURE_COLUMNS).issubset(results.columns)
    assert results.loc[0, "label"] == 0
    assert results.loc[0, "prediction"] == "Benign"
    assert results.loc[0, "Reason"] == "flushed"
    assert results.loc[0, "Flow ID"] == "10.0.0.1-8.8.8.8-50000-443-6"
    assert results.loc[0, "Destination Port"] == 443
    stats = processor.get_statistics()
    assert stats["flows_predicted"] == 1
    assert stats["benign_flows"] == 1
    assert stats["malicious_flows"] == 0
    assert stats["results_buffered"] == 1


def test_un_lot_de_plusieurs_flux_appelle_le_modele_une_seule_fois():
    detector = StubDetector()
    processor = LiveFlowProcessor(detector)
    packets = []
    for index in range(3):
        src = f"10.0.0.{index + 1}"
        packets.extend([packet(src=src), packet(1_300_000, src=src)])
    assert processor.process_packets(packets).empty
    assert detector.calls == 0

    results = processor.flush()

    assert detector.calls == 1
    assert len(detector.frames[0]) == 3
    assert len(results) == 3
    assert (results["label"] == 1).sum() == 3
    assert processor.get_statistics()["malicious_flows"] == 3


def test_expire_et_process_packets_ne_predisent_pas_deux_fois():
    detector = StubDetector()
    processor = LiveFlowProcessor(detector)
    packets = [packet(), packet(1_100_000)]
    assert processor.process_packets(packets).empty
    results = processor.expire(200_000_000)
    assert len(results) == 1
    assert results.loc[0, "Reason"] == "expired"
    assert processor.expire(300_000_000).empty
    assert detector.calls == 1


def test_resultats_bornees_et_ordre_des_plus_recents():
    detector = StubDetector(threshold=10**9)
    processor = LiveFlowProcessor(detector, max_results=2)
    for index in range(3):
        emit_flow(processor, src=f"10.0.0.{index + 1}")
    processor.flush()

    results = processor.get_results()
    assert len(results) == 2
    assert list(results["Src IP"]) == ["10.0.0.2", "10.0.0.3"]
    newest = processor.get_results(newest_first=True)
    assert list(newest["Src IP"]) == ["10.0.0.3", "10.0.0.2"]
    assert len(processor.get_results(limit=1)) == 1
    assert processor.get_results(limit=0).empty
    with pytest.raises(ValueError):
        processor.get_results(limit=-1)


def test_avertissements_et_erreur_de_prediction_sont_comptes():
    detector = StubDetector(warnings=["avertissement 1", "avertissement 2"])
    processor = LiveFlowProcessor(detector)
    emit_flow(processor)
    processor.flush()
    stats = processor.get_statistics()
    assert stats["warnings_count"] == 2
    assert stats["last_warnings"] == ["avertissement 1", "avertissement 2"]

    detector.error = RuntimeError("modèle cassé")
    emit_flow(processor, src="10.0.0.9")
    with pytest.raises(LiveDetectionError, match="modèle cassé"):
        processor.flush()
    assert processor.get_statistics()["prediction_errors"] == 1
    assert "modèle cassé" in processor.get_statistics()["last_error"]


def test_predict_records_et_validation():
    detector = StubDetector()
    generator = CICFlowFeatureGenerator()
    generator.ingest_packets([packet(), packet(1_100_000)])
    emitted = generator.flush()
    processor = LiveFlowProcessor(detector)
    results = processor.predict_records(emitted)
    assert len(results) == 1
    assert results.loc[0, "label"] == 0
    with pytest.raises(TypeError):
        processor.predict_records([object()])


def test_modele_avec_caracteristique_inconnue_refuse():
    class BadDetector:
        features = FEATURES + ["Caractéristique inventée"]

    with pytest.raises(ValueError, match="Caractéristique inventée"):
        LiveFlowProcessor(BadDetector())


def test_validation_des_parametres_et_reset():
    detector = StubDetector()
    with pytest.raises(ValueError, match="max_results"):
        LiveFlowProcessor(detector, max_results=0)
    with pytest.raises(ValueError, match="max_results"):
        LiveFlowProcessor(detector, max_results=True)
    with pytest.raises(TypeError, match="flow_generator"):
        LiveFlowProcessor(detector, flow_generator=object())
    processor = LiveFlowProcessor(detector, max_results=5)
    emit_flow(processor)
    processor.flush()
    assert processor.get_statistics()["flows_predicted"] == 1
    processor.reset()
    stats = processor.get_statistics()
    assert stats["flows_predicted"] == 0
    assert stats["active_flows"] == 0
    assert processor.get_results().empty


def test_integration_avec_le_vrai_detecteur(detector):
    processor = LiveFlowProcessor(detector)
    emit_flow(processor, duration=300_000)
    results = processor.flush()
    assert len(results) == 1
    assert results.loc[0, "label"] in (0, 1)
    assert math.isfinite(float(results.loc[0, "malicious_probability"]))
    assert 0.0 <= float(results.loc[0, "confidence"]) <= 1.0
