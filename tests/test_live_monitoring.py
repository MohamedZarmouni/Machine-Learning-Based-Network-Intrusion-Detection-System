"""Tests de l'orchestration de la surveillance en direct (Phase 5)."""
from __future__ import annotations

import threading
import time

import numpy as np
import pandas as pd
import pytest
from conftest import FEATURES

from live_capture import (
    CaptureAlreadyRunningError,
    CaptureBackendError,
    CapturePermissionError,
    CaptureService,
    CaptureState,
    InterfaceInfo,
    InterfaceNotFoundError,
)
from live_detection import LiveFlowProcessor
from live_features import CICPacketMetadata
from live_monitoring import (
    LiveMonitoringService,
    MonitoringAlreadyRunningError,
    MonitoringState,
)


def wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    pytest.fail("condition non satisfaite avant le délai imparti")


class FixedClock:
    def __init__(self, value=2_000_000):
        self.value = value

    def __call__(self):
        return self.value


class StubDetector:
    features = FEATURES

    def __init__(self, threshold=200_000):
        self.calls = 0
        self.threshold = threshold

    def predict(self, data):
        self.calls += 1
        labels = (data["Flow Duration"] >= self.threshold).astype(int).to_numpy()
        probability = np.where(labels == 1, 0.9, 0.1)
        return (
            pd.DataFrame(
                {
                    "prediction": np.where(labels == 1, "Malicious", "Benign"),
                    "label": labels,
                    "malicious_probability": probability,
                    "confidence": np.where(labels == 1, probability, 1 - probability),
                }
            ),
            [],
        )


class FakeBackend:
    def __init__(self, *, interfaces=None, start_error=None, fail_after_start=None):
        if interfaces is None:
            interfaces = [InterfaceInfo("eth0", available=True, is_up=True)]
        self.interfaces = list(interfaces)
        self.start_error = start_error
        self.fail_after_start = fail_after_start
        self.packets = []
        self.capture_calls = []
        self.started = threading.Event()
        self.finished = threading.Event()

    def list_interfaces(self):
        return list(self.interfaces)

    def capture(self, interface, on_packet, stop_event, on_started=None):
        self.capture_calls.append(interface)
        self.started.set()
        self.finished.clear()
        try:
            if self.start_error is not None:
                raise self.start_error
            if on_started is not None:
                on_started()
            if self.fail_after_start is not None:
                raise self.fail_after_start
            for packet in self.packets:
                on_packet(packet)
            stop_event.wait(2)
        finally:
            self.finished.set()


def packet(ts=1_000_000, *, src="10.0.0.1"):
    return CICPacketMetadata(
        ts,
        src,
        "8.8.8.8",
        50000,
        443,
        6,
        10,
        20,
        1000,
        0x10,
    )


def make_service(backend, tmp_path, *, clock=None, **kwargs):
    return LiveMonitoringService(
        detector=kwargs.pop("detector", StubDetector()),
        backend=backend,
        poll_interval=kwargs.pop("poll_interval", 0.01),
        clock=clock or FixedClock(),
        journal_path=tmp_path / "journal.csv",
        **kwargs,
    )


def test_validation_des_parametres():
    with pytest.raises(ValueError, match="détecteur"):
        LiveMonitoringService()
    with pytest.raises(ValueError, match="capture ou backend"):
        LiveMonitoringService(detector=StubDetector(), backend=FakeBackend(), capture=CaptureService(backend=FakeBackend()))
    for value in (0, -1, float("nan"), float("inf"), True):
        with pytest.raises((TypeError, ValueError)):
            LiveMonitoringService(detector=StubDetector(), backend=FakeBackend(), poll_interval=value)
    service = LiveMonitoringService(
        detector=StubDetector(),
        backend=FakeBackend(),
        poll_interval=0.01,
        clock=FixedClock(),
    )
    assert service.get_status()["state"] == "IDLE"


def test_cycle_complet_et_journal(tmp_path):
    backend = FakeBackend()
    backend.packets = [
        packet(1_000_000, src="10.0.0.1"),
        packet(1_300_000, src="10.0.0.1"),
        packet(1_000_000, src="10.0.0.2"),
        packet(1_100_000, src="10.0.0.2"),
    ]
    detector = StubDetector()
    service = make_service(backend, tmp_path, detector=detector)

    assert service.start_monitoring("eth0") is MonitoringState.RUNNING
    assert backend.started.wait(1)
    wait_until(lambda: service.get_status()["state"] == "RUNNING")
    assert service.get_status()["interface"] == "eth0"
    assert service.get_status()["capture_status"] == "RUNNING"

    state = service.stop_monitoring(timeout=2)
    assert state is MonitoringState.STOPPED
    status = service.get_status()
    assert status["state"] == "STOPPED"
    assert status["thread_alive"] is False
    assert status["error"] is None
    assert backend.finished.wait(1)

    results = service.get_results()
    assert len(results) == 2
    assert set(results["label"]) == {0, 1}
    assert detector.calls == 1
    stats = service.get_statistics()
    assert stats["flows_predicted"] == 2
    assert stats["malicious_flows"] == 1
    assert stats["benign_flows"] == 1
    assert stats["capture"]["packets_captured"] == 4

    journal = pd.read_csv(tmp_path / "journal.csv")
    assert len(journal) == 1
    assert journal.loc[0, "fichier"] == "surveillance:eth0"
    assert journal.loc[0, "flux_analyses"] == 2
    assert journal.loc[0, "flux_malicious"] == 1
    assert journal.loc[0, "flux_benign"] == 1


def test_flux_incomplet_non_predit_et_aucun_journal(tmp_path):
    backend = FakeBackend()
    backend.packets = [packet()]
    service = make_service(backend, tmp_path)
    service.start_monitoring("eth0")
    assert backend.started.wait(1)
    service.stop_monitoring(timeout=2)
    assert service.get_results().empty
    assert service.get_statistics()["flows_predicted"] == 0
    assert not (tmp_path / "journal.csv").exists()


def test_double_demarrage_refuse(tmp_path):
    backend = FakeBackend()
    service = make_service(backend, tmp_path)
    try:
        service.start_monitoring("eth0")
        with pytest.raises(MonitoringAlreadyRunningError):
            service.start_monitoring("eth0")
        assert backend.capture_calls == ["eth0"]
    finally:
        service.stop_monitoring()


def test_interface_invalide_et_redemarrage(tmp_path):
    backend = FakeBackend()
    service = make_service(backend, tmp_path)
    with pytest.raises(InterfaceNotFoundError):
        service.start_monitoring("eth9")
    assert service.get_status()["state"] == "ERROR"
    assert "introuvable" in service.get_status()["error"]
    assert service.get_status()["thread_alive"] is False

    assert service.start_monitoring("  eth0  ") is MonitoringState.RUNNING
    assert backend.capture_calls == ["eth0"]
    service.stop_monitoring()


@pytest.mark.parametrize("error", [PermissionError("opération non autorisée"), RuntimeError("panne")])
def test_erreur_au_demarrage_etat_error(tmp_path, error):
    backend = FakeBackend(start_error=error)
    service = make_service(backend, tmp_path)
    with pytest.raises((CapturePermissionError, CaptureBackendError)):
        service.start_monitoring("eth0")
    status = service.get_status()
    assert status["state"] == "ERROR"
    assert status["error"]
    assert status["thread_alive"] is False


def test_erreur_backend_pendant_capture_arrete_la_surveillance(tmp_path):
    backend = FakeBackend(fail_after_start=PermissionError("capture refusée"))
    service = make_service(backend, tmp_path)
    try:
        service.start_monitoring("eth0")
        wait_until(lambda: service.get_status()["state"] == "ERROR")
        status = service.get_status()
        assert status["error"] is not None
        wait_until(lambda: not service.get_status()["thread_alive"])
        assert service.get_status()["state"] == "ERROR"
    finally:
        service.stop_monitoring()


def test_arret_idempotent_et_reinitialisation(tmp_path):
    backend = FakeBackend()
    service = make_service(backend, tmp_path, clock=FixedClock())
    assert service.stop_monitoring() is MonitoringState.IDLE
    assert service.stop_monitoring() is MonitoringState.IDLE

    backend.packets = [packet(1_000_000), packet(1_100_000)]
    service.start_monitoring("eth0")
    wait_until(lambda: service.get_status()["state"] == "RUNNING")
    service.stop_monitoring()
    assert len(service.get_results()) == 1
    # Un second arrêt ne doit pas dupliquer le journal.
    service.stop_monitoring()
    journal = pd.read_csv(tmp_path / "journal.csv")
    assert len(journal) == 1

    backend.packets = []
    service.start_monitoring("eth0")
    service.stop_monitoring()
    assert service.get_results().empty
    assert service.get_statistics()["flows_predicted"] == 0


def test_arret_sur_service_sans_flux(tmp_path):
    service = make_service(FakeBackend(), tmp_path)
    service.start_monitoring("eth0")
    wait_until(lambda: service.get_status()["state"] == "RUNNING")
    assert service.stop_monitoring() is MonitoringState.STOPPED
    assert service.get_statistics()["flows_predicted"] == 0
    assert service.stop_monitoring() is MonitoringState.STOPPED


def test_processeur_externe_et_limite_resultats(tmp_path):
    detector = StubDetector()
    processor = LiveFlowProcessor(detector, max_results=1)
    service = LiveMonitoringService(
        processor=processor,
        backend=FakeBackend(),
        poll_interval=0.01,
        clock=FixedClock(),
        journal_path=tmp_path / "journal.csv",
    )
    assert service.start_monitoring("eth0") is MonitoringState.RUNNING
    service.stop_monitoring()
    assert service.get_status()["state"] == "STOPPED"


def test_horloge_invalide_met_la_surveillance_en_erreur(tmp_path):
    backend = FakeBackend()
    backend.packets = [packet()]
    service = make_service(backend, tmp_path, clock=lambda: -1, poll_interval=0.005)
    try:
        service.start_monitoring("eth0")
        wait_until(lambda: service.get_status()["state"] == "ERROR")
        assert "horloge" in service.get_status()["error"]
    finally:
        service.stop_monitoring()


def test_liste_interfaces_et_erreur_decouverte(tmp_path):
    backend = FakeBackend(
        interfaces=[InterfaceInfo("eth0", available=True, is_up=True), InterfaceInfo("lo", available=True, is_up=True)]
    )
    service = make_service(backend, tmp_path)
    assert [item.name for item in service.list_interfaces()] == ["eth0", "lo"]
    assert service.get_interface_discovery_error() is None
