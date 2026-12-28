"""Orchestration de la surveillance réseau en direct (Phase 5)."""
from __future__ import annotations

import math
import threading
import time
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable

import pandas as pd

if __package__:
    from .dumpcap_capture import CICDumpcapCaptureBackend
    from .journal import enregistrer_detection_compteurs
    from .live_capture import CaptureError, CaptureService
    from .live_detection import LiveFlowProcessor
else:
    from dumpcap_capture import CICDumpcapCaptureBackend
    from journal import enregistrer_detection_compteurs
    from live_capture import CaptureError, CaptureService
    from live_detection import LiveFlowProcessor

__all__ = [
    "MonitoringAlreadyRunningError",
    "MonitoringError",
    "MonitoringState",
    "LiveMonitoringService",
]


class MonitoringState(str, Enum):
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    ERROR = "ERROR"


class MonitoringError(RuntimeError):
    """Erreur de la surveillance en direct."""


class MonitoringAlreadyRunningError(MonitoringError):
    """Une surveillance est déjà en cours ou en cours d'arrêt."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class LiveMonitoringService:
    """Pilote capture, génération de flux, prédiction et cycle de vie du thread."""

    def __init__(
        self,
        detector: object | None = None,
        *,
        backend: object | None = None,
        capture: CaptureService | None = None,
        processor: LiveFlowProcessor | None = None,
        flow_timeout: float = 120.0,
        activity_timeout: float = 5.0,
        max_active_flows: int = 10_000,
        max_results: int = 1_000,
        poll_interval: float = 0.1,
        clock: Callable[[], int] | None = None,
        journal_path: Path | str | None = None,
        journal_name: str | None = None,
    ) -> None:
        if not isinstance(poll_interval, (int, float)) or isinstance(poll_interval, bool):
            raise TypeError("poll_interval doit être un nombre réel.")
        if not math.isfinite(float(poll_interval)) or poll_interval <= 0:
            raise ValueError("poll_interval doit être fini et strictement positif.")
        self._poll_interval = float(poll_interval)
        if capture is not None and backend is not None:
            raise ValueError("Fournir capture ou backend, pas les deux.")
        self._capture = capture or CaptureService(
            backend=backend if backend is not None else CICDumpcapCaptureBackend()
        )
        if processor is None and detector is None:
            raise ValueError("Un détecteur ou un processeur est requis.")
        self._processor = processor or LiveFlowProcessor(
            detector,
            flow_timeout=flow_timeout,
            activity_timeout=activity_timeout,
            max_active_flows=max_active_flows,
            max_results=max_results,
        )
        self._clock = clock or (lambda: int(time.time() * 1_000_000))
        self._journal_path = Path(journal_path) if journal_path is not None else None
        self._journal_name = journal_name

        self._lock = threading.RLock()
        self._state = MonitoringState.IDLE
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._interface: str | None = None
        self._started_at: str | None = None
        self._stopped_at: str | None = None
        self._error: str | None = None
        self._journaled = False

    def list_interfaces(self):
        return self._capture.list_interfaces()

    def get_interface_discovery_error(self) -> str | None:
        return self._capture.get_interface_discovery_error()

    def start_monitoring(self, interface: str) -> MonitoringState:
        clean_interface = interface.strip() if isinstance(interface, str) else ""
        with self._lock:
            if self._state in (
                MonitoringState.RUNNING,
                MonitoringState.STOPPING,
            ) or (self._thread is not None and self._thread.is_alive()):
                raise MonitoringAlreadyRunningError(
                    "Une surveillance en direct est déjà en cours ou en cours d'arrêt."
                )
            self._error = None
            self._stopped_at = None
            self._state = MonitoringState.RUNNING
            self._journaled = False
            self._processor.reset()

        try:
            self._capture.start_capture(clean_interface)
        except Exception as error:
            message = str(error)
            with self._lock:
                self._error = message
                self._state = MonitoringState.ERROR
                self._stopped_at = _utc_now()
            raise

        stop_event = threading.Event()
        thread = threading.Thread(
            target=self._run,
            args=(stop_event,),
            name="nids-live-monitoring",
            daemon=True,
        )
        with self._lock:
            self._interface = clean_interface
            self._started_at = _utc_now()
            self._stop_event = stop_event
            self._thread = thread
            self._state = MonitoringState.RUNNING
        try:
            thread.start()
        except Exception as error:
            with self._lock:
                self._error = f"Impossible de démarrer le thread de surveillance : {error}"
                self._state = MonitoringState.ERROR
                self._stopped_at = _utc_now()
                self._thread = None
            self._capture.stop_capture()
            raise MonitoringError(self._error) from error
        return MonitoringState.RUNNING

    def _run(self, stop_event: threading.Event) -> None:
        error: str | None = None
        try:
            while not stop_event.is_set():
                self._poll_once()
                stop_event.wait(self._poll_interval)
            self._drain_packets()
            self._processor.flush()
        except Exception as exc:
            error = str(exc)
            with self._lock:
                self._error = error
                self._state = MonitoringState.ERROR
                self._stopped_at = _utc_now()
            try:
                self._capture.stop_capture(timeout=1.0)
            except Exception:
                pass
        finally:
            try:
                self._processor.flush()
            except Exception as flush_error:
                if error is None:
                    with self._lock:
                        self._error = str(flush_error)
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None
                if self._state == MonitoringState.STOPPING:
                    self._state = MonitoringState.STOPPED
                    self._stopped_at = _utc_now()
                elif self._state == MonitoringState.RUNNING and stop_event.is_set():
                    self._state = MonitoringState.STOPPED
                    self._stopped_at = _utc_now()

    def _poll_once(self) -> None:
        if self._stop_event.is_set():
            return
        packets = self._capture.drain_packets(max_packets=1000)
        if packets:
            self._processor.process_packets(packets)
        self._processor.expire(self._now_us())
        capture_stats = self._capture.get_capture_statistics()
        status = capture_stats.get("status")
        if self._stop_event.is_set():
            return
        if status == "ERROR":
            raise CaptureError(capture_stats.get("error") or "Erreur de capture réseau.")
        if status == "STOPPED":
            raise CaptureError("La capture réseau s'est arrêtée de manière inattendue.")

    def _drain_packets(self) -> None:
        while True:
            packets = self._capture.drain_packets(max_packets=1000)
            if not packets:
                return
            self._processor.process_packets(packets)

    def _now_us(self) -> int:
        value = self._clock()
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise MonitoringError("L'horloge doit retourner un entier de microsecondes positif ou nul.")
        return value

    def stop_monitoring(self, timeout: float | None = 5.0) -> MonitoringState:
        if timeout is not None and timeout < 0:
            raise ValueError("timeout doit être positif ou nul.")
        with self._lock:
            thread = self._thread
            stop_event = self._stop_event
            if (
                self._state in (MonitoringState.IDLE, MonitoringState.STOPPED, MonitoringState.ERROR)
                and (thread is None or not thread.is_alive())
            ):
                return self._state
            self._state = MonitoringState.STOPPING
            stop_event.set()

        try:
            self._capture.stop_capture(timeout=timeout)
        except Exception as error:
            with self._lock:
                if self._error is None:
                    self._error = str(error)

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
            if thread.is_alive():
                with self._lock:
                    self._error = "Le thread de surveillance ne s'est pas arrêté dans le délai imparti."
                    self._state = MonitoringState.ERROR
                    self._stopped_at = _utc_now()

        with self._lock:
            if self._state == MonitoringState.STOPPING:
                self._state = MonitoringState.STOPPED
                self._stopped_at = _utc_now()
            state = self._state
            interface = self._interface
            journaled = self._journaled

        if state == MonitoringState.STOPPED and not journaled:
            self._write_journal(interface)
        return state

    def close(self) -> MonitoringState:
        return self.stop_monitoring()

    def _write_journal(self, interface: str | None) -> None:
        if self._journal_path is None:
            return
        stats = self._processor.get_statistics()
        total = int(stats.get("flows_predicted", 0))
        if total <= 0:
            return
        malicious = int(stats.get("malicious_flows", 0))
        name = self._journal_name or f"surveillance:{interface or 'inconnue'}"
        try:
            enregistrer_detection_compteurs(
                name, total, malicious, chemin=self._journal_path
            )
            with self._lock:
                self._journaled = True
        except OSError:
            pass

    def get_status(self) -> dict[str, object]:
        with self._lock:
            thread = self._thread
            return {
                "state": self._state.value,
                "interface": self._interface,
                "error": self._error,
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "thread_alive": bool(thread is not None and thread.is_alive()),
                "capture_status": self._capture.get_capture_status().value,
            }

    def get_statistics(self) -> dict[str, object]:
        with self._lock:
            status = {
                "state": self._state.value,
                "interface": self._interface,
                "error": self._error,
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
            }
        return {
            **status,
            **self._processor.get_statistics(),
            "capture": self._capture.get_capture_statistics(),
        }

    def get_results(self, *, limit: int | None = None, newest_first: bool = False) -> pd.DataFrame:
        return self._processor.get_results(limit=limit, newest_first=newest_first)
