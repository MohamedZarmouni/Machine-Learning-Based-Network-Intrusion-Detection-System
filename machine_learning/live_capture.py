"""Moteur de capture réseau en direct (Phase 1).

Ce module est volontairement indépendant de Streamlit : il expose un service
réutilisable par l'interface ou par des scripts.

Interface principale :
    service = CaptureService()
    service.list_interfaces()
    service.start_capture(interface)
    service.stop_capture()
    service.get_capture_status()
    service.get_capture_statistics()

Le backend par défaut repose sur ``dumpcap`` (voir ``dumpcap_capture.py``), lancé
en sous-processus non privilégié et non promiscuitaire. Le backend Scapy reste
disponible pour compatibilité mais n'est plus utilisé par défaut. Pour les
tests, un backend factice peut être injecté dans ``CaptureService(backend=...)``.
"""
from __future__ import annotations

import errno
import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Callable, Protocol

DEFAULT_QUEUE_MAXSIZE = 10_000
DEFAULT_STARTUP_TIMEOUT = 2.0
DEFAULT_STOP_TIMEOUT = 5.0

PERMISSION_ERROR_TOKENS = (
    "permission",
    "not permitted",
    "access is denied",
    "operation not permitted",
    "are you root",
    "requires root",
    "winpcap",
    "npcap",
    "libpcap provider",
)


class CaptureState(str, Enum):
    IDLE = "IDLE"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    ERROR = "ERROR"


class CaptureError(RuntimeError):
    """Erreur de base du moteur de capture."""


class CaptureAlreadyRunningError(CaptureError):
    """Une capture est déjà en cours ou en train de démarrer."""


class CaptureBackendError(CaptureError):
    """Erreur générique du backend de capture."""


class CaptureBackendUnavailableError(CaptureError):
    """La bibliothèque ou le pilote de capture est indisponible."""


class CapturePermissionError(CaptureError):
    """Permissions insuffisantes pour capturer les paquets."""


class InterfaceNotFoundError(CaptureError):
    """Interface réseau inconnue ou nom invalide."""


class InterfaceUnavailableError(CaptureError):
    """Interface réseau présente mais indisponible/déconnectée."""


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    """Informations de base sur une interface réseau locale."""

    name: str
    description: str = ""
    addresses: tuple[str, ...] = ()
    mac: str = ""
    is_loopback: bool = False
    is_up: bool | None = None
    available: bool = True


@dataclass(frozen=True, slots=True)
class PacketMetadata:
    """Métadonnées minimales d'un paquet (aucun contenu applicatif conservé)."""

    timestamp: float
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: int | None
    packet_length: int
    tcp_flags: int | None = None


class CaptureBackend(Protocol):
    """Contrat d'un backend de capture (dumpcap en production, factice en test)."""

    def list_interfaces(self) -> list[InterfaceInfo]:
        ...

    def capture(
        self,
        interface: str,
        on_packet: Callable[[PacketMetadata], None],
        stop_event: threading.Event,
        on_started: Callable[[], None] | None = None,
    ) -> None:
        ...


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def coerce_capture_error(error: BaseException) -> CaptureError:
    """Convertit une exception quelconque en erreur de capture lisible."""
    if isinstance(error, CaptureError):
        return error

    if isinstance(error, PermissionError):
        detail = str(error).strip()
        message = "Permissions insuffisantes pour capturer les paquets réseau."
        if detail:
            message = f"{message} Détail : {detail}"
        return CapturePermissionError(message)

    if isinstance(error, OSError) and getattr(error, "errno", None) in (
        errno.EPERM,
        errno.EACCES,
    ):
        detail = str(error).strip()
        message = "Permissions insuffisantes pour capturer les paquets réseau."
        if detail:
            message = f"{message} Détail : {detail}"
        return CapturePermissionError(message)

    detail = str(error).strip() or error.__class__.__name__
    lowered = detail.lower()
    if any(token in lowered for token in PERMISSION_ERROR_TOKENS):
        return CapturePermissionError(
            f"Permissions ou pilote de capture insuffisant : {detail}"
        )
    return CaptureBackendError(f"Erreur pendant la capture : {detail}")


class CaptureService:
    """Cycle de vie et statistiques d'une capture réseau locale."""

    def __init__(
        self,
        backend: CaptureBackend | None = None,
        queue_maxsize: int = DEFAULT_QUEUE_MAXSIZE,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT,
    ) -> None:
        if not isinstance(queue_maxsize, int) or queue_maxsize <= 0:
            raise ValueError("queue_maxsize doit être un entier strictement positif.")
        if startup_timeout < 0:
            raise ValueError("startup_timeout doit être positif ou nul.")

        self._backend = backend if backend is not None else _create_default_backend()
        self._queue_maxsize = queue_maxsize
        self._startup_timeout = float(startup_timeout)

        self._lock = threading.Lock()
        self._state = CaptureState.IDLE
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._startup_event = threading.Event()
        self._startup_exception: CaptureError | None = None
        self._selected_interface: str | None = None
        self._packets_captured = 0
        self._packets_dropped = 0
        self._packet_queue: queue.Queue[PacketMetadata] = queue.Queue(
            maxsize=self._queue_maxsize
        )
        self._started_at: str | None = None
        self._ended_at: str | None = None
        self._started_monotonic: float | None = None
        self._ended_monotonic: float | None = None
        self._error: str | None = None
        self._discovery_error: str | None = None

    # ------------------------------------------------------------------
    # Découverte des interfaces
    # ------------------------------------------------------------------

    def list_interfaces(self) -> list[InterfaceInfo]:
        """Découvre les interfaces locales ; retourne [] en cas d'erreur."""
        try:
            interfaces = self._backend.list_interfaces()
        except Exception as error:  # noqa: BLE001 - frontière avec backend externe
            with self._lock:
                self._discovery_error = str(coerce_capture_error(error))
            return []

        with self._lock:
            self._discovery_error = None
        return sorted(interfaces, key=lambda item: (item.name.casefold(), item.name))

    def get_interface_discovery_error(self) -> str | None:
        """Dernière erreur de découverte, ou None si la découverte a réussi."""
        with self._lock:
            return self._discovery_error

    # ------------------------------------------------------------------
    # Cycle de vie de la capture
    # ------------------------------------------------------------------

    def start_capture(self, interface: str) -> CaptureState:
        """Démarre une capture en arrière-plan sur l'interface demandée.

        Lève une erreur de capture si une capture tourne déjà, si l'interface
        est invalide/indisponible, ou si le démarrage échoue immédiatement
        (permissions, backend). Les erreurs survenant après le démarrage sont
        exposées via l'état ERROR et ``get_capture_statistics()["error"]``.
        """
        clean_interface = interface.strip() if isinstance(interface, str) else ""

        with self._lock:
            if self._state in (
                CaptureState.STARTING,
                CaptureState.RUNNING,
                CaptureState.STOPPING,
            ) or (self._thread is not None and self._thread.is_alive()):
                raise CaptureAlreadyRunningError(
                    "Une capture réseau est déjà en cours ou en train de s'arrêter."
                )

            self._reset_for_new_attempt_locked()

            if not clean_interface:
                message = "Le nom de l'interface réseau est vide ou invalide."
                self._set_error_locked(message)
                raise InterfaceNotFoundError(message)

            try:
                interfaces = self._backend.list_interfaces()
            except Exception as error:  # noqa: BLE001 - frontière backend
                mapped = coerce_capture_error(error)
                self._set_error_locked(str(mapped))
                raise mapped from error

            match = next(
                (item for item in interfaces if item.name == clean_interface), None
            )
            if match is None:
                message = f"Interface réseau introuvable : {clean_interface}"
                self._set_error_locked(message)
                raise InterfaceNotFoundError(message)

            if not match.available or match.is_up is False:
                message = (
                    f"Interface réseau indisponible ou déconnectée : {match.name}"
                )
                self._set_error_locked(message)
                raise InterfaceUnavailableError(message)

            self._selected_interface = match.name
            self._stop_event = threading.Event()
            stop_event = self._stop_event
            self._startup_event = threading.Event()
            self._state = CaptureState.STARTING

            thread = threading.Thread(
                target=self._run_capture,
                args=(match.name, stop_event, self._startup_event),
                name=f"nids-live-capture-{match.name}",
                daemon=True,
            )
            self._thread = thread
            try:
                thread.start()
            except Exception as error:  # noqa: BLE001 - démarrage thread
                mapped = coerce_capture_error(error)
                self._error = str(mapped)
                self._thread = None
                self._set_error_locked(str(mapped))
                raise mapped from error

            startup_event = self._startup_event

        # Le verrou est libéré pendant l'attente pour que le worker puisse
        # publier son état (RUNNING ou ERROR).
        startup_event.wait(self._startup_timeout)

        timed_out_thread: threading.Thread | None = None
        with self._lock:
            error = self._startup_exception
            self._startup_exception = None
            state = self._state

            if (
                error is None
                and state == CaptureState.STARTING
                and self._stop_event is stop_event
            ):
                message = (
                    "Le démarrage de la capture a dépassé le délai imparti "
                    f"({self._startup_timeout:g} s)."
                )
                error = CaptureBackendError(message)
                self._error = message
                self._stop_event.set()
                self._finish_locked(CaptureState.ERROR)
                timed_out_thread = self._thread

        if timed_out_thread is not None:
            timed_out_thread.join(min(0.5, max(0.05, self._startup_timeout)))

        if error is not None:
            raise error
        return state

    def stop_capture(self, timeout: float | None = DEFAULT_STOP_TIMEOUT) -> CaptureState:
        """Demande l'arrêt et attend la fin du worker.

        L'appel est idempotent lorsque la capture est déjà IDLE/STOPPED/ERROR.
        Si le worker ne s'arrête pas dans le délai, l'état passe en ERROR.
        """
        if timeout is not None and timeout < 0:
            raise ValueError("timeout doit être positif ou nul.")

        with self._lock:
            if self._state in (
                CaptureState.IDLE,
                CaptureState.STOPPED,
                CaptureState.ERROR,
            ):
                return self._state

            self._state = CaptureState.STOPPING
            self._stop_event.set()
            thread = self._thread

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
            if thread.is_alive():
                with self._lock:
                    if self._thread is thread:
                        self._error = (
                            "La capture ne s'est pas arrêtée dans le délai imparti."
                        )
                        self._finish_locked(CaptureState.ERROR)
            else:
                with self._lock:
                    if self._state == CaptureState.STOPPING:
                        self._finish_locked(CaptureState.STOPPED)
        else:
            with self._lock:
                if self._state == CaptureState.STOPPING:
                    self._finish_locked(CaptureState.STOPPED)

        return self.get_capture_status()

    # ------------------------------------------------------------------
    # Consultation
    # ------------------------------------------------------------------

    def get_capture_status(self) -> CaptureState:
        with self._lock:
            return self._state

    def get_capture_statistics(self) -> dict[str, object]:
        """Retourne un instantané sérialisable des statistiques de capture."""
        with self._lock:
            return {
                "status": self._state.value,
                "interface": self._selected_interface,
                "packets_captured": self._packets_captured,
                "packets_dropped": self._packets_dropped,
                "queue_size": self._packet_queue.qsize(),
                "queue_maxsize": self._queue_maxsize,
                "started_at": self._started_at,
                "ended_at": self._ended_at,
                "duration_seconds": self._duration_seconds_locked(),
                "error": self._error,
            }

    def drain_packets(
        self, max_packets: int | None = None
    ) -> list[PacketMetadata]:
        """Retire et retourne les métadonnées en attente dans la file de capture.

        ``max_packets=None`` vide tous les paquets actuellement disponibles ;
        sinon, au plus ``max_packets`` paquets sont retirés, dans l'ordre FIFO.
        """
        if max_packets is not None and (
            isinstance(max_packets, bool)
            or not isinstance(max_packets, int)
            or max_packets <= 0
        ):
            raise ValueError(
                "max_packets doit être un entier strictement positif ou None."
            )

        with self._lock:
            packet_queue = self._packet_queue

        packets: list[PacketMetadata] = []
        while max_packets is None or len(packets) < max_packets:
            try:
                packets.append(packet_queue.get_nowait())
            except queue.Empty:
                break
        return packets

    # ------------------------------------------------------------------
    # Worker et callbacks
    # ------------------------------------------------------------------

    def _reset_for_new_attempt_locked(self) -> None:
        self._selected_interface = None
        self._packets_captured = 0
        self._packets_dropped = 0
        self._packet_queue = queue.Queue(maxsize=self._queue_maxsize)
        self._started_at = None
        self._ended_at = None
        self._started_monotonic = None
        self._ended_monotonic = None
        self._error = None
        self._startup_exception = None

    def _set_error_locked(self, message: str) -> None:
        self._state = CaptureState.ERROR
        self._error = message
        if self._started_monotonic is not None and self._ended_monotonic is None:
            self._ended_monotonic = time.monotonic()
            self._ended_at = _utc_now_iso()

    def _finish_locked(self, state: CaptureState) -> None:
        self._state = state
        self._ended_monotonic = time.monotonic()
        self._ended_at = _utc_now_iso()

    def _duration_seconds_locked(self) -> float:
        if self._started_monotonic is None:
            return 0.0
        end = (
            self._ended_monotonic
            if self._ended_monotonic is not None
            else time.monotonic()
        )
        return max(0.0, end - self._started_monotonic)

    def _on_packet(self, metadata: PacketMetadata) -> None:
        with self._lock:
            if self._state not in (CaptureState.STARTING, CaptureState.RUNNING):
                return
            self._packets_captured += 1
            try:
                self._packet_queue.put_nowait(metadata)
            except queue.Full:
                self._packets_dropped += 1

    def _run_capture(
        self,
        interface: str,
        stop_event: threading.Event,
        startup_event: threading.Event,
    ) -> None:
        started = False

        def on_started() -> None:
            nonlocal started
            if started:
                return
            with self._lock:
                if self._stop_event is not stop_event:
                    return
                started = True
                if self._state == CaptureState.STARTING:
                    self._state = CaptureState.RUNNING
                    self._started_monotonic = time.monotonic()
                    self._started_at = _utc_now_iso()
            startup_event.set()

        try:
            self._backend.capture(
                interface,
                self._on_packet,
                stop_event,
                on_started=on_started,
            )

            with self._lock:
                if self._stop_event is not stop_event:
                    return
                if self._state in (CaptureState.RUNNING, CaptureState.STOPPING):
                    self._finish_locked(CaptureState.STOPPED)
                elif self._state == CaptureState.STARTING:
                    if stop_event.is_set():
                        self._finish_locked(CaptureState.STOPPED)
                    else:
                        message = (
                            "Le backend de capture s'est arrêté avant le démarrage."
                        )
                        self._error = message
                        self._finish_locked(CaptureState.ERROR)
                        self._startup_exception = CaptureBackendError(message)
        except Exception as error:  # noqa: BLE001 - frontière backend
            mapped = coerce_capture_error(error)
            with self._lock:
                if self._stop_event is not stop_event:
                    return
                if self._state == CaptureState.STOPPING and stop_event.is_set():
                    self._finish_locked(CaptureState.STOPPED)
                else:
                    self._error = str(mapped)
                    self._finish_locked(CaptureState.ERROR)
                    if not started:
                        self._startup_exception = mapped
        finally:
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None
            startup_event.set()


def _create_default_backend() -> CaptureBackend:
    if __package__:
        from .dumpcap_capture import DumpcapCaptureBackend
    else:
        from dumpcap_capture import DumpcapCaptureBackend

    return DumpcapCaptureBackend()
