"""Moteur de génération de flux réseau en direct (Phase 2).

Ce module regroupe les métadonnées de paquets produites par la Phase 1 en flux
bidirectionnels et calcule des statistiques brutes en ligne. Il ne dépend que
de la bibliothèque standard, ne conserve aucune charge utile et ne réalise
aucune prédiction ni aucune conversion vers les caractéristiques du modèle.
"""
from __future__ import annotations

import math
import numbers
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from enum import Enum
from typing import Iterable

if __package__:
    from .live_capture import PacketMetadata
else:
    from live_capture import PacketMetadata

DEFAULT_IDLE_TIMEOUT = 30.0
DEFAULT_EXPIRATION_TIMEOUT = 120.0
DEFAULT_MAX_ACTIVE_FLOWS = 10_000
DEFAULT_MAX_COMPLETED_FLOWS = 1_000
DEFAULT_MAX_EXPIRED_FLOWS = 1_000

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80
TCP_NS = 0x100
MAX_TCP_FLAGS = TCP_FIN | TCP_SYN | TCP_RST | TCP_PSH | TCP_ACK | TCP_URG | TCP_ECE | TCP_CWR | TCP_NS

__all__ = [
    "DEFAULT_EXPIRATION_TIMEOUT",
    "DEFAULT_IDLE_TIMEOUT",
    "DEFAULT_MAX_ACTIVE_FLOWS",
    "DEFAULT_MAX_COMPLETED_FLOWS",
    "DEFAULT_MAX_EXPIRED_FLOWS",
    "FlowEndpoint",
    "FlowExpirationResult",
    "FlowGenerator",
    "FlowKey",
    "FlowSnapshot",
    "FlowState",
    "IatStats",
    "PacketLengthStats",
    "TcpFlagCounts",
]


class FlowState(str, Enum):
    ACTIVE = "ACTIVE"
    IDLE = "IDLE"
    COMPLETED = "COMPLETED"
    EXPIRED = "EXPIRED"


@dataclass(frozen=True, slots=True)
class FlowEndpoint:
    ip: str
    port: int | None

    def sort_key(self) -> tuple[str, int]:
        return (self.ip, -1 if self.port is None else self.port)


@dataclass(frozen=True, slots=True)
class FlowKey:
    protocol: int
    endpoint_a: FlowEndpoint
    endpoint_b: FlowEndpoint

    @classmethod
    def from_endpoints(
        cls,
        protocol: int,
        first: FlowEndpoint,
        second: FlowEndpoint,
    ) -> FlowKey:
        if second.sort_key() < first.sort_key():
            first, second = second, first
        return cls(protocol=protocol, endpoint_a=first, endpoint_b=second)


@dataclass(frozen=True, slots=True)
class TcpFlagCounts:
    fin: int = 0
    syn: int = 0
    rst: int = 0
    psh: int = 0
    ack: int = 0
    urg: int = 0
    ece: int = 0
    cwr: int = 0
    ns: int = 0

    @property
    def cwe(self) -> int:
        return self.cwr


@dataclass(frozen=True, slots=True)
class PacketLengthStats:
    count: int = 0
    total: int = 0
    min: int | None = None
    max: int | None = None
    mean: float = 0.0
    std: float = 0.0
    variance: float = 0.0


@dataclass(frozen=True, slots=True)
class IatStats:
    count: int = 0
    total: float = 0.0
    min: float | None = None
    max: float | None = None
    mean: float = 0.0
    std: float = 0.0
    variance: float = 0.0


@dataclass(frozen=True, slots=True)
class FlowSnapshot:
    key: FlowKey
    state: FlowState
    forward_endpoint: FlowEndpoint
    backward_endpoint: FlowEndpoint
    start_timestamp: float
    last_activity_timestamp: float
    total_packets: int
    forward_packets: int
    backward_packets: int
    total_bytes: int
    forward_bytes: int
    backward_bytes: int
    packet_lengths: PacketLengthStats
    forward_packet_lengths: PacketLengthStats
    backward_packet_lengths: PacketLengthStats
    flow_iat: IatStats
    forward_iat: IatStats
    backward_iat: IatStats
    forward_tcp_flags: TcpFlagCounts
    backward_tcp_flags: TcpFlagCounts

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.last_activity_timestamp - self.start_timestamp)

    @property
    def tcp_flags(self) -> TcpFlagCounts:
        return _merge_flag_counts(self.forward_tcp_flags, self.backward_tcp_flags)


@dataclass(frozen=True, slots=True)
class FlowExpirationResult:
    idle_flows: tuple[FlowSnapshot, ...] = ()
    expired_flows: tuple[FlowSnapshot, ...] = ()

    @property
    def idle_count(self) -> int:
        return len(self.idle_flows)

    @property
    def expired_count(self) -> int:
        return len(self.expired_flows)


@dataclass(frozen=True, slots=True)
class _ValidatedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: int
    packet_length: int
    tcp_flags: int | None


class _RunningStats:
    __slots__ = ("count", "total", "mean", "m2", "min", "max")

    def __init__(self) -> None:
        self.count = 0
        self.total = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min: int | float | None = None
        self.max: int | float | None = None

    def add(self, value: int | float) -> None:
        self.count += 1
        self.total += value
        if self.min is None or value < self.min:
            self.min = value
        if self.max is None or value > self.max:
            self.max = value
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)

    @property
    def variance(self) -> float:
        return self.m2 / self.count if self.count else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(max(0.0, self.variance))

    def packet_lengths(self) -> PacketLengthStats:
        return PacketLengthStats(
            count=self.count,
            total=int(self.total),
            min=None if self.min is None else int(self.min),
            max=None if self.max is None else int(self.max),
            mean=self.mean,
            std=self.std,
            variance=self.variance,
        )

    def iat(self) -> IatStats:
        return IatStats(
            count=self.count,
            total=float(self.total),
            min=None if self.min is None else float(self.min),
            max=None if self.max is None else float(self.max),
            mean=self.mean,
            std=self.std,
            variance=self.variance,
        )


class _FlagAccumulator:
    __slots__ = ("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr", "ns")

    def __init__(self) -> None:
        self.fin = 0
        self.syn = 0
        self.rst = 0
        self.psh = 0
        self.ack = 0
        self.urg = 0
        self.ece = 0
        self.cwr = 0
        self.ns = 0

    def add(self, flags: int) -> None:
        if flags & TCP_FIN:
            self.fin += 1
        if flags & TCP_SYN:
            self.syn += 1
        if flags & TCP_RST:
            self.rst += 1
        if flags & TCP_PSH:
            self.psh += 1
        if flags & TCP_ACK:
            self.ack += 1
        if flags & TCP_URG:
            self.urg += 1
        if flags & TCP_ECE:
            self.ece += 1
        if flags & TCP_CWR:
            self.cwr += 1
        if flags & TCP_NS:
            self.ns += 1

    def snapshot(self) -> TcpFlagCounts:
        return TcpFlagCounts(
            fin=self.fin,
            syn=self.syn,
            rst=self.rst,
            psh=self.psh,
            ack=self.ack,
            urg=self.urg,
            ece=self.ece,
            cwr=self.cwr,
            ns=self.ns,
        )


def _merge_flag_counts(first: TcpFlagCounts, second: TcpFlagCounts) -> TcpFlagCounts:
    return TcpFlagCounts(
        fin=first.fin + second.fin,
        syn=first.syn + second.syn,
        rst=first.rst + second.rst,
        psh=first.psh + second.psh,
        ack=first.ack + second.ack,
        urg=first.urg + second.urg,
        ece=first.ece + second.ece,
        cwr=first.cwr + second.cwr,
        ns=first.ns + second.ns,
    )


class _FlowRecord:
    __slots__ = (
        "key",
        "state",
        "forward_endpoint",
        "backward_endpoint",
        "start_timestamp",
        "last_activity_timestamp",
        "total_packets",
        "forward_packets",
        "backward_packets",
        "total_bytes",
        "forward_bytes",
        "backward_bytes",
        "_lengths",
        "_forward_lengths",
        "_backward_lengths",
        "_flow_iat",
        "_forward_iat",
        "_backward_iat",
        "_forward_flags",
        "_backward_flags",
        "_last_timestamp",
        "_forward_last_timestamp",
        "_backward_last_timestamp",
        "_fin_forward",
        "_fin_backward",
        "_rst_seen",
    )

    def __init__(
        self,
        key: FlowKey,
        forward_endpoint: FlowEndpoint,
        backward_endpoint: FlowEndpoint,
    ) -> None:
        self.key = key
        self.state = FlowState.ACTIVE
        self.forward_endpoint = forward_endpoint
        self.backward_endpoint = backward_endpoint
        self.start_timestamp = 0.0
        self.last_activity_timestamp = 0.0
        self.total_packets = 0
        self.forward_packets = 0
        self.backward_packets = 0
        self.total_bytes = 0
        self.forward_bytes = 0
        self.backward_bytes = 0
        self._lengths = _RunningStats()
        self._forward_lengths = _RunningStats()
        self._backward_lengths = _RunningStats()
        self._flow_iat = _RunningStats()
        self._forward_iat = _RunningStats()
        self._backward_iat = _RunningStats()
        self._forward_flags = _FlagAccumulator()
        self._backward_flags = _FlagAccumulator()
        self._last_timestamp: float | None = None
        self._forward_last_timestamp: float | None = None
        self._backward_last_timestamp: float | None = None
        self._fin_forward = False
        self._fin_backward = False
        self._rst_seen = False

    def add_packet(self, packet: _ValidatedPacket, *, forward: bool) -> None:
        timestamp = packet.timestamp
        self.state = FlowState.ACTIVE
        if self.total_packets == 0:
            self.start_timestamp = timestamp
            self.last_activity_timestamp = timestamp
        else:
            self.last_activity_timestamp = max(self.last_activity_timestamp, timestamp)

        if self._last_timestamp is not None:
            self._flow_iat.add(max(0.0, timestamp - self._last_timestamp))
            self._last_timestamp = max(self._last_timestamp, timestamp)
        else:
            self._last_timestamp = timestamp

        length = packet.packet_length
        self.total_packets += 1
        self.total_bytes += length
        self._lengths.add(length)

        if forward:
            self.forward_packets += 1
            self.forward_bytes += length
            self._forward_lengths.add(length)
            if self._forward_last_timestamp is not None:
                self._forward_iat.add(
                    max(0.0, timestamp - self._forward_last_timestamp)
                )
                self._forward_last_timestamp = max(
                    self._forward_last_timestamp, timestamp
                )
            else:
                self._forward_last_timestamp = timestamp
            flag_target = self._forward_flags
        else:
            self.backward_packets += 1
            self.backward_bytes += length
            self._backward_lengths.add(length)
            if self._backward_last_timestamp is not None:
                self._backward_iat.add(
                    max(0.0, timestamp - self._backward_last_timestamp)
                )
                self._backward_last_timestamp = max(
                    self._backward_last_timestamp, timestamp
                )
            else:
                self._backward_last_timestamp = timestamp
            flag_target = self._backward_flags

        if packet.protocol == 6 and packet.tcp_flags is not None:
            flags = packet.tcp_flags
            flag_target.add(flags)
            if flags & TCP_RST:
                self._rst_seen = True
            if flags & TCP_FIN:
                if forward:
                    self._fin_forward = True
                else:
                    self._fin_backward = True

    @property
    def should_complete(self) -> bool:
        return self._rst_seen or (self._fin_forward and self._fin_backward)

    def snapshot(self) -> FlowSnapshot:
        return FlowSnapshot(
            key=self.key,
            state=self.state,
            forward_endpoint=self.forward_endpoint,
            backward_endpoint=self.backward_endpoint,
            start_timestamp=self.start_timestamp,
            last_activity_timestamp=self.last_activity_timestamp,
            total_packets=self.total_packets,
            forward_packets=self.forward_packets,
            backward_packets=self.backward_packets,
            total_bytes=self.total_bytes,
            forward_bytes=self.forward_bytes,
            backward_bytes=self.backward_bytes,
            packet_lengths=self._lengths.packet_lengths(),
            forward_packet_lengths=self._forward_lengths.packet_lengths(),
            backward_packet_lengths=self._backward_lengths.packet_lengths(),
            flow_iat=self._flow_iat.iat(),
            forward_iat=self._forward_iat.iat(),
            backward_iat=self._backward_iat.iat(),
            forward_tcp_flags=self._forward_flags.snapshot(),
            backward_tcp_flags=self._backward_flags.snapshot(),
        )


def _is_real_number(value: object) -> bool:
    return isinstance(value, numbers.Real) and not isinstance(value, bool)


def _validate_non_negative_timestamp(value: object) -> float:
    if not _is_real_number(value):
        raise TypeError("timestamp doit être un nombre réel.")
    timestamp = float(value)
    if not math.isfinite(timestamp) or timestamp < 0:
        raise ValueError("timestamp doit être fini et positif ou nul.")
    return timestamp


def _validate_packet(packet: object) -> _ValidatedPacket:
    if not isinstance(packet, PacketMetadata):
        raise TypeError("Le paquet doit être une instance de PacketMetadata.")

    timestamp = _validate_non_negative_timestamp(packet.timestamp)

    if not isinstance(packet.src_ip, str) or not packet.src_ip.strip():
        raise ValueError("src_ip doit être une chaîne non vide.")
    if not isinstance(packet.dst_ip, str) or not packet.dst_ip.strip():
        raise ValueError("dst_ip doit être une chaîne non vide.")
    src_ip = packet.src_ip.strip()
    dst_ip = packet.dst_ip.strip()

    if (
        isinstance(packet.protocol, bool)
        or not isinstance(packet.protocol, int)
        or not 0 <= packet.protocol <= 255
    ):
        raise ValueError("protocol doit être un entier entre 0 et 255.")
    protocol = packet.protocol

    if packet.src_port is None or packet.dst_port is None:
        if packet.src_port is not None or packet.dst_port is not None:
            raise ValueError("src_port et dst_port doivent être fournis ensemble.")
        if protocol in (6, 17):
            raise ValueError("Les ports sont obligatoires pour TCP et UDP.")
        src_port = None
        dst_port = None
    else:
        if (
            isinstance(packet.src_port, bool)
            or not isinstance(packet.src_port, int)
            or not 0 <= packet.src_port <= 65_535
            or isinstance(packet.dst_port, bool)
            or not isinstance(packet.dst_port, int)
            or not 0 <= packet.dst_port <= 65_535
        ):
            raise ValueError("Les ports doivent être des entiers entre 0 et 65535.")
        src_port = packet.src_port
        dst_port = packet.dst_port

    if (
        isinstance(packet.packet_length, bool)
        or not isinstance(packet.packet_length, int)
        or packet.packet_length < 0
    ):
        raise ValueError("packet_length doit être un entier positif ou nul.")
    packet_length = packet.packet_length

    tcp_flags = packet.tcp_flags
    if tcp_flags is not None and (
        isinstance(tcp_flags, bool)
        or not isinstance(tcp_flags, int)
        or not 0 <= tcp_flags <= MAX_TCP_FLAGS
    ):
        raise ValueError("tcp_flags doit être un entier entre 0 et 511 ou None.")

    return _ValidatedPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        packet_length=packet_length,
        tcp_flags=tcp_flags,
    )


def _positive_float(value: object, name: str) -> float:
    if not _is_real_number(value):
        raise TypeError(f"{name} doit être un nombre réel.")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} doit être fini et strictement positif.")
    return result


def _positive_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} doit être un entier.")
    if value <= 0:
        raise ValueError(f"{name} doit être strictement positif.")
    return value


def _normalize_states(states: object) -> set[FlowState] | None:
    if states is None:
        return None
    if isinstance(states, (FlowState, str)):
        raw_values: Iterable[object] = (states,)
    else:
        try:
            raw_values = list(states)  # type: ignore[arg-type]
        except TypeError as error:
            raise TypeError(
                "states doit être un FlowState ou une collection de FlowState."
            ) from error

    selected: set[FlowState] = set()
    for value in raw_values:
        if isinstance(value, FlowState):
            selected.add(value)
        elif isinstance(value, str):
            try:
                selected.add(FlowState(value.upper()))
            except ValueError as error:
                raise ValueError(f"État de flux inconnu : {value}") from error
        else:
            raise TypeError("Chaque état doit être une instance de FlowState.")
    return selected


class FlowGenerator:
    """Agrège des métadonnées de paquets en flux bidirectionnels bornés."""

    def __init__(
        self,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        expiration_timeout: float = DEFAULT_EXPIRATION_TIMEOUT,
        max_active_flows: int = DEFAULT_MAX_ACTIVE_FLOWS,
        max_completed_flows: int = DEFAULT_MAX_COMPLETED_FLOWS,
        max_expired_flows: int = DEFAULT_MAX_EXPIRED_FLOWS,
    ) -> None:
        self._idle_timeout = _positive_float(idle_timeout, "idle_timeout")
        self._expiration_timeout = _positive_float(
            expiration_timeout, "expiration_timeout"
        )
        if self._expiration_timeout < self._idle_timeout:
            raise ValueError(
                "expiration_timeout doit être supérieur ou égal à idle_timeout."
            )
        self._max_active_flows = _positive_int(
            max_active_flows, "max_active_flows"
        )
        self._max_completed_flows = _positive_int(
            max_completed_flows, "max_completed_flows"
        )
        self._max_expired_flows = _positive_int(
            max_expired_flows, "max_expired_flows"
        )

        self._lock = threading.RLock()
        self._active: OrderedDict[FlowKey, _FlowRecord] = OrderedDict()
        self._completed: deque[FlowSnapshot] = deque(
            maxlen=self._max_completed_flows
        )
        self._expired: deque[FlowSnapshot] = deque(maxlen=self._max_expired_flows)
        self._accepted_packets = 0
        self._malformed_packets = 0
        self._completed_total = 0
        self._expired_total = 0
        self._evicted_total = 0
        self._idle_transitions_total = 0

    def flow_key_for_packet(self, packet: PacketMetadata) -> FlowKey:
        """Retourne la clé canonique d'un paquet, ou lève une erreur s'il est invalide."""
        values = _validate_packet(packet)
        return FlowKey.from_endpoints(
            values.protocol,
            FlowEndpoint(values.src_ip, values.src_port),
            FlowEndpoint(values.dst_ip, values.dst_port),
        )

    def ingest_packet(self, packet: PacketMetadata) -> FlowSnapshot | None:
        """Agrège un paquet valide et retourne l'instantané du flux concerné.

        Un paquet malformé est comptabilisé dans ``malformed_packets`` et la
        méthode retourne ``None`` sans interrompre le traitement.
        """
        try:
            values = _validate_packet(packet)
        except (TypeError, ValueError):
            with self._lock:
                self._malformed_packets += 1
            return None

        source = FlowEndpoint(values.src_ip, values.src_port)
        destination = FlowEndpoint(values.dst_ip, values.dst_port)
        key = FlowKey.from_endpoints(values.protocol, source, destination)

        with self._lock:
            self._accepted_packets += 1
            record = self._active.get(key)
            if record is None:
                if len(self._active) >= self._max_active_flows:
                    self._evict_oldest_locked()
                record = _FlowRecord(
                    key=key,
                    forward_endpoint=source,
                    backward_endpoint=destination,
                )
                self._active[key] = record
                forward = True
            else:
                self._active.move_to_end(key)
                forward = source == record.forward_endpoint

            record.add_packet(values, forward=forward)

            if values.protocol == 6 and record.should_complete:
                self._active.pop(key, None)
                return self._archive_completed_locked(record)
            return record.snapshot()

    def ingest_packets(
        self, packets: Iterable[PacketMetadata]
    ) -> list[FlowSnapshot]:
        """Agrège une séquence de paquets et omet les paquets malformés."""
        snapshots: list[FlowSnapshot] = []
        for packet in packets:
            snapshot = self.ingest_packet(packet)
            if snapshot is not None:
                snapshots.append(snapshot)
        return snapshots

    def expire_flows(
        self, now: float | None = None
    ) -> FlowExpirationResult:
        """Passe les flux inactifs en IDLE puis les expire selon leur ancienneté."""
        current_time = (
            float(time.time())
            if now is None
            else _validate_non_negative_timestamp(now)
        )
        idle_flows: list[FlowSnapshot] = []
        expired_flows: list[FlowSnapshot] = []

        with self._lock:
            for key in list(self._active.keys()):
                record = self._active.get(key)
                if record is None:
                    continue
                age = current_time - record.last_activity_timestamp
                if age >= self._expiration_timeout:
                    del self._active[key]
                    expired_flows.append(self._archive_expired_locked(record))
                elif age >= self._idle_timeout:
                    if record.state is FlowState.ACTIVE:
                        record.state = FlowState.IDLE
                        self._idle_transitions_total += 1
                    idle_flows.append(record.snapshot())

        return FlowExpirationResult(
            idle_flows=tuple(idle_flows),
            expired_flows=tuple(expired_flows),
        )

    def complete_flow(self, key: FlowKey) -> FlowSnapshot | None:
        """Clôture manuellement un flux suivi et le place dans l'archive COMPLETED."""
        if not isinstance(key, FlowKey):
            raise TypeError("key doit être une instance de FlowKey.")
        with self._lock:
            record = self._active.pop(key, None)
            if record is None:
                return None
            return self._archive_completed_locked(record)

    def get_active_flows(self) -> list[FlowSnapshot]:
        """Retourne les flux suivis (états ACTIVE et IDLE), du plus ancien au plus récent."""
        with self._lock:
            return [record.snapshot() for record in self._active.values()]

    def get_completed_flows(self, clear: bool = False) -> list[FlowSnapshot]:
        with self._lock:
            snapshots = list(self._completed)
            if clear:
                self._completed.clear()
            return snapshots

    def get_expired_flows(self, clear: bool = False) -> list[FlowSnapshot]:
        with self._lock:
            snapshots = list(self._expired)
            if clear:
                self._expired.clear()
            return snapshots

    def drain_completed_flows(self) -> list[FlowSnapshot]:
        return self.get_completed_flows(clear=True)

    def drain_expired_flows(self) -> list[FlowSnapshot]:
        return self.get_expired_flows(clear=True)

    def get_flows(
        self, states: FlowState | str | Iterable[FlowState | str] | None = None
    ) -> list[FlowSnapshot]:
        """Retourne les flux filtrés par états, ou tous les flux si ``states`` est None."""
        selected = _normalize_states(states)
        with self._lock:
            snapshots: list[FlowSnapshot] = []
            for record in self._active.values():
                if selected is None or record.state in selected:
                    snapshots.append(record.snapshot())
            if selected is None or FlowState.COMPLETED in selected:
                snapshots.extend(self._completed)
            if selected is None or FlowState.EXPIRED in selected:
                snapshots.extend(self._expired)
            return snapshots

    def get_flow(self, key: FlowKey) -> FlowSnapshot | None:
        """Retourne le flux suivi pour cette clé, sinon l'archive la plus récente."""
        if not isinstance(key, FlowKey):
            raise TypeError("key doit être une instance de FlowKey.")
        with self._lock:
            record = self._active.get(key)
            if record is not None:
                return record.snapshot()
            for snapshot in reversed(self._completed):
                if snapshot.key == key:
                    return snapshot
            for snapshot in reversed(self._expired):
                if snapshot.key == key:
                    return snapshot
            return None

    def get_statistics(self) -> dict[str, object]:
        """Retourne un instantané sérialisable des compteurs du générateur."""
        with self._lock:
            active_count = sum(
                record.state is FlowState.ACTIVE for record in self._active.values()
            )
            idle_count = sum(
                record.state is FlowState.IDLE for record in self._active.values()
            )
            return {
                "tracked_flows": len(self._active),
                "active_flows": active_count,
                "idle_flows": idle_count,
                "completed_flows": len(self._completed),
                "expired_flows": len(self._expired),
                "accepted_packets": self._accepted_packets,
                "malformed_packets": self._malformed_packets,
                "completed_flows_total": self._completed_total,
                "expired_flows_total": self._expired_total,
                "evicted_flows_total": self._evicted_total,
                "idle_transitions_total": self._idle_transitions_total,
                "idle_timeout": self._idle_timeout,
                "expiration_timeout": self._expiration_timeout,
                "max_active_flows": self._max_active_flows,
                "max_completed_flows": self._max_completed_flows,
                "max_expired_flows": self._max_expired_flows,
            }

    def consume_capture_packets(
        self,
        service: object,
        max_packets: int | None = None,
    ) -> list[FlowSnapshot]:
        """Vide la file d'un service de capture et agrège les paquets retirés."""
        if max_packets is not None:
            max_packets = _positive_int(max_packets, "max_packets")
        drain = getattr(service, "drain_packets", None)
        if not callable(drain):
            raise TypeError("service doit exposer une méthode drain_packets.")
        if max_packets is None:
            packets = drain()
        else:
            packets = drain(max_packets=max_packets)
        return self.ingest_packets(packets)

    def _archive_completed_locked(self, record: _FlowRecord) -> FlowSnapshot:
        record.state = FlowState.COMPLETED
        snapshot = record.snapshot()
        self._completed.append(snapshot)
        self._completed_total += 1
        return snapshot

    def _archive_expired_locked(
        self, record: _FlowRecord, *, evicted: bool = False
    ) -> FlowSnapshot:
        record.state = FlowState.EXPIRED
        snapshot = record.snapshot()
        self._expired.append(snapshot)
        self._expired_total += 1
        if evicted:
            self._evicted_total += 1
        return snapshot

    def _evict_oldest_locked(self) -> None:
        if not self._active:
            return
        _, record = self._active.popitem(last=False)
        self._archive_expired_locked(record, evicted=True)
