"""Extraction en direct des caractéristiques compatibles NIDS-CatBoost (Phases 2.5 et 3).

Ce module reproduit les conventions de CICFlowMeter utilisées pour construire
CIC-IDS-2017 : longueurs de charge utile, en-têtes de transport, statistiques
d'échantillon, première trame comptée dans les statistiques de longueur de flux,
indicateurs de drapeaux, sous-flux et durées en microsecondes. Aucune charge
utile applicative n'est conservée : seules des métadonnées numériques de paquet
sont manipulées.
"""
from __future__ import annotations

import math
import numbers
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Iterable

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

DEFAULT_FLOW_TIMEOUT = 120.0
DEFAULT_ACTIVITY_TIMEOUT = 5.0
DEFAULT_MAX_ACTIVE_FLOWS = 10_000

FEATURE_COLUMNS = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Std", "Flow IAT Mean", "Flow IAT Std",
    "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std",
    "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags",
    "Bwd URG Flags", "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s",
    "Bwd Packets/s", "Min Packet Length", "Max Packet Length", "Packet Length Mean",
    "Packet Length Std", "Packet Length Variance", "FIN Flag Count", "SYN Flag Count",
    "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWE Flag Count", "ECE Flag Count", "Down/Up Ratio", "Average Packet Size",
    "Avg Fwd Segment Size", "Avg Bwd Segment Size", "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets",
    "Subflow Bwd Bytes", "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward", "Active Mean", "Active Std",
    "Active Max", "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]
EXTRA_FEATURE_COLUMNS = ["Flow Bytes/s", "Flow Packets/s"]
ALL_FEATURE_COLUMNS = FEATURE_COLUMNS + EXTRA_FEATURE_COLUMNS

__all__ = [
    "ALL_FEATURE_COLUMNS",
    "CICFlowFeatureGenerator",
    "CICPacketMetadata",
    "DEFAULT_ACTIVITY_TIMEOUT",
    "DEFAULT_FLOW_TIMEOUT",
    "DEFAULT_MAX_ACTIVE_FLOWS",
    "EXTRA_FEATURE_COLUMNS",
    "FEATURE_COLUMNS",
    "FlowRecord",
    "FlowRecordReason",
    "format_timestamp",
]


class FlowRecordReason(str, Enum):
    FIN = "fin"
    RST = "rst"
    TIMEOUT = "timeout"
    EXPIRED = "expired"
    EVICTED = "evicted"
    FLUSHED = "flushed"


@dataclass(frozen=True, slots=True)
class CICPacketMetadata:
    """Métadonnées de paquet suffisantes pour les caractéristiques CICFlowMeter."""

    timestamp_us: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    payload_bytes: int
    header_bytes: int
    tcp_window: int = -1
    tcp_flags: int = 0


@dataclass(frozen=True, slots=True)
class FlowRecord:
    """Flux terminé, enrichi de ses caractéristiques dans l'ordre du modèle."""

    flow_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: int
    start_timestamp_us: int
    end_timestamp_us: int
    reason: FlowRecordReason
    features: dict[str, int | float]

    @property
    def timestamp(self) -> str:
        return format_timestamp(self.start_timestamp_us)

    def to_row(self) -> dict[str, object]:
        row: dict[str, object] = {
            "Flow ID": self.flow_id,
            "Src IP": self.src_ip,
            "Src Port": self.src_port,
            "Dst IP": self.dst_ip,
            "Protocol": self.protocol,
            "Timestamp": self.timestamp,
        }
        row.update(self.features)
        return row


def format_timestamp(timestamp_us: int) -> str:
    dt = datetime.fromtimestamp(timestamp_us / 1_000_000, tz=timezone.utc)
    return dt.isoformat(timespec="seconds")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_real(value: object) -> bool:
    return isinstance(value, numbers.Real) and not isinstance(value, bool)


def _validate_non_negative_int(value: object, name: str, maximum: int | None = None) -> int:
    if not _is_int(value):
        raise TypeError(f"{name} doit être un entier.")
    if value < 0 or (maximum is not None and value > maximum):
        suffix = f" entre 0 et {maximum}" if maximum is not None else " positif ou nul"
        raise ValueError(f"{name} doit être{suffix}.")
    return int(value)


def _validate_positive_seconds(value: object, name: str) -> int:
    if not _is_real(value):
        raise TypeError(f"{name} doit être un nombre réel.")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} doit être fini et strictement positif.")
    return int(round(result * 1_000_000))


def _validate_packet(packet: object) -> CICPacketMetadata:
    if not isinstance(packet, CICPacketMetadata):
        raise TypeError("Le paquet doit être une instance de CICPacketMetadata.")
    timestamp_us = _validate_non_negative_int(packet.timestamp_us, "timestamp_us")
    if not isinstance(packet.src_ip, str) or not packet.src_ip.strip():
        raise ValueError("src_ip doit être une chaîne non vide.")
    if not isinstance(packet.dst_ip, str) or not packet.dst_ip.strip():
        raise ValueError("dst_ip doit être une chaîne non vide.")
    src_port = _validate_non_negative_int(packet.src_port, "src_port", 65_535)
    dst_port = _validate_non_negative_int(packet.dst_port, "dst_port", 65_535)
    protocol = _validate_non_negative_int(packet.protocol, "protocol", 255)
    payload_bytes = _validate_non_negative_int(packet.payload_bytes, "payload_bytes")
    header_bytes = _validate_non_negative_int(packet.header_bytes, "header_bytes")
    if not _is_int(packet.tcp_window) or not -1 <= packet.tcp_window <= 65_535:
        raise ValueError("tcp_window doit être un entier entre -1 et 65535.")
    tcp_flags = _validate_non_negative_int(packet.tcp_flags, "tcp_flags", MAX_TCP_FLAGS)
    return CICPacketMetadata(
        timestamp_us=timestamp_us,
        src_ip=packet.src_ip.strip(),
        dst_ip=packet.dst_ip.strip(),
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        payload_bytes=payload_bytes,
        header_bytes=header_bytes,
        tcp_window=int(packet.tcp_window),
        tcp_flags=tcp_flags,
    )


@dataclass(frozen=True, slots=True)
class _Endpoint:
    ip: str
    port: int

    def sort_key(self) -> tuple[str, int]:
        return (self.ip, self.port)


@dataclass(frozen=True, slots=True)
class _FlowKey:
    protocol: int
    endpoint_a: _Endpoint
    endpoint_b: _Endpoint

    @classmethod
    def build(cls, protocol: int, first: _Endpoint, second: _Endpoint) -> "_FlowKey":
        if second.sort_key() < first.sort_key():
            first, second = second, first
        return cls(protocol=protocol, endpoint_a=first, endpoint_b=second)


class _SummaryStats:
    __slots__ = ("count", "total", "minimum", "maximum", "mean", "m2")

    def __init__(self) -> None:
        self.count = 0
        self.total: int | float = 0
        self.minimum: int | float | None = None
        self.maximum: int | float | None = None
        self.mean = 0.0
        self.m2 = 0.0

    def add(self, value: int | float) -> None:
        self.count += 1
        self.total += value
        if self.minimum is None or value < self.minimum:
            self.minimum = value
        if self.maximum is None or value > self.maximum:
            self.maximum = value
        delta = float(value) - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (float(value) - self.mean)

    @property
    def variance(self) -> float:
        if self.count <= 1:
            return 0.0
        return max(0.0, self.m2 / (self.count - 1))

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    @property
    def mean_or_zero(self) -> float:
        return float(self.mean) if self.count else 0.0

    @property
    def total_or_zero(self) -> int | float:
        return self.total if self.count else 0

    @property
    def min_or_zero(self) -> int | float:
        return self.minimum if self.minimum is not None else 0

    @property
    def max_or_zero(self) -> int | float:
        return self.maximum if self.maximum is not None else 0

    def summary(self) -> tuple[int | float, int | float, int | float, int | float]:
        return (
            self.mean_or_zero,
            self.std,
            self.max_or_zero,
            self.min_or_zero,
        )


@dataclass(slots=True)
class _BulkState:
    helper_start: int = 0
    helper_count: int = 0
    helper_size: int = 0
    last_bulk_ts: int = 0
    state_count: int = 0
    total_packets: int = 0
    total_size: int = 0
    duration: int = 0

    def update(self, timestamp_us: int, payload_bytes: int, other_last_bulk_ts: int) -> None:
        if other_last_bulk_ts > self.helper_start:
            self.helper_start = 0
        if payload_bytes <= 0:
            return
        if self.helper_start == 0:
            self.helper_start = timestamp_us
            self.helper_count = 1
            self.helper_size = payload_bytes
            self.last_bulk_ts = timestamp_us
            return
        if (timestamp_us - self.last_bulk_ts) > 1_000_000:
            self.helper_start = timestamp_us
            self.last_bulk_ts = timestamp_us
            self.helper_count = 1
            self.helper_size = payload_bytes
            return
        self.helper_count += 1
        self.helper_size += payload_bytes
        if self.helper_count == 4:
            self.state_count += 1
            self.total_packets += self.helper_count
            self.total_size += self.helper_size
            self.duration += timestamp_us - self.helper_start
        elif self.helper_count > 4:
            self.total_packets += 1
            self.total_size += payload_bytes
            self.duration += timestamp_us - self.last_bulk_ts
        self.last_bulk_ts = timestamp_us

    @property
    def avg_bytes(self) -> int:
        return int(self.total_size // self.state_count) if self.state_count else 0

    @property
    def avg_packets(self) -> int:
        return int(self.total_packets // self.state_count) if self.state_count else 0

    @property
    def avg_rate(self) -> int:
        if not self.duration:
            return 0
        return int(self.total_size / (self.duration / 1_000_000))


class _FlowRecord:
    __slots__ = (
        "key", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "start_ts", "last_ts", "flow_last_seen", "flow_iat",
        "fwd_count", "bwd_count", "fwd_payload", "bwd_payload",
        "fwd_lengths", "bwd_lengths", "flow_lengths",
        "fwd_iat", "bwd_iat", "fwd_last_seen", "bwd_last_seen",
        "fwd_header_total", "bwd_header_total", "fwd_flags_mask",
        "fwd_psh", "bwd_psh", "fwd_urg", "bwd_urg",
        "init_win_fwd", "init_win_bwd", "act_data_fwd", "min_seg_fwd",
        "start_active", "end_active", "active_stats", "idle_stats",
        "fwd_bulk", "bwd_bulk", "fin_fwd", "fin_bwd", "rst_seen",
    )

    def __init__(self, key: _FlowKey, packet: CICPacketMetadata) -> None:
        self.key = key
        self.src_ip = packet.src_ip
        self.dst_ip = packet.dst_ip
        self.src_port = packet.src_port
        self.dst_port = packet.dst_port
        self.protocol = packet.protocol
        self.start_ts = packet.timestamp_us
        self.last_ts = packet.timestamp_us
        self.flow_last_seen = packet.timestamp_us
        self.flow_iat = _SummaryStats()
        self.fwd_count = 0
        self.bwd_count = 0
        self.fwd_payload = 0
        self.bwd_payload = 0
        self.fwd_lengths = _SummaryStats()
        self.bwd_lengths = _SummaryStats()
        self.flow_lengths = _SummaryStats()
        self.fwd_iat = _SummaryStats()
        self.bwd_iat = _SummaryStats()
        self.fwd_last_seen: int | None = None
        self.bwd_last_seen: int | None = None
        self.fwd_header_total = 0
        self.bwd_header_total = 0
        self.fwd_flags_mask = 0
        self.fwd_psh = 0
        self.bwd_psh = 0
        self.fwd_urg = 0
        self.bwd_urg = 0
        self.init_win_fwd = -1
        self.init_win_bwd = -1
        self.act_data_fwd = 0
        self.min_seg_fwd = 0
        self.start_active = packet.timestamp_us
        self.end_active = packet.timestamp_us
        self.active_stats = _SummaryStats()
        self.idle_stats = _SummaryStats()
        self.fwd_bulk = _BulkState()
        self.bwd_bulk = _BulkState()
        self.fin_fwd = False
        self.fin_bwd = False
        self.rst_seen = False
        self._first_packet(packet)

    def _first_packet(self, packet: CICPacketMetadata) -> None:
        payload = packet.payload_bytes
        self.flow_lengths.add(payload)
        self.fwd_bulk.update(packet.timestamp_us, payload, self.bwd_bulk.last_bulk_ts)
        self.fwd_count = 1
        self.fwd_payload = payload
        if payload >= 1:
            self.act_data_fwd = 1
        self.fwd_lengths.add(payload)
        self.flow_lengths.add(payload)
        self.fwd_header_total = packet.header_bytes
        self.min_seg_fwd = packet.header_bytes
        self.fwd_last_seen = packet.timestamp_us
        self.init_win_fwd = packet.tcp_window if packet.protocol == 6 else -1
        self._merge_flags(packet.tcp_flags)
        if packet.tcp_flags & TCP_PSH:
            self.fwd_psh = 1
        if packet.tcp_flags & TCP_URG:
            self.fwd_urg = 1
        if packet.tcp_flags & TCP_RST:
            self.rst_seen = True

    def _merge_flags(self, flags: int) -> None:
        self.fwd_flags_mask |= flags

    def direction_is_forward(self, packet: CICPacketMetadata) -> bool:
        if packet.src_ip == self.src_ip and packet.src_port == self.src_port:
            return True
        if packet.src_ip == self.dst_ip and packet.src_port == self.dst_port:
            return False
        return packet.src_ip == self.src_ip

    def update_active_idle(self, timestamp_us: int, activity_timeout_us: int) -> None:
        if timestamp_us - self.end_active > activity_timeout_us:
            if self.end_active - self.start_active > 0:
                self.active_stats.add(self.end_active - self.start_active)
            self.idle_stats.add(timestamp_us - self.end_active)
            self.start_active = timestamp_us
            self.end_active = timestamp_us
        else:
            self.end_active = timestamp_us

    def add_packet(self, packet: CICPacketMetadata) -> None:
        timestamp_us = max(packet.timestamp_us, self.last_ts)
        payload = packet.payload_bytes
        forward = self.direction_is_forward(packet)
        if forward:
            self.fwd_bulk.update(
                timestamp_us, payload, self.bwd_bulk.last_bulk_ts
            )
        else:
            self.bwd_bulk.update(
                timestamp_us, payload, self.fwd_bulk.last_bulk_ts
            )

        self.flow_lengths.add(payload)
        if forward:
            if payload >= 1:
                self.act_data_fwd += 1
            self.fwd_count += 1
            self.fwd_payload += payload
            self.fwd_lengths.add(payload)
            self.fwd_header_total += packet.header_bytes
            self.min_seg_fwd = min(self.min_seg_fwd, packet.header_bytes)
            if self.fwd_last_seen is not None:
                self.fwd_iat.add(max(0, timestamp_us - self.fwd_last_seen))
            self.fwd_last_seen = timestamp_us
        else:
            self.bwd_count += 1
            self.bwd_payload += payload
            self.bwd_lengths.add(payload)
            self.bwd_header_total += packet.header_bytes
            self.init_win_bwd = packet.tcp_window if packet.protocol == 6 else -1
            if self.bwd_last_seen is not None:
                self.bwd_iat.add(max(0, timestamp_us - self.bwd_last_seen))
            self.bwd_last_seen = timestamp_us

        self.flow_iat.add(max(0, timestamp_us - self.last_ts))
        self.last_ts = timestamp_us
        self.flow_last_seen = timestamp_us
        self._merge_flags(packet.tcp_flags)
        if packet.tcp_flags & TCP_RST:
            self.rst_seen = True

    @property
    def packet_count(self) -> int:
        return self.fwd_count + self.bwd_count

    def flow_id(self) -> str:
        return (
            f"{self.src_ip}-{self.dst_ip}-{self.src_port}-{self.dst_port}-"
            f"{self.protocol}"
        )

    def to_record(self, reason: FlowRecordReason) -> FlowRecord:
        duration = max(0, self.last_ts - self.start_ts)
        duration_seconds = duration / 1_000_000 if duration > 0 else 0.0
        fwd_packets = self.fwd_count
        bwd_packets = self.bwd_count
        total_packets = self.packet_count
        fwd_len_mean = (
            self.fwd_lengths.mean_or_zero if fwd_packets else 0.0
        )
        bwd_len_mean = (
            self.bwd_lengths.mean_or_zero if bwd_packets else 0.0
        )
        flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min = self.flow_iat.summary()
        if fwd_packets > 1:
            fwd_iat_total = self.fwd_iat.total_or_zero
            fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = self.fwd_iat.summary()
        else:
            fwd_iat_total = fwd_iat_mean = fwd_iat_std = fwd_iat_max = fwd_iat_min = 0
        if bwd_packets > 1:
            bwd_iat_total = self.bwd_iat.total_or_zero
            bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = self.bwd_iat.summary()
        else:
            bwd_iat_total = bwd_iat_mean = bwd_iat_std = bwd_iat_max = bwd_iat_min = 0
        active_mean, active_std, active_max, active_min = self.active_stats.summary()
        idle_mean, idle_std, idle_max, idle_min = self.idle_stats.summary()
        total_payload = self.fwd_payload + self.bwd_payload
        flow_bytes_per_s = (
            total_payload / duration_seconds if duration_seconds > 0 else 0.0
        )
        flow_packets_per_s = (
            total_packets / duration_seconds if duration_seconds > 0 else 0.0
        )
        features: dict[str, int | float] = {
            "Destination Port": self.dst_port,
            "Flow Duration": duration,
            "Total Fwd Packets": fwd_packets,
            "Total Backward Packets": bwd_packets,
            "Total Length of Fwd Packets": self.fwd_payload,
            "Total Length of Bwd Packets": self.bwd_payload,
            "Fwd Packet Length Max": self.fwd_lengths.max_or_zero if fwd_packets else 0,
            "Fwd Packet Length Min": self.fwd_lengths.min_or_zero if fwd_packets else 0,
            "Fwd Packet Length Mean": fwd_len_mean,
            "Fwd Packet Length Std": self.fwd_lengths.std if fwd_packets else 0.0,
            "Bwd Packet Length Max": self.bwd_lengths.max_or_zero if bwd_packets else 0,
            "Bwd Packet Length Min": self.bwd_lengths.min_or_zero if bwd_packets else 0,
            "Bwd Packet Length Mean": bwd_len_mean,
            "Bwd Packet Length Std": self.bwd_lengths.std if bwd_packets else 0.0,
            "Flow IAT Mean": flow_iat_mean,
            "Flow IAT Std": flow_iat_std,
            "Flow IAT Max": flow_iat_max,
            "Flow IAT Min": flow_iat_min,
            "Fwd IAT Total": fwd_iat_total,
            "Fwd IAT Mean": fwd_iat_mean,
            "Fwd IAT Std": fwd_iat_std,
            "Fwd IAT Max": fwd_iat_max,
            "Fwd IAT Min": fwd_iat_min,
            "Bwd IAT Total": bwd_iat_total,
            "Bwd IAT Mean": bwd_iat_mean,
            "Bwd IAT Std": bwd_iat_std,
            "Bwd IAT Max": bwd_iat_max,
            "Bwd IAT Min": bwd_iat_min,
            "Fwd PSH Flags": self.fwd_psh,
            "Bwd PSH Flags": self.bwd_psh,
            "Fwd URG Flags": self.fwd_urg,
            "Bwd URG Flags": self.bwd_urg,
            "Fwd Header Length": self.fwd_header_total,
            "Bwd Header Length": self.bwd_header_total,
            "Fwd Packets/s": (
                fwd_packets / duration_seconds if duration_seconds > 0 else 0.0
            ),
            "Bwd Packets/s": (
                bwd_packets / duration_seconds if duration_seconds > 0 else 0.0
            ),
            "Min Packet Length": self.flow_lengths.min_or_zero,
            "Max Packet Length": self.flow_lengths.max_or_zero,
            "Packet Length Mean": self.flow_lengths.mean_or_zero,
            "Packet Length Std": self.flow_lengths.std,
            "Packet Length Variance": self.flow_lengths.variance,
            "FIN Flag Count": int(bool(self.fwd_flags_mask & TCP_FIN)),
            "SYN Flag Count": int(bool(self.fwd_flags_mask & TCP_SYN)),
            "RST Flag Count": int(bool(self.fwd_flags_mask & TCP_RST)),
            "PSH Flag Count": int(bool(self.fwd_flags_mask & TCP_PSH)),
            "ACK Flag Count": int(bool(self.fwd_flags_mask & TCP_ACK)),
            "URG Flag Count": int(bool(self.fwd_flags_mask & TCP_URG)),
            "CWE Flag Count": int(bool(self.fwd_flags_mask & TCP_CWR)),
            "ECE Flag Count": int(bool(self.fwd_flags_mask & TCP_ECE)),
            "Down/Up Ratio": (
                int(bwd_packets // fwd_packets) if fwd_packets > 0 else 0
            ),
            "Average Packet Size": (
                float(self.flow_lengths.total) / total_packets if total_packets else 0.0
            ),
            "Avg Fwd Segment Size": fwd_len_mean,
            "Avg Bwd Segment Size": bwd_len_mean,
            "Fwd Header Length.1": self.fwd_header_total,
            "Fwd Avg Bytes/Bulk": self.fwd_bulk.avg_bytes,
            "Fwd Avg Packets/Bulk": self.fwd_bulk.avg_packets,
            "Fwd Avg Bulk Rate": self.fwd_bulk.avg_rate,
            "Bwd Avg Bytes/Bulk": self.bwd_bulk.avg_bytes,
            "Bwd Avg Packets/Bulk": self.bwd_bulk.avg_packets,
            "Bwd Avg Bulk Rate": self.bwd_bulk.avg_rate,
            "Subflow Fwd Packets": fwd_packets,
            "Subflow Fwd Bytes": self.fwd_payload,
            "Subflow Bwd Packets": bwd_packets,
            "Subflow Bwd Bytes": self.bwd_payload,
            "Init_Win_bytes_forward": self.init_win_fwd,
            "Init_Win_bytes_backward": self.init_win_bwd,
            "act_data_pkt_fwd": self.act_data_fwd,
            "min_seg_size_forward": self.min_seg_fwd,
            "Active Mean": active_mean,
            "Active Std": active_std,
            "Active Max": active_max,
            "Active Min": active_min,
            "Idle Mean": idle_mean,
            "Idle Std": idle_std,
            "Idle Max": idle_max,
            "Idle Min": idle_min,
            "Flow Bytes/s": flow_bytes_per_s,
            "Flow Packets/s": flow_packets_per_s,
        }
        return FlowRecord(
            flow_id=self.flow_id(),
            src_ip=self.src_ip,
            src_port=self.src_port,
            dst_ip=self.dst_ip,
            dst_port=self.dst_port,
            protocol=self.protocol,
            start_timestamp_us=self.start_ts,
            end_timestamp_us=self.last_ts,
            reason=reason,
            features=features,
        )


class CICFlowFeatureGenerator:
    """Générateur de flux compatible CICFlowMeter, borné et thread-safe."""

    def __init__(
        self,
        flow_timeout: float = DEFAULT_FLOW_TIMEOUT,
        activity_timeout: float = DEFAULT_ACTIVITY_TIMEOUT,
        max_active_flows: int = DEFAULT_MAX_ACTIVE_FLOWS,
        max_completed_records: int = 1_000,
    ) -> None:
        self._flow_timeout_us = _validate_positive_seconds(flow_timeout, "flow_timeout")
        self._activity_timeout_us = _validate_positive_seconds(
            activity_timeout, "activity_timeout"
        )
        if self._activity_timeout_us >= self._flow_timeout_us:
            raise ValueError("activity_timeout doit être inférieur à flow_timeout.")
        if not _is_int(max_active_flows) or max_active_flows <= 0:
            raise ValueError("max_active_flows doit être un entier strictement positif.")
        self._max_active_flows = int(max_active_flows)
        if not _is_int(max_completed_records) or max_completed_records <= 0:
            raise ValueError(
                "max_completed_records doit être un entier strictement positif."
            )
        self._lock = threading.RLock()
        self._active: OrderedDict[_FlowKey, _FlowRecord] = OrderedDict()
        self._recent_emitted: deque[FlowRecord] = deque(maxlen=max_completed_records)
        self._accepted_packets = 0
        self._malformed_packets = 0
        self._flows_created = 0
        self._flows_emitted = 0
        self._flows_emitted_by_reason: dict[str, int] = {
            reason.value: 0 for reason in FlowRecordReason
        }
        self._dropped_single_packet_flows = 0

    @property
    def flow_timeout_us(self) -> int:
        return self._flow_timeout_us

    @property
    def activity_timeout_us(self) -> int:
        return self._activity_timeout_us

    def reset(self) -> None:
        with self._lock:
            self._active.clear()
            self._recent_emitted.clear()
            self._accepted_packets = 0
            self._malformed_packets = 0
            self._flows_created = 0
            self._flows_emitted = 0
            self._flows_emitted_by_reason = {
                reason.value: 0 for reason in FlowRecordReason
            }
            self._dropped_single_packet_flows = 0

    def ingest_packet(self, packet: CICPacketMetadata) -> list[FlowRecord]:
        try:
            values = _validate_packet(packet)
        except (TypeError, ValueError):
            with self._lock:
                self._malformed_packets += 1
            return []

        key = _FlowKey.build(
            values.protocol,
            _Endpoint(values.src_ip, values.src_port),
            _Endpoint(values.dst_ip, values.dst_port),
        )
        with self._lock:
            self._accepted_packets += 1
            emitted: list[FlowRecord] = []
            record = self._active.get(key)
            if record is None:
                if len(self._active) >= self._max_active_flows:
                    _, oldest = self._active.popitem(last=False)
                    if oldest.packet_count > 1:
                        emitted.append(
                            self._emit_locked(oldest, FlowRecordReason.EVICTED)
                        )
                    else:
                        self._dropped_single_packet_flows += 1
                self._active[key] = _FlowRecord(key, values)
                self._flows_created += 1
                return emitted

            self._active.move_to_end(key)
            if values.timestamp_us - record.start_ts > self._flow_timeout_us:
                if record.packet_count > 1:
                    emitted.append(self._emit_locked(record, FlowRecordReason.TIMEOUT))
                else:
                    self._dropped_single_packet_flows += 1
                del self._active[key]
                new_record = _FlowRecord(key, values)
                self._active[key] = new_record
                self._flows_created += 1
                return emitted

            flags = values.tcp_flags if values.protocol == 6 else 0
            if flags & TCP_RST:
                record.update_active_idle(values.timestamp_us, self._activity_timeout_us)
                record.add_packet(values)
                del self._active[key]
                if record.packet_count > 1:
                    emitted.append(self._emit_locked(record, FlowRecordReason.RST))
                else:
                    self._dropped_single_packet_flows += 1
                return emitted

            if flags & TCP_FIN:
                forward = record.direction_is_forward(values)
                already_closed = record.fin_fwd if forward else record.fin_bwd
                if already_closed:
                    return emitted
                if forward:
                    record.fin_fwd = True
                else:
                    record.fin_bwd = True
                if record.fin_fwd and record.fin_bwd:
                    record.add_packet(values)
                    del self._active[key]
                    if record.packet_count > 1:
                        emitted.append(self._emit_locked(record, FlowRecordReason.FIN))
                    else:
                        self._dropped_single_packet_flows += 1
                    return emitted
                record.update_active_idle(values.timestamp_us, self._activity_timeout_us)
                record.add_packet(values)
                return emitted

            record.update_active_idle(values.timestamp_us, self._activity_timeout_us)
            record.add_packet(values)
            return emitted

    def ingest_packets(self, packets: Iterable[CICPacketMetadata]) -> list[FlowRecord]:
        emitted: list[FlowRecord] = []
        for packet in packets:
            emitted.extend(self.ingest_packet(packet))
        return emitted

    def expire(self, now_us: int | None = None) -> list[FlowRecord]:
        if now_us is None:
            now_us = int(time.time() * 1_000_000)
        now_us = _validate_non_negative_int(now_us, "now_us")
        emitted: list[FlowRecord] = []
        with self._lock:
            for key in list(self._active.keys()):
                record = self._active.get(key)
                if record is None:
                    continue
                if now_us - record.last_ts > self._flow_timeout_us:
                    del self._active[key]
                    if record.packet_count > 1:
                        emitted.append(
                            self._emit_locked(record, FlowRecordReason.EXPIRED)
                        )
                    else:
                        self._dropped_single_packet_flows += 1
        return emitted

    def flush(self) -> list[FlowRecord]:
        emitted: list[FlowRecord] = []
        with self._lock:
            while self._active:
                _, record = self._active.popitem(last=False)
                if record.packet_count > 1:
                    emitted.append(self._emit_locked(record, FlowRecordReason.FLUSHED))
                else:
                    self._dropped_single_packet_flows += 1
        return emitted

    def _emit_locked(
        self, record: _FlowRecord, reason: FlowRecordReason
    ) -> FlowRecord:
        result = record.to_record(reason)
        self._recent_emitted.append(result)
        self._flows_emitted += 1
        self._flows_emitted_by_reason[reason.value] += 1
        return result

    def get_recent_emitted(self, limit: int | None = None) -> list[FlowRecord]:
        with self._lock:
            records = list(self._recent_emitted)
        if limit is None:
            return records
        if not _is_int(limit) or limit < 0:
            raise ValueError("limit doit être un entier positif ou nul.")
        return records[-limit:] if limit else []

    def get_active_count(self) -> int:
        with self._lock:
            return len(self._active)

    def get_statistics(self) -> dict[str, object]:
        with self._lock:
            return {
                "active_flows": len(self._active),
                "accepted_packets": self._accepted_packets,
                "malformed_packets": self._malformed_packets,
                "flows_created": self._flows_created,
                "flows_emitted": self._flows_emitted,
                "emitted_by_reason": dict(self._flows_emitted_by_reason),
                "dropped_single_packet_flows": self._dropped_single_packet_flows,
                "flow_timeout_seconds": self._flow_timeout_us / 1_000_000,
                "activity_timeout_seconds": self._activity_timeout_us / 1_000_000,
                "max_active_flows": self._max_active_flows,
            }
