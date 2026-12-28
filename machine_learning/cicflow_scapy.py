"""Capture Scapy enrichie pour l'extraction de caractéristiques CICFlowMeter."""
from __future__ import annotations

import threading
import time
from typing import Any, Callable

if __package__:
    from .live_capture import CaptureBackendError, InterfaceNotFoundError
    from .live_features import CICPacketMetadata
    from .scapy_capture import (
        ScapyCaptureBackend,
        _get_layer,
        _int_or_none,
        map_scapy_exception,
    )
else:
    from live_capture import CaptureBackendError, InterfaceNotFoundError
    from live_features import CICPacketMetadata
    from scapy_capture import (
        ScapyCaptureBackend,
        _get_layer,
        _int_or_none,
        map_scapy_exception,
    )

__all__ = ["CICScapyCaptureBackend", "extract_cicflow_packet"]


def _payload_length(layer: Any) -> int:
    payload = getattr(layer, "payload", None)
    if payload is None:
        return 0
    try:
        return max(0, int(len(payload)))
    except Exception:
        return 0


_OPTION_LENGTHS = {
    "EOL": 1,
    "NOP": 1,
    "MSS": 4,
    "WS": 3,
    "SAckOK": 2,
    "Timestamp": 10,
}


def _tcp_header_bytes(layer: Any) -> int:
    data_offset = _int_or_none(getattr(layer, "dataofs", None))
    if data_offset is not None and data_offset >= 5:
        return data_offset * 4
    options = getattr(layer, "options", None) or []
    option_bytes = 0
    for option in options:
        if isinstance(option, tuple) and option:
            name = option[0]
            value = option[1] if len(option) > 1 else b""
            if name in _OPTION_LENGTHS:
                option_bytes += _OPTION_LENGTHS[name]
            elif isinstance(value, (bytes, bytearray)):
                option_bytes += 2 + len(value)
            elif isinstance(value, str):
                option_bytes += 2 + len(value.encode("utf-8"))
            else:
                option_bytes += 4
        elif isinstance(option, (bytes, bytearray)):
            option_bytes += len(option)
        else:
            option_bytes += 4
    if option_bytes == 0:
        return 20
    padded = ((option_bytes + 3) // 4) * 4
    return 20 + padded


def extract_cicflow_packet(
    packet: Any,
    *,
    ip_cls: Any,
    tcp_cls: Any,
    udp_cls: Any,
    now: Callable[[], float] = time.time,
) -> CICPacketMetadata | None:
    """Extrait les métadonnées CICFlowMeter d'un paquet IPv4, sans conserver la charge."""
    ip_layer = _get_layer(packet, ip_cls)
    if ip_layer is None:
        return None

    src_ip = getattr(ip_layer, "src", None)
    dst_ip = getattr(ip_layer, "dst", None)
    if not src_ip or not dst_ip:
        return None

    timestamp_raw = getattr(packet, "time", None)
    try:
        timestamp = float(timestamp_raw) if timestamp_raw is not None else float(now())
    except (TypeError, ValueError):
        timestamp = float(now())
    timestamp_us = max(0, int(round(timestamp * 1_000_000)))

    tcp_layer = _get_layer(packet, tcp_cls)
    udp_layer = _get_layer(packet, udp_cls)
    if tcp_layer is not None:
        protocol = 6
        src_port = _int_or_none(getattr(tcp_layer, "sport", None)) or 0
        dst_port = _int_or_none(getattr(tcp_layer, "dport", None)) or 0
        header_bytes = _tcp_header_bytes(tcp_layer)
        payload_bytes = _payload_length(tcp_layer)
        tcp_window = _int_or_none(getattr(tcp_layer, "window", None))
        if tcp_window is None:
            tcp_window = -1
        tcp_flags = _int_or_none(getattr(tcp_layer, "flags", None)) or 0
    elif udp_layer is not None:
        protocol = 17
        src_port = _int_or_none(getattr(udp_layer, "sport", None)) or 0
        dst_port = _int_or_none(getattr(udp_layer, "dport", None)) or 0
        header_bytes = 8
        payload_bytes = _payload_length(udp_layer)
        tcp_window = -1
        tcp_flags = 0
    else:
        protocol = 0
        src_port = 0
        dst_port = 0
        header_bytes = 0
        payload_bytes = 0
        tcp_window = -1
        tcp_flags = 0

    return CICPacketMetadata(
        timestamp_us=timestamp_us,
        src_ip=str(src_ip),
        dst_ip=str(dst_ip),
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        payload_bytes=payload_bytes,
        header_bytes=header_bytes,
        tcp_window=tcp_window,
        tcp_flags=tcp_flags,
    )


class CICScapyCaptureBackend(ScapyCaptureBackend):
    """Backend Scapy produisant des métadonnées CICFlowMeter (IPv4 uniquement)."""

    def capture(
        self,
        interface: str,
        on_packet: Callable[[CICPacketMetadata], None],
        stop_event: threading.Event,
        on_started: Callable[[], None] | None = None,
    ) -> None:
        if not isinstance(interface, str) or not interface.strip():
            raise InterfaceNotFoundError("Nom d'interface réseau invalide.")

        scapy_all, ip_cls, _, tcp_cls, udp_cls = self._load_scapy()
        self._probe_interface(scapy_all, interface)
        sniffer_started = threading.Event()

        def started_callback(*_args: Any, **_kwargs: Any) -> None:
            if not sniffer_started.is_set():
                sniffer_started.set()
                if on_started is not None:
                    on_started()

        def handle_packet(packet: Any) -> None:
            if packet is None:
                return
            try:
                metadata = extract_cicflow_packet(
                    packet,
                    ip_cls=ip_cls,
                    tcp_cls=tcp_cls,
                    udp_cls=udp_cls,
                )
            except Exception:
                return
            if metadata is not None:
                on_packet(metadata)

        sniffer = scapy_all.AsyncSniffer(
            iface=interface,
            store=False,
            prn=handle_packet,
            started_callback=started_callback,
            promisc=False,
        )
        try:
            sniffer.start()
        except Exception as error:
            raise map_scapy_exception(error) from error

        try:
            while not stop_event.is_set():
                exception = getattr(sniffer, "exception", None)
                if exception is not None:
                    raise map_scapy_exception(exception) from exception
                thread = getattr(sniffer, "thread", None)
                if thread is not None:
                    alive = thread.is_alive()
                else:
                    alive = bool(getattr(sniffer, "running", False))
                if not sniffer_started.is_set() and not alive:
                    exception = getattr(sniffer, "exception", None)
                    if exception is not None:
                        raise map_scapy_exception(exception) from exception
                    raise CaptureBackendError(
                        "Le captureur Scapy s'est arrêté avant le démarrage."
                    )
                if sniffer_started.is_set() and not alive:
                    exception = getattr(sniffer, "exception", None)
                    if exception is not None:
                        raise map_scapy_exception(exception) from exception
                    raise CaptureBackendError(
                        "Le captureur Scapy s'est arrêté de manière inattendue."
                    )
                stop_event.wait(0.1)
        finally:
            try:
                sniffer.stop()
            except Exception:
                pass
