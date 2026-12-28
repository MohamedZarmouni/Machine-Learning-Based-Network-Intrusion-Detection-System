"""Backend de capture réseau basé sur Scapy (Phase 1).

Scapy n'est importé qu'au moment de l'utilisation : le reste du projet et les
tests peuvent charger ce module sans avoir Scapy installé.

Aucune configuration d'interface n'est modifiée : la capture est lancée avec
``promisc=False`` et le moteur ne conserve que des métadonnées de paquets.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

if __package__:
    from .live_capture import (
        CaptureBackendError,
        CaptureBackendUnavailableError,
        CaptureError,
        InterfaceInfo,
        InterfaceNotFoundError,
        PacketMetadata,
        coerce_capture_error,
    )
else:
    from live_capture import (
        CaptureBackendError,
        CaptureBackendUnavailableError,
        CaptureError,
        InterfaceInfo,
        InterfaceNotFoundError,
        PacketMetadata,
        coerce_capture_error,
    )

SYS_CLASS_NET = Path("/sys/class/net")
LOOPBACK_NAMES = {"lo", "loopback", "loopback pseudo-interface 1"}
DOWN_STATES = {"down", "lowerlayerdown", "dormant", "notpresent"}


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def read_interface_up(name: str) -> bool | None:
    """Lit l'état opérationnel sur Linux ; retourne None si inconnu."""
    if not name or "/" in name or "\\" in name:
        return None
    try:
        state_path = SYS_CLASS_NET / name / "operstate"
        if not state_path.is_file():
            return None
        state = state_path.read_text(encoding="ascii", errors="ignore").strip().lower()
    except OSError:
        return None
    if state == "up":
        return True
    if state in DOWN_STATES:
        return False
    return None


def build_interface_info(interface: Any) -> InterfaceInfo | None:
    """Construit une InterfaceInfo à partir d'un objet interface Scapy."""
    name = _clean_text(
        getattr(interface, "name", None)
        or getattr(interface, "network_name", None)
    )
    if not name:
        return None

    description = _clean_text(getattr(interface, "description", None))
    mac = _clean_text(getattr(interface, "mac", None))

    addresses: list[str] = []
    raw_ips = getattr(interface, "ips", None)
    if isinstance(raw_ips, str):
        candidates = [raw_ips]
    elif isinstance(raw_ips, (list, tuple, set)):
        candidates = list(raw_ips)
    else:
        candidates = []
    ip = getattr(interface, "ip", None)
    if ip:
        candidates.append(ip)
    for address in candidates:
        text = _clean_text(address)
        if text and text not in addresses:
            addresses.append(text)

    lowered_name = name.casefold()
    lowered_description = description.casefold()
    is_loopback = (
        lowered_name in LOOPBACK_NAMES
        or lowered_description.startswith("loopback")
        or (
            bool(addresses)
            and all(
                address.startswith("127.") or address in {"::1", "0:0:0:0:0:0:0:1"}
                for address in addresses
            )
        )
    )
    is_up = read_interface_up(name)
    return InterfaceInfo(
        name=name,
        description=description,
        addresses=tuple(addresses),
        mac=mac,
        is_loopback=is_loopback,
        is_up=is_up,
        available=is_up is not False,
    )


def list_interfaces_from_scapy(interface_values: Iterable[Any]) -> list[InterfaceInfo]:
    """Convertit et déduplique les interfaces fournies par Scapy."""
    result: list[InterfaceInfo] = []
    seen: set[str] = set()
    for interface in interface_values or []:
        info = build_interface_info(interface)
        if info is None or info.name in seen:
            continue
        seen.add(info.name)
        result.append(info)
    return sorted(result, key=lambda item: (item.name.casefold(), item.name))


def _int_or_none(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        inner = getattr(value, "value", None)
        if inner is None:
            return None
        try:
            return int(inner)
        except (TypeError, ValueError):
            return None


def _get_layer(packet: Any, layer_class: Any) -> Any:
    try:
        return packet.getlayer(layer_class)
    except Exception:  # noqa: BLE001 - paquet exotique/malformé
        return None


def extract_packet_metadata(
    packet: Any,
    *,
    ip_cls: Any,
    ipv6_cls: Any,
    tcp_cls: Any,
    udp_cls: Any,
    now: Callable[[], float] = time.time,
) -> PacketMetadata:
    """Extrait uniquement les métadonnées utiles aux flux (sans payload)."""
    ip_layer = _get_layer(packet, ip_cls) or _get_layer(packet, ipv6_cls)
    tcp_layer = _get_layer(packet, tcp_cls)
    udp_layer = _get_layer(packet, udp_cls)

    src_ip = getattr(ip_layer, "src", None) if ip_layer is not None else None
    dst_ip = getattr(ip_layer, "dst", None) if ip_layer is not None else None

    transport = tcp_layer if tcp_layer is not None else udp_layer
    src_port = getattr(transport, "sport", None) if transport is not None else None
    dst_port = getattr(transport, "dport", None) if transport is not None else None

    protocol = None
    if ip_layer is not None:
        protocol = getattr(ip_layer, "proto", None)
        if protocol is None:
            protocol = getattr(ip_layer, "nh", None)
        if protocol is None:
            if tcp_layer is not None:
                protocol = 6
            elif udp_layer is not None:
                protocol = 17

    tcp_flags = None
    if tcp_layer is not None:
        tcp_flags = _int_or_none(getattr(tcp_layer, "flags", None))

    timestamp_raw = getattr(packet, "time", None)
    try:
        timestamp = float(timestamp_raw) if timestamp_raw is not None else float(now())
    except (TypeError, ValueError):
        timestamp = float(now())

    try:
        packet_length = int(len(packet))
    except Exception:  # noqa: BLE001 - paquet sans longueur exploitable
        packet_length = 0

    return PacketMetadata(
        timestamp=timestamp,
        src_ip=str(src_ip) if src_ip else None,
        dst_ip=str(dst_ip) if dst_ip else None,
        src_port=_int_or_none(src_port),
        dst_port=_int_or_none(dst_port),
        protocol=_int_or_none(protocol),
        packet_length=packet_length,
        tcp_flags=tcp_flags,
    )


def map_scapy_exception(error: BaseException) -> CaptureError:
    if isinstance(error, CaptureError):
        return error
    message = str(error).strip()
    lowered = message.lower()
    if any(
        token in lowered
        for token in ("no such device", "does not exist", "interface not found")
    ):
        return InterfaceNotFoundError(f"Interface réseau introuvable : {message}")
    return coerce_capture_error(error)


class ScapyCaptureBackend:
    """Backend Scapy conforme au contrat ``CaptureBackend``."""

    def _load_scapy(self) -> tuple[Any, Any, Any, Any, Any]:
        try:
            import scapy.all as scapy_all
            from scapy.layers.inet import IP, TCP, UDP
            from scapy.layers.inet6 import IPv6
        except ImportError as error:
            raise CaptureBackendUnavailableError(
                "Scapy n'est pas installé. Installez les dépendances avec : "
                "pip install -r requirements.txt"
            ) from error
        except Exception as error:  # noqa: BLE001 - import externe
            raise CaptureBackendError(f"Impossible de charger Scapy : {error}") from error
        return scapy_all, IP, IPv6, TCP, UDP

    def list_interfaces(self) -> list[InterfaceInfo]:
        scapy_all, _, _, _, _ = self._load_scapy()
        try:
            interfaces = list(scapy_all.conf.ifaces.values())
        except Exception as error:  # noqa: BLE001 - frontière Scapy
            raise CaptureBackendError(
                f"Impossible de lister les interfaces réseau : {error}"
            ) from error
        return list_interfaces_from_scapy(interfaces)

    def _probe_interface(self, scapy_all: Any, interface: str) -> None:
        """Ouvre puis referme immédiatement une socket pour valider l'accès."""
        try:
            try:
                probe = scapy_all.conf.L2listen(iface=interface, promisc=False)
            except TypeError:
                # Certaines implémentations de socket Scapy n'acceptent pas promisc.
                probe = scapy_all.conf.L2listen(iface=interface)
        except Exception as error:  # noqa: BLE001 - frontière Scapy
            raise map_scapy_exception(error) from error
        try:
            probe.close()
        except Exception:  # noqa: BLE001 - fermeture best-effort
            pass

    def capture(
        self,
        interface: str,
        on_packet: Callable[[PacketMetadata], None],
        stop_event: threading.Event,
        on_started: Callable[[], None] | None = None,
    ) -> None:
        if not isinstance(interface, str) or not interface.strip():
            raise InterfaceNotFoundError("Nom d'interface réseau invalide.")

        scapy_all, ip_cls, ipv6_cls, tcp_cls, udp_cls = self._load_scapy()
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
                metadata = extract_packet_metadata(
                    packet,
                    ip_cls=ip_cls,
                    ipv6_cls=ipv6_cls,
                    tcp_cls=tcp_cls,
                    udp_cls=udp_cls,
                )
            except Exception:  # noqa: BLE001 - ne jamais tuer la capture
                return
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
        except Exception as error:  # noqa: BLE001 - frontière Scapy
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
            except Exception:  # noqa: BLE001 - arrêt best-effort
                pass
