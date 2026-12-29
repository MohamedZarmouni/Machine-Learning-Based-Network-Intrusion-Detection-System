"""Backend de capture réseau basé sur le binaire privilégié ``dumpcap``.

Le processus Python n'a besoin d'aucun privilège : il lance ``dumpcap`` avec
l'interface explicitement sélectionnée, en mode non promiscuitaire, et lit un
flux PCAP classique sur stdout. Seules des métadonnées numériques sont
extraintes puis le contenu brut de chaque paquet est immédiatement abandonné.

Aucun appel à ``sudo`` n'est effectué et aucune capacité n'est accordée à Python
ou à l'environnement virtuel. ``dumpcap`` doit être installé et configuré par
l'administrateur système (capacités ``cap_net_admin,cap_net_raw=eip`` et groupe
``wireshark``).
"""
from __future__ import annotations

import errno
import ipaddress
import ntpath
import os
import re
import shutil
import struct
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

if __package__:
    from .live_capture import (
        CaptureBackendError,
        CaptureBackendUnavailableError,
        CaptureError,
        CapturePermissionError,
        InterfaceInfo,
        InterfaceNotFoundError,
        PacketMetadata,
    )
    from .live_features import CICPacketMetadata
else:
    from live_capture import (
        CaptureBackendError,
        CaptureBackendUnavailableError,
        CaptureError,
        CapturePermissionError,
        InterfaceInfo,
        InterfaceNotFoundError,
        PacketMetadata,
    )
    from live_features import CICPacketMetadata

__all__ = [
    "CICDumpcapCaptureBackend",
    "DEFAULT_SNAPLEN",
    "DUMPCAP_PATH_ENV",
    "DumpcapCaptureBackend",
    "WINDOWS_DUMPCAP_PATHS",
    "decode_frame",
    "list_interfaces_from_dumpcap_output",
    "map_dumpcap_error",
    "resolve_dumpcap_executable",
]

DEFAULT_EXECUTABLE_NAME = "dumpcap"
WINDOWS_EXECUTABLE_NAME = "dumpcap.exe"
DUMPCAP_PATH_ENV = "DUMPCAP_PATH"
WINDOWS_DUMPCAP_PATHS = (
    r"C:\Program Files\Wireshark\dumpcap.exe",
    r"C:\Program Files (x86)\Wireshark\dumpcap.exe",
)
DEFAULT_SNAPLEN = 256
DEFAULT_STARTUP_TIMEOUT = 5.0
DEFAULT_TERMINATE_TIMEOUT = 1.0
DEFAULT_STDERR_LIMIT = 8_192
MAX_PCAP_RECORD_BYTES = 262_144
PCAP_GLOBAL_HEADER_SIZE = 24
PCAP_RECORD_HEADER_SIZE = 16

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
VLAN_ETHERTYPES = {0x8100, 0x88A8, 0x9100}

PERMISSION_ERROR_TOKENS = (
    "permission",
    "not permitted",
    "operation not permitted",
    "access is denied",
    "permission denied",
    "are you root",
    "cap_net_raw",
    "cap_net_admin",
    "you don't have permission",
    "you do not have permission",
    "failed to open adapter",
)

NPCAP_ERROR_TOKENS = (
    "npcap",
    "winpcap",
    "npf driver",
    "npf service",
    "the npf driver isn't running",
    "no interfaces found",
    "there are no interfaces on which a capture can be done",
    "capture driver isn't installed",
    "could not load wpcap",
    "wpcap",
)

INTERFACE_ERROR_TOKENS = (
    "no such device",
    "does not exist",
    "no device named",
    "interface not found",
    "unknown interface",
    "is not a valid interface",
    "could not find",
    "can't get list of interfaces",
)


@dataclass(frozen=True, slots=True)
class _PcapGlobalHeader:
    endian: str
    nanosecond: bool
    linktype: int


@dataclass(frozen=True, slots=True)
class _DecodedFrame:
    timestamp: float
    packet_length: int
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    ip_protocol: int | None = None
    tcp_flags: int | None = None
    ip_version: int | None = None
    transport: str | None = None
    payload_bytes: int = 0
    header_bytes: int = 0
    tcp_window: int | None = None


class _BoundedTextBuffer:
    __slots__ = ("_lock", "_max_chars", "_text")

    def __init__(self, max_chars: int = DEFAULT_STDERR_LIMIT) -> None:
        self._lock = threading.Lock()
        self._max_chars = max(1, int(max_chars))
        self._text = ""

    def add(self, chunk: str) -> None:
        if not chunk:
            return
        with self._lock:
            self._text = (self._text + chunk)[-self._max_chars :]

    def text(self) -> str:
        with self._lock:
            return self._text


class _PopenLike(Protocol):
    stdout: Any
    stderr: Any

    def poll(self) -> int | None:
        ...

    def terminate(self) -> None:
        ...

    def kill(self) -> None:
        ...

    def wait(self, timeout: float | None = None) -> int:
        ...


def _read_exact(stream: Any, size: int) -> bytes | None:
    if size <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        try:
            chunk = stream.read(remaining)
        except (ValueError, OSError):
            return None
        if not chunk:
            return None
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", errors="replace")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _parse_pcap_global_header(data: bytes) -> _PcapGlobalHeader:
    if len(data) != PCAP_GLOBAL_HEADER_SIZE:
        raise CaptureBackendError("En-tête PCAP incomplet produit par dumpcap.")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nanosecond = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nanosecond = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nanosecond = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nanosecond = ">", True
    else:
        raise CaptureBackendError("Format PCAP non reconnu dans la sortie de dumpcap.")
    try:
        _, major, _minor, _zone, _sigfigs, _snaplen, network = struct.unpack(
            f"{endian}IHHIIII", data
        )
    except struct.error as error:
        raise CaptureBackendError(
            f"En-tête PCAP illisible produit par dumpcap : {error}"
        ) from error
    if major != 2:
        raise CaptureBackendError(
            f"Version PCAP non prise en charge : {major}"
        )
    return _PcapGlobalHeader(
        endian=endian,
        nanosecond=nanosecond,
        linktype=network & 0x0FFFFFFF,
    )


def _parse_pcap_record_header(data: bytes, header: _PcapGlobalHeader) -> tuple[float, int, int]:
    ts_sec, ts_frac, included_length, original_length = struct.unpack(
        f"{header.endian}IIII", data
    )
    if included_length > MAX_PCAP_RECORD_BYTES:
        raise CaptureBackendError(
            "Enregistrement PCAP invalide : taille capturée trop grande "
            f"({included_length} octets)."
        )
    divisor = 1_000_000_000 if header.nanosecond else 1_000_000
    timestamp = float(ts_sec) + (float(ts_frac) / divisor)
    effective_original = original_length if original_length > 0 else included_length
    return timestamp, included_length, effective_original


def _locate_ip_payload(linktype: int, data: bytes) -> tuple[int, int] | None:
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        ethertype = struct.unpack(">H", data[12:14])[0]
        offset = 14
        vlan_depth = 0
        while ethertype in VLAN_ETHERTYPES:
            if vlan_depth >= 2 or len(data) < offset + 4:
                return None
            ethertype = struct.unpack(">H", data[offset + 2 : offset + 4])[0]
            offset += 4
            vlan_depth += 1
        if ethertype == ETHERTYPE_IPV4:
            return 4, offset
        if ethertype == ETHERTYPE_IPV6:
            return 6, offset
        return None

    if linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None
        protocol = struct.unpack(">H", data[14:16])[0]
        if protocol == ETHERTYPE_IPV4:
            return 4, 16
        if protocol == ETHERTYPE_IPV6:
            return 6, 16
        return None

    if linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return None
        protocol = struct.unpack(">H", data[0:2])[0]
        if protocol == ETHERTYPE_IPV4:
            return 4, 20
        if protocol == ETHERTYPE_IPV6:
            return 6, 20
        return None

    if linktype == LINKTYPE_RAW:
        if not data:
            return None
        version = data[0] >> 4
        if version == 4:
            return 4, 0
        if version == 6:
            return 6, 0
        return None

    if linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):
        if len(data) < 4:
            return None
        endian = "<" if linktype == LINKTYPE_NULL else ">"
        family = struct.unpack(f"{endian}I", data[:4])[0]
        if family == 2:
            return 4, 4
        if family in (10, 24, 28, 30):
            return 6, 4
        return None

    return None


def _parse_transport(
    data: bytes,
    transport_offset: int,
    ip_protocol: int,
    ip_header_length: int,
    ip_total_length: int,
) -> tuple[str | None, dict[str, int | None]]:
    remaining = len(data) - transport_offset
    if ip_protocol == 6 and remaining >= 20:
        src_port, dst_port = struct.unpack(">HH", data[transport_offset : transport_offset + 4])
        data_offset_raw = data[transport_offset + 12] >> 4
        tcp_header_length = (
            data_offset_raw * 4 if 5 <= data_offset_raw <= 15 else 20
        )
        flags = ((data[transport_offset + 12] & 0x01) << 8) | data[transport_offset + 13]
        window = struct.unpack(
            ">H", data[transport_offset + 14 : transport_offset + 16]
        )[0]
        payload_bytes = max(
            0, ip_total_length - ip_header_length - tcp_header_length
        )
        return "tcp", {
            "src_port": src_port,
            "dst_port": dst_port,
            "tcp_flags": flags,
            "header_bytes": tcp_header_length,
            "payload_bytes": payload_bytes,
            "tcp_window": window,
        }

    if ip_protocol == 17 and remaining >= 8:
        src_port, dst_port = struct.unpack(">HH", data[transport_offset : transport_offset + 4])
        payload_bytes = max(0, ip_total_length - ip_header_length - 8)
        return "udp", {
            "src_port": src_port,
            "dst_port": dst_port,
            "tcp_flags": None,
            "header_bytes": 8,
            "payload_bytes": payload_bytes,
            "tcp_window": None,
        }

    return None, {}


def _decode_ipv4(data: bytes, offset: int) -> dict[str, Any] | None:
    if len(data) < offset + 20:
        return None
    version = data[offset] >> 4
    if version != 4:
        return None
    ihl = data[offset] & 0x0F
    header_length = ihl * 4
    if ihl < 5 or len(data) < offset + header_length:
        return None
    total_length = struct.unpack(">H", data[offset + 2 : offset + 4])[0]
    if total_length < header_length:
        total_length = len(data) - offset
    flags_fragment = struct.unpack(">H", data[offset + 6 : offset + 8])[0]
    fragment_offset = flags_fragment & 0x1FFF
    protocol = data[offset + 9]
    src_ip = str(ipaddress.IPv4Address(data[offset + 12 : offset + 16]))
    dst_ip = str(ipaddress.IPv4Address(data[offset + 16 : offset + 20]))
    result: dict[str, Any] = {
        "ip_version": 4,
        "ip_protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "transport": None,
        "src_port": None,
        "dst_port": None,
        "tcp_flags": None,
        "header_bytes": 0,
        "payload_bytes": 0,
        "tcp_window": None,
    }
    if fragment_offset != 0:
        return result
    transport_offset = offset + header_length
    transport, values = _parse_transport(
        data, transport_offset, protocol, header_length, total_length
    )
    result["transport"] = transport
    result.update(values)
    return result


IPV6_EXTENSION_HEADERS = {0, 43, 44, 51, 60}


def _decode_ipv6(data: bytes, offset: int) -> dict[str, Any] | None:
    if len(data) < offset + 40:
        return None
    if data[offset] >> 4 != 6:
        return None
    payload_length = struct.unpack(">H", data[offset + 4 : offset + 6])[0]
    next_header = data[offset + 6]
    src_ip = str(ipaddress.IPv6Address(data[offset + 8 : offset + 24]))
    dst_ip = str(ipaddress.IPv6Address(data[offset + 24 : offset + 40]))
    transport_offset = offset + 40
    remaining_ipv6 = payload_length if payload_length > 0 else len(data) - transport_offset
    total_length = 40 + remaining_ipv6
    cursor = transport_offset
    current_header = next_header
    depth = 0
    while current_header in IPV6_EXTENSION_HEADERS and depth < 8:
        if len(data) < cursor + 8:
            current_header = -1
            break
        if current_header == 44:
            extension_length = 8
            following_header = data[cursor]
        elif current_header == 51:
            extension_length = (data[cursor + 1] + 2) * 4
            following_header = data[cursor]
        else:
            extension_length = (data[cursor + 1] + 1) * 8
            following_header = data[cursor]
        if extension_length <= 0 or len(data) < cursor + extension_length:
            current_header = -1
            break
        cursor += extension_length
        current_header = following_header
        depth += 1
    result: dict[str, Any] = {
        "ip_version": 6,
        "ip_protocol": next_header if current_header < 0 else current_header,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "transport": None,
        "src_port": None,
        "dst_port": None,
        "tcp_flags": None,
        "header_bytes": 0,
        "payload_bytes": 0,
        "tcp_window": None,
    }
    if current_header < 0:
        return result
    transport, values = _parse_transport(
        data,
        cursor,
        current_header,
        40 + (cursor - transport_offset),
        total_length,
    )
    result["transport"] = transport
    result.update(values)
    return result


def decode_frame(
    linktype: int,
    data: bytes,
    *,
    timestamp: float,
    packet_length: int,
) -> _DecodedFrame:
    """Décode les en-têtes d'une trame capturée sans conserver sa charge utile."""
    default = _DecodedFrame(timestamp=timestamp, packet_length=packet_length)
    try:
        location = _locate_ip_payload(linktype, data)
        if location is None:
            return default
        version, offset = location
        if version == 4:
            decoded = _decode_ipv4(data, offset)
        elif version == 6:
            decoded = _decode_ipv6(data, offset)
        else:
            return default
        if decoded is None:
            return default
        return _DecodedFrame(
            timestamp=timestamp,
            packet_length=packet_length,
            src_ip=decoded.get("src_ip"),
            dst_ip=decoded.get("dst_ip"),
            src_port=decoded.get("src_port"),
            dst_port=decoded.get("dst_port"),
            ip_protocol=decoded.get("ip_protocol"),
            tcp_flags=decoded.get("tcp_flags"),
            ip_version=decoded.get("ip_version"),
            transport=decoded.get("transport"),
            payload_bytes=int(decoded.get("payload_bytes") or 0),
            header_bytes=int(decoded.get("header_bytes") or 0),
            tcp_window=decoded.get("tcp_window"),
        )
    except Exception:
        return default


def _is_windows() -> bool:
    return os.name == "nt"


def _absolute_path(path: str, *, windows: bool) -> str:
    if windows:
        return ntpath.abspath(path)
    return os.path.abspath(path)


def _is_valid_executable(path: str, *, windows: bool) -> bool:
    if not os.path.isfile(path):
        return False
    if windows:
        return True
    return os.access(path, os.X_OK)


def _missing_dumpcap_message(*, windows: bool, detail: str = "") -> str:
    if windows:
        base = (
            "dumpcap.exe est introuvable. Installez Wireshark (qui fournit "
            "dumpcap.exe) et Npcap, ou définissez la variable DUMPCAP_PATH vers "
            "dumpcap.exe. Chemins vérifiés : PATH, "
            + " et ".join(WINDOWS_DUMPCAP_PATHS)
            + "."
        )
    else:
        base = (
            "dumpcap est introuvable dans le PATH. Installez-le et faites-le "
            "configurer par l'administrateur système (paquet wireshark-common, "
            "capacités cap_net_admin,cap_net_raw=eip et groupe wireshark)."
        )
    if detail:
        base = f"{base} Détail : {detail}"
    return base


def _npcap_unavailable_error(message: str = "") -> CaptureBackendUnavailableError:
    detail = message.strip()
    base = (
        "Npcap (ou WinPcap) est absent ou son pilote de capture n'est pas "
        "disponible. Installez Npcap avec Wireshark sur Windows, puis redémarrez "
        "l'application. Aucune élévation de privilèges automatique n'est effectuée."
    )
    if detail:
        base = f"{base} Détail : {detail}"
    return CaptureBackendUnavailableError(base)


def resolve_dumpcap_executable(
    executable: str | None = None,
    *,
    windows: bool | None = None,
    environ: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
    is_valid: Callable[[str], bool] | None = None,
) -> str:
    """Résout le chemin absolu de ``dumpcap`` pour Linux ou Windows.

    Un chemin explicitement fourni par l'appelant est conservé tel quel pour
    compatibilité et injection dans les tests. Sinon, l'ordre est :
    ``DUMPCAP_PATH``, PATH via ``shutil.which``, puis les emplacements standard
    Wireshark sous Windows.
    """
    if executable:
        return executable

    is_windows = _is_windows() if windows is None else bool(windows)
    environment = os.environ if environ is None else environ
    which_func = shutil.which if which is None else which
    validator = is_valid or (
        lambda path: _is_valid_executable(path, windows=is_windows)
    )

    configured = (environment.get(DUMPCAP_PATH_ENV) or "").strip()
    if len(configured) >= 2 and configured[0] == configured[-1] == '"':
        configured = configured[1:-1].strip()
    if configured:
        candidate = _absolute_path(configured, windows=is_windows)
        if validator(candidate):
            return candidate
        raise CaptureBackendUnavailableError(
            f"DUMPCAP_PATH pointe vers un exécutable dumpcap introuvable ou "
            f"non exécutable : {configured}."
        )

    path_name = WINDOWS_EXECUTABLE_NAME if is_windows else DEFAULT_EXECUTABLE_NAME
    found = which_func(path_name)
    if found:
        candidate = _absolute_path(found, windows=is_windows)
        if validator(candidate):
            return candidate

    if is_windows:
        for raw_path in WINDOWS_DUMPCAP_PATHS:
            candidate = _absolute_path(raw_path, windows=True)
            if validator(candidate):
                return candidate

    raise CaptureBackendUnavailableError(_missing_dumpcap_message(windows=is_windows))


def list_interfaces_from_dumpcap_output(output: str) -> list[InterfaceInfo]:
    """Analyse la sortie de ``dumpcap -D`` en conservant l'identifiant exact."""
    interfaces: list[InterfaceInfo] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        match = re.match(r"^\s*\d+\.\s+(.+?)\s*$", line)
        if match is None:
            continue
        remainder = match.group(1).strip()
        if not remainder:
            continue
        name = remainder
        description = ""
        described = re.match(r"^(.*?)\s+\((.*)\)$", remainder)
        if described is not None:
            name = described.group(1).strip()
            description = described.group(2).strip()
        if not name or name in seen:
            continue
        seen.add(name)
        is_loopback = (
            name.casefold() in {"lo", "loopback"}
            or "loopback" in name.casefold()
            or "loopback" in description.casefold()
        )
        interfaces.append(
            InterfaceInfo(
                name=name,
                description=description,
                is_loopback=is_loopback,
                is_up=None,
                available=True,
            )
        )
    return sorted(interfaces, key=lambda item: (item.name.casefold(), item.name))


def _permission_error(message: str) -> CapturePermissionError:
    detail = message.strip()
    base = (
        "Permissions insuffisantes pour capturer les paquets réseau. "
        "Vérifiez que dumpcap est configuré par l'administrateur système "
        "(Linux : getcap /usr/bin/dumpcap et groupe wireshark ; Windows : Npcap "
        "installé et droits de capture accordés par l'administrateur)."
    )
    if detail:
        base = f"{base} Détail : {detail}"
    return CapturePermissionError(base)


def map_dumpcap_failure(
    stderr_text: str = "",
    exit_code: int | None = None,
    interface: str | None = None,
) -> CaptureError:
    detail = (stderr_text or "").strip()
    lowered = detail.lower()
    if any(token in lowered for token in NPCAP_ERROR_TOKENS):
        return _npcap_unavailable_error(detail)
    if any(token in lowered for token in INTERFACE_ERROR_TOKENS):
        suffix = f" ({detail})" if detail else ""
        target = f" : {interface}" if interface else ""
        return InterfaceNotFoundError(f"Interface réseau introuvable{target}{suffix}")
    if any(token in lowered for token in PERMISSION_ERROR_TOKENS):
        return _permission_error(detail)
    if exit_code is not None:
        message = f"dumpcap s'est arrêté avec le code {exit_code}"
    else:
        message = "dumpcap s'est arrêté de manière inattendue"
    if detail:
        message = f"{message} : {detail}"
    return CaptureBackendError(message)


def map_dumpcap_error(
    error: BaseException,
    *,
    stderr_text: str = "",
    exit_code: int | None = None,
    interface: str | None = None,
) -> CaptureError:
    if isinstance(error, CaptureError):
        if type(error) is not CaptureBackendError or not stderr_text.strip():
            return error
    if stderr_text and any(
        token in stderr_text.lower() for token in NPCAP_ERROR_TOKENS
    ):
        return _npcap_unavailable_error(stderr_text)
    if isinstance(error, FileNotFoundError):
        return CaptureBackendUnavailableError(
            _missing_dumpcap_message(windows=_is_windows())
        )
    if isinstance(error, PermissionError):
        return _permission_error(str(error))
    if isinstance(error, OSError):
        if getattr(error, "winerror", None) == 5 or getattr(error, "errno", None) in (
            errno.EPERM,
            errno.EACCES,
        ):
            return _permission_error(str(error))
        if getattr(error, "errno", None) == errno.ENOENT:
            return CaptureBackendUnavailableError(
                _missing_dumpcap_message(windows=_is_windows())
            )
    detail = stderr_text.strip() or str(error).strip() or error.__class__.__name__
    return map_dumpcap_failure(detail, exit_code=exit_code, interface=interface)


def _drain_stream(stream: Any, buffer: _BoundedTextBuffer) -> None:
    if stream is None:
        return
    try:
        while True:
            chunk = stream.read(1024)
            if not chunk:
                return
            if isinstance(chunk, bytes):
                buffer.add(chunk.decode("utf-8", errors="replace"))
            else:
                buffer.add(str(chunk))
    except Exception:
        return


class DumpcapCaptureBackend:
    """Backend dumpcap produisant des ``PacketMetadata`` (sans charge utile)."""

    def __init__(
        self,
        *,
        executable: str | None = None,
        snaplen: int = DEFAULT_SNAPLEN,
        interface_backend: Any | None = None,
        popen_factory: Callable[..., _PopenLike] | None = None,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT,
        terminate_timeout: float = DEFAULT_TERMINATE_TIMEOUT,
        stderr_limit: int = DEFAULT_STDERR_LIMIT,
    ) -> None:
        if isinstance(snaplen, bool) or not isinstance(snaplen, int) or snaplen <= 0:
            raise ValueError("snaplen doit être un entier strictement positif.")
        if snaplen > 65_535:
            raise ValueError("snaplen doit être inférieur ou égal à 65535.")
        if startup_timeout <= 0:
            raise ValueError("startup_timeout doit être strictement positif.")
        if terminate_timeout <= 0:
            raise ValueError("terminate_timeout doit être strictement positif.")
        if stderr_limit <= 0:
            raise ValueError("stderr_limit doit être strictement positif.")
        self._executable = executable
        self._snaplen = snaplen
        self._interface_backend = interface_backend
        self._popen = popen_factory or subprocess.Popen
        self._startup_timeout = float(startup_timeout)
        self._terminate_timeout = float(terminate_timeout)
        self._stderr_limit = int(stderr_limit)

    def _get_interface_backend(self) -> Any:
        if self._interface_backend is None:
            if __package__:
                from .scapy_capture import ScapyCaptureBackend
            else:
                from scapy_capture import ScapyCaptureBackend

            self._interface_backend = ScapyCaptureBackend()
        return self._interface_backend

    def list_interfaces(self) -> list[InterfaceInfo]:
        if self._interface_backend is not None:
            return self._interface_backend.list_interfaces()
        return self._list_interfaces_via_dumpcap()

    def _list_interfaces_via_dumpcap(self) -> list[InterfaceInfo]:
        executable = self._resolve_executable()
        try:
            result = subprocess.run(
                [executable, "-D"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                timeout=self._startup_timeout,
                check=False,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except Exception as error:
            raise map_dumpcap_error(error) from error
        stderr_text = result.stderr or ""
        if result.returncode != 0:
            raise map_dumpcap_failure(
                stderr_text or result.stdout or "", result.returncode
            )
        interfaces = list_interfaces_from_dumpcap_output(result.stdout or "")
        if not interfaces and stderr_text.strip():
            interfaces = list_interfaces_from_dumpcap_output(stderr_text)
            if not interfaces:
                raise map_dumpcap_failure(stderr_text, result.returncode)
        if not interfaces:
            raise CaptureBackendUnavailableError(
                "dumpcap n'a retourné aucune interface réseau. Vérifiez "
                "l'installation de Wireshark/Npcap et les droits de capture."
            )
        return interfaces

    def _resolve_executable(self) -> str:
        return resolve_dumpcap_executable(self._executable)

    def _build_command(self, executable: str, interface: str) -> list[str]:
        return [
            executable,
            "-i",
            interface,
            "-p",
            "-P",
            "-w",
            "-",
            "-q",
            "-s",
            str(self._snaplen),
        ]

    def _popen_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "stdin": subprocess.DEVNULL,
            "bufsize": 0,
            "close_fds": True,
        }
        if os.name == "posix":
            kwargs["start_new_session"] = True
        return kwargs

    def _decode_record(
        self,
        linktype: int,
        data: bytes,
        *,
        timestamp: float,
        packet_length: int,
    ) -> PacketMetadata | None:
        frame = decode_frame(
            linktype,
            data,
            timestamp=timestamp,
            packet_length=packet_length,
        )
        return PacketMetadata(
            timestamp=frame.timestamp,
            src_ip=frame.src_ip,
            dst_ip=frame.dst_ip,
            src_port=frame.src_port,
            dst_port=frame.dst_port,
            protocol=frame.ip_protocol,
            packet_length=frame.packet_length,
            tcp_flags=frame.tcp_flags,
        )

    def capture(
        self,
        interface: str,
        on_packet: Callable[[Any], None],
        stop_event: threading.Event,
        on_started: Callable[[], None] | None = None,
    ) -> None:
        if (
            not isinstance(interface, str)
            or not interface.strip()
            or "\x00" in interface
            or interface.startswith("-")
        ):
            raise InterfaceNotFoundError("Nom d'interface réseau invalide.")
        selected_interface = interface.strip()
        executable = self._resolve_executable()
        command = self._build_command(executable, selected_interface)

        try:
            process = self._popen(command, **self._popen_kwargs())
        except Exception as error:
            raise map_dumpcap_error(error, interface=selected_interface) from error

        stderr_buffer = _BoundedTextBuffer(self._stderr_limit)
        started_event = threading.Event()
        stream_done = threading.Event()
        reader_errors: deque[BaseException] = deque(maxlen=1)

        def read_pcap_stream() -> None:
            try:
                global_bytes = _read_exact(process.stdout, PCAP_GLOBAL_HEADER_SIZE)
                if global_bytes is None:
                    return
                header = _parse_pcap_global_header(global_bytes)
                started_event.set()
                if on_started is not None:
                    on_started()
                while True:
                    record_header = _read_exact(process.stdout, PCAP_RECORD_HEADER_SIZE)
                    if record_header is None:
                        return
                    timestamp, included_length, original_length = _parse_pcap_record_header(
                        record_header, header
                    )
                    payload = _read_exact(process.stdout, included_length)
                    if payload is None:
                        raise CaptureBackendError(
                            "Enregistrement PCAP tronqué dans la sortie de dumpcap."
                        )
                    metadata = self._decode_record(
                        header.linktype,
                        payload,
                        timestamp=timestamp,
                        packet_length=original_length,
                    )
                    if metadata is not None:
                        on_packet(metadata)
            except Exception as error:
                reader_errors.append(error)
            finally:
                stream_done.set()

        reader_thread = threading.Thread(
            target=read_pcap_stream,
            name=f"dumpcap-reader-{selected_interface}",
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=_drain_stream,
            args=(process.stderr, stderr_buffer),
            name=f"dumpcap-stderr-{selected_interface}",
            daemon=True,
        )
        reader_thread.start()
        stderr_thread.start()
        startup_deadline = time.monotonic() + self._startup_timeout

        try:
            while not started_event.wait(0.02):
                if stop_event.is_set():
                    return
                exit_code = process.poll()
                if exit_code is not None or stream_done.is_set():
                    stream_done.wait(0.5)
                    stderr_thread.join(0.5)
                    exit_code = process.poll()
                    if reader_errors:
                        raise map_dumpcap_error(
                            reader_errors[0],
                            stderr_text=stderr_buffer.text(),
                            exit_code=exit_code,
                            interface=selected_interface,
                        ) from reader_errors[0]
                    raise map_dumpcap_failure(
                        stderr_buffer.text(), exit_code, selected_interface
                    )
                if time.monotonic() > startup_deadline:
                    raise CaptureBackendError(
                        "dumpcap n'a pas démarré dans le délai imparti "
                        f"({self._startup_timeout:g} s)."
                    )

            if reader_errors:
                raise map_dumpcap_error(
                    reader_errors[0],
                    stderr_text=stderr_buffer.text(),
                    exit_code=process.poll(),
                    interface=selected_interface,
                ) from reader_errors[0]

            while True:
                if reader_errors:
                    raise map_dumpcap_error(
                        reader_errors[0],
                        stderr_text=stderr_buffer.text(),
                        exit_code=process.poll(),
                        interface=selected_interface,
                    ) from reader_errors[0]
                if stop_event.is_set():
                    return
                exit_code = process.poll()
                if exit_code is not None:
                    stream_done.wait(0.5)
                    stderr_thread.join(0.5)
                    if stop_event.is_set():
                        return
                    if reader_errors:
                        raise map_dumpcap_error(
                            reader_errors[0],
                            stderr_text=stderr_buffer.text(),
                            exit_code=exit_code,
                            interface=selected_interface,
                        ) from reader_errors[0]
                    raise map_dumpcap_failure(
                        stderr_buffer.text(), exit_code, selected_interface
                    )
                if stream_done.is_set():
                    try:
                        exit_code = process.wait(timeout=0.2)
                    except subprocess.TimeoutExpired:
                        exit_code = process.poll()
                    if exit_code is not None and not stop_event.is_set():
                        stderr_thread.join(0.5)
                        raise map_dumpcap_failure(
                            stderr_buffer.text(), exit_code, selected_interface
                        )
                stop_event.wait(0.05)
        finally:
            self._stop_process(process)
            stream_done.wait(0.5)
            reader_thread.join(timeout=1.0)
            stderr_thread.join(timeout=1.0)

    def _stop_process(self, process: _PopenLike) -> None:
        try:
            if process.poll() is None:
                try:
                    process.terminate()
                except (OSError, ProcessLookupError):
                    pass
                try:
                    process.wait(timeout=self._terminate_timeout)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                    except (OSError, ProcessLookupError):
                        pass
                    try:
                        process.wait(timeout=self._terminate_timeout)
                    except subprocess.TimeoutExpired:
                        pass
        finally:
            for name in ("stdout", "stderr", "stdin"):
                stream = getattr(process, name, None)
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass


class CICDumpcapCaptureBackend(DumpcapCaptureBackend):
    """Backend dumpcap produisant des métadonnées CICFlowMeter (IPv4)."""

    def _decode_record(
        self,
        linktype: int,
        data: bytes,
        *,
        timestamp: float,
        packet_length: int,
    ) -> CICPacketMetadata | None:
        frame = decode_frame(
            linktype,
            data,
            timestamp=timestamp,
            packet_length=packet_length,
        )
        if frame.ip_version != 4 or not frame.src_ip or not frame.dst_ip:
            return None
        timestamp_us = max(0, int(round(frame.timestamp * 1_000_000)))
        if frame.transport == "tcp":
            return CICPacketMetadata(
                timestamp_us=timestamp_us,
                src_ip=frame.src_ip,
                dst_ip=frame.dst_ip,
                src_port=frame.src_port or 0,
                dst_port=frame.dst_port or 0,
                protocol=6,
                payload_bytes=frame.payload_bytes,
                header_bytes=frame.header_bytes,
                tcp_window=(
                    frame.tcp_window if frame.tcp_window is not None else -1
                ),
                tcp_flags=frame.tcp_flags or 0,
            )
        if frame.transport == "udp":
            return CICPacketMetadata(
                timestamp_us=timestamp_us,
                src_ip=frame.src_ip,
                dst_ip=frame.dst_ip,
                src_port=frame.src_port or 0,
                dst_port=frame.dst_port or 0,
                protocol=17,
                payload_bytes=frame.payload_bytes,
                header_bytes=frame.header_bytes,
                tcp_window=-1,
                tcp_flags=0,
            )
        return CICPacketMetadata(
            timestamp_us=timestamp_us,
            src_ip=frame.src_ip,
            dst_ip=frame.dst_ip,
            src_port=0,
            dst_port=0,
            protocol=0,
            payload_bytes=0,
            header_bytes=0,
            tcp_window=-1,
            tcp_flags=0,
        )
