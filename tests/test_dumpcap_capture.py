"""Tests du backend de capture dumpcap (sous-processus simulés)."""
from __future__ import annotations

import ipaddress
import struct
import subprocess
import threading
import time

import pytest

import dumpcap_capture
from dumpcap_capture import (
    CICDumpcapCaptureBackend,
    DumpcapCaptureBackend,
    decode_frame,
    list_interfaces_from_dumpcap_output,
    map_dumpcap_error,
    map_dumpcap_failure,
    resolve_dumpcap_executable,
)
from flow_generator import FlowGenerator
from live_capture import (
    CaptureBackendError,
    CaptureBackendUnavailableError,
    CapturePermissionError,
    CaptureService,
    CaptureState,
    InterfaceInfo,
    InterfaceNotFoundError,
)
from types import SimpleNamespace
from live_features import CICPacketMetadata
from live_monitoring import LiveMonitoringService


def wait_until(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    pytest.fail("condition non satisfaite avant le délai imparti")


class StubInterfaces:
    def __init__(self, names=("eth0", "wlp3s0")):
        self.interfaces = [
            InterfaceInfo(name, available=True, is_up=True) for name in names
        ]

    def list_interfaces(self):
        return list(self.interfaces)


class FakeStream:
    def __init__(self, data=b"", *, block=False, on_eof=None):
        self._data = data
        self._position = 0
        self._block = block
        self._on_eof = on_eof
        self._lock = threading.Lock()
        self._closed_event = threading.Event()
        self.closed = False

    def read(self, size=-1):
        with self._lock:
            if self.closed:
                return b""
            if self._position < len(self._data):
                remaining = len(self._data) - self._position
                if size is None or size < 0 or size > remaining:
                    size = remaining
                chunk = self._data[self._position : self._position + size]
                self._position += len(chunk)
                return chunk
            if not self._block:
                callback = self._on_eof
                self._on_eof = None
            else:
                callback = None
        if not self._block:
            if callback is not None:
                callback()
            return b""
        while not self.closed:
            self._closed_event.wait(0.05)
        return b""

    def close(self):
        with self._lock:
            self.closed = True
        self._closed_event.set()


class FakeProcess:
    def __init__(
        self,
        stdout_data=b"",
        *,
        stderr_data=b"",
        keep_running=True,
        exit_code=0,
    ):
        self.keep_running = keep_running
        self.exit_code = exit_code
        self._returncode = None
        self._done = threading.Event()
        self.terminated = 0
        self.killed = 0
        self.wait_calls = []

        def on_eof():
            if self._returncode is None:
                self._returncode = exit_code
                self._done.set()

        self.stdout = FakeStream(
            stdout_data,
            block=keep_running,
            on_eof=on_eof,
        )
        self.stderr = FakeStream(stderr_data, block=False)
        self.stdin = None

    def poll(self):
        return self._returncode

    def terminate(self):
        self.terminated += 1
        if self._returncode is None:
            self._returncode = -15
            self._done.set()

    def kill(self):
        self.killed += 1
        if self._returncode is None:
            self._returncode = -9
            self._done.set()

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        if self._returncode is not None:
            return self._returncode
        if timeout is None:
            self._done.wait()
        elif not self._done.wait(timeout):
            raise subprocess.TimeoutExpired("dumpcap", timeout)
        return self._returncode


class FakePopenFactory:
    def __init__(self, process_factory=None, *, error=None):
        self.process_factory = process_factory or (lambda: FakeProcess())
        self.error = error
        self.calls = []
        self.processes = []

    def __call__(self, command, **kwargs):
        self.calls.append((list(command), dict(kwargs)))
        if self.error is not None:
            raise self.error
        process = self.process_factory()
        self.processes.append(process)
        return process


def make_factory(
    pcap_bytes,
    *,
    keep_running=True,
    stderr=b"",
    exit_code=0,
):
    return FakePopenFactory(
        lambda: FakeProcess(
            pcap_bytes,
            stderr_data=stderr,
            keep_running=keep_running,
            exit_code=exit_code,
        )
    )


def tcp_header(
    sport,
    dport,
    *,
    flags=0x10,
    window=65535,
    options=b"",
):
    if options:
        data_offset = (20 + len(options) + 3) // 4
        padded_options = options + b"\x00" * (data_offset * 4 - 20 - len(options))
    else:
        data_offset = 5
        padded_options = b""
    byte12 = (data_offset << 4) | (1 if flags & 0x100 else 0)
    byte13 = flags & 0xFF
    return (
        struct.pack(
            ">HHIIBBHHH",
            sport,
            dport,
            0,
            0,
            byte12,
            byte13,
            window,
            0,
            0,
        )
        + padded_options
    )


def udp_header(sport, dport, payload_length):
    return struct.pack(">HHHH", sport, dport, 8 + payload_length, 0)


def ipv4_packet(src, dst, protocol, payload):
    total_length = 20 + len(payload)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        0,
        0,
        64,
        protocol,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return header + payload


def ipv6_packet(src, dst, next_header, payload):
    header = struct.pack(
        ">IHBB16s16s",
        6 << 28,
        len(payload),
        next_header,
        64,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return header + payload


def ethernet(payload, ethertype=0x0800):
    return b"\x00" * 12 + struct.pack(">H", ethertype) + payload


def eth_ipv4_tcp(
    src,
    dst,
    sport,
    dport,
    *,
    flags=0x10,
    window=65535,
    options=b"",
    payload=b"",
):
    segment = tcp_header(
        sport, dport, flags=flags, window=window, options=options
    ) + payload
    return ethernet(ipv4_packet(src, dst, 6, segment))


def eth_ipv4_udp(src, dst, sport, dport, payload=b""):
    datagram = udp_header(sport, dport, len(payload)) + payload
    return ethernet(ipv4_packet(src, dst, 17, datagram))


def eth_ipv6_tcp(src, dst, sport, dport, *, flags=0x10, payload=b""):
    segment = tcp_header(sport, dport, flags=flags) + payload
    return ethernet(ipv6_packet(src, dst, 6, segment), ethertype=0x86DD)


def build_pcap(records, *, linktype=1, endian="<", nanosecond=False):
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    output = bytearray(
        struct.pack(
            f"{endian}IHHIIII",
            magic,
            2,
            4,
            0,
            0,
            262144,
            linktype,
        )
    )
    for record in records:
        timestamp, frame = record[0], record[1]
        original_length = (
            record[2] if len(record) > 2 and record[2] is not None else len(frame)
        )
        seconds = int(timestamp)
        divisor = 1_000_000_000 if nanosecond else 1_000_000
        fraction = int(round((timestamp - seconds) * divisor))
        output += struct.pack(
            f"{endian}IIII",
            seconds,
            fraction,
            len(frame),
            original_length,
        )
        output += frame
    return bytes(output)


def run_backend_capture(backend, pcap_bytes, *, interface="eth0", expected=1):
    factory = make_factory(pcap_bytes, keep_running=True)
    backend._popen = factory
    packets = []
    started = threading.Event()
    stop_event = threading.Event()
    errors = []

    def target():
        try:
            backend.capture(
                interface,
                packets.append,
                stop_event,
                on_started=started.set,
            )
        except Exception as error:
            errors.append(error)

    thread = threading.Thread(target=target)
    thread.start()
    assert started.wait(1.5)
    if expected is not None:
        wait_until(lambda: len(packets) >= expected)
    else:
        wait_until(lambda: len(packets) > 0)
    stop_event.set()
    thread.join(2)
    assert not thread.is_alive()
    assert errors == []
    return packets, factory


def test_commande_dumpcap_non_promiscuite_interface_unique_sans_sudo():
    pcap = build_pcap([])
    factory = make_factory(pcap, keep_running=True)
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=factory,
    )
    packets = []
    started = threading.Event()
    stop_event = threading.Event()
    errors = []

    def target():
        try:
            backend.capture(
                "wlp3s0",
                packets.append,
                stop_event,
                on_started=started.set,
            )
        except Exception as error:
            errors.append(error)

    thread = threading.Thread(target=target)
    thread.start()
    assert started.wait(1.5)
    stop_event.set()
    thread.join(2)

    assert errors == []
    assert not thread.is_alive()
    assert len(factory.calls) == 1
    command, kwargs = factory.calls[0]
    assert command[0] == "/usr/bin/dumpcap"
    assert command.count("-i") == 1
    assert command[command.index("-i") + 1] == "wlp3s0"
    assert "-p" in command
    assert "-P" in command
    assert command[command.index("-w") + 1] == "-"
    assert "-q" in command
    assert "sudo" not in " ".join(command).lower()
    assert kwargs.get("shell") is not True
    process = factory.processes[0]
    assert process.terminated >= 1
    assert process.poll() is not None


def test_extraction_metadonnees_et_integration_flow_generator():
    frame = eth_ipv4_tcp(
        "10.0.0.1",
        "8.8.8.8",
        50000,
        443,
        flags=0x12,
        payload=b"hello",
    )
    pcap = build_pcap([(1_700_000_000.25, frame, 74)])
    factory = make_factory(pcap, keep_running=True)
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=factory,
        interface_backend=StubInterfaces(["eth0"]),
    )
    service = CaptureService(backend=backend)

    assert service.start_capture("eth0") is CaptureState.RUNNING
    wait_until(
        lambda: service.get_capture_statistics()["packets_captured"] == 1
    )
    generator = FlowGenerator()
    snapshots = generator.consume_capture_packets(service)
    service.stop_capture()

    assert len(snapshots) == 1
    snapshot = snapshots[0]
    assert snapshot.forward_endpoint.ip == "10.0.0.1"
    assert snapshot.forward_endpoint.port == 50000
    assert snapshot.backward_endpoint.ip == "8.8.8.8"
    assert snapshot.backward_endpoint.port == 443
    assert snapshot.total_packets == 1
    assert snapshot.total_bytes == 74
    assert snapshot.forward_tcp_flags.syn == 1
    assert snapshot.forward_tcp_flags.ack == 1
    assert snapshot.start_timestamp == pytest.approx(1_700_000_000.25)
    assert generator.get_statistics()["malformed_packets"] == 0


def test_extraction_tcp_udp_ipv6_et_longueur_originale():
    frame_tcp = eth_ipv4_tcp(
        "10.0.0.1", "10.0.0.2", 1234, 80, flags=0x18, payload=b"abc"
    )
    frame_udp = eth_ipv4_udp("10.0.0.3", "1.1.1.1", 5353, 53, payload=b"xyz")
    frame_ipv6 = eth_ipv6_tcp("2001:db8::1", "2001:db8::2", 4000, 443, flags=0x10)
    pcap = build_pcap(
        [
            (100.5, frame_tcp, 128),
            (101.25, frame_udp, None),
            (102.0, frame_ipv6, None),
        ]
    )
    backend = DumpcapCaptureBackend(executable="/usr/bin/dumpcap")
    packets, _ = run_backend_capture(backend, pcap, expected=3)

    assert packets[0].src_ip == "10.0.0.1"
    assert packets[0].dst_ip == "10.0.0.2"
    assert packets[0].src_port == 1234
    assert packets[0].dst_port == 80
    assert packets[0].protocol == 6
    assert packets[0].packet_length == 128
    assert packets[0].tcp_flags == 0x18
    assert packets[0].timestamp == pytest.approx(100.5)

    assert packets[1].protocol == 17
    assert packets[1].src_port == 5353
    assert packets[1].dst_port == 53
    assert packets[1].tcp_flags is None
    assert packets[1].packet_length == len(frame_udp)

    assert packets[2].src_ip == "2001:db8::1"
    assert packets[2].dst_ip == "2001:db8::2"
    assert packets[2].protocol == 6
    assert packets[2].src_port == 4000
    assert packets[2].dst_port == 443
    assert packets[2].tcp_flags == 0x10


def test_backend_cic_dumpcap_extrait_les_champs_reels():
    frame = eth_ipv4_tcp(
        "10.0.0.1",
        "8.8.8.8",
        50000,
        443,
        flags=0x02,
        window=8192,
        options=b"\x02\x04\x05\xb4",
        payload=b"hello",
    )
    pcap = build_pcap([(1_700_000_000.5, frame, None)])
    backend = CICDumpcapCaptureBackend(executable="/usr/bin/dumpcap")
    packets, _ = run_backend_capture(backend, pcap, expected=1)

    assert packets[0] == CICPacketMetadata(
        timestamp_us=1_700_000_000_500_000,
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        src_port=50000,
        dst_port=443,
        protocol=6,
        payload_bytes=5,
        header_bytes=24,
        tcp_window=8192,
        tcp_flags=0x02,
    )


def test_backend_cic_dumpcap_udp_icmp_et_non_ipv4():
    udp_frame = eth_ipv4_udp("10.0.0.2", "1.1.1.1", 5353, 53, payload=b"abc")
    icmp_frame = ethernet(
        ipv4_packet("10.0.0.3", "8.8.4.4", 1, b"\x08\x00\x00\x00")
    )
    arp_frame = ethernet(b"\x00" * 28, ethertype=0x0806)
    pcap = build_pcap(
        [
            (10.0, udp_frame, None),
            (11.0, icmp_frame, None),
            (12.0, arp_frame, None),
        ]
    )
    backend = CICDumpcapCaptureBackend(executable="/usr/bin/dumpcap")
    packets, _ = run_backend_capture(backend, pcap, expected=2)

    assert packets[0].protocol == 17
    assert packets[0].src_port == 5353
    assert packets[0].dst_port == 53
    assert packets[0].payload_bytes == 3
    assert packets[0].header_bytes == 8
    assert packets[0].tcp_window == -1
    assert packets[0].tcp_flags == 0

    assert packets[1].protocol == 0
    assert packets[1].src_port == 0
    assert packets[1].dst_port == 0
    assert packets[1].payload_bytes == 0
    assert packets[1].header_bytes == 0
    assert packets[1].tcp_window == -1
    assert packets[1].tcp_flags == 0


def test_enregistrement_malforme_ne_plante_pas_et_paquet_valide_suit():
    malformed_frame = b"\x00\x01\x02"
    valid_frame = eth_ipv4_tcp(
        "10.0.0.1", "10.0.0.2", 50000, 443, flags=0x10
    )
    pcap = build_pcap(
        [
            (50.0, malformed_frame, 3),
            (51.0, valid_frame, None),
        ]
    )
    backend = DumpcapCaptureBackend(executable="/usr/bin/dumpcap")
    packets, _ = run_backend_capture(backend, pcap, expected=2)

    assert packets[0].src_ip is None
    assert packets[0].dst_ip is None
    assert packets[0].protocol is None
    assert packets[0].packet_length == 3

    assert packets[1].src_ip == "10.0.0.1"
    assert packets[1].dst_ip == "10.0.0.2"
    assert packets[1].src_port == 50000
    assert packets[1].dst_port == 443
    assert packets[1].protocol == 6

    generator = FlowGenerator()
    generator.ingest_packets(packets)
    stats = generator.get_statistics()
    assert stats["accepted_packets"] == 1
    assert stats["malformed_packets"] == 1


def test_enregistrement_tronque_leve_une_erreur_propre():
    global_header = build_pcap([])
    truncated_record = struct.pack("<IIII", 1, 0, 100, 100) + b"0123456789"
    factory = make_factory(
        global_header + truncated_record,
        keep_running=False,
        exit_code=0,
    )
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=factory,
    )
    with pytest.raises(CaptureBackendError, match="tronqué"):
        backend.capture("eth0", lambda packet: None, threading.Event())


def test_erreur_permission_au_lancement_du_processus():
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=FakePopenFactory(error=PermissionError("accès refusé")),
        interface_backend=StubInterfaces(["eth0"]),
    )
    service = CaptureService(backend=backend)

    with pytest.raises(CapturePermissionError, match="Permissions"):
        service.start_capture("eth0")
    assert service.get_capture_status() is CaptureState.ERROR
    assert "Permissions" in service.get_capture_statistics()["error"]


def test_erreur_permission_remontee_par_dumpcap():
    factory = make_factory(
        b"",
        keep_running=False,
        stderr=b"The capture session could not be initiated on interface 'eth0' "
        b"(socket: Operation not permitted).\n",
        exit_code=1,
    )
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=factory,
        interface_backend=StubInterfaces(["eth0"]),
    )
    service = CaptureService(backend=backend)

    with pytest.raises(CapturePermissionError, match="Permissions"):
        service.start_capture("eth0")
    assert service.get_capture_status() is CaptureState.ERROR


def test_dumpcap_absent_est_detecte(monkeypatch):
    monkeypatch.setattr(dumpcap_capture.shutil, "which", lambda name: None)
    monkeypatch.delenv(dumpcap_capture.DUMPCAP_PATH_ENV, raising=False)
    monkeypatch.setattr(dumpcap_capture, "WINDOWS_DUMPCAP_PATHS", ())
    backend = DumpcapCaptureBackend(interface_backend=StubInterfaces(["eth0"]))
    service = CaptureService(backend=backend)

    with pytest.raises(CaptureBackendUnavailableError, match="dumpcap"):
        service.start_capture("eth0")
    assert service.get_capture_status() is CaptureState.ERROR


def test_mapping_erreur_executable_et_permission():
    assert isinstance(
        map_dumpcap_error(FileNotFoundError("dumpcap")),
        CaptureBackendUnavailableError,
    )
    assert isinstance(
        map_dumpcap_error(PermissionError("refusé")),
        CapturePermissionError,
    )
    assert isinstance(
        map_dumpcap_error(
            CaptureBackendError("échec"),
            stderr_text="There is no device named 'eth9'",
        ),
        InterfaceNotFoundError,
    )


def test_terminaison_inattendue_passe_en_etat_error():
    factory = make_factory(build_pcap([]), keep_running=False, exit_code=0)
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=factory,
        interface_backend=StubInterfaces(["eth0"]),
    )
    service = CaptureService(backend=backend)
    try:
        service.start_capture("eth0")
    except CaptureBackendError:
        pass
    wait_until(
        lambda: service.get_capture_status() is CaptureState.ERROR
    )
    stats = service.get_capture_statistics()
    assert stats["status"] == "ERROR"
    assert stats["error"]
    assert "Permissions" not in stats["error"]


def test_cycles_demarrage_arret_repetes_et_selection_interface():
    factory = FakePopenFactory(
        lambda: FakeProcess(build_pcap([]), keep_running=True)
    )
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=factory,
        interface_backend=StubInterfaces(["wlp3s0", "eth0"]),
    )
    service = CaptureService(backend=backend)

    assert [item.name for item in service.list_interfaces()] == [
        "eth0",
        "wlp3s0",
    ]
    with pytest.raises(InterfaceNotFoundError):
        service.start_capture("absent")
    assert factory.calls == []

    for interface in ("wlp3s0", "eth0", "wlp3s0"):
        assert service.start_capture(interface) is CaptureState.RUNNING
        assert service.stop_capture(timeout=2) is CaptureState.STOPPED

    assert len(factory.calls) == 3
    selected = [
        command[command.index("-i") + 1] for command, _ in factory.calls
    ]
    assert selected == ["wlp3s0", "eth0", "wlp3s0"]
    assert all(process.terminated >= 1 for process in factory.processes)
    assert all(process.poll() is not None for process in factory.processes)


def test_debordement_file_bornee_avec_dumpcap():
    frame = eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 50000, 443, flags=0x10)
    pcap = build_pcap(
        [(10.0 + index * 0.1, frame, 60) for index in range(3)]
    )
    factory = make_factory(pcap, keep_running=True)
    backend = DumpcapCaptureBackend(
        executable="/usr/bin/dumpcap",
        popen_factory=factory,
        interface_backend=StubInterfaces(["eth0"]),
    )
    service = CaptureService(backend=backend, queue_maxsize=2)

    try:
        assert service.start_capture("eth0") is CaptureState.RUNNING
        wait_until(
            lambda: service.get_capture_statistics()["packets_captured"] == 3
        )
        stats = service.get_capture_statistics()
        assert stats["packets_captured"] == 3
        assert stats["packets_dropped"] == 1
        assert stats["queue_size"] == 2
        assert stats["queue_maxsize"] == 2
    finally:
        service.stop_capture()


def test_decodage_vlan_et_trames_inconnues():
    tcp = tcp_header(50000, 443, flags=0x10)
    vlan_frame = (
        b"\x00" * 12
        + struct.pack(">HHH", 0x8100, 1, 0x0800)
        + ipv4_packet("10.0.0.1", "10.0.0.2", 6, tcp)
    )
    decoded = decode_frame(1, vlan_frame, timestamp=1.0, packet_length=len(vlan_frame))
    assert decoded.src_ip == "10.0.0.1"
    assert decoded.src_port == 50000
    assert decoded.ip_protocol == 6
    unknown = decode_frame(
        999, b"garbage", timestamp=1.0, packet_length=7
    )
    assert unknown.src_ip is None
    assert unknown.dst_ip is None


def test_surveillance_utilise_le_backend_cic_dumpcap_par_defaut():
    service = LiveMonitoringService(detector=object())
    assert isinstance(service._capture._backend, CICDumpcapCaptureBackend)


def test_decouverte_executable_linux_depuis_path():
    calls = []

    def which(name):
        calls.append(name)
        return "/usr/bin/dumpcap" if name == "dumpcap" else None

    resolved = resolve_dumpcap_executable(
        windows=False,
        environ={},
        which=which,
        is_valid=lambda path: path == "/usr/bin/dumpcap",
    )

    assert resolved == "/usr/bin/dumpcap"
    assert calls == ["dumpcap"]


def test_decouverte_executable_windows_depuis_path():
    calls = []

    def which(name):
        calls.append(name)
        return r"C:\Tools\Wireshark\dumpcap.exe" if name == "dumpcap.exe" else None

    resolved = resolve_dumpcap_executable(
        windows=True,
        environ={},
        which=which,
        is_valid=lambda path: path == r"C:\Tools\Wireshark\dumpcap.exe",
    )

    assert resolved == r"C:\Tools\Wireshark\dumpcap.exe"
    assert calls == ["dumpcap.exe"]


@pytest.mark.parametrize(
    "standard_path",
    [
        r"C:\Program Files\Wireshark\dumpcap.exe",
        r"C:\Program Files (x86)\Wireshark\dumpcap.exe",
    ],
)
def test_decouverte_executable_windows_chemins_standard(standard_path):
    resolved = resolve_dumpcap_executable(
        windows=True,
        environ={},
        which=lambda name: None,
        is_valid=lambda path: path == standard_path,
    )

    assert resolved == standard_path


def test_decouverte_executable_variable_dumpcap_path():
    custom = r"D:\Outils\Wireshark\dumpcap.exe"

    resolved = resolve_dumpcap_executable(
        windows=True,
        environ={"DUMPCAP_PATH": custom},
        which=lambda name: r"C:\Program Files\Wireshark\dumpcap.exe",
        is_valid=lambda path: path == custom,
    )

    assert resolved == custom

    with pytest.raises(CaptureBackendUnavailableError, match="DUMPCAP_PATH"):
        resolve_dumpcap_executable(
            windows=True,
            environ={"DUMPCAP_PATH": r"D:\Absent\dumpcap.exe"},
            which=lambda name: custom,
            is_valid=lambda path: path == custom,
        )


@pytest.mark.parametrize("windows", [False, True])
def test_decouverte_executable_absent(windows):
    with pytest.raises(CaptureBackendUnavailableError, match="dumpcap") as error:
        resolve_dumpcap_executable(
            windows=windows,
            environ={},
            which=lambda name: None,
            is_valid=lambda path: False,
        )
    if windows:
        assert "Wireshark" in str(error.value)
        assert "Npcap" in str(error.value)
        assert "DUMPCAP_PATH" in str(error.value)


def test_liste_interfaces_windows_depuis_dumpcap_D(monkeypatch):
    executable = r"C:\Program Files\Wireshark\dumpcap.exe"
    identifier = r"\Device\NPF_{ABCDEF01-2345-6789-ABCD-EF0123456789}"
    stdout = (
        f"1. {identifier} (Ethernet)\n"
        r"2. \Device\NPF_{11111111-2222-3333-4444-555555555555} (Wi-Fi)" "\n"
        r"3. \Device\NPF_Loopback (Npcap Loopback Adapter)" "\n"
    )
    calls = []

    def fake_run(command, **kwargs):
        calls.append((list(command), dict(kwargs)))
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(dumpcap_capture.subprocess, "run", fake_run)
    backend = DumpcapCaptureBackend(executable=executable)

    interfaces = backend.list_interfaces()

    assert [item.name for item in interfaces] == [
        r"\Device\NPF_Loopback",
        r"\Device\NPF_{11111111-2222-3333-4444-555555555555}",
        identifier,
    ]
    by_name = {item.name: item for item in interfaces}
    assert by_name[identifier].description == "Ethernet"
    assert by_name[r"\Device\NPF_{11111111-2222-3333-4444-555555555555}"].description == "Wi-Fi"
    assert by_name[r"\Device\NPF_Loopback"].is_loopback is True
    assert calls[0][0] == [executable, "-D"]
    assert calls[0][1].get("shell") is not True
    assert calls[0][1].get("encoding") == "utf-8"
    assert calls[0][1].get("errors") == "replace"


def test_liste_interfaces_windows_description_avec_parentheses():
    identifier = r"\Device\NPF_{ABCDEF01-2345-6789-ABCD-EF0123456789}"
    interfaces = list_interfaces_from_dumpcap_output(
        f"1. {identifier} (Intel(R) Wi-Fi 6 AX201)\n"
        r"2. \Device\NPF_{11111111-2222-3333-4444-555555555555} (vEthernet (WSL))"
        "\n"
    )

    by_name = {item.name: item for item in interfaces}
    assert by_name[identifier].description == "Intel(R) Wi-Fi 6 AX201"
    assert (
        by_name[r"\Device\NPF_{11111111-2222-3333-4444-555555555555}"].description
        == "vEthernet (WSL)"
    )


def test_decouverte_executable_dumpcap_path_entre_guillemets():
    custom = r"D:\Outils\Wireshark\dumpcap.exe"
    resolved = resolve_dumpcap_executable(
        windows=True,
        environ={"DUMPCAP_PATH": f'"{custom}"'},
        which=lambda name: None,
        is_valid=lambda path: path == custom,
    )
    assert resolved == custom


def test_liste_interfaces_dumpcap_output_sans_description():
    interfaces = list_interfaces_from_dumpcap_output(
        "1. wlp3s0\n2. lo (Loopback)\n3. any\n"
    )

    assert [item.name for item in interfaces] == ["any", "lo", "wlp3s0"]
    assert next(item for item in interfaces if item.name == "lo").description == "Loopback"


def test_identifiant_interface_windows_transmis_inchange_a_dumpcap():
    identifier = r"\Device\NPF_{ABCDEF01-2345-6789-ABCD-EF0123456789}"
    frame = eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 50000, 443, flags=0x10)
    pcap = build_pcap([(1.0, frame, None)])
    backend = DumpcapCaptureBackend(
        executable=r"C:\Program Files\Wireshark\dumpcap.exe"
    )
    packets, factory = run_backend_capture(backend, pcap, interface=identifier)

    assert len(packets) == 1
    command, kwargs = factory.calls[0]
    assert command[command.index("-i") + 1] == identifier
    assert kwargs.get("shell") is not True


def test_mapping_absence_npcap_distincte_de_dumpcap_et_permissions():
    npcap = map_dumpcap_failure(
        "The capture session could not be initiated (The NPF driver isn't running).",
        exit_code=1,
    )
    assert isinstance(npcap, CaptureBackendUnavailableError)
    assert "Npcap" in str(npcap)

    permission = map_dumpcap_failure(
        "The capture session could not be initiated (Access is denied).",
        exit_code=1,
    )
    assert isinstance(permission, CapturePermissionError)
    assert "Permissions" in str(permission)
