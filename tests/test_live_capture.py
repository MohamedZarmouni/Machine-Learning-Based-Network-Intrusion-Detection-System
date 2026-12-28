"""Tests Phase 1 du moteur de capture réseau en direct.

Aucun accès réseau réel, privilège root ni Scapy installé ne sont nécessaires :
un backend factice est injecté dans le service et les objets Scapy sont simulés.
"""
import errno
import threading
import time
from dataclasses import fields
from types import SimpleNamespace

import pytest

import scapy_capture
from live_capture import (
    DEFAULT_QUEUE_MAXSIZE,
    CaptureAlreadyRunningError,
    CaptureBackendError,
    CaptureBackendUnavailableError,
    CaptureError,
    CapturePermissionError,
    CaptureService,
    CaptureState,
    InterfaceInfo,
    InterfaceNotFoundError,
    InterfaceUnavailableError,
    PacketMetadata,
    coerce_capture_error,
)
from dumpcap_capture import DumpcapCaptureBackend
from scapy_capture import ScapyCaptureBackend


def wait_until(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    pytest.fail("condition non satisfaite avant le délai imparti")


class FakeBackend:
    def __init__(self, interfaces=None, list_error=None):
        if interfaces is None:
            interfaces = [InterfaceInfo("eth0", available=True, is_up=True)]
        self.interfaces = list(interfaces)
        self.list_error = list_error
        self.list_calls = 0
        self.capture_calls = []
        self.started = threading.Event()
        self.finished = threading.Event()
        self.release = threading.Event()
        self.start_error = None
        self.on_started = True
        self.wait_mode = "stop"
        self.packets = []
        self.after_started_hook = None
        self.on_packet = None
        self.stop_event = None

    def list_interfaces(self):
        self.list_calls += 1
        if self.list_error is not None:
            raise self.list_error
        return list(self.interfaces)

    def capture(self, interface, on_packet, stop_event, on_started=None):
        self.capture_calls.append(interface)
        self.on_packet = on_packet
        self.stop_event = stop_event
        self.started.set()
        self.finished.clear()
        try:
            if self.start_error is not None:
                raise self.start_error
            if self.on_started and on_started is not None:
                on_started()
            for packet in self.packets:
                on_packet(packet)
            if self.after_started_hook is not None:
                self.after_started_hook(self, on_packet, stop_event)
            if self.wait_mode == "stop":
                stop_event.wait(2)
            elif self.wait_mode == "release":
                self.release.wait(2)
        finally:
            self.finished.set()


def make_packet(**overrides):
    values = {
        "timestamp": 1_700_000_000.5,
        "src_ip": "10.0.0.1",
        "dst_ip": "8.8.8.8",
        "src_port": 50000,
        "dst_port": 443,
        "protocol": 6,
        "packet_length": 60,
        "tcp_flags": 0x12,
    }
    values.update(overrides)
    return PacketMetadata(**values)


def test_statistiques_initiales_et_etat_idle():
    service = CaptureService(backend=FakeBackend())

    assert service.get_capture_status() is CaptureState.IDLE
    assert service.get_capture_statistics() == {
        "status": "IDLE",
        "interface": None,
        "packets_captured": 0,
        "packets_dropped": 0,
        "queue_size": 0,
        "queue_maxsize": DEFAULT_QUEUE_MAXSIZE,
        "started_at": None,
        "ended_at": None,
        "duration_seconds": 0.0,
        "error": None,
    }


def test_validation_des_parametres_du_service():
    backend = FakeBackend()
    with pytest.raises(ValueError, match="queue_maxsize"):
        CaptureService(backend=backend, queue_maxsize=0)
    with pytest.raises(ValueError, match="queue_maxsize"):
        CaptureService(backend=backend, queue_maxsize=-1)
    with pytest.raises(ValueError, match="startup_timeout"):
        CaptureService(backend=backend, startup_timeout=-0.1)


def test_backend_par_defaut_ne_charge_pas_scapy_a_la_construction():
    service = CaptureService()
    assert isinstance(service._backend, DumpcapCaptureBackend)


def test_liste_des_interfaces_triee_et_erreur_de_decouverte():
    interfaces = [
        InterfaceInfo("wlan0"),
        InterfaceInfo("eth0"),
        InterfaceInfo("ETH1"),
    ]
    backend = FakeBackend(interfaces=interfaces)
    service = CaptureService(backend=backend)

    assert [item.name for item in service.list_interfaces()] == [
        "eth0",
        "ETH1",
        "wlan0",
    ]
    assert service.get_interface_discovery_error() is None

    backend.list_error = PermissionError("accès refusé")
    assert service.list_interfaces() == []
    error = service.get_interface_discovery_error()
    assert error is not None and "Permissions" in error

    backend.list_error = None
    assert len(service.list_interfaces()) == 3
    assert service.get_interface_discovery_error() is None


def test_demarrage_et_arret_normaux():
    backend = FakeBackend()
    service = CaptureService(backend=backend)

    state = service.start_capture("eth0")

    assert state is CaptureState.RUNNING
    assert service.get_capture_status() is CaptureState.RUNNING
    assert backend.capture_calls == ["eth0"]
    stats = service.get_capture_statistics()
    assert stats["status"] == "RUNNING"
    assert stats["interface"] == "eth0"
    assert stats["started_at"] is not None
    assert stats["ended_at"] is None
    assert stats["duration_seconds"] >= 0
    assert stats["error"] is None

    stopped = service.stop_capture()

    assert stopped is CaptureState.STOPPED
    assert service.get_capture_status() is CaptureState.STOPPED
    assert backend.finished.wait(1)
    stats = service.get_capture_statistics()
    assert stats["status"] == "STOPPED"
    assert stats["ended_at"] is not None
    assert stats["error"] is None


def test_nom_interface_est_nettoye_avant_selection():
    backend = FakeBackend()
    service = CaptureService(backend=backend)

    try:
        service.start_capture("  eth0  ")
        assert backend.capture_calls == ["eth0"]
    finally:
        service.stop_capture()


@pytest.mark.parametrize("nom", ["", "   ", None, 42])
def test_nom_interface_invalide_refuse(nom):
    backend = FakeBackend()
    service = CaptureService(backend=backend)

    with pytest.raises(InterfaceNotFoundError):
        service.start_capture(nom)

    assert backend.capture_calls == []
    assert service.get_capture_status() is CaptureState.ERROR
    assert "vide ou invalide" in service.get_capture_statistics()["error"]


def test_interface_inconnue_refusee():
    service = CaptureService(backend=FakeBackend())

    with pytest.raises(InterfaceNotFoundError, match="introuvable"):
        service.start_capture("eth9")

    assert service.get_capture_status() is CaptureState.ERROR


@pytest.mark.parametrize(
    "interface",
    [
        InterfaceInfo("eth0", available=False, is_up=None),
        InterfaceInfo("eth0", available=True, is_up=False),
    ],
)
def test_interface_indisponible_refusee(interface):
    service = CaptureService(backend=FakeBackend(interfaces=[interface]))

    with pytest.raises(InterfaceUnavailableError, match="indisponible"):
        service.start_capture("eth0")

    assert service.get_capture_status() is CaptureState.ERROR


def test_erreur_liste_interfaces_au_demarrage_est_mappee():
    backend = FakeBackend(list_error=PermissionError("accès refusé"))
    service = CaptureService(backend=backend)

    with pytest.raises(CapturePermissionError):
        service.start_capture("eth0")

    assert service.get_capture_status() is CaptureState.ERROR
    assert "Permissions" in service.get_capture_statistics()["error"]


def test_double_demarrage_refuse_pendant_capture():
    backend = FakeBackend()
    service = CaptureService(backend=backend)

    try:
        service.start_capture("eth0")
        with pytest.raises(CaptureAlreadyRunningError):
            service.start_capture("eth0")
        assert backend.capture_calls == ["eth0"]
    finally:
        service.stop_capture()


def test_erreur_de_permission_au_demarrage():
    backend = FakeBackend()
    backend.start_error = PermissionError("opération non autorisée")
    service = CaptureService(backend=backend)

    with pytest.raises(CapturePermissionError, match="Permissions"):
        service.start_capture("eth0")

    assert service.get_capture_status() is CaptureState.ERROR
    stats = service.get_capture_statistics()
    assert stats["status"] == "ERROR"
    assert "Permissions" in stats["error"]
    assert backend.finished.wait(1)


def test_erreur_backend_au_demarrage():
    backend = FakeBackend()
    backend.start_error = RuntimeError("panne du pilote")
    service = CaptureService(backend=backend)

    with pytest.raises(CaptureBackendError, match="panne du pilote"):
        service.start_capture("eth0")

    assert service.get_capture_status() is CaptureState.ERROR


def test_backend_qui_s_arrete_avant_demarrage_est_une_erreur():
    backend = FakeBackend()
    backend.on_started = False
    backend.wait_mode = "none"
    service = CaptureService(backend=backend)

    with pytest.raises(CaptureBackendError, match="avant le démarrage"):
        service.start_capture("eth0")

    assert service.get_capture_status() is CaptureState.ERROR


def test_timeout_de_demarrage_arrete_le_worker_et_leve_une_erreur():
    backend = FakeBackend()
    backend.on_started = False
    backend.wait_mode = "stop"
    service = CaptureService(backend=backend, startup_timeout=0.05)

    with pytest.raises(CaptureBackendError, match="délai"):
        service.start_capture("eth0")

    assert service.get_capture_status() is CaptureState.ERROR
    assert backend.stop_event is not None and backend.stop_event.is_set()
    assert backend.finished.wait(1)
    stats = service.get_capture_statistics()
    assert stats["status"] == "ERROR"
    assert "délai" in stats["error"]
    assert stats["ended_at"] is not None


def test_erreur_pendant_capture_passe_en_etat_error():
    backend = FakeBackend()

    def echouer_apres_demarrage(fake_backend, on_packet, stop_event):
        fake_backend.release.wait(1)
        raise PermissionError("opération non autorisée")

    backend.after_started_hook = echouer_apres_demarrage
    service = CaptureService(backend=backend)

    assert service.start_capture("eth0") is CaptureState.RUNNING
    backend.release.set()
    wait_until(lambda: service.get_capture_status() is CaptureState.ERROR)

    assert backend.finished.wait(1)
    stats = service.get_capture_statistics()
    assert stats["status"] == "ERROR"
    assert "Permissions" in stats["error"]
    assert stats["ended_at"] is not None


def test_file_bornee_compte_les_paquets_perdus():
    backend = FakeBackend()
    backend.packets = [make_packet(packet_length=value) for value in (60, 61, 62)]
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


def test_drain_packets_retourne_les_paquets_dans_l_ordre_et_respecte_la_limite():
    backend = FakeBackend()
    backend.packets = [
        make_packet(packet_length=60),
        make_packet(packet_length=61),
        make_packet(packet_length=62),
    ]
    service = CaptureService(backend=backend)

    try:
        assert service.start_capture("eth0") is CaptureState.RUNNING
        wait_until(lambda: service.get_capture_statistics()["queue_size"] == 3)

        assert service.drain_packets(2) == backend.packets[:2]
        assert service.get_capture_statistics()["queue_size"] == 1
        assert service.drain_packets() == backend.packets[2:]
        assert service.drain_packets() == []
    finally:
        service.stop_capture()


def test_drain_packets_valide_max_packets():
    service = CaptureService(backend=FakeBackend())

    assert service.drain_packets() == []
    for invalid in (0, -1, True, 1.5, "2"):
        with pytest.raises(ValueError, match="max_packets"):
            service.drain_packets(invalid)


def test_arret_idempotent_aux_etats_idle_stopped_error():
    backend = FakeBackend()
    service = CaptureService(backend=backend)

    assert service.stop_capture() is CaptureState.IDLE
    try:
        service.start_capture("eth0")
        assert service.stop_capture() is CaptureState.STOPPED
        assert service.stop_capture() is CaptureState.STOPPED
    finally:
        assert backend.capture_calls == ["eth0"]

    backend.start_error = RuntimeError("échec")
    with pytest.raises(CaptureBackendError):
        service.start_capture("eth0")
    assert service.stop_capture() is CaptureState.ERROR


def test_timeout_d_arret_passe_en_error_et_nettoie_le_worker():
    backend = FakeBackend()
    backend.wait_mode = "release"
    service = CaptureService(backend=backend)

    assert service.start_capture("eth0") is CaptureState.RUNNING
    state = service.stop_capture(timeout=0.02)

    assert state is CaptureState.ERROR
    stats = service.get_capture_statistics()
    assert "délai" in stats["error"]
    backend.release.set()
    assert backend.finished.wait(1)
    wait_until(lambda: service._thread is None)
    assert service.get_capture_status() is CaptureState.ERROR


def test_arret_avec_timeout_negatif_refuse():
    service = CaptureService(backend=FakeBackend())
    with pytest.raises(ValueError, match="timeout"):
        service.stop_capture(timeout=-0.1)


def test_redemarrage_apres_arret_reinitialise_les_statistiques():
    backend = FakeBackend()
    backend.packets = [make_packet()]
    service = CaptureService(backend=backend)

    try:
        service.start_capture("eth0")
        wait_until(lambda: service.get_capture_statistics()["packets_captured"] == 1)
        service.stop_capture()
        backend.packets = []
        assert service.start_capture("eth0") is CaptureState.RUNNING
        stats = service.get_capture_statistics()
        assert stats["status"] == "RUNNING"
        assert stats["packets_captured"] == 0
        assert stats["packets_dropped"] == 0
        assert stats["ended_at"] is None
        assert stats["error"] is None
        assert backend.capture_calls == ["eth0", "eth0"]
    finally:
        service.stop_capture()


def test_coerce_capture_error():
    existing = CaptureError("déjà mappée")
    assert coerce_capture_error(existing) is existing

    assert isinstance(
        coerce_capture_error(PermissionError("accès refusé")),
        CapturePermissionError,
    )
    assert isinstance(
        coerce_capture_error(OSError(errno.EPERM, "non autorisé")),
        CapturePermissionError,
    )
    assert isinstance(
        coerce_capture_error(RuntimeError("Operation not permitted")),
        CapturePermissionError,
    )
    mapped = coerce_capture_error(RuntimeError("panne"))
    assert isinstance(mapped, CaptureBackendError)
    assert "panne" in str(mapped)


def test_metadonnees_paquet_ne_contiennent_aucune_charge_utile():
    noms = {champ.name for champ in fields(PacketMetadata)}
    assert "payload" not in noms
    assert "raw" not in noms
    assert noms == {
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "packet_length",
        "tcp_flags",
    }


class FakeLayer:
    def __init__(self, **values):
        self.__dict__.update(values)


class FakeIP(FakeLayer):
    pass


class FakeIPv6(FakeLayer):
    pass


class FakeTCP(FakeLayer):
    pass


class FakeUDP(FakeLayer):
    pass


class FakeFlags:
    def __init__(self, value):
        self.value = value


class FakePacket:
    def __init__(self, layers=(), *, length=60, timestamp=100.0, fail=False):
        self.layers = list(layers)
        self.length = length
        self.time = timestamp
        self.fail = fail

    def getlayer(self, layer_class):
        if self.fail:
            raise ValueError("paquet illisible")
        for layer in self.layers:
            if isinstance(layer, layer_class):
                return layer
        return None

    def __len__(self):
        if self.fail:
            raise ValueError("longueur indisponible")
        return self.length


SCAPY_CLASSES = {
    "ip_cls": FakeIP,
    "ipv6_cls": FakeIPv6,
    "tcp_cls": FakeTCP,
    "udp_cls": FakeUDP,
}


def test_extraction_metadonnees_tcp_ipv4():
    packet = FakePacket(
        [
            FakeIP(src="10.0.0.1", dst="8.8.8.8", proto=6),
            FakeTCP(sport=50000, dport=443, flags=FakeFlags(0x12)),
        ],
        length=74,
        timestamp=123.5,
    )

    metadata = scapy_capture.extract_packet_metadata(packet, **SCAPY_CLASSES)

    assert metadata == PacketMetadata(
        timestamp=123.5,
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        src_port=50000,
        dst_port=443,
        protocol=6,
        packet_length=74,
        tcp_flags=0x12,
    )


def test_extraction_metadonnees_udp_ipv6():
    packet = FakePacket(
        [
            FakeIPv6(src="2001:db8::1", dst="2001:db8::2", nh=17),
            FakeUDP(sport=5353, dport=53),
        ],
        length=82,
        timestamp=456.0,
    )

    metadata = scapy_capture.extract_packet_metadata(packet, **SCAPY_CLASSES)

    assert metadata.src_ip == "2001:db8::1"
    assert metadata.dst_ip == "2001:db8::2"
    assert metadata.protocol == 17
    assert metadata.src_port == 5353
    assert metadata.dst_port == 53
    assert metadata.tcp_flags is None


def test_extraction_metadonnees_paquet_sans_couche_ip():
    packet = FakePacket([FakeTCP(sport=1, dport=2, flags=2)], length=40)

    metadata = scapy_capture.extract_packet_metadata(packet, **SCAPY_CLASSES)

    assert metadata.src_ip is None
    assert metadata.dst_ip is None
    assert metadata.protocol is None
    assert metadata.src_port == 1
    assert metadata.dst_port == 2
    assert metadata.tcp_flags == 2


def test_extraction_metadonnees_paquet_malforme_ne_plante_pas():
    packet = FakePacket([FakeIP(src="10.0.0.1")], timestamp=None, fail=True)

    metadata = scapy_capture.extract_packet_metadata(
        packet, now=lambda: 42.0, **SCAPY_CLASSES
    )

    assert metadata == PacketMetadata(
        timestamp=42.0,
        src_ip=None,
        dst_ip=None,
        src_port=None,
        dst_port=None,
        protocol=None,
        packet_length=0,
        tcp_flags=None,
    )


def test_extraction_metadonnees_ports_invalides_et_horodatage_absent():
    packet = FakePacket(
        [
            FakeIP(src="10.0.0.1", dst="10.0.0.2", proto=6),
            FakeTCP(sport="invalide", dport=443, flags="invalide"),
        ],
        timestamp=None,
    )

    metadata = scapy_capture.extract_packet_metadata(
        packet, now=lambda: 99.0, **SCAPY_CLASSES
    )

    assert metadata.timestamp == 99.0
    assert metadata.src_port is None
    assert metadata.dst_port == 443
    assert metadata.tcp_flags is None


def test_lecture_operstate_linux(monkeypatch, tmp_path):
    for nom, etat in (("eth0", "up"), ("eth1", "down"), ("eth2", "unknown")):
        dossier = tmp_path / nom
        dossier.mkdir()
        (dossier / "operstate").write_text(etat, encoding="ascii")
    monkeypatch.setattr(scapy_capture, "SYS_CLASS_NET", tmp_path)

    assert scapy_capture.read_interface_up("eth0") is True
    assert scapy_capture.read_interface_up("eth1") is False
    assert scapy_capture.read_interface_up("eth2") is None
    assert scapy_capture.read_interface_up("absent") is None
    assert scapy_capture.read_interface_up("../eth0") is None
    assert scapy_capture.read_interface_up("") is None


def test_construction_interface_info(monkeypatch):
    monkeypatch.setattr(scapy_capture, "read_interface_up", lambda name: True)
    raw = SimpleNamespace(
        name="eth0",
        description="Ethernet",
        ips=["192.168.1.2", "10.0.0.2", "192.168.1.2"],
        ip="192.168.1.2",
        mac="aa:bb:cc:dd:ee:ff",
    )

    info = scapy_capture.build_interface_info(raw)

    assert info == InterfaceInfo(
        name="eth0",
        description="Ethernet",
        addresses=("192.168.1.2", "10.0.0.2"),
        mac="aa:bb:cc:dd:ee:ff",
        is_loopback=False,
        is_up=True,
        available=True,
    )


@pytest.mark.parametrize(
    "raw",
    [
        SimpleNamespace(name="lo", ips=["127.0.0.1"]),
        SimpleNamespace(name="eth9", description="Loopback Pseudo-Interface 1"),
        SimpleNamespace(name="eth9", ips=["127.0.0.1", "::1"]),
    ],
)
def test_detection_loopback(monkeypatch, raw):
    monkeypatch.setattr(scapy_capture, "read_interface_up", lambda name: None)
    assert scapy_capture.build_interface_info(raw).is_loopback is True


def test_interface_sans_nom_ignoree_et_interface_down_indisponible(monkeypatch):
    monkeypatch.setattr(scapy_capture, "read_interface_up", lambda name: False)

    assert scapy_capture.build_interface_info(SimpleNamespace()) is None
    info = scapy_capture.build_interface_info(SimpleNamespace(name="eth0"))
    assert info.is_up is False
    assert info.available is False


def test_liste_interfaces_scapy_dedupliquee_et_triee(monkeypatch):
    monkeypatch.setattr(scapy_capture, "read_interface_up", lambda name: True)
    raw = [
        SimpleNamespace(name="wlan0"),
        SimpleNamespace(name="eth0", description="Ethernet"),
        SimpleNamespace(name="eth0", description="Doublon"),
        SimpleNamespace(description="Sans nom"),
    ]

    infos = scapy_capture.list_interfaces_from_scapy(raw)

    assert [info.name for info in infos] == ["eth0", "wlan0"]
    assert infos[0].description == "Ethernet"


def test_mapping_exceptions_scapy():
    assert isinstance(
        scapy_capture.map_scapy_exception(RuntimeError("No such device")),
        InterfaceNotFoundError,
    )
    assert isinstance(
        scapy_capture.map_scapy_exception(RuntimeError("Operation not permitted")),
        CapturePermissionError,
    )
    assert isinstance(
        scapy_capture.map_scapy_exception(RuntimeError("erreur inconnue")),
        CaptureBackendError,
    )
    existing = CaptureError("déjà mappée")
    assert scapy_capture.map_scapy_exception(existing) is existing


def test_chargement_scapy_absent_leve_backend_indisponible(monkeypatch):
    import builtins as builtins_module

    real_import = builtins_module.__import__

    def import_sans_scapy(name, *args, **kwargs):
        if name == "scapy" or name.startswith("scapy."):
            raise ImportError("Scapy absent")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins_module, "__import__", import_sans_scapy)

    with pytest.raises(CaptureBackendUnavailableError, match="Scapy"):
        ScapyCaptureBackend()._load_scapy()


def test_backend_scapy_liste_les_interfaces(monkeypatch):
    monkeypatch.setattr(scapy_capture, "read_interface_up", lambda name: True)
    backend = ScapyCaptureBackend()
    fake_scapy = SimpleNamespace(
        conf=SimpleNamespace(
            ifaces={
                "eth0": SimpleNamespace(name="eth0", description="Ethernet"),
                "lo": SimpleNamespace(name="lo", ips=["127.0.0.1"]),
            }
        )
    )
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )

    infos = backend.list_interfaces()

    assert [info.name for info in infos] == ["eth0", "lo"]
    assert infos[1].is_loopback is True


def test_backend_scapy_erreur_liste_interfaces(monkeypatch):
    backend = ScapyCaptureBackend()

    class BadIfaces:
        def values(self):
            raise RuntimeError("échec énumération")

    fake_scapy = SimpleNamespace(conf=SimpleNamespace(ifaces=BadIfaces()))
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )

    with pytest.raises(CaptureBackendError, match="lister"):
        backend.list_interfaces()


def test_sonde_interface_utilise_promisc_false_et_ferme_la_socket(monkeypatch):
    calls = []
    probe = SimpleNamespace(closed=False)

    def fermer():
        probe.closed = True

    probe.close = fermer

    class FakeConf:
        def L2listen(self, **kwargs):
            calls.append(kwargs)
            if "promisc" in kwargs:
                raise TypeError("promisc non supporté")
            return probe

    fake_scapy = SimpleNamespace(conf=FakeConf())
    ScapyCaptureBackend()._probe_interface(fake_scapy, "eth0")

    assert calls[0] == {"iface": "eth0", "promisc": False}
    assert calls[1] == {"iface": "eth0"}
    assert probe.closed is True


def test_sonde_interface_mappe_erreur_permission():
    class FakeConf:
        def L2listen(self, **kwargs):
            raise PermissionError("opération non autorisée")

    fake_scapy = SimpleNamespace(conf=FakeConf())

    with pytest.raises(CapturePermissionError):
        ScapyCaptureBackend()._probe_interface(fake_scapy, "eth0")


class FakeSnifferThread:
    def __init__(self, alive=False):
        self.alive = alive

    def is_alive(self):
        return self.alive


class FakeSniffer:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.thread = FakeSnifferThread()
        self.exception = None
        self.running = False
        self.stop_calls = 0
        self.start_exception = None
        self.callback_count = 1
        self.alive_after_start = True
        self.packet = None

    def start(self):
        if self.start_exception is not None:
            raise self.start_exception
        self.running = self.alive_after_start
        self.thread.alive = self.alive_after_start
        callback = self.kwargs.get("started_callback")
        if callback is not None:
            for _ in range(self.callback_count):
                callback()
        if self.packet is not None:
            self.kwargs["prn"](self.packet)

    def stop(self):
        self.stop_calls += 1
        self.running = False
        self.thread.alive = False


def fake_scapy_for_capture(sniffer, *, probe_error=None):
    def fermer():
        return None

    class FakeConf:
        def L2listen(self, **kwargs):
            if probe_error is not None:
                raise probe_error
            return SimpleNamespace(close=fermer)

    def build_sniffer(**kwargs):
        sniffer.kwargs = kwargs
        return sniffer

    return SimpleNamespace(
        conf=FakeConf(),
        AsyncSniffer=build_sniffer,
    )


def test_capture_scapy_transmet_les_metadonnees_et_arrete_le_sniffer(monkeypatch):
    sniffer = FakeSniffer()
    sniffer.callback_count = 2
    packet = FakePacket(
        [
            FakeIP(src="10.0.0.1", dst="10.0.0.2", proto=6),
            FakeTCP(sport=1000, dport=80, flags=0x10),
        ],
        length=54,
        timestamp=10.0,
    )
    sniffer.packet = packet
    fake_scapy = fake_scapy_for_capture(sniffer)
    backend = ScapyCaptureBackend()
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )

    received = []
    started_calls = []
    stop_event = threading.Event()

    def on_started():
        started_calls.append(True)
        stop_event.set()

    backend.capture("eth0", received.append, stop_event, on_started=on_started)

    assert started_calls == [True]
    assert len(received) == 1
    assert received[0].src_ip == "10.0.0.1"
    assert received[0].dst_port == 80
    assert sniffer.kwargs["iface"] == "eth0"
    assert sniffer.kwargs["store"] is False
    assert sniffer.kwargs["promisc"] is False
    assert sniffer.kwargs["started_callback"] is not None
    assert sniffer.stop_calls == 1


def test_capture_scapy_refuse_nom_vide_sans_charger_scapy():
    backend = ScapyCaptureBackend()

    with pytest.raises(InterfaceNotFoundError):
        backend.capture("   ", lambda packet: None, threading.Event())


def test_capture_scapy_erreur_sonde_mappee(monkeypatch):
    sniffer = FakeSniffer()
    fake_scapy = fake_scapy_for_capture(
        sniffer, probe_error=PermissionError("opération non autorisée")
    )
    backend = ScapyCaptureBackend()
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )

    with pytest.raises(CapturePermissionError):
        backend.capture("eth0", lambda packet: None, threading.Event())


def test_capture_scapy_sniffer_mort_avant_demarrage(monkeypatch):
    sniffer = FakeSniffer()
    sniffer.callback_count = 0
    sniffer.alive_after_start = False
    fake_scapy = fake_scapy_for_capture(sniffer)
    backend = ScapyCaptureBackend()
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )

    with pytest.raises(CaptureBackendError, match="avant le démarrage"):
        backend.capture("eth0", lambda packet: None, threading.Event())
    assert sniffer.stop_calls == 1


def test_capture_scapy_sniffer_mort_apres_demarrage(monkeypatch):
    sniffer = FakeSniffer()
    sniffer.alive_after_start = False
    fake_scapy = fake_scapy_for_capture(sniffer)
    backend = ScapyCaptureBackend()
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )
    started = []
    stop_event = threading.Event()

    with pytest.raises(CaptureBackendError, match="manière inattendue"):
        backend.capture(
            "eth0",
            lambda packet: None,
            stop_event,
            on_started=lambda: started.append(True),
        )

    assert started == [True]
    assert sniffer.stop_calls == 1


def test_capture_scapy_exception_sniffer_mappee(monkeypatch):
    sniffer = FakeSniffer()
    sniffer.exception = PermissionError("opération non autorisée")
    fake_scapy = fake_scapy_for_capture(sniffer)
    backend = ScapyCaptureBackend()
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )

    with pytest.raises(CapturePermissionError):
        backend.capture("eth0", lambda packet: None, threading.Event())
    assert sniffer.stop_calls == 1


def test_capture_scapy_erreur_demarrage_mappee_sans_stop(monkeypatch):
    sniffer = FakeSniffer()
    sniffer.start_exception = RuntimeError("No such device")
    fake_scapy = fake_scapy_for_capture(sniffer)
    backend = ScapyCaptureBackend()
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )

    with pytest.raises(InterfaceNotFoundError, match="introuvable"):
        backend.capture("eth0", lambda packet: None, threading.Event())
    assert sniffer.stop_calls == 0


def test_capture_scapy_ignore_paquet_qui_leve_une_exception(monkeypatch):
    class BrokenPacket:
        @property
        def time(self):
            raise RuntimeError("paquet illisible")

    sniffer = FakeSniffer()
    sniffer.packet = BrokenPacket()
    fake_scapy = fake_scapy_for_capture(sniffer)
    backend = ScapyCaptureBackend()
    monkeypatch.setattr(
        backend,
        "_load_scapy",
        lambda: (fake_scapy, FakeIP, FakeIPv6, FakeTCP, FakeUDP),
    )
    received = []
    stop_event = threading.Event()

    def on_started():
        stop_event.set()

    backend.capture(
        "eth0",
        received.append,
        stop_event,
        on_started=on_started,
    )

    assert received == []
    assert sniffer.stop_calls == 1
