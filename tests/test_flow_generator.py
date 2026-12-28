"""Tests Phase 2 du moteur de génération de flux en direct."""
import json
import math
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from flow_generator import (
    DEFAULT_EXPIRATION_TIMEOUT,
    DEFAULT_IDLE_TIMEOUT,
    DEFAULT_MAX_ACTIVE_FLOWS,
    DEFAULT_MAX_COMPLETED_FLOWS,
    DEFAULT_MAX_EXPIRED_FLOWS,
    FlowEndpoint,
    FlowExpirationResult,
    FlowGenerator,
    FlowKey,
    FlowSnapshot,
    FlowState,
    IatStats,
    PacketLengthStats,
    TcpFlagCounts,
)
from live_capture import PacketMetadata


def make_packet(
    *,
    timestamp=10.0,
    src_ip="10.0.0.1",
    dst_ip="8.8.8.8",
    src_port=50000,
    dst_port=443,
    protocol=6,
    packet_length=60,
    tcp_flags=None,
):
    return PacketMetadata(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        packet_length=packet_length,
        tcp_flags=tcp_flags,
    )


def reverse_packet(packet, **overrides):
    values = {
        "timestamp": packet.timestamp,
        "src_ip": packet.dst_ip,
        "dst_ip": packet.src_ip,
        "src_port": packet.dst_port,
        "dst_port": packet.src_port,
        "protocol": packet.protocol,
        "packet_length": packet.packet_length,
        "tcp_flags": packet.tcp_flags,
    }
    values.update(overrides)
    return PacketMetadata(**values)


def key_for(generator, packet):
    return generator.flow_key_for_packet(packet)


def test_valeurs_par_defaut_et_statistiques_initiales():
    generator = FlowGenerator()

    stats = generator.get_statistics()
    assert stats == {
        "tracked_flows": 0,
        "active_flows": 0,
        "idle_flows": 0,
        "completed_flows": 0,
        "expired_flows": 0,
        "accepted_packets": 0,
        "malformed_packets": 0,
        "completed_flows_total": 0,
        "expired_flows_total": 0,
        "evicted_flows_total": 0,
        "idle_transitions_total": 0,
        "idle_timeout": DEFAULT_IDLE_TIMEOUT,
        "expiration_timeout": DEFAULT_EXPIRATION_TIMEOUT,
        "max_active_flows": DEFAULT_MAX_ACTIVE_FLOWS,
        "max_completed_flows": DEFAULT_MAX_COMPLETED_FLOWS,
        "max_expired_flows": DEFAULT_MAX_EXPIRED_FLOWS,
    }
    assert generator.get_active_flows() == []
    assert generator.get_completed_flows() == []
    assert generator.get_expired_flows() == []
    assert generator.get_flows() == []
    json.dumps(stats)


@pytest.mark.parametrize(
    ("parameter", "value"),
    [
        ("idle_timeout", 0),
        ("idle_timeout", -1.0),
        ("idle_timeout", float("nan")),
        ("idle_timeout", float("inf")),
        ("idle_timeout", True),
        ("idle_timeout", "30"),
        ("expiration_timeout", 0),
        ("expiration_timeout", -0.1),
        ("expiration_timeout", float("nan")),
        ("expiration_timeout", float("inf")),
        ("max_active_flows", 0),
        ("max_active_flows", -1),
        ("max_active_flows", True),
        ("max_active_flows", 1.0),
        ("max_completed_flows", 0),
        ("max_completed_flows", -1),
        ("max_completed_flows", True),
        ("max_expired_flows", 0),
        ("max_expired_flows", -1),
        ("max_expired_flows", True),
    ],
)
def test_validation_des_parametres(parameter, value):
    with pytest.raises((TypeError, ValueError)):
        FlowGenerator(**{parameter: value})


def test_expiration_inferieure_a_idle_refusee():
    with pytest.raises(ValueError, match="expiration_timeout"):
        FlowGenerator(idle_timeout=10, expiration_timeout=5)


def test_cle_de_flux_canonique_et_symetrique():
    generator = FlowGenerator()
    forward = make_packet(
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        src_port=50000,
        dst_port=443,
    )
    backward = reverse_packet(forward)

    key = key_for(generator, forward)
    assert key == key_for(generator, backward)
    assert key == FlowKey.from_endpoints(
        6,
        FlowEndpoint("8.8.8.8", 443),
        FlowEndpoint("10.0.0.1", 50000),
    )
    assert key.endpoint_a == FlowEndpoint("10.0.0.1", 50000)
    assert key.endpoint_b == FlowEndpoint("8.8.8.8", 443)


def test_ports_absents_acceptes_pour_icmp():
    generator = FlowGenerator()
    packet = make_packet(
        protocol=1, src_port=None, dst_port=None, tcp_flags=None
    )

    snapshot = generator.ingest_packet(packet)

    assert snapshot is not None
    assert snapshot.key == key_for(generator, packet)
    assert snapshot.forward_endpoint == FlowEndpoint("10.0.0.1", None)
    assert generator.get_statistics()["accepted_packets"] == 1


@pytest.mark.parametrize("protocol", [6, 17])
def test_ports_obligatoires_pour_tcp_et_udp(protocol):
    generator = FlowGenerator()
    packet = make_packet(protocol=protocol, src_port=None, dst_port=None)

    assert generator.ingest_packet(packet) is None
    stats = generator.get_statistics()
    assert stats["malformed_packets"] == 1
    assert stats["accepted_packets"] == 0
    assert stats["tracked_flows"] == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"timestamp": float("nan")},
        {"timestamp": float("inf")},
        {"timestamp": -0.1},
        {"timestamp": True},
        {"timestamp": "10"},
        {"src_ip": ""},
        {"src_ip": "   "},
        {"src_ip": None},
        {"dst_ip": 123},
        {"protocol": None},
        {"protocol": -1},
        {"protocol": 256},
        {"protocol": True},
        {"protocol": 6.0},
        {"src_port": None},
        {"dst_port": None},
        {"src_port": -1},
        {"src_port": 65_536},
        {"dst_port": 65_536},
        {"src_port": True},
        {"dst_port": 443.0},
        {"packet_length": -1},
        {"packet_length": 1.5},
        {"packet_length": True},
        {"tcp_flags": -1},
        {"tcp_flags": 512},
        {"tcp_flags": True},
        {"tcp_flags": 1.5},
    ],
)
def test_paquets_malformes_rejetes(overrides):
    generator = FlowGenerator()
    packet = make_packet(**overrides)

    assert generator.ingest_packet(packet) is None
    stats = generator.get_statistics()
    assert stats["malformed_packets"] == 1
    assert stats["accepted_packets"] == 0
    assert stats["tracked_flows"] == 0


def test_objet_non_packet_metadata_rejete():
    generator = FlowGenerator()

    assert generator.ingest_packet(object()) is None
    assert generator.ingest_packets([None, make_packet()])[0].total_packets == 1
    stats = generator.get_statistics()
    assert stats["malformed_packets"] == 2
    assert stats["accepted_packets"] == 1


def test_flow_key_for_packet_leve_une_erreur_sur_paquet_invalide():
    generator = FlowGenerator()
    with pytest.raises(ValueError):
        generator.flow_key_for_packet(make_packet(src_ip=""))
    with pytest.raises(TypeError):
        generator.flow_key_for_packet("paquet")


def test_agregation_bidirectionnelle_et_statistiques():
    generator = FlowGenerator()
    forward = make_packet(timestamp=10.0, packet_length=60, tcp_flags=0x02)
    backward = reverse_packet(
        forward, timestamp=12.0, packet_length=100, tcp_flags=0x12
    )
    forward_2 = make_packet(
        timestamp=15.0, packet_length=80, tcp_flags=0x18
    )

    first = generator.ingest_packet(forward)
    assert first.state is FlowState.ACTIVE
    assert first.total_packets == 1
    assert first.forward_packets == 1
    assert first.backward_packets == 0
    assert first.forward_endpoint == FlowEndpoint("10.0.0.1", 50000)
    assert first.backward_endpoint == FlowEndpoint("8.8.8.8", 443)

    second = generator.ingest_packet(backward)
    assert second.key == first.key
    assert second.total_packets == 2
    assert second.forward_packets == 1
    assert second.backward_packets == 1
    assert second.total_bytes == 160
    assert second.forward_bytes == 60
    assert second.backward_bytes == 100

    snapshot = generator.ingest_packet(forward_2)
    assert isinstance(snapshot, FlowSnapshot)
    assert snapshot.total_packets == 3
    assert snapshot.forward_packets == 2
    assert snapshot.backward_packets == 1
    assert snapshot.total_bytes == 240
    assert snapshot.forward_bytes == 140
    assert snapshot.backward_bytes == 100
    assert snapshot.start_timestamp == 10.0
    assert snapshot.last_activity_timestamp == 15.0
    assert snapshot.duration_seconds == 5.0

    assert snapshot.packet_lengths == PacketLengthStats(
        count=3,
        total=240,
        min=60,
        max=100,
        mean=pytest.approx(80.0),
        std=pytest.approx(math.sqrt(800 / 3)),
        variance=pytest.approx(800 / 3),
    )
    assert snapshot.forward_packet_lengths.count == 2
    assert snapshot.forward_packet_lengths.total == 140
    assert snapshot.forward_packet_lengths.min == 60
    assert snapshot.forward_packet_lengths.max == 80
    assert snapshot.forward_packet_lengths.mean == pytest.approx(70.0)
    assert snapshot.forward_packet_lengths.variance == pytest.approx(100.0)
    assert snapshot.forward_packet_lengths.std == pytest.approx(10.0)
    assert snapshot.backward_packet_lengths == PacketLengthStats(
        count=1,
        total=100,
        min=100,
        max=100,
        mean=100.0,
        std=0.0,
        variance=0.0,
    )

    assert snapshot.flow_iat.count == 2
    assert snapshot.flow_iat.total == pytest.approx(5.0)
    assert snapshot.flow_iat.min == pytest.approx(2.0)
    assert snapshot.flow_iat.max == pytest.approx(3.0)
    assert snapshot.flow_iat.mean == pytest.approx(2.5)
    assert snapshot.flow_iat.variance == pytest.approx(0.25)
    assert snapshot.flow_iat.std == pytest.approx(0.5)
    assert snapshot.forward_iat == IatStats(
        count=1,
        total=5.0,
        min=5.0,
        max=5.0,
        mean=5.0,
        std=0.0,
        variance=0.0,
    )
    assert snapshot.backward_iat.count == 0
    assert snapshot.backward_iat.total == 0.0
    assert snapshot.backward_iat.min is None
    assert snapshot.backward_iat.max is None

    assert snapshot.forward_tcp_flags == TcpFlagCounts(syn=1, ack=1, psh=1)
    assert snapshot.backward_tcp_flags == TcpFlagCounts(syn=1, ack=1)
    assert snapshot.tcp_flags == TcpFlagCounts(syn=2, ack=2, psh=1)
    assert generator.get_statistics()["tracked_flows"] == 1


def test_comptage_des_drapeaux_tcp_par_direction_et_cwr():
    generator = FlowGenerator()
    forward = make_packet(timestamp=1.0, tcp_flags=0x12)
    generator.ingest_packet(forward)
    generator.ingest_packet(
        make_packet(timestamp=2.0, tcp_flags=0x08 | 0x20 | 0x40 | 0x80 | 0x100)
    )
    snapshot = generator.ingest_packet(
        reverse_packet(forward, timestamp=3.0, tcp_flags=0x11)
    )

    assert snapshot.forward_tcp_flags == TcpFlagCounts(
        syn=1,
        psh=1,
        ack=1,
        urg=1,
        ece=1,
        cwr=1,
        ns=1,
    )
    assert snapshot.forward_tcp_flags.cwe == 1
    assert snapshot.backward_tcp_flags == TcpFlagCounts(fin=1, ack=1)
    combined = snapshot.tcp_flags
    assert combined.fin == 1
    assert combined.syn == 1
    assert combined.psh == 1
    assert combined.ack == 2
    assert combined.urg == 1
    assert combined.ece == 1
    assert combined.cwr == 1
    assert combined.ns == 1
    assert combined.cwe == 1


def test_drapeaux_ignores_pour_un_protocole_non_tcp():
    generator = FlowGenerator()
    packet = make_packet(
        protocol=17,
        src_port=53000,
        dst_port=53,
        tcp_flags=0x04 | 0x01,
    )

    snapshot = generator.ingest_packet(packet)

    assert snapshot is not None
    assert snapshot.forward_tcp_flags == TcpFlagCounts()
    assert snapshot.state is FlowState.ACTIVE
    assert generator.get_completed_flows() == []


def test_separation_des_flux_par_tuple_et_protocole():
    generator = FlowGenerator()
    base = make_packet(src_port=50000, dst_port=443, protocol=6)
    other_port = make_packet(src_port=50001, dst_port=443, protocol=6)
    other_protocol = make_packet(src_port=50000, dst_port=443, protocol=17)
    other_ip = make_packet(dst_ip="1.1.1.1", dst_port=443, protocol=6)

    snapshots = generator.ingest_packets(
        [base, other_port, other_protocol, other_ip]
    )

    assert len(snapshots) == 4
    assert len({snapshot.key for snapshot in snapshots}) == 4
    assert all(snapshot.total_packets == 1 for snapshot in snapshots)
    assert generator.get_statistics()["tracked_flows"] == 4


def test_ingest_packets_retourne_un_instantane_par_paquet_valide():
    generator = FlowGenerator()
    packet = make_packet()

    snapshots = generator.ingest_packets([packet, None, packet, "invalide"])

    assert [snapshot.total_packets for snapshot in snapshots] == [1, 2]
    stats = generator.get_statistics()
    assert stats["accepted_packets"] == 2
    assert stats["malformed_packets"] == 2


def test_cycle_idle_puis_expiration():
    generator = FlowGenerator(idle_timeout=5, expiration_timeout=20)
    packet = make_packet(timestamp=100.0)
    generator.ingest_packet(packet)
    key = key_for(generator, packet)

    result = generator.expire_flows(now=104.999)
    assert isinstance(result, FlowExpirationResult)
    assert result.idle_count == 0
    assert result.expired_count == 0
    assert generator.get_active_flows()[0].state is FlowState.ACTIVE

    result = generator.expire_flows(now=105.0)
    assert result.idle_count == 1
    assert result.expired_count == 0
    assert result.idle_flows[0].state is FlowState.IDLE
    stats = generator.get_statistics()
    assert stats["active_flows"] == 0
    assert stats["idle_flows"] == 1
    assert stats["idle_transitions_total"] == 1

    result = generator.expire_flows(now=110.0)
    assert result.idle_count == 1
    assert result.expired_count == 0
    assert generator.get_statistics()["idle_transitions_total"] == 1

    result = generator.expire_flows(now=120.0)
    assert result.idle_count == 0
    assert result.expired_count == 1
    assert result.expired_flows[0].state is FlowState.EXPIRED
    assert generator.get_active_flows() == []
    assert generator.get_completed_flows() == []
    archived = generator.get_expired_flows()
    assert len(archived) == 1
    assert archived[0].key == key
    assert archived[0].state is FlowState.EXPIRED
    stats = generator.get_statistics()
    assert stats["tracked_flows"] == 0
    assert stats["expired_flows"] == 1
    assert stats["expired_flows_total"] == 1
    assert generator.get_flow(key) == archived[0]


def test_un_paquet_reactive_un_flux_idle_et_reinitialise_son_activite():
    generator = FlowGenerator(idle_timeout=5, expiration_timeout=20)
    generator.ingest_packet(make_packet(timestamp=100.0))
    generator.expire_flows(now=105.0)
    assert generator.get_active_flows()[0].state is FlowState.IDLE

    reactivated = generator.ingest_packet(make_packet(timestamp=107.0))
    assert reactivated.state is FlowState.ACTIVE
    assert reactivated.total_packets == 2
    assert reactivated.last_activity_timestamp == 107.0

    result = generator.expire_flows(now=111.999)
    assert result.idle_count == 0
    result = generator.expire_flows(now=112.0)
    assert result.idle_count == 1
    assert result.idle_flows[0].state is FlowState.IDLE
    assert generator.get_statistics()["idle_transitions_total"] == 2


def test_delai_d_expiration_utilise_le_timestamp_le_plus_recent():
    generator = FlowGenerator(idle_timeout=5, expiration_timeout=20)
    generator.ingest_packet(make_packet(timestamp=100.0))
    generator.ingest_packet(make_packet(timestamp=90.0))

    snapshot = generator.get_active_flows()[0]
    assert snapshot.last_activity_timestamp == 100.0
    assert generator.expire_flows(now=104.0).idle_count == 0


def test_validation_du_parametre_now():
    generator = FlowGenerator()
    for invalid in (-1, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            generator.expire_flows(now=invalid)
    with pytest.raises(TypeError):
        generator.expire_flows(now="maintenant")
    with pytest.raises(TypeError):
        generator.expire_flows(now=True)


def test_rst_tcp_complete_immediatement_le_flux():
    generator = FlowGenerator()
    forward = make_packet(timestamp=10.0, tcp_flags=0x02)
    backward = reverse_packet(forward, timestamp=11.0, tcp_flags=0x14)
    generator.ingest_packet(forward)

    snapshot = generator.ingest_packet(backward)

    assert snapshot.state is FlowState.COMPLETED
    assert snapshot.total_packets == 2
    assert snapshot.tcp_flags.rst == 1
    assert generator.get_active_flows() == []
    completed = generator.get_completed_flows()
    assert len(completed) == 1
    assert completed[0].key == snapshot.key
    stats = generator.get_statistics()
    assert stats["active_flows"] == 0
    assert stats["completed_flows"] == 1
    assert stats["completed_flows_total"] == 1


def test_fin_dans_les_deux_sens_complete_le_flux_tcp():
    generator = FlowGenerator()
    forward = make_packet(timestamp=10.0, tcp_flags=0x11)
    backward = reverse_packet(forward, timestamp=11.0, tcp_flags=0x11)
    generator.ingest_packet(forward)
    assert generator.get_active_flows()[0].state is FlowState.ACTIVE

    still_open = generator.ingest_packet(
        make_packet(timestamp=12.0, tcp_flags=0x11)
    )
    assert still_open.state is FlowState.ACTIVE
    assert generator.get_completed_flows() == []

    snapshot = generator.ingest_packet(backward)
    assert snapshot.state is FlowState.COMPLETED
    assert snapshot.forward_tcp_flags.fin == 2
    assert snapshot.backward_tcp_flags.fin == 1
    assert generator.get_active_flows() == []
    assert len(generator.get_completed_flows()) == 1


def test_fin_unidirectionnel_ne_complete_pas_le_flux():
    generator = FlowGenerator()
    snapshot = generator.ingest_packet(make_packet(tcp_flags=0x01))

    assert snapshot.state is FlowState.ACTIVE
    assert generator.get_completed_flows() == []


def test_nouveau_flux_apres_completion_avec_le_meme_tuple():
    generator = FlowGenerator()
    forward = make_packet(timestamp=10.0, tcp_flags=0x02)
    backward = reverse_packet(forward, timestamp=11.0, tcp_flags=0x04)
    generator.ingest_packet(forward)
    old = generator.ingest_packet(backward)
    assert old.state is FlowState.COMPLETED

    new = generator.ingest_packet(
        make_packet(timestamp=20.0, packet_length=90, tcp_flags=0x02)
    )

    assert new.state is FlowState.ACTIVE
    assert new.total_packets == 1
    assert new.key == old.key
    assert generator.get_flow(new.key) == new
    completed = generator.get_completed_flows()
    assert len(completed) == 1
    assert completed[0] == old
    stats = generator.get_statistics()
    assert stats["tracked_flows"] == 1
    assert stats["completed_flows"] == 1
    assert stats["completed_flows_total"] == 1


def test_completion_manuelle_et_cle_invalide():
    generator = FlowGenerator()
    packet = make_packet()
    generator.ingest_packet(packet)
    key = key_for(generator, packet)

    snapshot = generator.complete_flow(key)

    assert snapshot.state is FlowState.COMPLETED
    assert generator.complete_flow(key) is None
    assert generator.get_completed_flows() == [snapshot]
    with pytest.raises(TypeError):
        generator.complete_flow("cle")


def test_consignation_et_filtrage_par_etats():
    generator = FlowGenerator(idle_timeout=5, expiration_timeout=10)
    expiring = make_packet(timestamp=90.0, src_port=40001)
    active = make_packet(timestamp=100.0, src_port=40002)
    completed = make_packet(timestamp=100.0, src_port=40003, tcp_flags=0x02)
    generator.ingest_packet(expiring)
    generator.ingest_packet(active)
    generator.ingest_packets(
        [
            completed,
            reverse_packet(completed, timestamp=100.5, tcp_flags=0x04),
        ]
    )
    generator.expire_flows(now=101.0)

    all_flows = generator.get_flows()
    assert len(all_flows) == 3
    assert {snapshot.state for snapshot in all_flows} == {
        FlowState.ACTIVE,
        FlowState.COMPLETED,
        FlowState.EXPIRED,
    }
    assert generator.get_flows(FlowState.ACTIVE)[0].key == key_for(
        generator, active
    )
    assert generator.get_flows("completed")[0].key == key_for(
        generator, completed
    )
    assert generator.get_flows({FlowState.ACTIVE, FlowState.COMPLETED}) == (
        generator.get_flows(FlowState.ACTIVE)
        + generator.get_flows(FlowState.COMPLETED)
    )
    assert generator.get_flows([FlowState.EXPIRED])[0].key == key_for(
        generator, expiring
    )
    assert generator.get_flows(FlowState.IDLE) == []
    assert generator.get_flows([]) == []
    with pytest.raises(ValueError):
        generator.get_flows("INCONNU")
    with pytest.raises(TypeError):
        generator.get_flows(123)
    with pytest.raises(TypeError):
        generator.get_flows([1])
    with pytest.raises(TypeError):
        generator.get_flow("cle")


def test_recuperation_et_vidage_des_archives():
    generator = FlowGenerator()
    forward = make_packet(tcp_flags=0x02)
    generator.ingest_packet(forward)
    generator.ingest_packet(
        reverse_packet(forward, tcp_flags=0x04)
    )
    assert generator.get_active_flows() == []

    completed = generator.get_completed_flows()
    assert len(completed) == 1
    assert len(generator.get_completed_flows()) == 1
    assert generator.drain_completed_flows() == completed
    assert generator.get_completed_flows() == []
    assert generator.drain_completed_flows() == []
    assert generator.get_expired_flows() == []
    assert generator.drain_expired_flows() == []

    expired_packet = make_packet(timestamp=1.0, src_port=41000)
    generator.ingest_packet(expired_packet)
    generator.expire_flows(now=1_000.0)
    expired = generator.get_expired_flows(clear=True)
    assert len(expired) == 1
    assert generator.get_expired_flows() == []


def test_eviction_lru_des_flux_actifs_vers_archive_expiree():
    generator = FlowGenerator(max_active_flows=2, max_expired_flows=5)
    first = make_packet(timestamp=1.0, src_port=42001)
    second = make_packet(timestamp=2.0, src_port=42002)
    third = make_packet(timestamp=4.0, src_port=42003)
    generator.ingest_packet(first)
    generator.ingest_packet(second)
    generator.ingest_packet(make_packet(timestamp=3.0, src_port=42001))

    snapshot = generator.ingest_packet(third)

    assert snapshot.total_packets == 1
    active_keys = {flow.key for flow in generator.get_active_flows()}
    assert active_keys == {key_for(generator, first), key_for(generator, third)}
    expired = generator.get_expired_flows()
    assert len(expired) == 1
    assert expired[0].key == key_for(generator, second)
    assert expired[0].state is FlowState.EXPIRED
    stats = generator.get_statistics()
    assert stats["tracked_flows"] == 2
    assert stats["evicted_flows_total"] == 1
    assert stats["expired_flows_total"] == 1
    assert stats["expired_flows"] == 1


def test_archive_completed_bornee():
    generator = FlowGenerator(max_completed_flows=2)
    keys = []
    for index in range(3):
        forward = make_packet(timestamp=float(index), src_port=43000 + index)
        keys.append(key_for(generator, forward))
        generator.ingest_packets(
            [
                forward,
                reverse_packet(
                    forward,
                    timestamp=float(index) + 0.5,
                    tcp_flags=0x04,
                ),
            ]
        )

    completed = generator.get_completed_flows()
    assert [snapshot.key for snapshot in completed] == keys[-2:]
    stats = generator.get_statistics()
    assert stats["completed_flows"] == 2
    assert stats["completed_flows_total"] == 3


def test_archive_expiree_bornee():
    generator = FlowGenerator(
        idle_timeout=5,
        expiration_timeout=10,
        max_expired_flows=2,
    )
    keys = []
    for index in range(3):
        packet = make_packet(timestamp=10.0, src_port=44000 + index)
        keys.append(key_for(generator, packet))
        generator.ingest_packet(packet)

    result = generator.expire_flows(now=20.0)

    assert result.expired_count == 3
    expired = generator.get_expired_flows()
    assert [snapshot.key for snapshot in expired] == keys[-2:]
    stats = generator.get_statistics()
    assert stats["expired_flows"] == 2
    assert stats["expired_flows_total"] == 3
    assert stats["tracked_flows"] == 0


def test_consommation_d_une_file_de_capture_factice():
    class FakeCaptureService:
        def __init__(self, packets):
            self.packets = list(packets)
            self.calls = []

        def drain_packets(self, max_packets=None):
            self.calls.append(max_packets)
            if max_packets is None:
                selected = self.packets[:]
                self.packets.clear()
                return selected
            selected = self.packets[:max_packets]
            del self.packets[:max_packets]
            return selected

    generator = FlowGenerator()
    packets = [
        make_packet(timestamp=1.0, src_port=45000),
        make_packet(timestamp=2.0, src_port=45001),
        make_packet(timestamp=3.0, src_port=45002),
    ]
    service = FakeCaptureService(packets)

    snapshots = generator.consume_capture_packets(service, max_packets=2)
    assert len(snapshots) == 2
    assert service.calls == [2]
    snapshots = generator.consume_capture_packets(service)
    assert len(snapshots) == 1
    assert service.calls == [2, None]
    assert generator.consume_capture_packets(service) == []
    assert service.calls == [2, None, None]
    assert generator.get_statistics()["accepted_packets"] == 3


def test_consommation_capture_valide_service_et_limite():
    generator = FlowGenerator()
    with pytest.raises(TypeError, match="drain_packets"):
        generator.consume_capture_packets(object())
    with pytest.raises(ValueError, match="max_packets"):
        generator.consume_capture_packets(object(), max_packets=0)
    with pytest.raises(TypeError, match="max_packets"):
        generator.consume_capture_packets(object(), max_packets=True)


def test_ingestion_concurrente_de_plusieurs_flux():
    generator = FlowGenerator()
    barrier = threading.Barrier(8)

    def worker(worker_id):
        barrier.wait()
        for index in range(100):
            generator.ingest_packet(
                make_packet(
                    timestamp=float(index),
                    src_port=46000 + worker_id,
                    packet_length=60 + index,
                )
            )
        return worker_id

    with ThreadPoolExecutor(max_workers=8) as executor:
        assert sorted(executor.map(worker, range(8))) == list(range(8))

    active = generator.get_active_flows()
    assert len(active) == 8
    assert all(snapshot.total_packets == 100 for snapshot in active)
    stats = generator.get_statistics()
    assert stats["accepted_packets"] == 800
    assert stats["malformed_packets"] == 0
    assert stats["tracked_flows"] == 8


def test_lecture_concurrente_pendant_ingestion():
    generator = FlowGenerator()
    stop = threading.Event()
    observed_sizes = []

    def reader():
        while not stop.is_set():
            observed_sizes.append(len(generator.get_active_flows()))
            generator.get_flows()
            generator.get_statistics()

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        generator.ingest_packets(
            [make_packet(timestamp=float(i), src_port=47000 + i) for i in range(100)]
        )
    finally:
        stop.set()
        thread.join(timeout=2)

    assert not thread.is_alive()
    assert observed_sizes
    assert len(generator.get_active_flows()) == 100


def test_snapshot_et_instantanes_sont_immuables():
    generator = FlowGenerator()
    snapshot = generator.ingest_packet(make_packet())

    with pytest.raises(AttributeError):
        snapshot.total_packets = 99
    with pytest.raises(AttributeError):
        snapshot.forward_tcp_flags.syn = 99
    stats = generator.get_statistics()
    json.dumps(stats)
