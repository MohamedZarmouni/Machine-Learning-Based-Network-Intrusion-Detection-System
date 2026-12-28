"""Tests de l'extraction Scapy enrichie pour CICFlowMeter."""
from __future__ import annotations

import pytest

from cicflow_scapy import CICScapyCaptureBackend, extract_cicflow_packet
from live_features import CICPacketMetadata
from scapy_capture import ScapyCaptureBackend


def test_backend_herite_du_backend_scapy():
    backend = CICScapyCaptureBackend()
    assert isinstance(backend, ScapyCaptureBackend)
    assert isinstance(backend.list_interfaces(), list)


def test_extraction_tcp_avec_options_et_charge():
    scapy_all = pytest.importorskip("scapy.all")
    packet = (
        scapy_all.IP(src="10.0.0.1", dst="8.8.8.8")
        / scapy_all.TCP(sport=50000, dport=443, flags="S", window=8192, options=[("MSS", 1460)])
        / scapy_all.Raw(b"hello")
    )
    packet.time = 1_700_000_000.5
    metadata = extract_cicflow_packet(
        packet,
        ip_cls=scapy_all.IP,
        tcp_cls=scapy_all.TCP,
        udp_cls=scapy_all.UDP,
    )
    assert metadata == CICPacketMetadata(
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


def test_extraction_udp_sans_fenetre():
    scapy_all = pytest.importorskip("scapy.all")
    packet = scapy_all.IP(src="10.0.0.2", dst="1.1.1.1") / scapy_all.UDP(
        sport=5353, dport=53
    ) / scapy_all.Raw(b"abc")
    packet.time = 10
    metadata = extract_cicflow_packet(
        packet, ip_cls=scapy_all.IP, tcp_cls=scapy_all.TCP, udp_cls=scapy_all.UDP
    )
    assert metadata.protocol == 17
    assert metadata.src_port == 5353
    assert metadata.dst_port == 53
    assert metadata.header_bytes == 8
    assert metadata.payload_bytes == 3
    assert metadata.tcp_window == -1
    assert metadata.tcp_flags == 0


def test_extraction_icmp_et_paquet_sans_transport():
    scapy_all = pytest.importorskip("scapy.all")
    packet = scapy_all.IP(src="10.0.0.3", dst="8.8.4.4") / scapy_all.ICMP()
    packet.time = 1
    metadata = extract_cicflow_packet(
        packet, ip_cls=scapy_all.IP, tcp_cls=scapy_all.TCP, udp_cls=scapy_all.UDP
    )
    assert metadata.protocol == 0
    assert metadata.src_port == 0
    assert metadata.dst_port == 0
    assert metadata.header_bytes == 0
    assert metadata.payload_bytes == 0
    assert metadata.tcp_window == -1


def test_extraction_ignore_non_ipv4_et_ip_incomplete():
    scapy_all = pytest.importorskip("scapy.all")
    args = dict(ip_cls=scapy_all.IP, tcp_cls=scapy_all.TCP, udp_cls=scapy_all.UDP)
    assert extract_cicflow_packet(scapy_all.ARP(), **args) is None
    assert extract_cicflow_packet(scapy_all.IPv6(src="::1", dst="::2"), **args) is None
    assert extract_cicflow_packet(object(), **args) is None


def test_extraction_horodatage_absent_utilise_horloge():
    scapy_all = pytest.importorskip("scapy.all")
    packet = scapy_all.IP(src="10.0.0.4", dst="10.0.0.5") / scapy_all.UDP(
        sport=1, dport=2
    )
    del packet.time
    metadata = extract_cicflow_packet(
        packet,
        ip_cls=scapy_all.IP,
        tcp_cls=scapy_all.TCP,
        udp_cls=scapy_all.UDP,
        now=lambda: 42.25,
    )
    assert metadata.timestamp_us == 42_250_000


def test_extraction_tcp_sans_charge_et_sans_options():
    scapy_all = pytest.importorskip("scapy.all")
    packet = scapy_all.IP(src="10.0.0.1", dst="10.0.0.2") / scapy_all.TCP(
        sport=1234, dport=80, flags="SA", window=0
    )
    packet.time = 0
    metadata = extract_cicflow_packet(
        packet, ip_cls=scapy_all.IP, tcp_cls=scapy_all.TCP, udp_cls=scapy_all.UDP
    )
    assert metadata.payload_bytes == 0
    assert metadata.header_bytes == 20
    assert metadata.tcp_window == 0
    assert metadata.tcp_flags == 0x12
