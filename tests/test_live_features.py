"""Tests de l'extraction CICFlowMeter compatible (Phases 2.5 et 3)."""
from __future__ import annotations

import math
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import FEATURES

from live_features import (
    ALL_FEATURE_COLUMNS,
    CICFlowFeatureGenerator,
    CICPacketMetadata,
    EXTRA_FEATURE_COLUMNS,
    FEATURE_COLUMNS,
    FlowRecordReason,
    format_timestamp,
)


def packet(
    ts=1_000_000,
    *,
    src="10.0.0.1",
    dst="8.8.8.8",
    sport=50000,
    dport=443,
    proto=6,
    payload=0,
    header=20,
    window=64240,
    flags=0,
):
    return CICPacketMetadata(
        timestamp_us=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol=proto,
        payload_bytes=payload,
        header_bytes=header,
        tcp_window=window,
        tcp_flags=flags,
    )


def reverse(pkt, ts=None, **overrides):
    values = {
        "ts": pkt.timestamp_us if ts is None else ts,
        "src": pkt.dst_ip,
        "dst": pkt.src_ip,
        "sport": pkt.dst_port,
        "dport": pkt.src_port,
        "proto": pkt.protocol,
        "payload": pkt.payload_bytes,
        "header": pkt.header_bytes,
        "window": pkt.tcp_window,
        "flags": pkt.tcp_flags,
    }
    values.update(overrides)
    return packet(**values)


def emit_single(generator, packets):
    emitted = generator.ingest_packets(packets)
    emitted.extend(generator.flush())
    assert len(emitted) == 1
    return emitted[0]


def test_schema_exact_et_ordre_du_modele():
    assert FEATURE_COLUMNS == FEATURES
    assert len(FEATURE_COLUMNS) == 76
    assert EXTRA_FEATURE_COLUMNS == ["Flow Bytes/s", "Flow Packets/s"]
    assert ALL_FEATURE_COLUMNS == FEATURE_COLUMNS + EXTRA_FEATURE_COLUMNS
    assert len(set(FEATURE_COLUMNS)) == 76


def test_validation_des_parametres_du_generateur():
    for kwargs in (
        {"flow_timeout": 0},
        {"flow_timeout": -1},
        {"flow_timeout": float("nan")},
        {"flow_timeout": float("inf")},
        {"flow_timeout": True},
        {"activity_timeout": "5"},
        {"max_active_flows": 0},
        {"max_active_flows": -1},
        {"max_active_flows": True},
        {"max_completed_records": 0},
    ):
        with pytest.raises((TypeError, ValueError)):
            CICFlowFeatureGenerator(**kwargs)
    with pytest.raises(ValueError, match="activity_timeout"):
        CICFlowFeatureGenerator(flow_timeout=5, activity_timeout=5)


def test_premier_paquet_double_dans_longueur_de_flux_et_ecart_type_echantillon():
    generator = CICFlowFeatureGenerator()
    record = emit_single(
        generator,
        [
            packet(1_000_000, payload=10, flags=0x02),
            packet(1_200_000, payload=20, flags=0x10),
            reverse(packet(1_000_000), ts=1_400_000, payload=5, flags=0x10),
        ],
    )
    f = record.features
    assert f["Total Fwd Packets"] == 2
    assert f["Total Backward Packets"] == 1
    assert f["Total Length of Fwd Packets"] == 30
    assert f["Total Length of Bwd Packets"] == 5
    assert f["Flow Duration"] == 400_000
    assert f["Fwd Packet Length Mean"] == 15.0
    assert f["Fwd Packet Length Std"] == pytest.approx(math.sqrt(50))
    assert f["Bwd Packet Length Mean"] == 5.0
    assert f["Bwd Packet Length Std"] == 0.0
    # Longueurs de flux : premier paquet compté deux fois : [10, 10, 20, 5]
    assert f["Packet Length Mean"] == pytest.approx(11.25)
    assert f["Packet Length Variance"] == pytest.approx(
        ((10 - 11.25) ** 2 * 2 + (20 - 11.25) ** 2 + (5 - 11.25) ** 2) / 3
    )
    assert f["Average Packet Size"] == pytest.approx(45 / 3)
    assert f["Average Packet Size"] == pytest.approx(
        f["Packet Length Mean"] * (3 + 1) / 3
    )
    assert f["Min Packet Length"] == 5
    assert f["Max Packet Length"] == 20
    assert f["Fwd Header Length"] == 40
    assert f["Fwd Header Length.1"] == 40
    assert f["Bwd Header Length"] == 20
    assert f["Subflow Fwd Packets"] == 2
    assert f["Subflow Bwd Packets"] == 1
    assert f["Subflow Fwd Bytes"] == 30
    assert f["Subflow Bwd Bytes"] == 5
    assert f["Flow IAT Mean"] == pytest.approx(200_000)
    assert f["Flow IAT Std"] == pytest.approx(0.0)
    assert f["Flow IAT Max"] == 200_000
    assert f["Flow IAT Min"] == 200_000
    assert f["Fwd IAT Total"] == 200_000
    assert f["Fwd IAT Mean"] == 200_000
    assert f["Fwd IAT Std"] == 0.0
    assert f["Bwd IAT Total"] == 0
    assert f["Fwd Packets/s"] == pytest.approx(2 / 0.4)
    assert f["Bwd Packets/s"] == pytest.approx(1 / 0.4)
    assert f["Flow Bytes/s"] == pytest.approx(35 / 0.4)
    assert f["Flow Packets/s"] == pytest.approx(3 / 0.4)


def test_un_seul_paquet_forward_payload_est_actif():
    record = emit_single(
        CICFlowFeatureGenerator(), [packet(payload=80), packet(1_100_000, payload=0)]
    )
    assert record.features["act_data_pkt_fwd"] == 1


def test_drapeaux_directionnels_premier_paquet_et_indicateurs_globaux():
    generator = CICFlowFeatureGenerator()
    record = emit_single(
        generator,
        [
            packet(1_000_000, flags=0x02 | 0x08 | 0x20, window=1000),
            packet(1_100_000, flags=0x10),
            reverse(packet(1_000_000), ts=1_200_000, flags=0x10 | 0x08, window=2000),
            reverse(packet(1_000_000), ts=1_300_000, flags=0x01 | 0x10, window=3000),
        ],
    )
    f = record.features
    assert f["Fwd PSH Flags"] == 1
    assert f["Fwd URG Flags"] == 1
    assert f["Bwd PSH Flags"] == 0
    assert f["Bwd URG Flags"] == 0
    for name in (
        "FIN Flag Count",
        "SYN Flag Count",
        "PSH Flag Count",
        "ACK Flag Count",
        "URG Flag Count",
    ):
        assert f[name] == 1
    assert f["RST Flag Count"] == 0
    assert f["CWE Flag Count"] == 0
    assert f["ECE Flag Count"] == 0
    assert f["Init_Win_bytes_forward"] == 1000
    assert f["Init_Win_bytes_backward"] == 3000


def test_second_paquet_forward_ne_modifie_pas_drapeaux_directionnels():
    record = emit_single(
        CICFlowFeatureGenerator(),
        [packet(1_000_000, flags=0x02), packet(1_100_000, flags=0x08 | 0x20)],
    )
    assert record.features["Fwd PSH Flags"] == 0
    assert record.features["Fwd URG Flags"] == 0
    assert record.features["PSH Flag Count"] == 1
    assert record.features["URG Flag Count"] == 1


def test_ratio_down_up_utilise_division_entiere():
    generator = CICFlowFeatureGenerator()
    base = packet(1_000_000)
    record = emit_single(
        generator,
        [
            base,
            packet(1_010_000),
            reverse(base, ts=1_020_000),
            reverse(base, ts=1_030_000),
            reverse(base, ts=1_040_000),
        ],
    )
    assert record.features["Total Fwd Packets"] == 2
    assert record.features["Total Backward Packets"] == 3
    assert record.features["Down/Up Ratio"] == 1


def test_udp_et_icmp_sentinelles():
    generator = CICFlowFeatureGenerator()
    udp = packet(1_000_000, proto=17, header=8, window=-1)
    record = emit_single(
        generator,
        [udp, reverse(udp, ts=1_100_000, header=8, window=-1)],
    )
    f = record.features
    assert f["Init_Win_bytes_forward"] == -1
    assert f["Init_Win_bytes_backward"] == -1
    assert f["Fwd Header Length"] == 8
    assert f["Bwd Header Length"] == 8
    assert f["Destination Port"] == 443
    assert f["Flow Duration"] == 100_000

    generator2 = CICFlowFeatureGenerator()
    icmp = packet(2_000_000, proto=0, sport=0, dport=0, header=0, window=-1)
    record2 = emit_single(
        generator2,
        [icmp, reverse(icmp, ts=2_100_000, header=0, window=-1)],
    )
    assert record2.features["Init_Win_bytes_forward"] == -1
    assert record2.features["Init_Win_bytes_backward"] == -1
    assert record2.features["Flow Duration"] == 100_000


def test_statistiques_de_bulk_et_reset_par_direction_opposee():
    generator = CICFlowFeatureGenerator()
    base = packet(1_000_000, payload=100)
    packets = [
        base,
        packet(1_100_000, payload=100),
        packet(1_200_000, payload=100),
        packet(1_300_000, payload=100),
    ]
    record = emit_single(generator, packets)
    f = record.features
    assert f["Fwd Avg Bytes/Bulk"] == 400
    assert f["Fwd Avg Packets/Bulk"] == 4
    assert f["Fwd Avg Bulk Rate"] == 1333
    assert f["Bwd Avg Bytes/Bulk"] == 0

    generator2 = CICFlowFeatureGenerator()
    base2 = packet(1_000_000, payload=100)
    record2 = emit_single(
        generator2,
        [
            base2,
            reverse(base2, ts=1_100_000, payload=10),
            packet(1_200_000, payload=100),
            packet(1_300_000, payload=100),
            packet(1_400_000, payload=100),
            packet(1_500_000, payload=100),
        ],
    )
    # Un paquet inverse entre les deux blocs empêche de comptabiliser les deux
    # premiers paquets comme un bulk de 4.
    assert record2.features["Fwd Avg Bytes/Bulk"] == 400
    assert record2.features["Fwd Avg Packets/Bulk"] == 4


def test_activities_et_idle_avec_seuil_de_5_secondes():
    generator = CICFlowFeatureGenerator()
    base = packet(1_000_000)
    record = emit_single(
        generator,
        [
            base,
            packet(3_000_000),
            packet(4_000_000),
            packet(11_000_000),
            packet(14_000_000),
        ],
    )
    f = record.features
    assert f["Active Mean"] == pytest.approx(3_000_000)
    assert f["Active Max"] == 3_000_000
    assert f["Active Min"] == 3_000_000
    assert f["Idle Mean"] == pytest.approx(7_000_000)
    assert f["Idle Max"] == 7_000_000
    assert f["Idle Min"] == 7_000_000


def test_expiration_et_eviction_et_demarrage_de_nouveau_flux():
    generator = CICFlowFeatureGenerator(flow_timeout=10, activity_timeout=2)
    base = packet(1_000_000)
    emitted = generator.ingest_packets([base, packet(2_000_000), packet(12_000_001)])
    assert len(emitted) == 1
    assert emitted[0].reason is FlowRecordReason.TIMEOUT
    assert emitted[0].features["Total Fwd Packets"] == 2
    assert generator.get_active_count() == 1

    expired = generator.ingest_packets([packet(30_000_000)])
    # Le flux d'un seul paquet n'est jamais émis.
    assert expired == []
    assert generator.get_statistics()["dropped_single_packet_flows"] >= 1

    timeout_emit = generator.expire(45_000_001)
    assert timeout_emit == []
    assert generator.flush() == []
    assert generator.get_active_count() == 0


def test_expire_emet_les_flux_multi_paquets():
    generator = CICFlowFeatureGenerator(flow_timeout=10, activity_timeout=2)
    base = packet(1_000_000)
    assert generator.ingest_packets([base, packet(2_000_000)]) == []
    emitted = generator.expire(12_000_001)
    assert [r.reason for r in emitted] == [FlowRecordReason.EXPIRED]
    assert emitted[0].features["Total Fwd Packets"] == 2


def test_eviction_lru():
    generator = CICFlowFeatureGenerator(max_active_flows=2)
    base_a = packet(1_000_000, src="10.0.0.1")
    base_b = packet(1_000_000, src="10.0.0.2")
    base_c = packet(1_000_000, src="10.0.0.3")
    generator.ingest_packets([base_a, packet(1_100_000, src="10.0.0.1")])
    generator.ingest_packets([base_b])
    emitted = generator.ingest_packets([base_c])
    assert len(emitted) == 1
    assert emitted[0].reason is FlowRecordReason.EVICTED
    assert emitted[0].features["Total Fwd Packets"] == 2
    # Le flux B n'avait qu'un paquet : il est supprimé silencieusement.
    generator.ingest_packets([packet(1_200_000, src="10.0.0.4")])
    assert generator.get_statistics()["active_flows"] == 2
    assert generator.get_statistics()["dropped_single_packet_flows"] == 1


def test_fin_des_deux_cotes_et_rst():
    generator = CICFlowFeatureGenerator()
    base = packet(1_000_000, flags=0x02)
    assert generator.ingest_packet(reverse(base, ts=1_100_000, flags=0x12)) == []
    fin_fwd = packet(1_200_000, flags=0x11)
    assert generator.ingest_packet(fin_fwd) == []
    assert generator.ingest_packet(reverse(fin_fwd, ts=1_300_000, flags=0x11))[0].reason is FlowRecordReason.FIN

    gen2 = CICFlowFeatureGenerator()
    base2 = packet(1_000_000, flags=0x02)
    emitted = gen2.ingest_packets(
        [base2, reverse(base2, ts=1_100_000, flags=0x04)]
    )
    assert emitted[0].reason is FlowRecordReason.RST
    assert emitted[0].features["RST Flag Count"] == 1
    assert emitted[0].features["SYN Flag Count"] == 1
    assert emitted[0].features["FIN Flag Count"] == 0


def test_ordre_temporel_et_horodatage_negatif():
    generator = CICFlowFeatureGenerator()
    base = packet(2_000_000)
    record = emit_single(
        generator,
        [base, packet(1_000_000), reverse(base, ts=2_000_000)],
    )
    assert record.features["Flow Duration"] == 0
    assert record.features["Flow IAT Min"] == 0
    assert format_timestamp(record.start_timestamp_us) == "1970-01-01T00:00:02+00:00"


@pytest.mark.parametrize(
    "overrides",
    [
        {"ts": -1},
        {"ts": True},
        {"src": ""},
        {"dst": "   "},
        {"sport": -1},
        {"sport": 65536},
        {"dport": 443.0},
        {"proto": 256},
        {"proto": None},
        {"payload": -1},
        {"payload": True},
        {"header": -1},
        {"window": -2},
        {"window": 70000},
        {"flags": -1},
        {"flags": 0x200},
    ],
)
def test_paquets_malformes_rejetes(overrides):
    generator = CICFlowFeatureGenerator()
    pkt = packet()
    values = {
        "timestamp_us": pkt.timestamp_us,
        "src_ip": pkt.src_ip,
        "dst_ip": pkt.dst_ip,
        "src_port": pkt.src_port,
        "dst_port": pkt.dst_port,
        "protocol": pkt.protocol,
        "payload_bytes": pkt.payload_bytes,
        "header_bytes": pkt.header_bytes,
        "tcp_window": pkt.tcp_window,
        "tcp_flags": pkt.tcp_flags,
    }
    if "ts" in overrides:
        values["timestamp_us"] = overrides["ts"]
    for key in ("src", "dst", "sport", "dport", "proto", "payload", "header", "window", "flags"):
        if key in overrides:
            target = {
                "src": "src_ip",
                "dst": "dst_ip",
                "sport": "src_port",
                "dport": "dst_port",
                "proto": "protocol",
                "payload": "payload_bytes",
                "header": "header_bytes",
                "window": "tcp_window",
                "flags": "tcp_flags",
            }[key]
            values[target] = overrides[key]
    malformed = CICPacketMetadata(**values)
    assert generator.ingest_packet(malformed) == []
    assert generator.get_statistics()["malformed_packets"] == 1
    assert generator.get_statistics()["accepted_packets"] == 0


def test_mauvais_type_de_paquet_rejete():
    generator = CICFlowFeatureGenerator()
    assert generator.ingest_packet(object()) == []
    assert generator.get_statistics()["malformed_packets"] == 1


def test_limites_et_reset_des_emissions_recentes():
    generator = CICFlowFeatureGenerator(max_completed_records=2)
    for index in range(4):
        base = packet(1_000_000, src=f"10.0.0.{index + 1}")
        emit_single(generator, [base, packet(1_100_000, src=base.src_ip)])
    recent = generator.get_recent_emitted()
    assert len(recent) == 2
    assert recent[0].features["Flow Duration"] == 100_000
    assert len(generator.get_recent_emitted(limit=1)) == 1
    assert generator.get_recent_emitted(limit=0) == []
    with pytest.raises(ValueError):
        generator.get_recent_emitted(limit=-1)
    stats = generator.get_statistics()
    assert stats["flows_emitted"] == 4
    assert stats["emitted_by_reason"]["flushed"] == 4
    generator.reset()
    assert generator.get_statistics()["flows_emitted"] == 0
    assert generator.get_recent_emitted() == []


def test_ingestion_concurrente_thread_safe():
    generator = CICFlowFeatureGenerator(max_active_flows=1000)
    def worker(index):
        src = f"10.0.0.{index}"
        base = packet(1_000_000, src=src)
        generator.ingest_packets([base, packet(1_100_000, src=src), packet(1_200_000, src=src)])

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(1, 41)))
    assert generator.get_statistics()["accepted_packets"] == 120
    assert generator.get_active_count() == 40
    emitted = generator.flush()
    assert len(emitted) == 40
    assert generator.get_statistics()["flows_emitted"] == 40


def test_to_row_contient_metadonnees_et_colonnes_modele():
    generator = CICFlowFeatureGenerator()
    record = emit_single(generator, [packet(1_000_000), packet(1_100_000)])
    row = record.to_row()
    assert set(FEATURE_COLUMNS).issubset(row)
    assert set(EXTRA_FEATURE_COLUMNS).issubset(row)
    assert row["Flow ID"] == "10.0.0.1-8.8.8.8-50000-443-6"
    assert row["Src IP"] == "10.0.0.1"
    assert row["Dst IP"] == "8.8.8.8"
    assert row["Protocol"] == 6
    assert row["Timestamp"] == "1970-01-01T00:00:01+00:00"
