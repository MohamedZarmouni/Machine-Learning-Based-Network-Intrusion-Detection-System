"""Fixtures partagées par les tests (PBI-05).

Les tests n'ont pas besoin d'Internet : on entraîne un tout petit modèle CatBoost
avec les 76 noms de colonnes du vrai modèle, juste pour tester la validation.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from catboost import CatBoostClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "machine_learning"))

from detector import CICFLOWMETER_RENAMES, IntrusionDetector  # noqa: E402

# Les 76 caractéristiques du modèle NIDS-CatBoost, dans son ordre
FEATURES = [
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
assert len(FEATURES) == 76


def _donnees(n=30, seed=0):
    rng = np.random.default_rng(seed)
    df = pd.DataFrame(rng.random((n, len(FEATURES))) * 1000, columns=FEATURES)
    # Le doublon du dataset d'entraînement : même valeurs que "Fwd Header Length"
    df["Fwd Header Length.1"] = df["Fwd Header Length"]
    return df


@pytest.fixture(scope="session")
def detector(tmp_path_factory):
    """Détecteur avec un petit modèle entraîné sur des données aléatoires."""
    X = _donnees(200, seed=1)
    y = (X["Flow Duration"] > 500).astype(int)
    model = CatBoostClassifier(iterations=10, depth=3, verbose=0, random_seed=0)
    model.fit(X, y)
    chemin = tmp_path_factory.mktemp("modele") / "petit_modele.cbm"
    model.save_model(str(chemin))
    return IntrusionDetector(model_path=str(chemin))


@pytest.fixture
def df_modele():
    """CSV avec exactement les noms de colonnes du modèle (ex. CIC-IDS-2017)."""
    return _donnees(30, seed=2)


@pytest.fixture
def df_cicflowmeter(df_modele):
    """CSV au format CICFlowMeter 4.0 : 84 colonnes, noms différents, sans le doublon."""
    inverse = {nouveau: ancien for ancien, nouveau in CICFLOWMETER_RENAMES.items()}
    df = df_modele.drop(columns=["Fwd Header Length.1"]).rename(columns=inverse)
    n = len(df)
    df.insert(0, "Flow ID", [f"10.0.0.{i}-8.8.8.8-1000-443-6" for i in range(n)])
    df.insert(1, "Src IP", "10.0.0.1")
    df.insert(2, "Src Port", 50000)
    df.insert(3, "Dst IP", "8.8.8.8")
    df.insert(5, "Protocol", 6)
    df.insert(6, "Timestamp", "2026-12-09 00:46:00")
    df["Flow Bytes/s"] = 123.4
    df["Flow Packets/s"] = 5.6
    df["Label"] = ""
    return df
