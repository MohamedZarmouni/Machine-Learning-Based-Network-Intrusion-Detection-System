"""Tests d'intégration du pipeline complet (PBI-14).

Enchaîne les modules écrits par l'équipe, comme le fait app.py :
  CSV -> load_csv -> predict (PBI-06/19) -> rank_flows (PBI-09) -> enregistrer_detection (PBI-12)
et le script compare.py (PBI-06), sans Internet (petit modèle local de conftest.py).

Lancer depuis la racine du dépôt :  pytest tests/ -v
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from detector import load_csv
from journal import COLONNES, enregistrer_detection
from ranking import rank_flows

# compare.py est à la racine du dépôt
RACINE = Path(__file__).resolve().parents[1]
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))
import compare  # noqa: E402


def _detecter(detector, chemin_csv):
    """Ce que fait app.py quand on clique sur « Lancer la détection »."""
    data = load_csv(chemin_csv)
    resultats, avertissements = detector.predict(data)
    return resultats, avertissements


# ---------- Détection -> classement -> journal ----------

def test_detection_classement_et_journal(detector, df_modele, tmp_path):
    fichier = tmp_path / "flux.csv"
    df_modele.to_csv(fichier, index=False)
    journal = tmp_path / "journal.csv"

    resultats, _ = _detecter(detector, fichier)
    classes = rank_flows(resultats)
    ligne = enregistrer_detection(fichier.name, resultats, journal)

    # classement : tous les flux, du plus suspect au moins suspect
    assert len(classes) == len(df_modele)
    assert classes["malicious_probability"].is_monotonic_decreasing
    assert classes["malicious_probability"].iloc[0] == resultats["malicious_probability"].max()

    # journal : les totaux correspondent aux résultats
    assert ligne["flux_analyses"] == len(df_modele)
    assert ligne["flux_malicious"] + ligne["flux_benign"] == len(df_modele)
    assert ligne["flux_malicious"] == int((resultats["label"] == 1).sum())
    ecrit = pd.read_csv(journal)
    assert list(ecrit.columns) == COLONNES
    assert ecrit.loc[0, "fichier"] == "flux.csv"


def test_classement_garde_les_numeros_de_ligne_du_csv(detector, df_modele, tmp_path):
    fichier = tmp_path / "flux.csv"
    df_modele.to_csv(fichier, index=False)
    resultats, _ = _detecter(detector, fichier)

    classes = rank_flows(resultats)

    assert sorted(classes.index) == list(range(len(df_modele)))
    # la ligne la plus suspecte du classement est bien celle du CSV d'origine
    premier = classes.index[0]
    assert resultats.loc[premier, "malicious_probability"] == resultats["malicious_probability"].max()


def test_classement_seulement_malicious_correspond_au_journal(detector, df_modele, tmp_path):
    fichier = tmp_path / "flux.csv"
    df_modele.to_csv(fichier, index=False)
    resultats, _ = _detecter(detector, fichier)

    suspects = rank_flows(resultats, only_malicious=True)
    ligne = enregistrer_detection(fichier.name, resultats, tmp_path / "journal.csv")

    assert len(suspects) == ligne["flux_malicious"]
    assert (suspects["label"] == 1).all()


def test_pipeline_complet_avec_un_csv_cicflowmeter(detector, df_cicflowmeter, tmp_path):
    fichier = tmp_path / "cicflowmeter.csv"
    df_cicflowmeter.to_csv(fichier, index=False)

    resultats, avertissements = _detecter(detector, fichier)
    classes = rank_flows(resultats)
    ligne = enregistrer_detection(fichier.name, resultats, tmp_path / "journal.csv")

    assert avertissements == []
    assert len(classes) == len(df_cicflowmeter)
    assert ligne["flux_analyses"] == len(df_cicflowmeter)


def test_le_journal_cumule_plusieurs_detections(detector, df_modele, tmp_path):
    journal = tmp_path / "journal.csv"
    for nom in ("lundi.csv", "mardi.csv", "mercredi.csv"):
        fichier = tmp_path / nom
        df_modele.to_csv(fichier, index=False)
        resultats, _ = _detecter(detector, fichier)
        enregistrer_detection(nom, resultats, journal)

    ecrit = pd.read_csv(journal)
    assert list(ecrit["fichier"]) == ["lundi.csv", "mardi.csv", "mercredi.csv"]
    assert (ecrit["flux_analyses"] == len(df_modele)).all()


def test_csv_invalide_n_ecrit_rien_dans_le_journal(detector, tmp_path):
    fichier = tmp_path / "autre.csv"
    fichier.write_text("a,b,c\n1,2,3\n")
    journal = tmp_path / "journal.csv"

    with pytest.raises(ValueError):
        _detecter(detector, fichier)  # l'exception arrive avant l'écriture du journal

    assert not journal.exists()


def test_avertissements_n_empechent_ni_classement_ni_journal(detector, df_modele, tmp_path):
    df = df_modele.copy()
    df.loc[0, "Flow Duration"] = np.inf
    fichier = tmp_path / "sale.csv"
    df.to_csv(fichier, index=False)

    resultats, avertissements = _detecter(detector, fichier)
    classes = rank_flows(resultats)
    ligne = enregistrer_detection(fichier.name, resultats, tmp_path / "journal.csv")

    assert avertissements
    assert len(classes) == len(df)
    assert ligne["flux_analyses"] == len(df)


# ---------- compare.py (PBI-06) ----------

def _csv_etiquete(df_modele, tmp_path, nom_colonne="Label"):
    """CSV de 30 flux : 15 étiquetés BENIGN, 15 étiquetés DDoS."""
    df = df_modele.copy()
    df[nom_colonne] = ["BENIGN"] * 15 + ["DDoS"] * 15
    fichier = tmp_path / "etiquete.csv"
    df.to_csv(fichier, index=False)
    return fichier


def _lancer_compare(monkeypatch, capsys, detector, fichier):
    # On remplace le vrai modèle (Hugging Face) par le petit modèle de test
    monkeypatch.setattr(compare, "IntrusionDetector", lambda: detector)
    compare.main(str(fichier))
    return capsys.readouterr().out


def test_compare_affiche_la_matrice_et_les_metriques(monkeypatch, capsys, detector, df_modele, tmp_path):
    fichier = _csv_etiquete(df_modele, tmp_path)

    sortie = _lancer_compare(monkeypatch, capsys, detector, fichier)

    for texte in ("Matrice de confusion", "Accuracy", "Precision", "Recall", "F1-score",
                  "Flux analysés      : 30", "BENIGN", "DDoS"):
        assert texte in sortie


def test_compare_calcule_la_bonne_accuracy(monkeypatch, capsys, detector, df_modele, tmp_path):
    fichier = _csv_etiquete(df_modele, tmp_path)
    resultats, _ = detector.predict(df_modele)
    y_vrai = np.array([0] * 15 + [1] * 15)
    attendu = (resultats["label"].to_numpy() == y_vrai).mean()

    sortie = _lancer_compare(monkeypatch, capsys, detector, fichier)

    assert f"Accuracy  : {attendu:.4f}" in sortie


def test_compare_accepte_une_colonne_label_avec_espace(monkeypatch, capsys, detector, df_modele, tmp_path):
    fichier = _csv_etiquete(df_modele, tmp_path, nom_colonne=" Label")  # comme CIC-IDS-2017

    sortie = _lancer_compare(monkeypatch, capsys, detector, fichier)

    assert "Matrice de confusion" in sortie


def test_compare_refuse_un_csv_sans_label(monkeypatch, capsys, detector, df_modele, tmp_path):
    fichier = tmp_path / "sans_label.csv"
    df_modele.to_csv(fichier, index=False)

    with pytest.raises(SystemExit, match="Label"):
        _lancer_compare(monkeypatch, capsys, detector, fichier)