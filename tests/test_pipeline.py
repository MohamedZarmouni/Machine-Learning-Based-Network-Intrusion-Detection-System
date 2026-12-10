"""Tests unitaires et d'intégration du pipeline (PBI-14).

Pipeline testé : CSV -> load_csv -> prepare (adapt_columns + nettoyage) -> predict -> résultats.
Les tests réutilisent les fixtures de conftest.py (PBI-05) : petit modèle local, pas d'Internet.

Lancer depuis la racine du dépôt :  pytest tests/ -v
"""
import os
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from detector import IntrusionDetector, load_csv

COLONNES_RESULTATS = ["prediction", "label", "malicious_probability", "confidence"]
RACINE = Path(__file__).resolve().parents[1]


# ---------- Tests unitaires : predict() ----------

def test_predict_une_ligne_de_resultat_par_flux(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    assert len(resultats) == len(df_modele)
    assert resultats.index.equals(df_modele.index)


def test_predict_colonnes_de_sortie(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    assert list(resultats.columns) == COLONNES_RESULTATS


def test_predict_labels_binaires(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    assert set(resultats["label"].unique()) <= {0, 1}


def test_predict_texte_coherent_avec_le_label(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    attendu = np.where(resultats["label"] == 1, "Malicious", "Benign")
    assert (resultats["prediction"] == attendu).all()


def test_predict_probabilites_entre_0_et_1(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    assert resultats["malicious_probability"].between(0, 1).all()
    assert resultats["confidence"].between(0, 1).all()


def test_predict_confiance_correspond_a_la_classe_predite(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    p = resultats["malicious_probability"]
    attendu = np.where(resultats["label"] == 1, p, 1 - p)
    np.testing.assert_allclose(resultats["confidence"], attendu)


def test_predict_confiance_au_moins_50_pourcent(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    assert (resultats["confidence"] >= 0.5 - 1e-9).all()


def test_predict_est_deterministe(detector, df_modele):
    r1, _ = detector.predict(df_modele)
    r2, _ = detector.predict(df_modele)
    pd.testing.assert_frame_equal(r1, r2)


def test_predict_ne_modifie_pas_le_dataframe_d_entree(detector, df_modele):
    avant = df_modele.copy()
    detector.predict(df_modele)
    pd.testing.assert_frame_equal(df_modele, avant)


def test_predict_ignore_la_colonne_label_du_csv(detector, df_modele):
    avec_label = df_modele.copy()
    avec_label["Label"] = "DDoS"
    r1, _ = detector.predict(df_modele)
    r2, _ = detector.predict(avec_label)
    pd.testing.assert_frame_equal(r1, r2)


def test_predict_refuse_un_csv_incomplet(detector, df_modele):
    with pytest.raises(ValueError, match="caractéristique"):
        detector.predict(df_modele.drop(columns=["Flow Duration"]))


# ---------- Tests d'intégration : du fichier CSV aux résultats ----------

def test_pipeline_complet_csv_au_format_du_modele(detector, df_modele, tmp_path):
    fichier = tmp_path / "flux.csv"
    df_modele.to_csv(fichier, index=False)

    resultats, avertissements = detector.predict(load_csv(fichier))

    assert len(resultats) == len(df_modele)
    assert list(resultats.columns) == COLONNES_RESULTATS
    assert avertissements == []


def test_pipeline_complet_csv_cicflowmeter(detector, df_cicflowmeter, tmp_path):
    fichier = tmp_path / "cicflowmeter.csv"
    df_cicflowmeter.to_csv(fichier, index=False)

    resultats, avertissements = detector.predict(load_csv(fichier))

    assert len(resultats) == len(df_cicflowmeter)
    assert avertissements == []


def test_les_deux_formats_donnent_les_memes_predictions(
    detector, df_modele, df_cicflowmeter, tmp_path
):
    f1, f2 = tmp_path / "modele.csv", tmp_path / "cfm.csv"
    df_modele.to_csv(f1, index=False)
    df_cicflowmeter.to_csv(f2, index=False)

    r1, _ = detector.predict(load_csv(f1))
    r2, _ = detector.predict(load_csv(f2))

    pd.testing.assert_frame_equal(r1, r2)


def test_pipeline_avec_valeurs_infinies_et_manquantes(detector, df_modele, tmp_path):
    df = df_modele.copy()
    df.loc[0, "Flow Duration"] = np.inf
    df.loc[1, "Idle Min"] = np.nan
    fichier = tmp_path / "sale.csv"
    df.to_csv(fichier, index=False)

    resultats, avertissements = detector.predict(load_csv(fichier))

    assert len(resultats) == len(df)
    assert resultats["malicious_probability"].notna().all()
    assert any("infinie" in a for a in avertissements)
    assert any("manquante" in a for a in avertissements)


def test_pipeline_csv_vide_est_refuse_avant_la_prediction(tmp_path):
    fichier = tmp_path / "vide.csv"
    fichier.write_text("")
    with pytest.raises(ValueError, match="vide"):
        load_csv(fichier)


def test_pipeline_csv_sans_les_colonnes_du_modele(detector, tmp_path):
    fichier = tmp_path / "autre.csv"
    fichier.write_text("a,b,c\n1,2,3\n4,5,6\n")
    data = load_csv(fichier)  # le fichier est un CSV valide...
    with pytest.raises(ValueError, match="caractéristique"):  # ...mais pas des flux
        detector.predict(data)


def test_pipeline_fichier_de_plusieurs_centaines_de_flux(detector, df_modele, tmp_path):
    gros = pd.concat([df_modele] * 20, ignore_index=True)  # 600 lignes
    fichier = tmp_path / "gros.csv"
    gros.to_csv(fichier, index=False)

    resultats, _ = detector.predict(load_csv(fichier))

    assert len(resultats) == 600
    assert resultats.index.equals(gros.index)


def test_totaux_malicious_et_benign_sont_coherents(detector, df_modele):
    """Les totaux affichés par l'interface (app.py) doivent additionner au nombre de flux."""
    resultats, _ = detector.predict(df_modele)
    malicious = int((resultats["label"] == 1).sum())
    benign = int((resultats["label"] == 0).sum())
    assert malicious + benign == len(df_modele)


def test_csv_d_exemple_du_depot_traverse_le_pipeline(detector):
    chemin = RACINE / "datasets" / "traffic.csv"
    if not chemin.exists():
        pytest.skip("datasets/traffic.csv absent")
    data = load_csv(chemin)
    resultats, _ = detector.predict(data)
    assert len(resultats) == len(data)


# ---------- Test avec le vrai modèle (optionnel, nécessite Internet) ----------

@pytest.mark.skipif(
    not os.environ.get("NIDS_REAL_MODEL"),
    reason="Définir NIDS_REAL_MODEL=1 pour télécharger le vrai modèle depuis Hugging Face",
)
def test_vrai_modele_sur_le_csv_d_exemple():
    reel = IntrusionDetector()
    data = load_csv(RACINE / "datasets" / "traffic.csv")
    resultats, _ = reel.predict(data)
    assert len(resultats) == len(data)
    assert set(resultats["label"].unique()) <= {0, 1}
