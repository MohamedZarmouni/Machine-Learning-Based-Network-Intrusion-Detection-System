"""Tests de validation du CSV (PBI-05).

Lancer depuis la racine du dépôt :  pytest tests/ -v
"""
import numpy as np
import pandas as pd
import pytest
import io

from detector import adapt_columns, load_csv


# ---------- Colonnes ----------

def test_csv_au_bon_format_est_accepte(detector, df_modele):
    X, warnings = detector.prepare(df_modele)
    assert list(X.columns) == detector.features
    assert len(X) == len(df_modele)
    assert warnings == []


def test_colonne_manquante_est_refusee_avec_son_nom(detector, df_modele):
    df = df_modele.drop(columns=["Flow Duration"])
    with pytest.raises(ValueError, match="Flow Duration"):
        detector.prepare(df)


def test_message_compte_les_colonnes_manquantes(detector, df_modele):
    df = df_modele.drop(columns=["Flow Duration", "Idle Min"])
    with pytest.raises(ValueError, match="2 caractéristique"):
        detector.prepare(df)


def test_colonnes_en_trop_sont_ignorees(detector, df_modele):
    df = df_modele.copy()
    df["Flow ID"] = "abc"
    df["Src IP"] = "10.0.0.1"
    df["Label"] = ""
    X, _ = detector.prepare(df)
    assert list(X.columns) == detector.features
    assert "Flow ID" not in X.columns


def test_colonnes_dans_le_desordre_sont_remises_en_ordre(detector, df_modele):
    df = df_modele[list(reversed(df_modele.columns))]
    X, _ = detector.prepare(df)
    assert list(X.columns) == detector.features


def test_espaces_autour_des_noms_sont_acceptes(detector, df_modele):
    df = df_modele.rename(columns=lambda c: " " + c)  # comme certains CSV CIC-IDS-2017
    X, _ = detector.prepare(df)
    assert list(X.columns) == detector.features


# ---------- CSV produit par CICFlowMeter 4.0 (PBI-19) ----------

def test_csv_cicflowmeter_a_84_colonnes(df_cicflowmeter):
    assert df_cicflowmeter.shape[1] == 84


def test_csv_cicflowmeter_est_accepte(detector, df_cicflowmeter):
    X, warnings = detector.prepare(df_cicflowmeter)
    assert list(X.columns) == detector.features
    assert len(X) == len(df_cicflowmeter)
    assert warnings == []


def test_doublon_header_length_est_recree(detector, df_cicflowmeter):
    X, _ = detector.prepare(df_cicflowmeter)
    assert X["Fwd Header Length.1"].equals(X["Fwd Header Length"])


def test_les_valeurs_ne_changent_pas_par_le_renommage(detector, df_modele, df_cicflowmeter):
    X_modele, _ = detector.prepare(df_modele)
    X_cfm, _ = detector.prepare(df_cicflowmeter)
    pd.testing.assert_frame_equal(X_modele, X_cfm)


def test_adapt_columns_ne_change_pas_un_csv_deja_correct(df_modele):
    apres = adapt_columns(df_modele)
    assert list(apres.columns) == list(df_modele.columns)


def test_adapt_columns_ne_cree_pas_de_colonne_en_double(df_modele):
    df = df_modele.copy()
    df["Dst Port"] = 1  # l'ancien et le nouveau nom sont tous les deux présents
    apres = adapt_columns(df)
    assert list(apres.columns).count("Destination Port") == 1


# ---------- Valeurs ----------

def test_valeurs_infinies_sont_signalees_sans_plantage(detector, df_modele):
    df = df_modele.copy()
    df.loc[0, "Flow Duration"] = np.inf
    df.loc[1, "Flow Duration"] = -np.inf
    X, warnings = detector.prepare(df)
    assert any("infinie" in w for w in warnings)
    assert not np.isinf(X.to_numpy(dtype="float64")).any()


def test_valeurs_texte_sont_signalees_sans_plantage(detector, df_modele):
    df = df_modele.copy()
    df["Flow Duration"] = df["Flow Duration"].astype(object)
    df.loc[0, "Flow Duration"] = "abc"
    X, warnings = detector.prepare(df)
    assert any("non numérique" in w for w in warnings)
    assert pd.isna(X.loc[0, "Flow Duration"])


def test_valeurs_manquantes_sont_signalees(detector, df_modele):
    df = df_modele.copy()
    df.loc[0, "Idle Min"] = np.nan
    _, warnings = detector.prepare(df)
    assert any("manquante" in w for w in warnings)


def test_prediction_possible_avec_valeurs_infinies(detector, df_modele):
    df = df_modele.copy()
    df.loc[0, "Flow Duration"] = np.inf
    resultats, warnings = detector.predict(df)
    assert len(resultats) == len(df)
    assert warnings


# ---------- Fichiers ----------

def test_fichier_completement_vide(tmp_path):
    f = tmp_path / "vide.csv"
    f.write_text("")
    with pytest.raises(ValueError, match="vide"):
        load_csv(f)


def test_fichier_avec_seulement_les_en_tetes(tmp_path):
    f = tmp_path / "en_tetes.csv"
    f.write_text("a,b,c\n")
    with pytest.raises(ValueError, match="aucune ligne"):
        load_csv(f)


def test_fichier_qui_n_est_pas_un_csv(tmp_path):
    f = tmp_path / "faux.csv"
    f.write_bytes(b"\xff\xfe\x00\x81\x82\x83" * 50)
    with pytest.raises(ValueError):
        load_csv(f)


def test_csv_valide_est_lu(tmp_path, df_modele):
    f = tmp_path / "ok.csv"
    df_modele.to_csv(f, index=False)
    assert len(load_csv(f)) == len(df_modele)


# ---------- Même sortie que le modèle appelé directement (référence) ----------

def test_meme_sortie_que_le_modele_direct(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    direct = detector.model.predict(df_modele[detector.features]).astype(int).ravel()
    attendu = np.where(direct == 1, "Malicious", "Benign")
    assert list(resultats["prediction"]) == list(attendu)


def test_meme_sortie_avec_csv_cicflowmeter(detector, df_modele, df_cicflowmeter):
    """Un CSV au format CICFlowMeter donne exactement les mêmes prédictions."""
    a, _ = detector.predict(df_modele)
    b, _ = detector.predict(df_cicflowmeter)
    pd.testing.assert_frame_equal(a, b)


def test_colonnes_du_resultat(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    assert list(resultats.columns) == [
        "prediction", "label", "malicious_probability", "confidence"
    ]
    assert resultats["malicious_probability"].between(0, 1).all()
def test_csv_depassement_nombre_max_lignes_refuse(monkeypatch):
    import detector

    monkeypatch.setattr(detector, "MAX_CSV_ROWS", 2)

    csv_content = "nom,valeur\nA,1\nB,2\nC,3\n"

    with pytest.raises(ValueError, match="dépasse la limite"):
        load_csv(io.StringIO(csv_content))


def test_csv_dans_limite_nombre_lignes_accepte(monkeypatch):
    import detector

    monkeypatch.setattr(detector, "MAX_CSV_ROWS", 2)

    csv_content = "nom,valeur\nA,1\nB,2\n"

    data = load_csv(io.StringIO(csv_content))

    assert len(data) == 2
