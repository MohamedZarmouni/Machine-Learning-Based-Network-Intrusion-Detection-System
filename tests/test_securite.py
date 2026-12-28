"""Tests sécurité PBI-26 (checklist automatisable)."""
from __future__ import annotations

import io
import json

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from auth import AUTH_ENV_VAR, GENERIC_LOGIN_ERROR, create_or_replace_user, save_user_store
import auth
from journal import enregistrer_detection
from pcap_import import MAX_FILE_SIZE, load_uploaded_flows, validate_file_size
import pcap_import


def _resultats(labels):
    return pd.DataFrame({"label": labels})


def _make_store(tmp_path, username="admin_test", password="MotDePasseTest!2026"):
    store = create_or_replace_user(username, password)
    path = tmp_path / "auth_users.json"
    save_user_store(store, path)
    return store, path, username, password


@pytest.fixture
def reset_auth_attempts():
    auth._login_attempts.clear()
    yield
    auth._login_attempts.clear()


def _login_script():
    return """
import streamlit as st
from auth import require_login

st.set_page_config(page_title="Test")
user = require_login()
st.success(f"ACCES_AUTORISE:{user}")
"""


# --- Authentification (PBI-24, vérifié en PBI-26) ---

def test_acces_sans_connexion_refuse(tmp_path, monkeypatch, reset_auth_attempts):
    _, path, _, _ = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    at = AppTest.from_string(_login_script()).run()
    assert len(at.text_input) == 2
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)


def test_mauvais_mot_de_passe_message_generique(tmp_path, monkeypatch, reset_auth_attempts):
    _, path, username, _ = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    at = AppTest.from_string(_login_script()).run()
    at.text_input[0].input(username)
    at.text_input[1].input("mauvais")
    at = at.button[0].click().run()
    assert any(e.value == GENERIC_LOGIN_ERROR for e in at.error)
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)


def test_blocage_apres_cinq_echecs(tmp_path, monkeypatch, reset_auth_attempts):
    _, path, username, _ = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    for _ in range(5):
        at = AppTest.from_string(_login_script()).run()
        at.text_input[0].input(username)
        at.text_input[1].input("mauvais")
        at = at.button[0].click().run()

    at = AppTest.from_string(_login_script()).run()
    at.text_input[0].input(username)
    at.text_input[1].input("mauvais")
    at = at.button[0].click().run()
    assert any("Trop de tentatives" in e.value for e in at.error)
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)


def test_fichier_utilisateurs_absent_refuse_acces(tmp_path, monkeypatch, reset_auth_attempts):
    monkeypatch.setenv(AUTH_ENV_VAR, str(tmp_path / "absent.json"))
    at = AppTest.from_string(_login_script()).run()
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)
    assert any("python scripts/create_user.py" in body.value for body in at.info)


# --- Fichiers piégés / import (s'appuie sur PBI-25) ---

class FichierImporte:
    def __init__(self, name, data: bytes):
        self.name = name
        self._data = data

    def getvalue(self):
        return self._data


def test_fichier_trop_gros_refuse(monkeypatch):
    monkeypatch.setattr(pcap_import, "MAX_FILE_SIZE", 10)
    gros = FichierImporte("big.csv", b"a" * 11)
    with pytest.raises(ValueError, match="taille maximale"):
        validate_file_size(gros)


def test_faux_pcap_refuse():
    faux = FichierImporte("fake.pcap", b"ceci n'est pas un pcap")
    with pytest.raises(ValueError, match="ne correspond pas"):
        load_uploaded_flows(faux)


def test_csv_colonnes_manquantes_refuse_par_detecteur(df_modele, detector):
    # CSV structurellement valide mais incomplet pour le modèle.
    mauvais = df_modele.drop(columns=[df_modele.columns[0]])
    csv_bytes = mauvais.to_csv(index=False).encode("utf-8")
    from detector import load_csv

    data = load_csv(io.BytesIO(csv_bytes))
    with pytest.raises(ValueError, match="manquante"):
        detector.predict(data)


def test_csv_vide_refuse():
    from detector import load_csv

    with pytest.raises(ValueError, match="vide"):
        load_csv(io.BytesIO(b""))


def test_nom_fichier_traverse_ne_sort_pas_du_dossier_temporaire(monkeypatch, df_cicflowmeter):
    vu = {}

    def faux_convert(chemin):
        vu["chemin"] = chemin
        return df_cicflowmeter

    monkeypatch.setattr(pcap_import, "convert_pcap", faux_convert)
    pcap = FichierImporte("../../evil.pcap", b"\xd4\xc3\xb2\xa1" + b"0" * 20)
    load_uploaded_flows(pcap)
    assert vu["chemin"].name == "evil.pcap"
    assert ".." not in str(vu["chemin"])


def test_tres_grand_nombre_de_colonnes_sans_plantage(df_modele, detector):
    # Beaucoup de colonnes supplémentaires ne doivent pas faire planter ni être utilisées.
    extras = pd.DataFrame({f"extra_col_{i}": range(len(df_modele)) for i in range(5000)})
    large = pd.concat([df_modele, extras], axis=1)
    resultats, avertissements = detector.predict(large)
    assert len(resultats) == len(df_modele)
    assert list(detector.features) == list(df_modele.columns)
    assert all(col not in detector.features for col in ["extra_col_0", "extra_col_4999"])
    assert isinstance(avertissements, list)


# --- Injection de formule CSV (journal) ---

@pytest.mark.parametrize("nom,attendu", [
    ("=1+1.csv", "'=1+1.csv"),
    ("+cmd.csv", "'+cmd.csv"),
    ("-cmd.csv", "'-cmd.csv"),
    ("@SUM(A1).csv", "'@SUM(A1).csv"),
    ("\tcalc.csv", "'\tcalc.csv"),
    ("normal.csv", "normal.csv"),
])
def test_journal_neutralise_les_formules_csv(tmp_path, nom, attendu):
    chemin = tmp_path / "journal.csv"
    ligne = enregistrer_detection(nom, _resultats([0, 1]), chemin)
    assert ligne["fichier"] == attendu
    relu = pd.read_csv(chemin)
    assert relu.loc[0, "fichier"] == attendu
