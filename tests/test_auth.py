"""Tests PBI-24 : authentification simple."""
from __future__ import annotations

import json

import pytest
from streamlit.testing.v1 import AppTest

from auth import (
    AUTH_ENV_VAR,
    GENERIC_LOGIN_ERROR,
    MIN_PASSWORD_LENGTH,
    PBKDF2_ITERATIONS,
    authenticate,
    create_or_replace_user,
    hash_password,
    load_user_store,
    save_user_store,
    validate_password_strength,
    verify_password,
)


def _make_store(tmp_path, username="admïn_test", password="MotDePasseTest!2026"):
    store = create_or_replace_user(username, password)
    path = tmp_path / "auth_users.json"
    save_user_store(store, path)
    return store, path, username, password


def test_hash_password_verifie_le_bon_mot_de_passe():
    record = hash_password("MotDePasseTest!2026")
    assert verify_password("MotDePasseTest!2026", record) is True


def test_hash_password_refuse_un_mauvais_mot_de_passe():
    record = hash_password("MotDePasseTest!2026")
    assert verify_password("mauvais", record) is False


def test_hash_password_utilise_un_sel_aleatoire():
    a = hash_password("MotDePasseTest!2026")
    b = hash_password("MotDePasseTest!2026")
    assert a["salt_hex"] != b["salt_hex"]
    assert a["hash_hex"] != b["hash_hex"]


def test_hash_password_stocke_les_parametres():
    record = hash_password("MotDePasseTest!2026")
    assert record["algorithm"] == "pbkdf2_sha256"
    assert record["iterations"] == PBKDF2_ITERATIONS
    assert len(bytes.fromhex(record["salt_hex"])) >= 16


def test_hash_password_refuse_un_nombre_d_iterations_trop_faible():
    with pytest.raises(ValueError):
        hash_password("MotDePasseTest!2026", iterations=1000)


def test_validate_password_strength_refuse_mot_de_passe_court():
    with pytest.raises(ValueError, match="au moins 12"):
        validate_password_strength("court")


def test_create_or_replace_user_refuse_mot_de_passe_court(tmp_path):
    with pytest.raises(ValueError, match="au moins 12"):
        create_or_replace_user("admïn_test", "court")
    assert MIN_PASSWORD_LENGTH == 12


def test_authenticate_accepte_les_bons_identifiants(tmp_path):
    store, _, username, password = _make_store(tmp_path)
    assert authenticate(username, password, store) is True


def test_authenticate_refuse_un_mauvais_mot_de_passe(tmp_path):
    store, _, username, _ = _make_store(tmp_path)
    assert authenticate(username, "mauvais", store) is False


def test_authenticate_refuse_un_identifiant_inconnu(tmp_path):
    store, _, _, password = _make_store(tmp_path)
    assert authenticate("intrus", password, store) is False


def test_authenticate_identifiant_accentue_saisi_ne_plante_pas(tmp_path):
    store, _, _, password = _make_store(tmp_path)
    # Ne doit pas lever TypeError (compare_digest attend des bytes).
    assert authenticate("admïn", password, store) is False


def test_identifiant_accentue_saisi_affiche_message_generique(tmp_path, monkeypatch):
    _, path, _, password = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    _reset_auth_cache()

    at = AppTest.from_string(_login_script()).run()
    at.text_input[0].input("admïn")
    at.text_input[1].input(password)
    at = at.button[0].click().run()

    assert any(e.value == GENERIC_LOGIN_ERROR for e in at.error)
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)
def test_authenticate_accepte_un_identifiant_accentue_enregistre(tmp_path):
    store, path, _, password = _make_store(tmp_path, username="hélène_admïn")
    reloaded = load_user_store(path)
    assert authenticate("hélène_admïn", password, reloaded) is True


def test_load_user_store_refuse_fichier_absent(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_user_store(tmp_path / "absent.json")


def test_load_user_store_refuse_json_invalide(tmp_path):
    path = tmp_path / "auth_users.json"
    path.write_text("{pas du json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_user_store(path)


def test_load_user_store_refuse_structure_invalide(tmp_path):
    path = tmp_path / "auth_users.json"
    path.write_text(json.dumps({"users": []}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_user_store(path)


def test_load_user_store_refuse_hash_invalide(tmp_path):
    path = tmp_path / "auth_users.json"
    path.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "username": "admïn",
                        "salt_hex": "00",
                        "hash_hex": "zz",
                        "iterations": PBKDF2_ITERATIONS,
                        "algorithm": "pbkdf2_sha256",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_user_store(path)


def _reset_auth_cache():
    # Le compteur d'échecs est en cache serveur : on le nettoie entre les tests UI.
    import auth

    auth._login_attempts.clear()


def _login_script():
    # Mini-script de test : vérifie le garde-fou sans charger le modèle ni les vues.
    return """
import streamlit as st
from auth import logout, require_login

st.set_page_config(page_title="Test")
user = require_login()
st.success(f"ACCES_AUTORISE:{user}")
if st.button("Déconnexion"):
    logout()
"""


def test_acces_refuse_sans_connexion(tmp_path, monkeypatch):
    _, path, _, _ = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    _reset_auth_cache()

    at = AppTest.from_string(_login_script()).run()

    assert len(at.text_input) == 2
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)


def test_acces_accorde_avec_les_bons_identifiants(tmp_path, monkeypatch):
    _, path, username, password = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    _reset_auth_cache()

    at = AppTest.from_string(_login_script()).run()
    at.text_input[0].input(username)
    at.text_input[1].input(password)
    at = at.button[0].click().run()

    assert any(f"ACCES_AUTORISE:{username}" == s.value for s in at.success)


def test_mauvais_mot_de_passe_affiche_message_generique(tmp_path, monkeypatch):
    _, path, username, _ = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    _reset_auth_cache()

    at = AppTest.from_string(_login_script()).run()
    at.text_input[0].input(username)
    at.text_input[1].input("mauvais")
    at = at.button[0].click().run()

    assert any(e.value == GENERIC_LOGIN_ERROR for e in at.error)
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)


def test_fichier_absent_refuse_acces_et_affiche_aide(tmp_path, monkeypatch):
    monkeypatch.setenv(AUTH_ENV_VAR, str(tmp_path / "absent.json"))
    _reset_auth_cache()

    at = AppTest.from_string(_login_script()).run()

    assert not any("ACCES_AUTORISE" in s.value for s in at.success)
    assert any("python scripts/create_user.py" in body.value for body in at.info)


def test_fichier_invalide_refuse_acces(tmp_path, monkeypatch):
    bad = tmp_path / "auth_users.json"
    bad.write_text("pas du json", encoding="utf-8")
    monkeypatch.setenv(AUTH_ENV_VAR, str(bad))
    _reset_auth_cache()

    at = AppTest.from_string(_login_script()).run()

    assert not any("ACCES_AUTORISE" in s.value for s in at.success)
    assert any("python scripts/create_user.py" in body.value for body in at.info)


def test_deconnexion_reaffiche_la_connexion_et_efface_la_session(tmp_path, monkeypatch):
    _, path, username, password = _make_store(tmp_path)
    monkeypatch.setenv(AUTH_ENV_VAR, str(path))
    _reset_auth_cache()

    at = AppTest.from_string(_login_script()).run()
    at.text_input[0].input(username)
    at.text_input[1].input(password)
    at = at.button[0].click().run()
    assert any(f"ACCES_AUTORISE:{username}" == s.value for s in at.success)

    # Le dernier bouton du script de test est "Déconnexion".
    at = at.button[-1].click().run()

    assert len(at.text_input) == 2
    assert not any("ACCES_AUTORISE" in s.value for s in at.success)
    assert "auth_user" not in at.session_state
