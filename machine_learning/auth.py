"""Authentification simple pour l'interface Streamlit (PBI-24).

Un seul compte administrateur partagé est stocké dans un fichier JSON hors dépôt.
Le mot de passe n'est jamais stocké en clair, jamais journalisé, jamais comparé
en clair : on stocke un sel aléatoire + un hash PBKDF2-HMAC-SHA256.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path

import streamlit as st

DEFAULT_AUTH_FILE = Path(__file__).resolve().parents[1] / "data_local" / "auth_users.json"
AUTH_ENV_VAR = "NIDS_AUTH_FILE"
PBKDF2_ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
MIN_PASSWORD_LENGTH = 12
MAX_FAILED_ATTEMPTS = 5
LOCK_SECONDS = 30
GENERIC_LOGIN_ERROR = "Identifiant ou mot de passe incorrect."
SESSION_AUTH_KEY = "auth_user"
SESSION_FAILURES_KEY = "auth_failures"


def default_auth_file() -> Path:
    configured = os.environ.get(AUTH_ENV_VAR)
    if configured:
        return Path(configured).expanduser()
    return DEFAULT_AUTH_FILE


def _is_valid_record(record: object) -> bool:
    if not isinstance(record, dict):
        return False
    required = {"username", "salt_hex", "hash_hex", "iterations", "algorithm"}
    if not required.issubset(record.keys()):
        return False
    if record["algorithm"] != PBKDF2_ALGORITHM:
        return False
    username = record["username"]
    salt_hex = record["salt_hex"]
    hash_hex = record["hash_hex"]
    iterations = record["iterations"]
    if not isinstance(username, str) or not username.strip():
        return False
    if not isinstance(salt_hex, str) or not isinstance(hash_hex, str):
        return False
    if not isinstance(iterations, int) or iterations < PBKDF2_ITERATIONS:
        return False
    try:
        salt = bytes.fromhex(salt_hex)
        digest = bytes.fromhex(hash_hex)
    except ValueError:
        return False
    return len(salt) >= SALT_BYTES and len(digest) > 0


def load_user_store(path: Path | None = None) -> dict:
    auth_path = Path(path) if path is not None else default_auth_file()
    if not auth_path.exists():
        raise FileNotFoundError("fichier d'authentification absent")
    try:
        data = json.loads(auth_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("fichier d'authentification invalide") from error

    if not isinstance(data, dict):
        raise ValueError("fichier d'authentification invalide")
    users = data.get("users")
    if not isinstance(users, list) or len(users) != 1:
        raise ValueError("fichier d'authentification invalide")
    record = users[0]
    if not _is_valid_record(record):
        raise ValueError("fichier d'authentification invalide")
    return data


def validate_password_strength(password: str) -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Le mot de passe doit contenir au moins {MIN_PASSWORD_LENGTH} caractères."
        )


def hash_password(password: str, salt: bytes | None = None, iterations: int = PBKDF2_ITERATIONS) -> dict:
    if not isinstance(password, str) or not password:
        raise ValueError("mot de passe invalide")
    if iterations < PBKDF2_ITERATIONS:
        raise ValueError("nombre d'itérations insuffisant")
    actual_salt = os.urandom(SALT_BYTES) if salt is None else salt
    if not isinstance(actual_salt, (bytes, bytearray)) or len(actual_salt) < SALT_BYTES:
        raise ValueError("sel invalide")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt, iterations)
    return {
        "salt_hex": bytes(actual_salt).hex(),
        "hash_hex": digest.hex(),
        "iterations": iterations,
        "algorithm": PBKDF2_ALGORITHM,
    }


def verify_password(password: str, record: dict) -> bool:
    salt = bytes.fromhex(record["salt_hex"])
    iterations = int(record["iterations"])
    expected = bytes.fromhex(record["hash_hex"])
    got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(got, expected)


def _dummy_record(iterations: int = PBKDF2_ITERATIONS) -> dict:
    return {
        "username": "",
        "salt_hex": ("00" * SALT_BYTES),
        "hash_hex": ("00" * 32),
        "iterations": iterations,
        "algorithm": PBKDF2_ALGORITHM,
    }


def authenticate(username: str, password: str, store: dict) -> bool:
    users = store.get("users", []) if isinstance(store, dict) else []
    record = users[0] if users else None
    if not _is_valid_record(record):
        verify_password(password or "", _dummy_record())
        return False

    typed_username = username.strip() if isinstance(username, str) else ""
    stored_username = record["username"]
    username_ok = hmac.compare_digest(typed_username.encode("utf-8"), stored_username.encode("utf-8"))
    password_ok = verify_password(password or "", record)
    # On évalue toujours le hash avant de répondre.
    return username_ok and password_ok


def create_or_replace_user(username: str, password: str, iterations: int = PBKDF2_ITERATIONS) -> dict:
    clean_username = username.strip() if isinstance(username, str) else ""
    if not clean_username:
        raise ValueError("L'identifiant ne peut pas être vide.")
    validate_password_strength(password)
    record = hash_password(password, iterations=iterations)
    record["username"] = clean_username
    return {"users": [record]}


def save_user_store(store: dict, path: Path | None = None) -> Path:
    auth_path = Path(path) if path is not None else default_auth_file()
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    auth_path.write_text(json.dumps(store, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return auth_path


@st.cache_resource
def _login_attempts() -> dict:
    # Compteur serveur en mémoire (partagé). Réinitialisé au redémarrage de l'app.
    return {"failures": 0, "blocked_until": 0.0}


def _is_blocked() -> bool:
    state = _login_attempts()
    blocked_until = float(state.get("blocked_until", 0.0))
    if blocked_until <= time.time():
        if blocked_until:
            state["blocked_until"] = 0.0
            state["failures"] = 0
        return False
    return True


def _register_failure() -> None:
    state = _login_attempts()
    failures = int(state.get("failures", 0)) + 1
    state["failures"] = failures
    if failures >= MAX_FAILED_ATTEMPTS:
        state["blocked_until"] = time.time() + LOCK_SECONDS


def _register_success() -> None:
    state = _login_attempts()
    state["failures"] = 0
    state["blocked_until"] = 0.0


def logout() -> None:
    st.session_state.clear()
    st.rerun()


def _render_setup_message() -> None:
    st.warning("L'accès est bloqué tant qu'aucun compte administrateur n'est configuré.")
    st.info(
        "Créez le compte administrateur localement avec la commande suivante, "
        "puis rechargez la page :\n\n"
        "`python scripts/create_user.py`"
    )
    st.caption(
        "Le fichier d'utilisateurs est stocké hors dépôt. "
        f"Chemin par défaut : `{default_auth_file()}`. "
        f"Vous pouvez le remplacer avec la variable d'environnement `{AUTH_ENV_VAR}`."
    )


LOGIN_STYLE = """
<style>
header[data-testid="stHeader"] { display: none; }
[data-testid="stMain"] { display: flex; flex-direction: column; min-height: 100vh; }
[data-testid="stApp"] {
    background:
        radial-gradient(600px 400px at 50% 20%, #1A2A5C 0%, transparent 70%),
        linear-gradient(#ffffff08 1px, transparent 1px) 0 0 / 40px 40px,
        linear-gradient(90deg, #ffffff08 1px, transparent 1px) 0 0 / 40px 40px,
        #0B1220;
}
[data-testid="stMainBlockContainer"] {
    box-sizing: border-box; width: calc(100% - 2rem); max-width: 420px;
    margin: auto; padding: 36px;
    background: #111A2BEE; border: 1px solid #2A3857; border-radius: 20px;
    box-shadow: 0 20px 60px #2F6BFF26;
}
.login-head { text-align: center; margin-bottom: 10px; }
.login-logo {
    width: 56px; height: 56px; margin: 0 auto 14px; border-radius: 14px;
    background: linear-gradient(135deg, #2F6BFF, #7A4DFF);
    display: flex; align-items: center; justify-content: center; color: #FFFFFF;
}
.login-title { color: #E6EDF7; font-size: 1.75rem; font-weight: 700; }
.login-sub { color: #9AA7BD; font-size: 0.9rem; margin-top: 4px; }
.login-note { color: #9AA7BD; font-size: 0.75rem; text-align: center; margin-top: 6px; }
[data-testid="stForm"] { border: none; padding: 0; }
[data-testid="stFormSubmitButton"] button {
    margin-top: 10px; min-height: 46px; border: none; border-radius: 10px; font-weight: 700;
    background: linear-gradient(90deg, #2F6BFF, #7A4DFF);
}
</style>
<div class="login-head">
    <div class="login-logo">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="m9 12 2 2 4-4"></path>
        </svg>
    </div>
    <div class="login-title">Connexion</div>
    <div class="login-sub">NIDS · Détection d'intrusions réseau</div>
</div>
"""


def require_login() -> str:
    """Affiche la connexion et stoppe l'application tant que l'utilisateur n'est pas authentifié."""
    current_user = st.session_state.get(SESSION_AUTH_KEY)
    if isinstance(current_user, str) and current_user:
        return current_user

    st.markdown(LOGIN_STYLE, unsafe_allow_html=True)

    try:
        store = load_user_store()
    except (FileNotFoundError, ValueError):
        _render_setup_message()
        st.stop()

    with st.form("login_form", clear_on_submit=False):
        username = st.text_input("Identifiant", placeholder="Votre identifiant")
        password = st.text_input("Mot de passe", type="password", placeholder="Votre mot de passe")
        submitted = st.form_submit_button("Se connecter", type="primary", width="stretch")
        st.markdown('<div class="login-note">Accès réservé aux personnes autorisées.</div>', unsafe_allow_html=True)

    if submitted:
        if _is_blocked():
            st.error("Trop de tentatives. Réessayez dans quelques instants.")
            st.stop()

        if authenticate(username, password, store):
            _register_success()
            st.session_state[SESSION_AUTH_KEY] = store["users"][0]["username"]
            st.rerun()

        _register_failure()
        st.error(GENERIC_LOGIN_ERROR)

    st.stop()