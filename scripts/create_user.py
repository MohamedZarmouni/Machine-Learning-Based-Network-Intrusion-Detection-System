"""Crée ou remplace le compte administrateur local (hors dépôt).

Usage (depuis la racine du projet) :
    python scripts/create_user.py

Le mot de passe est demandé de manière interactive (jamais en argument CLI).
"""
from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "machine_learning"))

from auth import AUTH_ENV_VAR, create_or_replace_user, default_auth_file, save_user_store  # noqa: E402


def main() -> int:
    target = Path(os.environ.get(AUTH_ENV_VAR, default_auth_file())).expanduser()
    print("Configuration du compte administrateur NIDS")
    print(f"Fichier cible : {target}")
    print("Le mot de passe ne sera pas affiché.")

    username = input("Identifiant : ").strip()
    if not username:
        print("Erreur : l'identifiant ne peut pas être vide.")
        return 1

    password = getpass.getpass("Mot de passe : ")
    confirmation = getpass.getpass("Confirmer le mot de passe : ")
    if not password:
        print("Erreur : le mot de passe ne peut pas être vide.")
        return 1
    if len(password) < 12:
        print("Erreur : le mot de passe doit contenir au moins 12 caractères.")
        return 1
    if password != confirmation:
        print("Erreur : les deux saisies ne correspondent pas.")
        return 1

    store = create_or_replace_user(username, password)
    save_user_store(store, target)
    print("Compte administrateur enregistré.")
    print("Le fichier contient uniquement un sel et un hash, pas le mot de passe.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
