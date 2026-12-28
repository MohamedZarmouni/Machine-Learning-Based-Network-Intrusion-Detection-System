"""Journal des détections (PBI-12).

Chaque détection ajoute une ligne dans journal_detections.csv :
date, fichier analysé, nombre de flux, nombre de Malicious et de Benign.
"""
import csv
from datetime import datetime
from pathlib import Path

# À la racine du projet, quel que soit le dossier d'où Streamlit est lancé
JOURNAL_PAR_DEFAUT = Path(__file__).resolve().parents[1] / "journal_detections.csv"
COLONNES = ["date", "fichier", "flux_analyses", "flux_malicious", "flux_benign"]
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_text(value):
    """Neutralise les formules quand le CSV est ouvert dans un tableur."""
    text = "" if value is None else str(value)
    if text.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


def enregistrer_detection(nom_fichier, resultats, chemin=JOURNAL_PAR_DEFAUT):
    """Ajoute une ligne au journal et la retourne.

    Crée le fichier (avec son en-tête) au premier appel.
    `resultats` est le tableau renvoyé par IntrusionDetector.predict (colonne "label").
    """
    total = len(resultats)
    malicious = int((resultats["label"] == 1).sum())
    return enregistrer_detection_compteurs(nom_fichier, total, malicious, chemin=chemin)


def enregistrer_detection_compteurs(
    nom_fichier, flux_analyses, flux_malicious, chemin=JOURNAL_PAR_DEFAUT
):
    """Ajoute une ligne à partir de compteurs, sans construire de tableau en mémoire."""
    total = int(flux_analyses)
    malicious = int(flux_malicious)
    if total < 0 or malicious < 0 or malicious > total:
        raise ValueError("Compteurs de détection invalides.")
    chemin = Path(chemin)
    ligne = {
        "date": datetime.now().isoformat(timespec="seconds"),
        "fichier": _safe_csv_text(nom_fichier),
        "flux_analyses": total,
        "flux_malicious": malicious,
        "flux_benign": total - malicious,
    }
    nouveau = not chemin.exists() or chemin.stat().st_size == 0
    with open(chemin, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLONNES)
        if nouveau:
            writer.writeheader()
        writer.writerow(ligne)
    return ligne
