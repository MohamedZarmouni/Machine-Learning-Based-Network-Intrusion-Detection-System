"""Calculs pour le tableau de bord (sans affichage Streamlit).

Les fonctions lisent le journal local et les rapports d'evaluation sans modifier
les fichiers sources. Aucune donnee n'est inventee : les valeurs manquantes
restent absentes (None/NaN) et l'interface affiche un etat vide.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from machine_learning.journal import COLONNES, JOURNAL_PAR_DEFAUT

RAPPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"
METRICS_PATH = RAPPORTS_DIR / "evaluation_metrics.json"
CONFUSION_PATH = RAPPORTS_DIR / "confusion_matrix.csv"


def charger_journal(chemin: Path | None = None) -> tuple[pd.DataFrame | None, str | None]:
    """Lit le journal CSV sans le modifier. Retourne (DataFrame, erreur)."""
    chemin = Path(JOURNAL_PAR_DEFAUT if chemin is None else chemin)
    if not chemin.exists():
        return None, None
    try:
        if chemin.stat().st_size == 0:
            return pd.DataFrame(columns=COLONNES), None
        journal = pd.read_csv(chemin, dtype=str, keep_default_na=False)
    except pd.errors.EmptyDataError:
        return pd.DataFrame(columns=COLONNES), None
    except (OSError, UnicodeDecodeError, pd.errors.ParserError) as error:
        return None, str(error)

    journal.columns = journal.columns.astype(str).str.strip()
    return journal, None


def _nettoyer_compteurs(serie: pd.Series) -> pd.Series:
    valeurs = pd.to_numeric(serie.astype(str).str.strip(), errors="coerce")
    valeurs = valeurs.where(valeurs >= 0)
    valeurs = valeurs.where(valeurs % 1 == 0)
    return valeurs.astype("Int64")


def preparer_analyses(journal: pd.DataFrame) -> pd.DataFrame:
    """Normalise les lignes du journal et calcule le pourcentage malveillant.

    Toutes les lignes sont conservees (le journal source n'est jamais modifie).
    Les lignes invalides ont des valeurs manquantes plutot que des valeurs inventees.
    """
    colonnes = list(COLONNES)
    for colonne in colonnes:
        if colonne not in journal.columns:
            journal = journal.copy()
            journal[colonne] = ""
    analyses = journal.loc[:, colonnes].copy()

    dates_brutes = analyses["date"].astype(str).str.strip()
    analyses["date_dt"] = pd.to_datetime(dates_brutes, errors="coerce", format="mixed")
    analyses["date_affichage"] = analyses["date_dt"].dt.strftime("%Y-%m-%d %H:%M:%S")
    analyses.loc[analyses["date_dt"].isna(), "date_affichage"] = dates_brutes.where(
        dates_brutes != "", "Inconnue"
    )

    analyses["fichier_affichage"] = analyses["fichier"].astype(str).str.strip().replace("", "(sans nom)")
    analyses["flux_analyses_num"] = _nettoyer_compteurs(analyses["flux_analyses"])
    analyses["flux_malicious_num"] = _nettoyer_compteurs(analyses["flux_malicious"])
    analyses["flux_benign_num"] = _nettoyer_compteurs(analyses["flux_benign"])

    total = analyses["flux_analyses_num"].astype("Float64")
    malicious = analyses["flux_malicious_num"].astype("Float64")
    benign = analyses["flux_benign_num"].astype("Float64")
    coherent = ((malicious + benign) == total).fillna(False)
    valide = (
        total.notna()
        & malicious.notna()
        & benign.notna()
        & (total > 0).fillna(False)
        & (malicious <= total).fillna(False)
        & coherent
    )
    analyses["pourcentage_malicious"] = (malicious / total * 100).where(valide)
    analyses["ligne_valide"] = valide
    analyses["ordre_source"] = range(len(analyses))
    return analyses


def dernieres_analyses_par_fichier(analyses: pd.DataFrame) -> pd.DataFrame:
    """Garde la derniere analyse pour chaque nom de fichier.

    Le journal source n'est pas modifie ; ce filtrage sert aux agregats et au classement.
    """
    if analyses.empty:
        return analyses.copy()
    triees = analyses.sort_values(
        ["date_dt", "ordre_source"],
        ascending=[True, True],
        na_position="first",
    )
    derniers_index = triees.groupby("fichier_affichage", dropna=False, sort=False).tail(1).index
    return analyses.loc[derniers_index].copy()


def evolution_analyses(analyses: pd.DataFrame) -> pd.DataFrame:
    """Toutes les analyses valides, dans l'ordre chronologique (pour l'evolution)."""
    valides = analyses[analyses["ligne_valide"]].copy()
    return valides.sort_values(["date_dt", "ordre_source"], ascending=[True, True], na_position="last")


def resume_global(analyses_recentes: pd.DataFrame) -> dict:
    """Agregats sur les dernieres analyses par fichier."""
    valides = analyses_recentes[analyses_recentes["ligne_valide"]]
    total_flux = int(valides["flux_analyses_num"].sum()) if not valides.empty else 0
    total_malicious = int(valides["flux_malicious_num"].sum()) if not valides.empty else 0
    total_benign = int(valides["flux_benign_num"].sum()) if not valides.empty else 0
    taux = (total_malicious / total_flux * 100) if total_flux else None
    return {
        "nb_analyses": int(len(analyses_recentes)),
        "nb_analyses_valides": int(len(valides)),
        "total_flux": total_flux,
        "total_malicious": total_malicious,
        "total_benign": total_benign,
        "taux_malicious": taux,
    }


def classement_risque(analyses_recentes: pd.DataFrame, top_n: int = 5) -> pd.DataFrame:
    """Top N des analyses les plus a risque (derniere analyse par fichier)."""
    valides = analyses_recentes[analyses_recentes["ligne_valide"]].copy()
    if valides.empty:
        return valides
    classees = valides.sort_values(
        ["pourcentage_malicious", "flux_malicious_num", "date_dt", "ordre_source"],
        ascending=[False, False, False, False],
        na_position="last",
    )
    return classees.head(top_n)


def cellules_confusion(matrice: dict) -> pd.DataFrame:
    """Les 4 cellules de la matrice avec le pourcentage sur la classe reelle."""
    total_benign = matrice["vrais_benign"]
    total_malicious = matrice["vrais_malicious"]
    lignes = [
        ("Réel Benign", "Prédit Benign", matrice["tn"], "Correct", total_benign),
        ("Réel Benign", "Prédit Malicious", matrice["fp"], "Faux positif", total_benign),
        ("Réel Malicious", "Prédit Benign", matrice["fn"], "Faux négatif", total_malicious),
        ("Réel Malicious", "Prédit Malicious", matrice["tp"], "Correct", total_malicious),
    ]
    return pd.DataFrame(
        [
            {
                "reel": reel,
                "pred": pred,
                "valeur": valeur,
                "type": type_cellule,
                "pct_reel": (valeur / total * 100) if total else None,
            }
            for reel, pred, valeur, type_cellule, total in lignes
        ]
    )


def taux_erreurs_confusion(matrice: dict) -> dict:
    """Taux de faux negatifs / faux positifs sur leur classe reelle respective."""
    fn = matrice["fn"]
    tp = matrice["tp"]
    fp = matrice["fp"]
    tn = matrice["tn"]
    return {
        "fn": fn,
        "fp": fp,
        "fn_rate": (fn / (fn + tp) * 100) if (fn + tp) else None,
        "fp_rate": (fp / (fp + tn) * 100) if (fp + tn) else None,
        "denominateur_fn": fn + tp,
        "denominateur_fp": fp + tn,
    }


def charger_metriques(chemin: Path | None = None) -> tuple[dict | None, str | None]:
    chemin = Path(METRICS_PATH if chemin is None else chemin)
    if not chemin.exists():
        return None, f"Fichier introuvable : {chemin.name}"
    try:
        return json.loads(chemin.read_text(encoding="utf-8")), None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return None, f"Impossible de lire {chemin.name} : {error}"


def _lire_entier(valeur) -> int | None:
    try:
        nombre = float(valeur)
    except (TypeError, ValueError):
        return None
    if not nombre.is_integer() or nombre < 0:
        return None
    return int(nombre)


def charger_matrice_confusion(chemin: Path | None = None) -> tuple[dict | None, str | None]:
    chemin = Path(CONFUSION_PATH if chemin is None else chemin)
    if not chemin.exists():
        return None, f"Fichier introuvable : {chemin.name}"
    try:
        matrice = pd.read_csv(chemin, index_col=0)
    except (OSError, UnicodeDecodeError, pd.errors.ParserError, pd.errors.EmptyDataError) as error:
        return None, f"Impossible de lire {chemin.name} : {error}"

    requis = ["Actual_Benign", "Actual_Malicious"]
    colonnes = ["Predicted_Benign", "Predicted_Malicious"]
    if not all(index in matrice.index for index in requis) or not all(col in matrice.columns for col in colonnes):
        return None, "Format de matrice de confusion inattendu."

    valeurs = {index: {col: _lire_entier(matrice.loc[index, col]) for col in colonnes} for index in requis}
    if any(valeur is None for ligne in valeurs.values() for valeur in ligne.values()):
        return None, "La matrice de confusion contient des valeurs invalides."

    tn = valeurs["Actual_Benign"]["Predicted_Benign"]
    fp = valeurs["Actual_Benign"]["Predicted_Malicious"]
    fn = valeurs["Actual_Malicious"]["Predicted_Benign"]
    tp = valeurs["Actual_Malicious"]["Predicted_Malicious"]
    total = tn + fp + fn + tp
    vrais_benign = tn + fp
    vrais_malicious = fn + tp
    return {
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "total": total,
        "vrais_benign": vrais_benign,
        "vrais_malicious": vrais_malicious,
    }, None
