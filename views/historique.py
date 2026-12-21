import math
from pathlib import Path

import pandas as pd
import streamlit as st

from machine_learning.journal import COLONNES, JOURNAL_PAR_DEFAUT
from ui.common import page_head, section_card

LIGNES_PAR_PAGE = 25
PAGE_KEY = "historique_page"
FILTRES_KEY = "historique_filtres"

COLONNES_AFFICHEES = [
    "Date et heure",
    "Nom du fichier",
    "Flux analysés",
    "Flux malveillants",
    "Flux bénins",
    "Pourcentage de trafic malveillant",
]


def _charger_journal(chemin: Path):
    """Lit le journal sans modifier son format. Retourne (df, erreur)."""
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


def _nettoyer_compteurs(serie):
    """Convertit des comptes en entiers positifs ; les valeurs invalides deviennent NA."""
    valeurs = pd.to_numeric(serie.astype(str).str.strip(), errors="coerce")
    valeurs = valeurs.where(valeurs >= 0)
    valeurs = valeurs.where(valeurs % 1 == 0)
    return valeurs.astype("Int64")


def _formater_date(date_parsee, date_brute):
    if pd.notna(date_parsee):
        return date_parsee.strftime("%Y-%m-%d %H:%M:%S")
    brut = str(date_brute).strip()
    return brut or "—"


def _formater_pourcentage(valeur):
    if pd.isna(valeur):
        return "—"
    return f"{valeur:.2f} %".replace(".", ",")


def _preparer_analyses(journal):
    """Trie, nettoie et calcule le pourcentage à partir des colonnes réelles du journal."""
    analyses = journal.loc[:, COLONNES].copy()

    dates_brutes = analyses["date"].astype(str).str.strip()
    analyses["_date"] = pd.to_datetime(dates_brutes, errors="coerce", format="mixed")
    analyses["_date_affichage"] = [
        _formater_date(date_parsee, date_brute)
        for date_parsee, date_brute in zip(analyses["_date"], dates_brutes)
    ]

    analyses["_flux_analyses"] = _nettoyer_compteurs(analyses["flux_analyses"])
    analyses["_flux_malicious"] = _nettoyer_compteurs(analyses["flux_malicious"])
    analyses["_flux_benign"] = _nettoyer_compteurs(analyses["flux_benign"])

    total = analyses["_flux_analyses"].astype("Float64")
    malicious = analyses["_flux_malicious"].astype("Float64")
    benign = analyses["_flux_benign"].astype("Float64")

    coherent = ((malicious + benign) == total).fillna(False)
    valide = (
        total.notna()
        & malicious.notna()
        & benign.notna()
        & (total > 0).fillna(False)
        & (malicious <= total).fillna(False)
        & coherent
    )
    analyses["_pourcentage"] = (malicious / total * 100).where(valide)

    analyses["_invalide"] = (
        analyses["_date"].isna()
        | analyses["_flux_analyses"].isna()
        | analyses["_flux_malicious"].isna()
        | analyses["_flux_benign"].isna()
        | ~coherent
        | (malicious > total).fillna(False)
    )

    return analyses.sort_values("_date", ascending=False, na_position="last").reset_index(drop=True)


def _filtrer_analyses(analyses, recherche, date_debut, date_fin, trafic):
    masque = pd.Series(True, index=analyses.index)

    if recherche and recherche.strip():
        needle = recherche.strip().casefold()
        masque &= analyses["fichier"].astype(str).str.casefold().str.contains(needle, regex=False)

    dates = analyses["_date"].dt.date
    if date_debut is not None:
        masque &= dates >= date_debut
    if date_fin is not None:
        masque &= dates <= date_fin

    malicious = analyses["_flux_malicious"]
    if trafic == "Présent":
        masque &= malicious.gt(0).fillna(False)
    elif trafic == "Absent":
        masque &= malicious.eq(0).fillna(False)

    return analyses.loc[masque].copy()


def _formater_tableau(analyses):
    noms = analyses["fichier"].astype(str).str.strip().replace("", "—")
    return pd.DataFrame(
        {
            "Date et heure": analyses["_date_affichage"],
            "Nom du fichier": noms,
            "Flux analysés": analyses["_flux_analyses"],
            "Flux malveillants": analyses["_flux_malicious"],
            "Flux bénins": analyses["_flux_benign"],
            "Pourcentage de trafic malveillant": analyses["_pourcentage"].map(_formater_pourcentage),
        },
        columns=COLONNES_AFFICHEES,
    )


def _render():
    page_head(
        "Historique des détections",
        "Journal local des analyses enregistrées par l'application.",
        status="LECTURE SEULE",
    )

    journal, erreur = _charger_journal(JOURNAL_PAR_DEFAUT)
    if erreur:
        st.error(f"Impossible de lire le journal des détections : {erreur}")
        return
    if journal is None or journal.empty:
        st.info("Aucune détection enregistrée pour le moment.")
        return

    manquantes = [colonne for colonne in COLONNES if colonne not in journal.columns]
    if manquantes:
        st.error("Le journal ne contient pas les colonnes attendues : " + ", ".join(manquantes))
        st.dataframe(journal, width="stretch", hide_index=True)
        return

    analyses = _preparer_analyses(journal)
    nb_invalides = int(analyses["_invalide"].sum())
    if nb_invalides:
        st.warning(
            f"{nb_invalides} ligne(s) contient(ent) une date ou un compteur invalide. "
            "Les valeurs lisibles sont conservées ; le pourcentage n'est pas calculé pour ces lignes."
        )

    with section_card("Filtres"):
        c1, c2, c3, c4 = st.columns([1.4, 1, 1, 1], gap="medium")
        with c1:
            recherche = st.text_input("Nom du fichier", placeholder="Rechercher un fichier...")
        with c2:
            date_debut = st.date_input("Date de début", value=None, format="YYYY-MM-DD")
        with c3:
            date_fin = st.date_input("Date de fin", value=None, format="YYYY-MM-DD")
        with c4:
            trafic = st.selectbox("Trafic malveillant", ["Tous", "Présent", "Absent"])

        if date_debut and date_fin and date_debut > date_fin:
            st.warning("La date de début est postérieure à la date de fin.")

    filtrees = _filtrer_analyses(analyses, recherche, date_debut, date_fin, trafic)
    tableau = _formater_tableau(filtrees)

    signature = (recherche.strip() if recherche else "", date_debut, date_fin, trafic)
    if st.session_state.get(FILTRES_KEY) != signature:
        st.session_state[FILTRES_KEY] = signature
        st.session_state[PAGE_KEY] = 1

    nb_pages = max(1, math.ceil(len(tableau) / LIGNES_PAR_PAGE))
    page = int(st.session_state.get(PAGE_KEY, 1))
    if page > nb_pages:
        page = nb_pages
        st.session_state[PAGE_KEY] = page

    debut = (page - 1) * LIGNES_PAR_PAGE
    fin = debut + LIGNES_PAR_PAGE

    titre = f"Analyses ({len(tableau)})"
    with section_card(titre):
        info_col, export_col = st.columns([3, 1], gap="medium")
        with info_col:
            st.caption(f"Triées par date décroissante — page {page} sur {nb_pages}.")
        with export_col:
            st.download_button(
                "Exporter le CSV filtré",
                tableau.to_csv(index=False).encode("utf-8-sig"),
                file_name="historique_analyses_filtre.csv",
                mime="text/csv",
                width="stretch",
            )

        if tableau.empty:
            st.info("Aucune analyse ne correspond aux filtres sélectionnés.")
        else:
            st.dataframe(tableau.iloc[debut:fin], width="stretch", hide_index=True)

        prev_col, next_col, _ = st.columns([1, 1, 3])
        with prev_col:
            if st.button("← Précédent", disabled=page <= 1):
                st.session_state[PAGE_KEY] = page - 1
                st.rerun()
        with next_col:
            if st.button("Suivant →", disabled=page >= nb_pages):
                st.session_state[PAGE_KEY] = page + 1
                st.rerun()


if __name__ == "__main__":
    _render()
