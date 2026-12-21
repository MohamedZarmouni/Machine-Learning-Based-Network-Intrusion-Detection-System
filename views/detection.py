import math
import time
from datetime import datetime

import pandas as pd
import streamlit as st

from machine_learning.journal import enregistrer_detection
from machine_learning.pcap_import import load_uploaded_flows
from machine_learning.ranking import rank_flows
from ui.charts import distribution_chart, donut_chart
from ui.common import (
    COLOR_BENIGN,
    COLOR_MALICIOUS,
    DETECTION_VIEW_KEY,
    REPORT_KEY,
    VIEW_IMPORT,
    VIEW_RESULTS,
    get_detector,
    kpi_card,
    meta_row,
    page_head,
    section_card,
)

DETECTION_STATE_VERSION = 2
RESULTATS_PAR_PAGE = 200
RESULTATS_PAGE_KEY = "resultats_page"
RESULTATS_FILTRES_KEY = "resultats_filtres"


def _reset_state():
    st.session_state[REPORT_KEY] = None
    st.session_state[DETECTION_VIEW_KEY] = VIEW_IMPORT
    st.session_state.pop(RESULTATS_PAGE_KEY, None)
    st.session_state.pop(RESULTATS_FILTRES_KEY, None)


if st.session_state.get("detection_state_version") != DETECTION_STATE_VERSION:
    _reset_state()
    st.session_state["detection_state_version"] = DETECTION_STATE_VERSION

view = st.session_state.get(DETECTION_VIEW_KEY, VIEW_IMPORT)
report = st.session_state.get(REPORT_KEY)
if view == VIEW_RESULTS and not report:
    view = VIEW_IMPORT
    st.session_state[DETECTION_VIEW_KEY] = VIEW_IMPORT


def _show_import_view():
    detector = get_detector()
    page_head(
        "Détection des intrusions réseau",
        "Importez un fichier pour classifier chaque flux en Benign ou Malicious avec le modèle NIDS-CatBoost.",
        status="MODÈLE PRÊT",
    )

    with section_card("Importer un fichier"):
        source = st.segmented_control("Type de fichier", options=["CSV", "PCAP"], default="CSV")
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)

        if source == "PCAP":
            uploaded = st.file_uploader("Importer un fichier PCAP", type=["pcap", "pcapng"])
            st.caption(
                "Format attendu : capture réseau .pcap ou .pcapng. Elle est convertie en flux "
                "par CICFlowMeter (cela peut prendre quelques minutes)."
            )
        else:
            uploaded = st.file_uploader(
                f"Importer un fichier CSV ({len(detector.features)} caractéristiques CICFlowMeter)",
                type=["csv"],
            )
            st.caption(f"Format attendu : CSV avec les {len(detector.features)} caractéristiques utilisées par le modèle.")
        if st.button("Analyser le fichier", type="primary", disabled=uploaded is None):
            try:
                with st.spinner("Lecture du fichier (la conversion d'un PCAP peut prendre quelques minutes)..."):
                    data = load_uploaded_flows(uploaded)
                start = time.perf_counter()
                results, warnings = detector.predict(data)
                elapsed = time.perf_counter() - start
                journal_ok = True
                try:
                    enregistrer_detection(uploaded.name, results)
                except OSError as error:
                    journal_ok = False
                    warnings.append(f"Journal des détections non mis à jour : {error}")
                st.session_state[REPORT_KEY] = {
                    "results": results,
                    "warnings": warnings,
                    "elapsed": elapsed,
                    "filename": uploaded.name,
                    "journal_ok": journal_ok,
                    "analyzed_at": datetime.now(),
                }
                st.session_state[DETECTION_VIEW_KEY] = VIEW_RESULTS
                st.rerun()
            except ValueError as error:
                st.session_state[REPORT_KEY] = None
                st.session_state[DETECTION_VIEW_KEY] = VIEW_IMPORT
                st.error(str(error))
def _results_table(results, title="Résultats détaillés"):
    base = rank_flows(results).copy().reset_index().rename(
        columns={
            "index": "Flux",
            "prediction": "Prédiction",
            "malicious_probability": "Probabilité malicious",
            "confidence": "Confiance",
        }
    )
    return base[["Flux", "Prédiction", "Probabilité malicious", "Confiance"]]


def _style_prediction_rows(df):
    style_benign = "background-color: rgba(46, 158, 91, 0.07)"
    style_malicious = "background-color: rgba(214, 69, 69, 0.14)"

    def style(row):
        if row["Prédiction"] == "Malicious":
            return [style_malicious] * len(row)
        if row["Prédiction"] == "Benign":
            return [style_benign] * len(row)
        return [""] * len(row)

    return df.style.apply(style, axis=1)


def _show_results_view(report):
    results = report["results"]
    total = len(results)
    malicious = int((results["label"] == 1).sum())
    benign = total - malicious
    pct_malicious = (malicious / total * 100) if total else 0.0

    head_col, action_col = st.columns([6, 1], vertical_alignment="center")
    with head_col:
        page_head(
            "Résultats de l'analyse",
            "Synthèse de la détection binaire Benign / Malicious.",
            status="ANALYSE TERMINÉE",
            tone="alert" if malicious else "ok",
        )
    with action_col:
        st.button(
            "Nouvelle analyse",
            type="primary",
            width="stretch",
            on_click=_reset_state,
        )

    analyzed_at = report.get("analyzed_at")
    analyzed_at_text = analyzed_at.strftime("%Y-%m-%d %H:%M:%S") if isinstance(analyzed_at, datetime) else "—"
    meta_row([("Fichier", report["filename"]), ("Date et heure", analyzed_at_text)])
    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)

    for message in report["warnings"]:
        st.warning(message)

    kpi_cols = st.columns(5)
    for col, libelle, valeur, couleur in [
        (kpi_cols[0], "Flux analysés", total, None),
        (kpi_cols[1], "Benign", benign, COLOR_BENIGN),
        (kpi_cols[2], "Malicious", malicious, COLOR_MALICIOUS),
        (kpi_cols[3], "% Malicious", f"{pct_malicious:.2f} %", None),
        (kpi_cols[4], "Temps d'exécution", f"{report['elapsed']:.2f} s", None),
    ]:
        with col:
            kpi_card(libelle, valeur, couleur=couleur)
    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)

    left, right = st.columns(2, gap="large")
    with left:
        with section_card("Distribution des probabilités"):
            st.altair_chart(distribution_chart(results), width="stretch")
    with right:
        with section_card("Répartition Benign / Malicious"):
            st.altair_chart(donut_chart(results), width="stretch")
    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)

    details = st.container(border=True)
    with details:
        st.markdown(
            f"""
            <div class="results-head">
                <div>
                    <div class="section-title">Résultats détaillés</div>
                    <div class="results-subtitle">Flux analysés et prédictions du modèle.</div>
                </div>
                <span class="pill"><span class="pill-dot"></span>{total} flux</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)

        with section_card("Filtres"):
            f1, f2, f3 = st.columns([1, 1.4, 1.4], gap="medium", vertical_alignment="bottom")
            with f1:
                filtre = st.segmented_control(
                    "Classification", options=["Tous", "Benign", "Malicious"], default="Tous"
                )
            with f2:
                proba_min = st.slider("Probabilité malicious minimale", 0.0, 1.0, 0.0, 0.01)
            with f3:
                recherche = st.text_input("Recherche", placeholder="Index ou valeur...")

        st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)

        view = _results_table(results)
        if filtre and filtre != "Tous":
            view = view[view["Prédiction"] == filtre]
        if proba_min > 0:
            view = view[view["Probabilité malicious"] >= proba_min]
        if recherche:
            needle = recherche.strip().lower()
            if needle:
                masque = pd.Series(False, index=view.index)
                for colonne in view.columns:
                    masque |= view[colonne].astype(str).str.lower().str.contains(needle, regex=False, na=False)
                view = view[masque]

        signature_filtres = (filtre, proba_min, recherche.strip() if recherche else "")
        if st.session_state.get(RESULTATS_FILTRES_KEY) != signature_filtres:
            st.session_state[RESULTATS_FILTRES_KEY] = signature_filtres
            st.session_state[RESULTATS_PAGE_KEY] = 1

        nb_pages = max(1, math.ceil(len(view) / RESULTATS_PAR_PAGE))
        page = int(st.session_state.get(RESULTATS_PAGE_KEY, 1))
        if page > nb_pages:
            page = nb_pages
            st.session_state[RESULTATS_PAGE_KEY] = page

        debut = (page - 1) * RESULTATS_PAR_PAGE
        fin = debut + RESULTATS_PAR_PAGE
        page_view = view.iloc[debut:fin]

        _, export_right = st.columns([3, 1], gap="medium")
        with export_right:
            st.download_button(
                "Télécharger les résultats (CSV)",
                results.to_csv(index_label="ligne").encode("utf-8"),
                file_name="resultats_detection.csv",
                mime="text/csv",
                width="stretch",
            )

        if view.empty:
            st.info("Aucun résultat détaillé à afficher pour ces filtres.")
        else:
            st.dataframe(
                _style_prediction_rows(page_view).format(
                    {"Probabilité malicious": "{:.3f}", "Confiance": "{:.3f}"}
                ),
                width="stretch",
                hide_index=True,
                column_config={
                    "Flux": st.column_config.NumberColumn("Flux", width="small", format="%d"),
                    "Prédiction": st.column_config.TextColumn("Prédiction", width="medium"),
                    "Probabilité malicious": st.column_config.ProgressColumn(
                        "Probabilité malicious",
                        min_value=0.0,
                        max_value=1.0,
                        format="%.3f",
                        width="large",
                    ),
                    "Confiance": st.column_config.NumberColumn("Confiance", width="medium", format="%.3f"),
                },
            )

        prec_col, info_col, suiv_col = st.columns([1, 4, 1], gap="medium", vertical_alignment="center")
        with prec_col:
            if st.button("← Précédent", disabled=page <= 1, width="stretch"):
                st.session_state[RESULTATS_PAGE_KEY] = page - 1
                st.rerun()
        with info_col:
            if view.empty:
                st.markdown(
                    '<div class="page-indicator"><span class="pill">Aucun flux affiché</span></div>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    f"""
                    <div class="page-indicator">
                        <span class="pill"><strong>Flux {debut + 1} à {min(fin, len(view))} sur {len(view)}</strong></span>
                        <span class="pill">Page {page} sur {nb_pages}</span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        with suiv_col:
            if st.button("Suivant →", disabled=page >= nb_pages, width="stretch"):
                st.session_state[RESULTATS_PAGE_KEY] = page + 1
                st.rerun()


if view == VIEW_RESULTS:
    _show_results_view(report)
else:
    _show_import_view()
