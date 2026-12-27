import altair as alt
import pandas as pd
import streamlit as st

from machine_learning.dashboard_data import (
    charger_journal,
    charger_matrice_confusion,
    charger_metriques,
    classement_risque,
    dernieres_analyses_par_fichier,
    evolution_analyses,
    preparer_analyses,
    resume_global,
    taux_erreurs_confusion,
)
from machine_learning.journal import COLONNES
from ui.common import page_head, section_card

THEME = {
    "primary": "#2F6BFF",
    "accent": "#7A4DFF",
    "success": "#2E9E5B",
    "danger": "#D64545",
    "warning": "#E0A526",
    "text": "#E6EDF7",
    "muted": "#9AA7BD",
    "border": "#1E2A44",
}


def _fmt_nombre(valeur) -> str:
    if valeur is None or (isinstance(valeur, float) and pd.isna(valeur)):
        return "—"
    try:
        return f"{int(valeur):,}".replace(",", " ")
    except (TypeError, ValueError):
        return "—"


def _fmt_pct(valeur) -> str:
    if valeur is None or (isinstance(valeur, float) and pd.isna(valeur)):
        return "—"
    return f"{float(valeur):.2f} %".replace(".", ",")


def _metric_card(label: str, value: str, pct: float | None = None) -> None:
    barre = ""
    if pct is not None and not (isinstance(pct, float) and pd.isna(pct)):
        largeur = max(0.0, min(100.0, float(pct)))
        barre = (
            "<div style='margin-top:10px; height:5px; border-radius:999px; background:#1E2A44; overflow:hidden;'>"
            f"<div style='width:{largeur:.2f}%; height:100%; border-radius:999px; "
            f"background:linear-gradient(90deg, {THEME['primary']}, {THEME['accent']});'></div>"
            "</div>"
        )
    st.markdown(
        f"""
        <div class="kpi-card" style="min-height:106px; height:100%;">
            <div class="kpi-label" style="white-space:normal; line-height:1.35;">{label}</div>
            <div class="kpi-value" style="font-size:1.7rem; line-height:1.15; white-space:nowrap;">{value}</div>
            {barre}
        </div>
        """,
        unsafe_allow_html=True,
    )


def _empty(message: str) -> None:
    st.info(message)


def _style_chart(chart: alt.Chart, height: int) -> alt.Chart:
    return (
        chart.properties(height=height)
        .configure_axis(
            labelColor=THEME["muted"],
            titleColor=THEME["text"],
            gridColor=THEME["border"],
            domainColor=THEME["border"],
            tickColor=THEME["border"],
            labelFontSize=10,
            titleFontSize=12,
        )
        .configure_view(stroke=None)
    )


def _chart_evolution(evolution: pd.DataFrame) -> alt.Chart:
    # 15 dernières analyses valides : courbe + aire + points, libellés courts.
    data = evolution.tail(15).copy().reset_index(drop=True)
    data["ordre"] = range(len(data))
    data["date_court"] = data["date_affichage"].astype(str).str.slice(5, 16)
    data["fichier_court"] = data["fichier_affichage"].astype(str)
    data["fichier_court"] = data["fichier_court"].where(
        data["fichier_court"].str.len() <= 16,
        data["fichier_court"].str.slice(0, 14) + "…",
    )
    data["axe"] = data["date_court"] + " · " + data["fichier_court"]

    base = alt.Chart(data).encode(
        x=alt.X(
            "axe:N",
            sort=list(data["axe"]),
            title="15 dernières analyses (ordre chronologique)",
            axis=alt.Axis(labelAngle=-35, labelLimit=110, labelOverlap="greedy"),
        ),
        y=alt.Y(
            "pourcentage_malicious:Q",
            title="Taux malveillant (%)",
            scale=alt.Scale(domain=[0, 100]),
            axis=alt.Axis(format=".0f", tickCount=6),
        ),
        tooltip=[
            alt.Tooltip("date_affichage:N", title="Date"),
            alt.Tooltip("fichier_affichage:N", title="Fichier"),
            alt.Tooltip("flux_analyses_num:Q", title="Flux analysés", format=","),
            alt.Tooltip("flux_malicious_num:Q", title="Flux malveillants", format=","),
            alt.Tooltip("pourcentage_malicious:Q", title="Taux malveillant (%)", format=".2f"),
        ],
    )
    aire = base.mark_area(color=THEME["primary"], opacity=0.16)
    ligne = base.mark_line(color=THEME["primary"], strokeWidth=2.5)
    points = base.mark_point(color=THEME["accent"], filled=True, size=75)
    return _style_chart(aire + ligne + points, 300)


def _chart_top5(top: pd.DataFrame) -> alt.Chart:
    data = top.copy().reset_index(drop=True)
    data["fichier_court"] = data["fichier_affichage"].astype(str)
    data["fichier_court"] = data["fichier_court"].where(
        data["fichier_court"].str.len() <= 26,
        data["fichier_court"].str.slice(0, 24) + "…",
    )
    data["taux_txt"] = data["pourcentage_malicious"].map(lambda v: _fmt_pct(v))

    barres = alt.Chart(data).encode(
        y=alt.Y(
            "fichier_court:N",
            sort=alt.SortField(field="pourcentage_malicious", order="descending"),
            title=None,
            axis=alt.Axis(labelLimit=190, labelFontSize=11),
        ),
        x=alt.X(
            "pourcentage_malicious:Q",
            title="Taux malveillant (%)",
            scale=alt.Scale(domain=[0, 100]),
            axis=alt.Axis(format=".0f", tickCount=5),
        ),
        color=alt.condition(
            alt.datum.pourcentage_malicious >= 50,
            alt.value(THEME["danger"]),
            alt.value(THEME["primary"]),
        ),
        tooltip=[
            alt.Tooltip("fichier_affichage:N", title="Fichier"),
            alt.Tooltip("date_affichage:N", title="Dernière analyse"),
            alt.Tooltip("pourcentage_malicious:Q", title="Taux malveillant (%)", format=".2f"),
            alt.Tooltip("flux_malicious_num:Q", title="Flux malveillants", format=","),
            alt.Tooltip("flux_analyses_num:Q", title="Flux analysés", format=","),
        ],
    ).mark_bar(cornerRadiusEnd=4, height=22)
    etiquettes = barres.mark_text(align="left", baseline="middle", dx=6, color=THEME["text"]).encode(
        text="taux_txt:N",
        x=alt.X("pourcentage_malicious:Q"),
        color=alt.value(THEME["text"]),
    )
    return _style_chart((barres + etiquettes).properties(height=max(230, 58 * len(data))), max(230, 58 * len(data)))


def _section_heading(titre: str) -> None:
    st.markdown(f'<div class="section-title">{titre}</div>', unsafe_allow_html=True)


def _charger_donnees():
    journal, erreur = charger_journal()
    if erreur:
        st.error(f"Impossible de lire le journal des analyses : {erreur}")
        return None, None, None, None
    if journal is None or journal.empty:
        return pd.DataFrame(), pd.DataFrame(), {
            "nb_analyses": 0,
            "nb_analyses_valides": 0,
            "total_flux": 0,
            "total_malicious": 0,
            "total_benign": 0,
            "taux_malicious": None,
        }, pd.DataFrame()
    if not set(COLONNES).issubset(set(journal.columns)):
        _empty("Le journal existe mais son format est invalide (colonnes attendues manquantes).")
        return None, None, None, None

    analyses = preparer_analyses(journal)
    recentes = dernieres_analyses_par_fichier(analyses)
    resume = resume_global(recentes)
    evolution = evolution_analyses(analyses)
    return analyses, recentes, resume, evolution


def _render_kpis(resume: dict) -> None:
    c1, c2, c3, c4 = st.columns(4, gap="medium")
    with c1:
        _metric_card("Fichiers uniques", _fmt_nombre(resume.get("nb_analyses")))
    with c2:
        _metric_card("Flux analysés", _fmt_nombre(resume.get("total_flux")))
    with c3:
        _metric_card("Flux malveillants", _fmt_nombre(resume.get("total_malicious")))
    with c4:
        _metric_card("Taux malveillant global", _fmt_pct(resume.get("taux_malicious")), pct=resume.get("taux_malicious"))


def _render_evolution(evolution: pd.DataFrame) -> None:
    with section_card("Évolution du taux malveillant"):
        if evolution is None or evolution.empty:
            _empty("Aucune analyse valide à afficher pour l'évolution.")
            return
        st.altair_chart(_chart_evolution(evolution), width="stretch")


def _render_top5(recentes: pd.DataFrame) -> None:
    with section_card("Top 5 des fichiers les plus à risque"):
        if recentes is None or recentes.empty:
            _empty("Aucune analyse disponible pour le classement.")
            return
        top = classement_risque(recentes, top_n=5)
        if top.empty:
            _empty("Aucune analyse valide disponible pour le classement.")
            return
        st.altair_chart(_chart_top5(top), width="stretch")


CSS_FIABILITE = """
<style>
.cm { width: 100%; border-collapse: separate; border-spacing: 6px; table-layout: fixed; }
.cm th, .cm td { border: none !important; text-align: center; padding: 14px 6px; }
.cm th { color: #9AA7BD; font-size: 0.8rem; font-weight: 600; }
.cm td { border-radius: 10px; }
.cm b { display: block; font-size: 1.5rem; color: #E6EDF7; }
.cm span { font-size: 0.8rem; color: #C9D5E5; }
.cm .ok { background: rgba(47, 107, 255, 0.28); }
.cm .fp { background: rgba(224, 165, 38, 0.28); }
.cm .fn { background: rgba(214, 69, 69, 0.32); }
</style>
"""


def _espace(hauteur: int = 16) -> None:
    st.markdown(f"<div style='height:{hauteur}px'></div>", unsafe_allow_html=True)


def _case(classe: str, valeur: int, total: int) -> str:
    taux = valeur / total * 100 if total else None
    return f'<td class="{classe}"><b>{_fmt_nombre(valeur)}</b><span>{_fmt_pct(taux)}</span></td>'


def _render_matrice(matrice: dict) -> None:
    benins, malveillants = matrice["vrais_benign"], matrice["vrais_malicious"]
    st.markdown(
        CSS_FIABILITE
        + '<table class="cm">'
        + "<tr><th></th><th>Prédit bénin</th><th>Prédit malveillant</th></tr>"
        + f"<tr><th>Réel bénin</th>{_case('ok', matrice['tn'], benins)}{_case('fp', matrice['fp'], benins)}</tr>"
        + f"<tr><th>Réel malveillant</th>{_case('fn', matrice['fn'], malveillants)}{_case('ok', matrice['tp'], malveillants)}</tr>"
        + "</table>",
        unsafe_allow_html=True,
    )


def _render_model_reliability() -> None:
    metriques, err_metrics = charger_metriques()
    matrice, err_matrice = charger_matrice_confusion()

    with section_card("Fiabilité du modèle"):
        if err_metrics:
            st.warning(err_metrics)
        if err_matrice:
            st.warning(err_matrice)
        if not metriques and not matrice:
            _empty("Aucun rapport d'évaluation disponible (métriques/matrice).")
            return

        if metriques:
            scores = metriques.get("metrics") or {}
            libelles = [("accuracy", "Accuracy"), ("precision", "Précision"),
                        ("recall", "Rappel"), ("f1_score", "F1-score")]
            for colonne, (cle, libelle) in zip(st.columns(4, gap="medium"), libelles):
                with colonne:
                    valeur = scores.get(cle)
                    _metric_card(libelle, _fmt_pct(None if valeur is None else valeur * 100))

        if matrice:
            _espace(24)
            erreurs = taux_erreurs_confusion(matrice)
            gauche, droite = st.columns([3, 2], gap="large")
            with gauche:
                _section_heading("Matrice de confusion")
                _render_matrice(matrice)
            with droite:
                _section_heading("Erreurs à surveiller")
                _metric_card("Faux négatifs (attaques non détectées)",
                             f"{_fmt_nombre(erreurs['fn'])} · {_fmt_pct(erreurs['fn_rate'])}")
                _espace()
                _metric_card("Faux positifs (trafic normal signalé)",
                             f"{_fmt_nombre(erreurs['fp'])} · {_fmt_pct(erreurs['fp_rate'])}")
            st.caption(
                f"Échantillon : {_fmt_nombre(matrice['total'])} flux "
                f"({_fmt_nombre(matrice['vrais_benign'])} bénins, "
                f"{_fmt_nombre(matrice['vrais_malicious'])} malveillants)."
            )


page_head(
    "Tableau de bord",
    "Vue d'ensemble des analyses enregistrées et fiabilité connue du modèle.",
    status="APERÇU GLOBAL",
)

analyses, recentes, resume, evolution = _charger_donnees()
if resume is None:
    st.stop()

_render_kpis(resume)

st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)
col_left, col_right = st.columns(2, gap="large")
with col_left:
    _render_evolution(evolution)
with col_right:
    _render_top5(recentes)

st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)
_render_model_reliability()