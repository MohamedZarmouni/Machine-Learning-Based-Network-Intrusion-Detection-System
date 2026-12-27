import altair as alt
import pandas as pd
import streamlit as st

from machine_learning.dashboard_data import (
    cellules_confusion,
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


def _chart_metriques(metrics: dict) -> alt.Chart:
    libelles = {
        "accuracy": "Accuracy",
        "precision": "Précision",
        "recall": "Rappel",
        "f1_score": "F1-score",
    }
    data = pd.DataFrame(
        [
            {"metrique": libelle, "valeur": float(metrics[key]) * 100 if metrics.get(key) is not None else None}
            for key, libelle in libelles.items()
            if metrics.get(key) is not None
        ]
    )
    data["texte"] = data["valeur"].map(lambda v: _fmt_pct(v))
    barres = alt.Chart(data).encode(
        y=alt.Y("metrique:N", sort=list(libelles.values()), title=None, axis=alt.Axis(labelFontSize=11)),
        x=alt.X(
            "valeur:Q",
            title="Score (%)",
            scale=alt.Scale(domain=[0, 100]),
            axis=alt.Axis(format=".0f", tickCount=5),
        ),
        tooltip=[alt.Tooltip("metrique:N", title="Métrique"), alt.Tooltip("valeur:Q", title="Score (%)", format=".2f")],
    ).mark_bar(color=THEME["primary"], cornerRadiusEnd=4, height=24)
    etiquettes = barres.mark_text(align="left", baseline="middle", dx=6, color=THEME["text"]).encode(
        text="texte:N", color=alt.value(THEME["text"])
    )
    return _style_chart(barres + etiquettes, 200)


def _chart_confusion(matrice: dict) -> alt.Chart:
    cellules = cellules_confusion(matrice)
    cellules["valeur_txt"] = cellules["valeur"].map(_fmt_nombre)
    cellules["pct_txt"] = cellules["pct_reel"].map(lambda v: _fmt_pct(v) if v is not None else "—")
    ordre_reel = ["Réel Benign", "Réel Malicious"]
    ordre_pred = ["Prédit Benign", "Prédit Malicious"]

    base = alt.Chart(cellules).encode(
        x=alt.X("pred:N", sort=ordre_pred, title="Prédiction du modèle", axis=alt.Axis(labelFontSize=11)),
        y=alt.Y("reel:N", sort=ordre_reel, title="Réalité", axis=alt.Axis(labelFontSize=11)),
        tooltip=[
            alt.Tooltip("reel:N", title="Réalité"),
            alt.Tooltip("pred:N", title="Prédiction"),
            alt.Tooltip("type:N", title="Catégorie"),
            alt.Tooltip("valeur:Q", title="Flux", format=","),
            alt.Tooltip("pct_reel:Q", title="% de la classe réelle", format=".2f"),
        ],
    )
    cases = base.mark_rect(stroke=THEME["border"], strokeWidth=2, height=92).encode(
        color=alt.Color(
            "type:N",
            sort=["Correct", "Faux positif", "Faux négatif"],
            scale=alt.Scale(
                domain=["Correct", "Faux positif", "Faux négatif"],
                range=["#1C4C8C", THEME["warning"], THEME["danger"]],
            ),
            legend=alt.Legend(orient="bottom", title=None, labelColor=THEME["muted"], labelFontSize=10),
        ),
        opacity=alt.Opacity(
            "valeur:Q",
            scale=alt.Scale(
                type="sqrt",
                domain=[0, max(int(cellules["valeur"].max()), 1)],
                range=[0.45, 0.9],
            ),
        ),
    )
    textes = base.mark_text(fontSize=20, fontWeight="bold", color=THEME["text"]).encode(text="valeur_txt:N")
    pourcentages = base.mark_text(fontSize=10, color="#D8E4F5", dy=19).encode(text="pct_txt:N")
    return _style_chart(cases + textes + pourcentages, 250)


def _chart_erreurs(erreurs: dict) -> alt.Chart:
    data = pd.DataFrame(
        [
            {"erreur": "Faux négatifs", "taux": erreurs["fn_rate"], "compte": erreurs["fn"], "couleur": THEME["danger"]},
            {"erreur": "Faux positifs", "taux": erreurs["fp_rate"], "compte": erreurs["fp"], "couleur": THEME["warning"]},
        ]
    ).dropna(subset=["taux"])
    if data.empty:
        return None
    data["etiquette"] = data.apply(lambda r: f"{_fmt_nombre(r['compte'])} ({_fmt_pct(r['taux'])})", axis=1)
    max_taux = max(float(data["taux"].max()), 0.1)
    barres = alt.Chart(data).encode(
        y=alt.Y("erreur:N", sort=["Faux négatifs", "Faux positifs"], title=None, axis=alt.Axis(labelFontSize=11)),
        x=alt.X(
            "taux:Q",
            title="Taux sur la classe réelle (%)",
            scale=alt.Scale(domain=[0, max_taux * 1.55]),
            axis=alt.Axis(format=".2f", tickCount=4),
        ),
        color=alt.Color("erreur:N", scale=alt.Scale(domain=["Faux négatifs", "Faux positifs"], range=[THEME["danger"], THEME["warning"]]), legend=None),
        tooltip=[
            alt.Tooltip("erreur:N", title="Erreur"),
            alt.Tooltip("compte:Q", title="Flux", format=","),
            alt.Tooltip("taux:Q", title="Taux (%)", format=".2f"),
        ],
    ).mark_bar(cornerRadiusEnd=4, height=28)
    etiquettes = barres.mark_text(align="left", baseline="middle", dx=6, color=THEME["text"]).encode(text="etiquette:N")
    return _style_chart(barres + etiquettes, 135)


def _chart_repartition(matrice: dict) -> alt.Chart | None:
    data = pd.DataFrame(
        [
            {"classe": "Bénins", "flux": matrice["vrais_benign"]},
            {"classe": "Malveillants", "flux": matrice["vrais_malicious"]},
        ]
    )
    total = data["flux"].sum()
    if total <= 0:
        return None
    data["part"] = data["flux"] / total * 100
    data["legende"] = data.apply(
        lambda r: f"{r['classe']} · {_fmt_pct(r['part'])}", axis=1
    )

    anneau = alt.Chart(data).mark_arc(innerRadius=52, outerRadius=86).encode(
        theta=alt.Theta("part:Q", stack=True),
        color=alt.Color(
            "legende:N",
            sort=list(data["legende"]),
            scale=alt.Scale(range=[THEME["success"], THEME["danger"]]),
            legend=alt.Legend(orient="bottom", title=None, labelColor=THEME["muted"], labelFontSize=10),
        ),
        tooltip=[
            alt.Tooltip("classe:N", title="Classe"),
            alt.Tooltip("flux:Q", title="Flux", format=","),
            alt.Tooltip("part:Q", title="Part (%)", format=".2f"),
        ],
    )
    return _style_chart(anneau.properties(width=220), 220)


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
        total = len(evolution)
        shown = min(total, 15)
        st.caption(
            f"{shown} dernières analyses valides sur {total} · toutes les analyses restent dans le journal."
        )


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
        st.caption("Tri par taux malveillant (dernière analyse par fichier).")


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

        dataset = "—"
        sample_size = None
        limitation = None
        if metriques:
            metrics = metriques.get("metrics") or {}
            dataset = str(metriques.get("dataset", "—"))
            sample_size = metriques.get("sample_size")
            limitation = metriques.get("limitations")
            st.warning(
                "Évaluation sur un seul fichier du dataset CIC-IDS-2017 (scénario DDoS) : "
                "ces résultats ne représentent pas une performance générale.",
                icon="⚠️",
            )

        # 1re ligne : scores du modèle et matrice de confusion
        c1, c2 = st.columns(2, gap="large")
        with c1:
            _section_heading("Scores du modèle")
            if metriques:
                st.altair_chart(_chart_metriques(metrics), width="stretch")
            else:
                _empty("Aucune métrique disponible.")
        with c2:
            _section_heading("Matrice de confusion")
            if matrice:
                st.altair_chart(_chart_confusion(matrice), width="stretch")
                st.caption("Lignes : réalité · colonnes : prédiction · % sur la classe réelle.")
            else:
                _empty("Aucune matrice disponible.")

        st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)

        # 2e ligne : erreurs à surveiller et répartition de l'échantillon
        c3, c4 = st.columns(2, gap="large")
        with c3:
            _section_heading("Erreurs à surveiller")
            if matrice:
                chart_erreurs = _chart_erreurs(taux_erreurs_confusion(matrice))
                if chart_erreurs is not None:
                    st.altair_chart(chart_erreurs, width="stretch")
                st.caption("FN / (FN + TP) · FP / (FP + TN)")
            else:
                _empty("Aucune matrice disponible.")
        with c4:
            _section_heading("Répartition de l'échantillon")
            if matrice:
                chart_repartition = _chart_repartition(matrice)
                if chart_repartition is not None:
                    st.altair_chart(chart_repartition, width="stretch")
            else:
                _empty("Aucune matrice disponible.")

        legend_parts = []
        if metriques:
            legend_parts.append(f"Dataset : {dataset}")
            if sample_size is not None:
                legend_parts.append(f"échantillon : {_fmt_nombre(sample_size)} flux")
        if limitation:
            legend_parts.append(f"Limite rapport : {limitation}")
        if legend_parts:
            st.caption(" · ".join(legend_parts))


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
