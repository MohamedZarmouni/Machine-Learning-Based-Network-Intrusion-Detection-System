import os
from contextlib import contextmanager
from html import escape

import streamlit as st

from machine_learning.detector import IntrusionDetector

REPORT_KEY = "report"
DETECTION_VIEW_KEY = "detection_view"
VIEW_IMPORT = "import"
VIEW_RESULTS = "results"
COLOR_BENIGN = "#2E9E5B"
COLOR_MALICIOUS = "#D64545"
COLOR_PRIMARY = "#2F6BFF"

APP_VERSION = "1.0.0"
SIDEBAR_COLLAPSED_KEY = "nids_sidebar_collapsed"
SIDEBAR_WIDTH_EXPANDED = 260
SIDEBAR_WIDTH_COLLAPSED = 76


@st.cache_resource(show_spinner="Chargement du modèle...")
def get_detector():
    # NIDS_MODEL_PATH (optionnel) : chemin d'un modèle .cbm local
    return IntrusionDetector(model_path=os.environ.get("NIDS_MODEL_PATH"))


def inject_css(collapsed=False, active_href=""):
    largeur = SIDEBAR_WIDTH_COLLAPSED if collapsed else SIDEBAR_WIDTH_EXPANDED
    selecteur_actif = (
        f'a[data-testid="stPageLink-NavLink"][href="{active_href}"]'
        if active_href
        else 'a[data-testid="stPageLink-NavLink"][href=""]'
    )

    # La sidebar native de Streamlit masque tout à la réduction. On pilote
    # nous-mêmes la largeur, les labels et l'état actif des liens de page.
    regles_reduites = ""
    if collapsed:
        regles_reduites = """
        section[data-testid="stSidebar"] .nids-brand-text { display: none; }
        section[data-testid="stSidebar"] .nids-brand {
            width: 100%;
            justify-content: center;
            padding: 10px 0 2px;
            margin: 6px 0 0;
            gap: 0;
        }
        section[data-testid="stSidebar"] .nids-brand-left { justify-content: center; width: 100%; }
        section[data-testid="stSidebar"] button[kind="tertiary"] { width: 100% !important; }
        section[data-testid="stSidebar"] .nids-status-copy { display: none; }
        section[data-testid="stSidebar"] .nids-footer {
            align-items: center;
            padding: 12px 0;
            gap: 8px;
        }
        section[data-testid="stSidebar"] .nids-status-row { justify-content: center; }
        section[data-testid="stSidebar"] .nids-version { margin-left: 0; text-align: center; }
        section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"] {
            justify-content: center;
            padding: 10px 0;
            position: relative;
        }
        section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"] > span:last-child { display: none; }
        section[data-testid="stSidebar"] .st-key-logout_button button { padding: 8px 0; min-width: 0; }
        section[data-testid="stSidebar"] .st-key-logout_button button p { font-size: 0; }
        section[data-testid="stSidebar"] .st-key-logout_button button p::after { content: "\\23FB"; font-size: 1.1rem; }
        /* Boutons carrés et centrés quand la sidebar est réduite */
        html body section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"][href],
        html body section[data-testid="stSidebar"] .st-key-logout_button button {
            box-sizing: border-box;
            width: 44px !important;
            height: 44px !important;
            min-height: 44px;
            padding: 0 !important;
            position: relative;
            left: 50%;
            transform: translateX(-50%);
            box-shadow: none !important;
        }
        """

    css = """
        <style>
        :root { --nids-sidebar-width: __SB_WIDTH__px; }
        .block-container { padding-top: 0.8rem; padding-bottom: 2rem; max-width: 100%; }
        header[data-testid="stHeader"] { background: transparent; }
        h1, h2, h3 { letter-spacing: 0.2px; }
        app-main h1 { margin-bottom: 0.1rem; }

        /* Sidebar : largeur pilotée, le contenu principal se redimensionne */
        section[data-testid="stSidebar"] {
            width: var(--nids-sidebar-width) !important;
            min-width: var(--nids-sidebar-width) !important;
            max-width: var(--nids-sidebar-width) !important;
            background: #0B1220;
            border-right: 1px solid #1E2A44;
            overflow: visible;
        }
        section[data-testid="stSidebar"] > div { width: var(--nids-sidebar-width) !important; }
        section[data-testid="stSidebar"][data-collapsed],
        section[data-testid="stSidebar"][data-collapsed] > div {
            width: var(--nids-sidebar-width) !important;
            min-width: var(--nids-sidebar-width) !important;
            max-width: var(--nids-sidebar-width) !important;
            transform: none !important;
        }
        section[data-testid="stSidebar"] [data-testid="stSidebarHeader"] { display: none !important; }
        section[data-testid="stSidebar"] [data-testid="stSidebarCollapseButton"] { display: none !important; }
        section[data-testid="stSidebar"] [data-testid="stSidebarContent"] {
            display: flex;
            flex-direction: column;
            min-height: 100vh;
        }
        section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {
            flex: 1;
            display: flex;
            flex-direction: column;
            padding: 0 8px 8px;
        }
        section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] > div {
            flex: 1;
            display: flex;
            flex-direction: column;
        }
        section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] > div > [data-testid="stVerticalBlock"] {
            flex: 1;
            display: flex;
            flex-direction: column;
        }
        section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] > div > [data-testid="stVerticalBlock"] > [data-testid="stElementContainer"]:last-child {
            margin-top: auto;
        }

        /* En-tête : logo + NIDS + bascule sur la même ligne */
        section[data-testid="stSidebar"] .nids-brand {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            padding: 8px 4px 10px;
            border-bottom: 1px solid #1E2A44;
            margin: 10px 0 6px;
        }
        .nids-brand-left {
            display: flex;
            align-items: center;
            gap: 10px;
            min-width: 0;
        }
        .nids-brand-mark {
            width: 36px;
            height: 36px;
            flex: 0 0 36px;
            border-radius: 10px;
            background: linear-gradient(135deg, #2F6BFF, #7A4DFF);
            display: flex;
            align-items: center;
            justify-content: center;
            color: #FFFFFF;
        }
        .nids-brand-mark svg { width: 20px; height: 20px; }
        .nids-brand-text { display: flex; flex-direction: column; line-height: 1.1; min-width: 0; }
        .nids-brand-name {
            color: #E6EDF7;
            font-size: 1.1rem;
            font-weight: 700;
            letter-spacing: 0.1em;
        }
        .nids-brand-tag { color: #7F8DA6; font-size: 0.62rem; margin-top: 3px; white-space: nowrap; }

        /* Bascule : petite flèche discrète, sans cadre */
        section[data-testid="stSidebar"] button[kind="tertiary"] {
            background: transparent !important;
            border: none !important;
            box-shadow: none !important;
            color: #7F8DA6 !important;
            padding: 0 !important;
            min-height: 28px;
            font-size: 1.05rem;
            line-height: 1;
        }
        section[data-testid="stSidebar"] button[kind="tertiary"]:hover {
            background: transparent !important;
            color: #E6EDF7 !important;
        }
        section[data-testid="stSidebar"] button[kind="tertiary"]:focus,
        section[data-testid="stSidebar"] button[kind="tertiary"]:focus-visible {
            outline: none !important;
            box-shadow: none !important;
        }
        .nids-toggle-wrap .stButton { margin: 0; }

        /* Navigation */
        section[data-testid="stSidebar"] .nids-nav { margin-top: 2px; }
        section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"] {
            border-radius: 10px;
            padding: 10px 12px;
            gap: 12px;
            color: #9AA7BD;
            border: 1px solid transparent;
            text-decoration: none;
        }
        section[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"]:hover {
            background: #141F35;
            color: #E6EDF7;
        }
        __ACTIVE_SELECTOR__ {
            background: linear-gradient(135deg, rgba(47, 107, 255, 0.24), rgba(122, 77, 255, 0.20)) !important;
            border-color: rgba(122, 77, 255, 0.45) !important;
            color: #FFFFFF !important;
            box-shadow: 0 0 18px rgba(47, 107, 255, 0.16) !important;
        }
        __ACTIVE_SELECTOR__ [data-testid="stIconMaterial"] {
            color: #B9C8FF !important;
        }

        /* Pied de sidebar : toujours en bas */
        section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"]:has(> .nids-footer) { margin-bottom: 0 !important; }
        section[data-testid="stSidebar"] .nids-footer {
            display: flex;
            flex-direction: column;
            align-items: flex-start;
            gap: 4px;
            padding: 10px 12px 6px;
            border-top: 1px solid #1E2A44;
        }
        .nids-status-row {
            display: flex;
            align-items: flex-start;
            gap: 10px;
        }
        .nids-status-dot {
            width: 8px;
            height: 8px;
            flex: 0 0 8px;
            margin-top: 4px;
            border-radius: 50%;
            background: #2E9E5B;
            box-shadow: 0 0 0 4px rgba(46, 158, 91, 0.12);
        }
        .nids-status-copy { display: flex; flex-direction: column; line-height: 1.25; }
        .nids-status-label {
            color: #7F8DA6;
            font-size: 0.64rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
        }
        .nids-status-value { color: #B7C4D8; font-size: 0.76rem; margin-top: 2px; }
        .nids-version { color: #5F6C84; font-size: 0.68rem; padding-left: 18px; }
        __SIDEBAR_COLLAPSED_RULES__

        /* Structure générale */
        .page-head {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            padding-bottom: 0.4rem;
            margin-bottom: 0.6rem;
            border-bottom: 1px solid #1E2A44;
        }
        .page-head h1 { margin: 0; font-size: 1.65rem; }
        .page-head p { margin: 0.2rem 0 0; color: #9AA7BD; font-size: 0.9rem; }
        .meta-row {
            display: flex;
            flex-wrap: wrap;
            gap: 10px 24px;
            margin: 0.6rem 0 1rem;
            color: #9AA7BD;
            font-size: 0.86rem;
        }
        .meta-row strong { color: #E6EDF7; font-weight: 600; }
        .section-gap { height: 0.9rem; }
        .kpi-row { margin-bottom: 0.6rem; }
        .results-head {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 16px;
        }
        .results-subtitle { color: #9AA7BD; font-size: 0.86rem; margin-top: 0.15rem; }
        .page-indicator {
            display: flex;
            align-items: center;
            justify-content: center;
            flex-wrap: wrap;
            gap: 8px;
        }
        .pill {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            padding: 5px 10px;
            border: 1px solid #1E2A44;
            border-radius: 999px;
            background: #111A2B;
            color: #C9D5E5;
            font-size: 0.76rem;
            white-space: nowrap;
        }
        .pill-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #2F6BFF;
        }
        .pill.ok .pill-dot { background: #2E9E5B; }
        .pill.alert .pill-dot { background: #D64545; }

        /* Cartes */
        [data-testid="stMetric"], div[data-testid="stVerticalBlockBorderWrapper"] > div {
            background: #111A2B;
        }
        .kpi-card, .info-card, .step-card {
            background: #111A2B;
            border: 1px solid #1E2A44;
            border-radius: 12px;
            padding: 16px;
        }
        .kpi-label, .section-title, .card-label {
            color: #9AA7BD;
            font-size: 0.76rem;
            margin-bottom: 0.55rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            font-weight: 600;
        }
        .kpi-value {
            color: #E6EDF7;
            font-size: 1.9rem;
            font-weight: 700;
            line-height: 1.1;
        }
        .section-title {
            color: #E6EDF7;
            font-size: 0.95rem;
            text-transform: none;
            letter-spacing: 0.2px;
            margin-bottom: 0.2rem;
        }
        .subtle { color: #9AA7BD; font-size: 0.9rem; }
        .divider { height: 1px; background: #1E2A44; margin: 0.8rem 0; }
        .step-number {
            width: 24px;
            height: 24px;
            border-radius: 6px;
            background: #16305C;
            color: #E6EDF7;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-size: 0.76rem;
            font-weight: 700;
            margin-bottom: 0.5rem;
        }

        div[data-testid="stVerticalBlockBorderWrapper"] {
            border: 1px solid #1E2A44;
            border-radius: 12px;
        }
        div[data-testid="stDataFrame"], div[data-testid="stTable"] {
            border: 1px solid #1E2A44;
            border-radius: 10px;
            overflow: hidden;
        }
        .stButton > button[kind="primary"], .stDownloadButton > button {
            background: #2F6BFF;
            border: 1px solid #2F6BFF;
            color: #FFFFFF;
            border-radius: 8px;
            font-weight: 600;
        }
        .stButton > button[kind="primary"]:hover, .stDownloadButton > button:hover {
            background: #3A78FF;
            border-color: #3A78FF;
            color: #FFFFFF;
        }
        div[data-testid="stSegmentedControl"] {
            background: #0B1220;
            border: 1px solid #1E2A44;
            border-radius: 8px;
        }

        /* Espacement compact */
        section[data-testid="stSidebar"] [data-testid="stVerticalBlock"] { gap: 6px; }

        /* Lien actif : fond simple + barre bleue */
        section[data-testid="stSidebar"] __ACTIVE_SELECTOR__ {
            background: #16233D !important;
            border-color: transparent !important;
            box-shadow: inset 3px 0 0 #2F6BFF !important;
        }

        /* Déconnexion : rouge au survol */
        section[data-testid="stSidebar"] .st-key-logout_button button {
            background: transparent;
            border: 1px solid #1E2A44;
            color: #9AA7BD;
        }
        section[data-testid="stSidebar"] .st-key-logout_button button:hover {
            border-color: #D64545;
            color: #D64545;
        }

        /* Logo aligné avec le titre de la page */
        section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] { padding-top: 28px; }
        </style>
        """.replace("__SB_WIDTH__", str(largeur)).replace("__SIDEBAR_COLLAPSED_RULES__", regles_reduites).replace("__ACTIVE_SELECTOR__", selecteur_actif)
    st.markdown(css, unsafe_allow_html=True)


def sidebar_header(collapsed):
    brand_html = """
        <div class="nids-brand">
            <div class="nids-brand-left">
                <div class="nids-brand-mark">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round">
                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                        <path d="m9 12 2 2 4-4"></path>
                    </svg>
                </div>
                <div class="nids-brand-text">
                    <span class="nids-brand-name">NIDS</span>
                    <span class="nids-brand-tag">NETWORK INTRUSION DETECTION</span>
                </div>
            </div>
        </div>
        """

    label = "›" if collapsed else "‹"
    aide = "Développer la navigation" if collapsed else "Réduire la navigation"

    if collapsed:
        st.markdown(brand_html, unsafe_allow_html=True)
        if st.button(label, key="nids_sidebar_toggle", help=aide, type="tertiary", width="stretch"):
            st.session_state[SIDEBAR_COLLAPSED_KEY] = not collapsed
            st.rerun()
        return

    logo_col, toggle_col = st.columns([0.86, 0.14], vertical_alignment="center")
    with logo_col:
        st.markdown(brand_html, unsafe_allow_html=True)
    with toggle_col:
        if st.button(label, key="nids_sidebar_toggle", help=aide, type="tertiary", width="stretch"):
            st.session_state[SIDEBAR_COLLAPSED_KEY] = not collapsed
            st.rerun()


def sidebar_nav(liens):
    st.markdown('<div class="nids-nav">', unsafe_allow_html=True)
    for label, icon, page in liens:
        st.page_link(page, label=label, icon=icon, help=label, width="stretch")
    st.markdown("</div>", unsafe_allow_html=True)


def sidebar_footer():
    st.markdown(
        f"""
        <div class="nids-footer">
            <span class="nids-version" style="padding-left:0;">v{APP_VERSION}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def page_head(title, subtitle, status=None, tone=None):
    status_html = ""
    if status:
        cls = f"pill {tone}" if tone else "pill"
        status_html = f'<span class="{cls}"><span class="pill-dot"></span>{escape(str(status))}</span>'
    st.markdown(
        f"""
        <div class="page-head">
            <div>
                <h1>{escape(str(title))}</h1>
                <p>{escape(str(subtitle))}</p>
            </div>
            {status_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def meta_row(items):
    html = "".join(f"<span><strong>{escape(str(k))}</strong> : {escape(str(v))}</span>" for k, v in items)
    st.markdown(f'<div class="meta-row">{html}</div>', unsafe_allow_html=True)


def kpi_card(libelle, valeur, couleur=None):
    value_color = couleur or "#E6EDF7"
    st.markdown(
        f"""
        <div class="kpi-card">
            <div class="kpi-label">{escape(str(libelle))}</div>
            <div class="kpi-value" style="color:{escape(str(value_color))};">{escape(str(valeur))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


@contextmanager
def section_card(titre):
    container = st.container(border=True)
    with container:
        st.markdown(f'<div class="section-title">{escape(str(titre))}</div>', unsafe_allow_html=True)
        yield container


def info_card(libelle, contenu):
    st.markdown(
        f"""
        <div class="info-card">
            <div class="card-label">{escape(str(libelle))}</div>
            <div>{contenu}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def step_card(numero, titre, description):
    st.markdown(
        f"""
        <div class="step-card">
            <div class="step-number">{escape(str(numero))}</div>
            <div class="section-title" style="margin-bottom:0.3rem;">{escape(str(titre))}</div>
            <div class="subtle">{escape(str(description))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )