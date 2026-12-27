import streamlit as st

from machine_learning.auth import logout, require_login
from ui.common import (
    SIDEBAR_COLLAPSED_KEY,
    inject_css,
    sidebar_footer,
    sidebar_header,
    sidebar_nav,
)

st.set_page_config(page_title="ML-NIDS", layout="wide")
require_login()

detection = st.Page("views/detection.py", title="Détection", icon=":material/shield:")
historique = st.Page("views/historique.py", title="Historique", icon=":material/history:")
dashboard = st.Page("views/dashboard.py", title="Tableau de bord", icon=":material/dashboard:")
a_propos = st.Page("views/a_propos.py", title="À propos", icon=":material/info:")

navigation = st.navigation(
    [dashboard, detection, historique, a_propos],
    position="hidden",
)

sidebar_collapsed = bool(st.session_state.get(SIDEBAR_COLLAPSED_KEY, False))
inject_css(collapsed=sidebar_collapsed, active_href=navigation.url_path)

with st.sidebar:
    sidebar_header(sidebar_collapsed)
    sidebar_nav(
        [
            ("Tableau de bord", ":material/dashboard:", dashboard),
            ("Détection", ":material/shield:", detection),
            ("Historique", ":material/history:", historique),
            ("À propos", ":material/info:", a_propos),
        ]
    )
    sidebar_footer()
    if st.button("Déconnexion", key="logout_button", width="stretch"):
        logout()

navigation.run()
