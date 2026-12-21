import streamlit as st

from ui.common import page_head, section_card

page_head(
    "Tableau de bord",
    "Vue d'ensemble des résultats de détection.",
    status="SPRINT 4",
)

with section_card("Tableau de bord"):
    st.info("Disponible au Sprint 4.")
