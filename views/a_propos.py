import streamlit as st

from ui.common import get_detector, kpi_card, page_head, step_card

page_head(
    "À propos",
    "Détection d'intrusions réseau par machine learning.",
)

nb_features = len(get_detector().features)

etapes = [
    ("Importer", "Un fichier CSV de flux, ou une capture PCAP convertie par CICFlowMeter."),
    ("Analyser", "Le modèle classe chaque flux en Benign ou Malicious."),
    ("Consulter", "Résultats, flux suspects, historique et tableau de bord."),
]
st.markdown("<style>.step-card { min-height: 170px; } .kpi-card { margin-bottom: 8px; }</style>", unsafe_allow_html=True)

for numero, (colonne, (titre, texte)) in enumerate(zip(st.columns(3, gap="medium"), etapes), start=1):
    with colonne:
        step_card(numero, titre, texte)

st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)

for colonne, (libelle, valeur) in zip(
    st.columns(3, gap="medium"),
    [("Modèle", "CatBoost"), ("Caractéristiques", nb_features), ("Classification", "Binaire")],
):
    with colonne:
        kpi_card(libelle, valeur)

st.caption(
    "NIDS-CatBoost, pré-entraîné et non réentraîné par l'application · "
    "Hugging Face : pop123ux/pcap-ml-traffic-classifier"
)