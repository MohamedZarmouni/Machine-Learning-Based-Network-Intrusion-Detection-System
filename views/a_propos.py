import streamlit as st

from ui.common import get_detector, page_head, section_card

page_head(
    "À propos",
    "Informations sur le modèle et l'utilisation de l'application.",
    status="BINARY NIDS",
)

detector = get_detector()
nb_features = len(detector.features)

with section_card("Modèle utilisé"):
    st.markdown(
        """
- **Modèle** : NIDS-CatBoost (pré-entraîné, classification binaire)
- **Source** : Hugging Face (`pop123ux/pcap-ml-traffic-classifier`, fichier `cicids_catboost.cbm`)
- **Le modèle n'est pas réentraîné** par l'application.
"""
    )
    st.write(f"**Nombre de caractéristiques attendues** : {nb_features} (lues dynamiquement depuis le modèle chargé).")

with section_card("Limites connues"):
    st.markdown(
        """
- Classification **binaire uniquement** : `Benign` / `Malicious` (pas de type d'attaque).
- **Détection en direct limitée à IPv4** : Scapy extrait les métadonnées réseau, sans conserver les charges utiles applicatives.
- La capture en direct nécessite les droits réseau appropriés (`CAP_NET_RAW` ou équivalent administrateur).
- Performances évaluées principalement sur **CIC-IDS-2017** ; la généralisation à d'autres réseaux/captures n'est pas garantie.
- Les prédictions dépendent de la qualité du CSV (colonnes attendues, valeurs manquantes/infinies signalées).
"""
    )

with section_card("Mode d'emploi"):
    st.markdown(
        """
1. Ouvrir la page **Détection** pour analyser un fichier CSV ou PCAP.
2. Importer un fichier de flux réseau contenant les caractéristiques attendues.
3. Cliquer sur **Lancer la détection**.
4. Consulter les métriques, le tableau des flux et les flux les plus suspects.
5. Télécharger les résultats en CSV si besoin.
6. Ouvrir la page **Surveillance en direct** pour capturer et classifier le trafic local (droits réseau requis).
7. Consulter la page **Historique** pour voir les dernières détections enregistrées.
"""
    )
