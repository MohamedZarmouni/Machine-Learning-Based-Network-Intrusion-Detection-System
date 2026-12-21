"""Lecture d'un fichier importé dans l'interface : CSV de flux ou PCAP (PBI-38).

L'application reçoit un fichier de Streamlit (objet avec .name et .getvalue()).
- un CSV est lu comme avant (load_csv) ;
- un PCAP est écrit dans un dossier temporaire, converti en flux par CICFlowMeter
  (PBI-20), puis le dossier temporaire est supprimé.
Les erreurs sont des ValueError : l'interface les affiche déjà avec st.error.
"""
import tempfile
from pathlib import Path

try:  # exécution depuis l'application
    from machine_learning.detector import load_csv
    from machine_learning.pcap_converter import EXTENSIONS_PCAP, convert_pcap
except ImportError:  # exécution depuis les tests (le dossier est dans sys.path)
    from detector import load_csv
    from pcap_converter import EXTENSIONS_PCAP, convert_pcap


def is_pcap(uploaded):
    """True si le fichier importé est un PCAP (d'après son extension)."""
    return Path(uploaded.name).suffix.lower() in EXTENSIONS_PCAP


def load_uploaded_flows(uploaded):
    """Retourne le DataFrame de flux d'un fichier importé (CSV ou PCAP)."""
    if not is_pcap(uploaded):
        return load_csv(uploaded)

    with tempfile.TemporaryDirectory(prefix="nids_upload_") as dossier:
        # Path(...).name : on ne garde que le nom, jamais un chemin envoyé par l'utilisateur
        chemin = Path(dossier) / Path(uploaded.name).name
        chemin.write_bytes(uploaded.getvalue())
        return convert_pcap(chemin)