"""Lecture d'un fichier importé dans l'interface : CSV de flux ou PCAP (PBI-38).

L'application reçoit un fichier de Streamlit (objet avec .name et .getvalue()).
- un CSV est lu comme avant (load_csv) ;
- un PCAP est écrit dans un dossier temporaire, converti en flux par CICFlowMeter
  (PBI-20), puis le dossier temporaire est supprimé.
Les erreurs sont des ValueError : l'interface les affiche déjà avec st.error.
"""
import tempfile
from pathlib import Path
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB
EXTENSIONS_CSV = (".csv",)

PCAP_SIGNATURES = (
    b"\xd4\xc3\xb2\xa1",  # PCAP little-endian
    b"\xa1\xb2\xc3\xd4",  # PCAP big-endian
    b"\x4d\x3c\xb2\xa1",  # PCAP nanosecond little-endian
    b"\xa1\xb2\x3c\x4d",  # PCAP nanosecond big-endian
    b"\x0a\x0d\x0d\x0a",  # PCAPNG
)

try:  # exécution depuis l'application
    from machine_learning.detector import load_csv
    from machine_learning.pcap_converter import EXTENSIONS_PCAP, convert_pcap
except ImportError:  # exécution depuis les tests (le dossier est dans sys.path)
    from detector import load_csv
    from pcap_converter import EXTENSIONS_PCAP, convert_pcap


def is_pcap(uploaded):
    """True si le fichier importé est un PCAP (d'après son extension)."""
    return Path(uploaded.name).suffix.lower() in EXTENSIONS_PCAP
def validate_file_type(uploaded):
    """Vérifie l'extension et la signature réelle du fichier."""
    extension = Path(uploaded.name).suffix.lower()
    contenu = uploaded.getvalue()

    if extension not in EXTENSIONS_CSV + EXTENSIONS_PCAP:
        raise ValueError(
            "Format non autorisé. Seuls les fichiers CSV et PCAP sont acceptés."
        )

    if extension in EXTENSIONS_PCAP:
        if not any(contenu.startswith(sig) for sig in PCAP_SIGNATURES):
            raise ValueError(
                "Le contenu du fichier ne correspond pas à un fichier PCAP valide."
            )

    elif any(contenu.startswith(sig) for sig in PCAP_SIGNATURES):
        raise ValueError(
            "Le contenu est un fichier PCAP, mais son extension est incorrecte."
        )

def load_uploaded_flows(uploaded):
    """Retourne le DataFrame de flux d'un fichier importé (CSV ou PCAP)."""

    validate_file_size(uploaded)
    validate_file_type(uploaded)

    if not is_pcap(uploaded):
        return load_csv(uploaded)

    with tempfile.TemporaryDirectory(prefix="nids_upload_") as dossier:
        chemin = Path(dossier) / Path(uploaded.name).name
        chemin.write_bytes(uploaded.getvalue())
        return convert_pcap(chemin)

def validate_file_size(uploaded):
    """Vérifie que le fichier importé ne dépasse pas la taille maximale."""
    file_size = len(uploaded.getvalue())

    if file_size > MAX_FILE_SIZE:
        raise ValueError(
            "Le fichier dépasse la taille maximale autorisée (100 MB)."
        )
