"""Conversion d'un fichier PCAP en tableau de flux avec CICFlowMeter 4.0 (PBI-20).

Le modèle NIDS-CatBoost classe des flux, pas des paquets. Ce module appelle
CICFlowMeter (cfm.bat) pour transformer un .pcap en CSV de flux, puis adapte les
noms de colonnes avec adapt_columns (PBI-05) pour que le modèle accepte le résultat.

Configuration (variables d'environnement, car les chemins changent d'un PC à l'autre) :
- CICFLOWMETER_PATH      : chemin de cfm.bat, ou du dossier "bin" qui le contient ;
- CICFLOWMETER_JAVA_HOME : dossier du JDK 8 à utiliser (CICFlowMeter ne marche pas
                           avec Java 11 ou plus récent, voir docs/cicflowmeter.md).
"""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

try:  # exécution depuis l'application (app.py)
    from machine_learning.detector import adapt_columns, load_csv
except ImportError:  # exécution depuis les tests (le dossier est dans sys.path)
    from detector import adapt_columns, load_csv

CFM_PATH_VAR = "CICFLOWMETER_PATH"
CFM_JAVA_VAR = "CICFLOWMETER_JAVA_HOME"
EXTENSIONS_PCAP = (".pcap", ".pcapng")
DELAI_MAX_SECONDES = 300


class PcapConversionError(ValueError):
    """Erreur de conversion. Sous-classe de ValueError : app.py l'affiche déjà
    avec son "except ValueError", sans changement."""


def find_cicflowmeter(cfm_path=None):
    """Retourne le chemin de cfm.bat, ou lève PcapConversionError s'il est introuvable."""
    candidat = cfm_path or os.environ.get(CFM_PATH_VAR)
    if candidat:
        candidat = Path(candidat)
        if candidat.is_dir():
            candidat = candidat / "cfm.bat"
        if candidat.is_file():
            return candidat
        raise PcapConversionError(
            f"CICFlowMeter est introuvable à l'emplacement indiqué : {candidat}. "
            f"Vérifie la variable d'environnement {CFM_PATH_VAR}."
        )

    trouve = shutil.which("cfm.bat") or shutil.which("cfm")
    if trouve:
        return Path(trouve)

    raise PcapConversionError(
        "CICFlowMeter est introuvable. Installe-le (voir docs/cicflowmeter.md) puis "
        f"indique le chemin de cfm.bat dans la variable d'environnement {CFM_PATH_VAR}."
    )


def _environnement_java():
    """Environnement du sous-processus : force Java 8 si CICFLOWMETER_JAVA_HOME est défini."""
    env = os.environ.copy()
    java_home = os.environ.get(CFM_JAVA_VAR)
    if java_home:
        if not (Path(java_home) / "bin").is_dir():
            raise PcapConversionError(
                f"Le dossier Java indiqué dans {CFM_JAVA_VAR} est invalide : {java_home}"
            )
        env["JAVA_HOME"] = java_home
        env["PATH"] = str(Path(java_home) / "bin") + os.pathsep + env.get("PATH", "")
    return env


def convert_pcap(pcap_path, cfm_path=None, timeout=DELAI_MAX_SECONDES):
    """Convertit un fichier PCAP en DataFrame de flux prêt pour IntrusionDetector.

    - pcap_path : chemin d'un fichier .pcap ou .pcapng ;
    - cfm_path  : chemin de cfm.bat (sinon variable d'environnement, sinon PATH) ;
    - timeout   : durée maximale de la conversion, en secondes.

    Retourne le DataFrame avec les noms de colonnes adaptés au modèle.
    Lève PcapConversionError (une ValueError) avec un message clair en cas de problème.
    """
    pcap = Path(pcap_path)
    if pcap.suffix.lower() not in EXTENSIONS_PCAP:
        raise PcapConversionError("Le fichier doit être un PCAP (.pcap ou .pcapng).")
    if not pcap.is_file():
        raise PcapConversionError(f"Fichier PCAP introuvable : {pcap}")
    if pcap.stat().st_size == 0:
        raise PcapConversionError("Le fichier PCAP est vide.")

    cfm = find_cicflowmeter(cfm_path)
    env = _environnement_java()

    with tempfile.TemporaryDirectory(prefix="nids_cfm_") as dossier_sortie:
        try:
            termine = subprocess.run(
                [str(cfm), str(pcap), dossier_sortie],
                cwd=str(cfm.parent),  # la DLL jnetpcap est à côté de cfm.bat
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise PcapConversionError(
                f"La conversion a dépassé {timeout} secondes. Le PCAP est peut-être trop gros."
            )
        except OSError as erreur:
            raise PcapConversionError(f"Impossible de lancer CICFlowMeter : {erreur}")

        # CICFlowMeter écrit "<nom du pcap>_Flow.csv" dans le dossier de sortie.
        # Il peut aussi renvoyer 0 en cas d'échec, donc on vérifie la présence du CSV.
        csv_trouves = sorted(Path(dossier_sortie).glob("*_Flow.csv"))
        if termine.returncode != 0 or not csv_trouves:
            detail = (termine.stderr or termine.stdout or "").strip()[-300:]
            raise PcapConversionError(
                "CICFlowMeter n'a produit aucun résultat. Vérifie que Java 8 et Npcap "
                f"(mode WinPcap) sont installés.{' Détail : ' + detail if detail else ''}"
            )

        try:
            flux = load_csv(csv_trouves[0])
        except ValueError:
            raise PcapConversionError("Aucun flux réseau n'a pu être extrait de ce PCAP.")

    return adapt_columns(flux)