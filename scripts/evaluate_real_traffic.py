"""PBI-37 : évalue un CSV issu de CICFlowMeter sur du trafic réel, sans colonne Label.

Usage (depuis la racine du projet) :
    .venv\\Scripts\\python.exe scripts\\evaluate_real_traffic.py --csv data_local\\botnet50.csv --name "CTU-13 Botnet-50"

Le modèle n'est jamais réentraîné. Le CSV d'entrée est uniquement lu : aucun flux
n'est écrit dans le dépôt. L'option --md-out ne produit qu'un tableau récapitulatif.
"""

import argparse
import os
import sys
from pathlib import Path

# PowerShell redirige parfois la sortie en cp1252 : on force l'UTF-8 pour les messages français.
for _flux in (sys.stdout, sys.stderr):
    if hasattr(_flux, "reconfigure"):
        _flux.reconfigure(encoding="utf-8", errors="replace")

# Permet l'import aussi bien depuis la racine du dépôt que depuis scripts/.
RACINE = Path(__file__).resolve().parents[1]
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

from machine_learning.detector import IntrusionDetector, load_csv  # noqa: E402

# Noms acceptés pour les colonnes d'adresses IP (CICFlowMeter, CIC-IDS-2017, scripts maison).
NOMS_IP_SOURCE = (
    "Src IP",
    "Source IP",
    "src_ip",
    "source_ip",
    "SourceIp",
    "IP Source",
)
NOMS_IP_DESTINATION = (
    "Dst IP",
    "Destination IP",
    "dst_ip",
    "destination_ip",
    "Dest IP",
    "DestinationIp",
    "IP Destination",
)


def _normaliser_nom(nom):
    """Ignore la casse, les espaces, les tirets, les points et les tirets bas."""
    return (
        str(nom)
        .strip()
        .lower()
        .replace(" ", "")
        .replace("_", "")
        .replace("-", "")
        .replace(".", "")
    )


def trouver_colonne_ip(donnees, role):
    """Retourne le nom de la colonne IP 'source' ou 'destination', ou None."""
    candidats = NOMS_IP_SOURCE if role == "source" else NOMS_IP_DESTINATION
    presents = {}
    for colonne in donnees.columns:
        presents.setdefault(_normaliser_nom(colonne), colonne)
    for candidat in candidats:
        nom = presents.get(_normaliser_nom(candidat))
        if nom is not None:
            return nom
    return None


def verifier_colonnes_ip(colonne_source, colonne_destination):
    """Explique en français quelles colonnes IP manquent pour --attacker-ip."""
    manquantes = []
    if colonne_source is None:
        manquantes.append("source (ex. 'Src IP', 'Source IP', 'src_ip')")
    if colonne_destination is None:
        manquantes.append("destination (ex. 'Dst IP', 'Destination IP', 'dst_ip')")
    if manquantes:
        raise ValueError(
            "Colonne(s) d'adresse IP absente(s) alors que --attacker-ip est utilisé : "
            + " ; ".join(manquantes)
            + ". Vérifiez le CSV produit par CICFlowMeter."
        )


def masque_attaquant(donnees, colonne_source, colonne_destination, attacker_ips):
    """Vrai pour les flux dont la source OU la destination est une IP de l'attaquant."""
    cibles = {str(ip).strip().lower() for ip in attacker_ips if str(ip).strip()}
    if not cibles:
        raise ValueError("La liste --attacker-ip ne contient aucune adresse exploitable.")

    source = donnees[colonne_source].astype(str).str.strip().str.lower().isin(cibles)
    destination = (
        donnees[colonne_destination].astype(str).str.strip().str.lower().isin(cibles)
    )
    return source | destination


def statistiques(resultats, masque=None):
    """Compte les flux et la part de Malicious, éventuellement sur un sous-ensemble."""
    sous_ensemble = resultats if masque is None else resultats.loc[masque]
    total = int(len(sous_ensemble))
    malicious = int((sous_ensemble["label"].astype(int) == 1).sum())
    return {
        "flux": total,
        "malicious": malicious,
        "benin": total - malicious,
        "part_malicious": (100.0 * malicious / total) if total else 0.0,
    }


def accord_attendu(resultats, expected):
    """Part des flux conformes à --expected (BENIGN ou MALICIOUS)."""
    cible = 1 if expected == "MALICIOUS" else 0
    conformes = int((resultats["label"].astype(int) == cible).sum())
    total = int(len(resultats))
    return {
        "conformes": conformes,
        "total": total,
        "taux": (100.0 * conformes / total) if total else 0.0,
    }


def analyser(donnees, resultats, attacker_ips=None, expected=None):
    """Construit le récapitulatif à partir du CSV lu et des prédictions du détecteur."""
    if len(donnees) != len(resultats):
        raise ValueError("Le nombre de prédictions ne correspond pas au nombre de flux.")

    resume = {
        "total": statistiques(resultats),
        "attaquant": None,
        "reste": None,
        "attendu": None,
        "colonnes_ip": {"source": None, "destination": None},
    }

    if attacker_ips:
        source = trouver_colonne_ip(donnees, "source")
        destination = trouver_colonne_ip(donnees, "destination")
        verifier_colonnes_ip(source, destination)
        resume["colonnes_ip"] = {"source": source, "destination": destination}
        masque = masque_attaquant(donnees, source, destination, attacker_ips)
        resume["attaquant"] = statistiques(resultats, masque)
        resume["reste"] = statistiques(resultats, ~masque)

    if expected:
        resume["attendu"] = accord_attendu(resultats, expected)

    return resume


def lignes_tableau(resume):
    """Lignes communes à l'affichage console et au compte rendu Markdown."""
    lignes = [("Total (tous les flux)", resume["total"])]
    if resume["attaquant"] is not None:
        lignes.append(("Flux de l'attaquant", resume["attaquant"]))
        lignes.append(("Le reste", resume["reste"]))
    return lignes


def afficher_resultats(chemin_csv, nom, resume, avertissements, expected):
    """Affiche les statistiques demandées, sans afficher les flux individuels."""
    print(f"Scénario       : {nom or '(non nommé)'}")
    print(f"CSV analysé    : {chemin_csv}")
    for titre, stats in lignes_tableau(resume):
        print(
            f"{titre:<24} : {stats['flux']:>7} flux | "
            f"{stats['malicious']:>7} Malicious "
            f"({stats['part_malicious']:.2f} %)"
        )
    if resume["attendu"] is not None:
        accord = resume["attendu"]
        print(
            f"Accord avec {expected:<10} : {accord['conformes']}/{accord['total']} "
            f"({accord['taux']:.2f} %)"
        )
    for avertissement in avertissements:
        print(f"Avertissement  : {avertissement}")


def _texte_md(texte):
    """Échappe le pipe pour ne pas casser le tableau Markdown."""
    return str(texte).replace("|", "\\|")


def ecrire_markdown(chemin, nom, chemin_csv, resume, avertissements, expected):
    """Écrit uniquement un récapitulatif (aucune ligne de flux)."""
    lignes = [
        f"# Résultats — {_texte_md(nom) if nom else 'scénario sans nom'}",
        "",
        f"- CSV analysé : `{_texte_md(chemin_csv)}`",
        "",
        "| Groupe | Flux | Malicious | Part de Malicious |",
        "|---|---:|---:|---:|",
    ]
    for titre, stats in lignes_tableau(resume):
        lignes.append(
            f"| {_texte_md(titre)} | {stats['flux']} | {stats['malicious']} "
            f"| {stats['part_malicious']:.2f} % |"
        )

    if resume["attendu"] is not None:
        accord = resume["attendu"]
        lignes.extend(
            [
                "",
                f"Accord avec l'attendu ({expected}) : "
                f"{accord['conformes']}/{accord['total']} ({accord['taux']:.2f} %)",
            ]
        )

    if avertissements:
        lignes.extend(["", "Avertissements du détecteur :"])
        lignes.extend(f"- {_texte_md(w)}" for w in avertissements)

    sortie = Path(chemin)
    sortie.parent.mkdir(parents=True, exist_ok=True)
    sortie.write_text("\n".join(lignes) + "\n", encoding="utf-8")


def choisir_modele(model_path):
    """Priorité : --model-path, puis NIDS_MODEL_PATH, puis HuggingFace (None)."""
    return model_path or os.environ.get("NIDS_MODEL_PATH") or None


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Classe un CSV CICFlowMeter sans colonne Label et affiche la part de "
            "trafic Malicious, éventuellement séparée par adresse IP d'attaquant."
        )
    )
    parser.add_argument("--csv", required=True, help="Chemin du CSV à évaluer (lecture seule).")
    parser.add_argument("--name", default="", help="Nom du scénario pour le compte rendu.")
    parser.add_argument(
        "--attacker-ip",
        action="append",
        default=[],
        metavar="IP",
        help="IP de l'attaquant, répétable ; correspond à la source OU la destination.",
    )
    parser.add_argument(
        "--expected",
        type=lambda valeur: valeur.strip().upper(),
        choices=["BENIGN", "MALICIOUS"],
        help="Résultat attendu pour un fichier homogène.",
    )
    parser.add_argument(
        "--model-path",
        default=None,
        help="Fichier .cbm local (sinon NIDS_MODEL_PATH, sinon HuggingFace).",
    )
    parser.add_argument(
        "--md-out",
        default=None,
        help="Écrit le tableau récapitulatif Markdown dans ce fichier.",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    try:
        donnees = load_csv(args.csv)
        detector = IntrusionDetector(model_path=choisir_modele(args.model_path))
        resultats, avertissements = detector.predict(donnees)
        resume = analyser(donnees, resultats, args.attacker_ip, args.expected)
    except ValueError as exc:
        raise SystemExit(f"Erreur : {exc}") from exc
    except OSError as exc:
        raise SystemExit(f"Erreur de lecture du CSV ou du modèle : {exc}") from exc

    afficher_resultats(args.csv, args.name, resume, avertissements, args.expected)

    if args.md_out:
        try:
            ecrire_markdown(
                args.md_out, args.name, args.csv, resume, avertissements, args.expected
            )
        except OSError as exc:
            raise SystemExit(f"Erreur lors de l'écriture du compte rendu : {exc}") from exc
        print(f"Compte rendu Markdown écrit : {args.md_out}")

    return 0


if __name__ == "__main__":
    main()
