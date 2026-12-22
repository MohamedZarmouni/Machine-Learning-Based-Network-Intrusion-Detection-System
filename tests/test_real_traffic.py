"""PBI-37 : tests de l'évaluation du trafic réel, sans PCAP réel ni Internet.

Les flux sont fabriqués dans les tests avec les colonnes de la fixture `df_modele`
et des adresses IP de documentation (RFC 5737). On utilise la fixture `detector`
de conftest.py : aucun téléchargement de modèle.
"""

import sys
from pathlib import Path

import pandas as pd
import pytest

# Le script vit dans scripts/ ; on l'importe directement pour tester ses fonctions.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import evaluate_real_traffic as traffic  # noqa: E402


IP_ATTAQUANT = "203.0.113.10"
IP_ATTAQUANT_2 = "203.0.113.11"
AUTRE_IP = "198.51.100.20"


def _df_avec_ips(df_modele):
    """Ajoute des colonnes IP : 11 flux de l'attaquant, 19 dans 'le reste'."""
    df = df_modele.copy()
    df["Src IP"] = "198.51.100.10"
    df["Dst IP"] = AUTRE_IP
    df.loc[0:4, "Src IP"] = IP_ATTAQUANT          # attaquant en source
    df.loc[5:9, "Dst IP"] = IP_ATTAQUANT          # attaquant en destination
    df.loc[10, "Dst IP"] = IP_ATTAQUANT_2         # deuxième IP de l'attaquant
    return df


def test_separation_attaquant_et_reste(detector, df_modele):
    """La source OU la destination suffit à classer un flux comme attaquant."""
    df = _df_avec_ips(df_modele)
    resultats, _ = detector.predict(df)
    ips = [IP_ATTAQUANT, IP_ATTAQUANT_2]

    resume = traffic.analyser(df, resultats, attacker_ips=ips)

    assert resume["colonnes_ip"] == {"source": "Src IP", "destination": "Dst IP"}
    assert resume["total"]["flux"] == 30
    assert resume["attaquant"]["flux"] == 11
    assert resume["reste"]["flux"] == 19
    assert resume["attaquant"]["flux"] + resume["reste"]["flux"] == resume["total"]["flux"]

    masque = traffic.masque_attaquant(df, "Src IP", "Dst IP", ips)
    assert resume["attaquant"]["malicious"] == int(resultats.loc[masque, "label"].sum())
    assert resume["reste"]["malicious"] == int(resultats.loc[~masque, "label"].sum())
    assert resume["attaquant"]["part_malicious"] == pytest.approx(
        100.0 * resume["attaquant"]["malicious"] / 11
    )


def test_aliases_de_colonnes_ip_sont_reconnus():
    """Plusieurs noms de colonnes sont acceptés, sans confusion avec Src Port."""
    df = pd.DataFrame(
        {
            "Src Port": [50000],
            "Source IP": [IP_ATTAQUANT],
            "dst_ip": [AUTRE_IP],
        }
    )
    assert traffic.trouver_colonne_ip(df, "source") == "Source IP"
    assert traffic.trouver_colonne_ip(df, "destination") == "dst_ip"

    df2 = pd.DataFrame({"src_ip": [IP_ATTAQUANT], "Destination IP": [AUTRE_IP]})
    assert traffic.trouver_colonne_ip(df2, "source") == "src_ip"
    assert traffic.trouver_colonne_ip(df2, "destination") == "Destination IP"


def test_colonne_ip_absente_donne_une_erreur_claire_en_francais(df_modele):
    """Sans colonne IP, --attacker-ip doit échouer avec un message explicite."""
    resultats = pd.DataFrame({"label": [0] * len(df_modele)})

    with pytest.raises(ValueError) as erreur:
        traffic.analyser(df_modele, resultats, attacker_ips=[IP_ATTAQUANT])

    message = str(erreur.value)
    assert "Src IP" in message
    assert "Dst IP" in message
    assert "attacker-ip" in message


def test_option_expected_calcule_le_taux_d_accord(detector, df_modele):
    """--expected compare les prédictions à BENIGN ou à MALICIOUS."""
    resultats, _ = detector.predict(df_modele)

    for expected, cible in (("BENIGN", 0), ("MALICIOUS", 1)):
        resume = traffic.analyser(df_modele, resultats, expected=expected)
        accord = resume["attendu"]
        conformes = int((resultats["label"] == cible).sum())

        assert accord["conformes"] == conformes
        assert accord["total"] == len(df_modele)
        assert accord["taux"] == pytest.approx(100.0 * conformes / len(df_modele))


def test_parse_args_repete_attacker_ip_et_normalise_expected():
    args = traffic.parse_args(
        [
            "--csv",
            "data_local/scan.csv",
            "--attacker-ip",
            IP_ATTAQUANT,
            "--attacker-ip",
            IP_ATTAQUANT_2,
            "--expected",
            "malicious",
        ]
    )
    assert args.csv == "data_local/scan.csv"
    assert args.attacker_ip == [IP_ATTAQUANT, IP_ATTAQUANT_2]
    assert args.expected == "MALICIOUS"
    assert args.md_out is None


def test_fichier_vide_donne_une_erreur_francaise(tmp_path):
    """Un fichier vide est refusé avant tout chargement de modèle."""
    fichier = tmp_path / "vide.csv"
    fichier.write_text("", encoding="utf-8")

    with pytest.raises(SystemExit, match="vide"):
        traffic.main(["--csv", str(fichier)])


def test_main_ecrit_un_resume_sans_modifier_le_csv(tmp_path, detector, df_modele, monkeypatch):
    """Le CSV d'entrée est lu seul ; --md-out ne contient aucun flux."""
    df = _df_avec_ips(df_modele)
    csv = tmp_path / "flux_locaux.csv"
    df.to_csv(csv, index=False)
    contenu_avant = csv.read_bytes()
    md = tmp_path / "compte_rendu.md"

    # On injecte le détecteur hors ligne de conftest.py : aucun appel à HuggingFace.
    monkeypatch.setattr(traffic, "IntrusionDetector", lambda model_path=None: detector)

    code = traffic.main(
        [
            "--csv",
            str(csv),
            "--name",
            "Scan local",
            "--attacker-ip",
            IP_ATTAQUANT,
            "--expected",
            "BENIGN",
            "--md-out",
            str(md),
        ]
    )

    assert code == 0
    assert csv.read_bytes() == contenu_avant

    texte = md.read_text(encoding="utf-8")
    assert "Scan local" in texte
    assert "| Groupe | Flux | Malicious | Part de Malicious |" in texte
    assert "Flux de l'attaquant" in texte
    assert AUTRE_IP not in texte  # aucune ligne de flux n'est recopiée
