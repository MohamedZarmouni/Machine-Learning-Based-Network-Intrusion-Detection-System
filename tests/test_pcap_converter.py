"""Tests du module de conversion PCAP vers CSV (PBI-20).

CICFlowMeter n'est pas nécessaire : l'appel au programme est simulé (monkeypatch),
les tests passent donc sur n'importe quel PC.
"""
import subprocess
from pathlib import Path

import pytest

import pcap_converter
from pcap_converter import PcapConversionError, convert_pcap, find_cicflowmeter


@pytest.fixture
def pcap(tmp_path):
    fichier = tmp_path / "capture.pcap"
    fichier.write_bytes(b"\xd4\xc3\xb2\xa1" + b"0" * 50)  # faux contenu non vide
    return fichier


@pytest.fixture
def faux_cfm(tmp_path):
    """Un faux cfm.bat : le fichier existe, il n'est jamais exécuté pour de vrai."""
    dossier = tmp_path / "CICFlowMeter-4.0" / "bin"
    dossier.mkdir(parents=True)
    cfm = dossier / "cfm.bat"
    cfm.write_text("@echo off")
    return cfm


def _simuler_cfm(monkeypatch, df=None, returncode=0, ecrire_csv=True):
    """Remplace subprocess.run par une fonction qui écrit un CSV comme CICFlowMeter."""
    appels = []

    def faux_run(commande, **options):
        appels.append((commande, options))
        if ecrire_csv:
            sortie = Path(commande[2]) / (Path(commande[1]).name + "_Flow.csv")
            if df is not None:
                df.to_csv(sortie, index=False)
        return subprocess.CompletedProcess(commande, returncode, stdout="", stderr="")

    monkeypatch.setattr(pcap_converter.subprocess, "run", faux_run)
    return appels


def test_conversion_retourne_les_flux_du_csv(monkeypatch, pcap, faux_cfm, df_cicflowmeter):
    _simuler_cfm(monkeypatch, df_cicflowmeter)
    flux = convert_pcap(pcap, cfm_path=faux_cfm)
    assert len(flux) == len(df_cicflowmeter)


def test_les_colonnes_sont_adaptees_au_modele(monkeypatch, pcap, faux_cfm, df_cicflowmeter, detector):
    _simuler_cfm(monkeypatch, df_cicflowmeter)
    flux = convert_pcap(pcap, cfm_path=faux_cfm)
    assert "Destination Port" in flux.columns and "Dst Port" not in flux.columns
    assert "Fwd Header Length.1" in flux.columns
    assert all(f in flux.columns for f in detector.features)


def test_le_resultat_passe_dans_le_detecteur(monkeypatch, pcap, faux_cfm, df_cicflowmeter, detector):
    _simuler_cfm(monkeypatch, df_cicflowmeter)
    resultats, _ = detector.predict(convert_pcap(pcap, cfm_path=faux_cfm))
    assert len(resultats) == len(df_cicflowmeter)


def test_cicflowmeter_recoit_le_pcap_et_un_dossier_de_sortie(monkeypatch, pcap, faux_cfm, df_cicflowmeter):
    appels = _simuler_cfm(monkeypatch, df_cicflowmeter)
    convert_pcap(pcap, cfm_path=faux_cfm)
    commande, options = appels[0]
    assert commande[0] == str(faux_cfm)
    assert commande[1] == str(pcap)
    assert options["cwd"] == str(faux_cfm.parent)  # la DLL est dans bin
    assert options["timeout"] == pcap_converter.DELAI_MAX_SECONDES


def test_le_dossier_temporaire_est_supprime(monkeypatch, pcap, faux_cfm, df_cicflowmeter):
    appels = _simuler_cfm(monkeypatch, df_cicflowmeter)
    convert_pcap(pcap, cfm_path=faux_cfm)
    assert not Path(appels[0][0][2]).exists()


def test_extension_non_pcap_refusee(tmp_path, faux_cfm):
    texte = tmp_path / "notes.txt"
    texte.write_text("pas un pcap")
    with pytest.raises(PcapConversionError, match="PCAP"):
        convert_pcap(texte, cfm_path=faux_cfm)


def test_extension_pcapng_acceptee(monkeypatch, tmp_path, faux_cfm, df_cicflowmeter):
    fichier = tmp_path / "capture.pcapng"
    fichier.write_bytes(b"0" * 20)
    _simuler_cfm(monkeypatch, df_cicflowmeter)
    assert len(convert_pcap(fichier, cfm_path=faux_cfm)) == len(df_cicflowmeter)


def test_fichier_introuvable(tmp_path, faux_cfm):
    with pytest.raises(PcapConversionError, match="introuvable"):
        convert_pcap(tmp_path / "absent.pcap", cfm_path=faux_cfm)


def test_pcap_vide_refuse(tmp_path, faux_cfm):
    vide = tmp_path / "vide.pcap"
    vide.write_bytes(b"")
    with pytest.raises(PcapConversionError, match="vide"):
        convert_pcap(vide, cfm_path=faux_cfm)


def test_cicflowmeter_introuvable(monkeypatch, pcap, tmp_path):
    monkeypatch.delenv(pcap_converter.CFM_PATH_VAR, raising=False)
    monkeypatch.setattr(pcap_converter.shutil, "which", lambda nom: None)
    with pytest.raises(PcapConversionError, match="CICFlowMeter est introuvable"):
        convert_pcap(pcap)


def test_chemin_cicflowmeter_invalide(pcap, tmp_path):
    with pytest.raises(PcapConversionError, match="introuvable"):
        convert_pcap(pcap, cfm_path=tmp_path / "nexiste" / "cfm.bat")


def test_variable_d_environnement_avec_le_dossier_bin(monkeypatch, faux_cfm):
    monkeypatch.setenv(pcap_converter.CFM_PATH_VAR, str(faux_cfm.parent))
    assert find_cicflowmeter() == faux_cfm


def test_java_home_est_transmis_a_cicflowmeter(monkeypatch, pcap, faux_cfm, df_cicflowmeter, tmp_path):
    jdk = tmp_path / "jdk8"
    (jdk / "bin").mkdir(parents=True)
    monkeypatch.setenv(pcap_converter.CFM_JAVA_VAR, str(jdk))
    appels = _simuler_cfm(monkeypatch, df_cicflowmeter)
    convert_pcap(pcap, cfm_path=faux_cfm)
    env = appels[0][1]["env"]
    assert env["JAVA_HOME"] == str(jdk)
    assert env["PATH"].startswith(str(jdk / "bin"))


def test_java_home_invalide(monkeypatch, pcap, faux_cfm, tmp_path):
    monkeypatch.setenv(pcap_converter.CFM_JAVA_VAR, str(tmp_path / "pas_de_jdk"))
    with pytest.raises(PcapConversionError, match="Java"):
        convert_pcap(pcap, cfm_path=faux_cfm)


def test_aucun_csv_produit(monkeypatch, pcap, faux_cfm):
    _simuler_cfm(monkeypatch, ecrire_csv=False)
    with pytest.raises(PcapConversionError, match="aucun résultat"):
        convert_pcap(pcap, cfm_path=faux_cfm)


def test_code_de_retour_non_nul(monkeypatch, pcap, faux_cfm, df_cicflowmeter):
    _simuler_cfm(monkeypatch, df_cicflowmeter, returncode=1)
    with pytest.raises(PcapConversionError, match="aucun résultat"):
        convert_pcap(pcap, cfm_path=faux_cfm)


def test_csv_sans_aucun_flux(monkeypatch, pcap, faux_cfm, df_cicflowmeter):
    _simuler_cfm(monkeypatch, df_cicflowmeter.iloc[0:0])
    with pytest.raises(PcapConversionError, match="Aucun flux"):
        convert_pcap(pcap, cfm_path=faux_cfm)


def test_delai_depasse(monkeypatch, pcap, faux_cfm):
    def trop_long(commande, **options):
        raise subprocess.TimeoutExpired(commande, options["timeout"])

    monkeypatch.setattr(pcap_converter.subprocess, "run", trop_long)
    with pytest.raises(PcapConversionError, match="dépassé"):
        convert_pcap(pcap, cfm_path=faux_cfm, timeout=5)


def test_programme_impossible_a_lancer(monkeypatch, pcap, faux_cfm):
    def refuse(commande, **options):
        raise OSError("accès refusé")

    monkeypatch.setattr(pcap_converter.subprocess, "run", refuse)
    with pytest.raises(PcapConversionError, match="Impossible de lancer"):
        convert_pcap(pcap, cfm_path=faux_cfm)


def test_l_erreur_est_une_valueerror():
    """app.py attrape déjà ValueError : l'erreur s'affichera sans modifier ce code."""
    assert issubclass(PcapConversionError, ValueError)