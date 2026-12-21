"""Tests de l'import d'un fichier CSV ou PCAP depuis l'interface (PBI-38).

L'objet importé par Streamlit est simulé, et la conversion CICFlowMeter aussi :
ces tests passent sans CICFlowMeter ni Streamlit.
"""
import io
from pathlib import Path

import pytest

import pcap_import
from pcap_import import is_pcap, load_uploaded_flows


class FichierImporte(io.BytesIO):
    """Imite l'objet UploadedFile de Streamlit : .name et .getvalue()."""

    def __init__(self, nom, contenu=b""):
        super().__init__(contenu)
        self.name = nom


def _csv(df):
    return df.to_csv(index=False).encode("utf-8")


def test_is_pcap_reconnait_les_extensions():
    assert is_pcap(FichierImporte("a.pcap"))
    assert is_pcap(FichierImporte("a.pcapng"))
    assert is_pcap(FichierImporte("CAPTURE.PCAP"))
    assert not is_pcap(FichierImporte("flux.csv"))
    assert not is_pcap(FichierImporte("pcap"))


def test_un_csv_est_lu_comme_avant(df_modele):
    flux = load_uploaded_flows(FichierImporte("flux.csv", _csv(df_modele)))
    assert len(flux) == len(df_modele)


def test_un_csv_invalide_reste_refuse():
    with pytest.raises(ValueError):
        load_uploaded_flows(FichierImporte("vide.csv", b""))


def test_un_pcap_est_converti(monkeypatch, df_cicflowmeter):
    recus = {}

    def faux_convert(chemin):
        recus["chemin"] = Path(chemin)
        recus["contenu"] = Path(chemin).read_bytes()  # le fichier existe pendant l'appel
        return df_cicflowmeter

    monkeypatch.setattr(pcap_import, "convert_pcap", faux_convert)
    flux = load_uploaded_flows(FichierImporte("capture.pcap", b"contenu-pcap"))
    assert len(flux) == len(df_cicflowmeter)
    assert recus["chemin"].name == "capture.pcap"
    assert recus["contenu"] == b"contenu-pcap"


def test_le_dossier_temporaire_est_supprime(monkeypatch, df_cicflowmeter):
    recus = {}

    def faux_convert(chemin):
        recus["chemin"] = Path(chemin)
        return df_cicflowmeter

    monkeypatch.setattr(pcap_import, "convert_pcap", faux_convert)
    load_uploaded_flows(FichierImporte("capture.pcapng", b"x"))
    assert not recus["chemin"].parent.exists()


def test_le_dossier_temporaire_est_supprime_meme_en_cas_d_erreur(monkeypatch):
    recus = {}

    def echoue(chemin):
        recus["chemin"] = Path(chemin)
        raise ValueError("échec")

    monkeypatch.setattr(pcap_import, "convert_pcap", echoue)
    with pytest.raises(ValueError):
        load_uploaded_flows(FichierImporte("capture.pcap", b"x"))
    assert not recus["chemin"].parent.exists()


def test_l_erreur_de_conversion_est_transmise(monkeypatch):
    def echoue(chemin):
        raise ValueError("CICFlowMeter est introuvable.")

    monkeypatch.setattr(pcap_import, "convert_pcap", echoue)
    with pytest.raises(ValueError, match="introuvable"):
        load_uploaded_flows(FichierImporte("capture.pcap", b"x"))


def test_un_nom_avec_un_chemin_reste_dans_le_dossier_temporaire(monkeypatch, df_cicflowmeter):
    recus = {}

    def faux_convert(chemin):
        recus["chemin"] = Path(chemin)
        return df_cicflowmeter

    monkeypatch.setattr(pcap_import, "convert_pcap", faux_convert)
    load_uploaded_flows(FichierImporte("../../evil.pcap", b"x"))
    assert recus["chemin"].name == "evil.pcap"
    assert ".." not in recus["chemin"].parts


def test_le_pcap_converti_passe_dans_le_detecteur(monkeypatch, df_cicflowmeter, detector):
    monkeypatch.setattr(pcap_import, "convert_pcap", lambda chemin: df_cicflowmeter)
    flux = load_uploaded_flows(FichierImporte("capture.pcap", b"x"))
    resultats, _ = detector.predict(flux)
    assert len(resultats) == len(df_cicflowmeter)