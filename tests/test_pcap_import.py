"""Tests de l'import d'un fichier CSV ou PCAP depuis l'interface (PBI-38).

L'objet importé par Streamlit est simulé, et la conversion CICFlowMeter aussi :
ces tests passent sans CICFlowMeter ni Streamlit.
"""
import io
from pathlib import Path

import pytest

import pcap_import
from pcap_import import is_pcap, load_uploaded_flows

from pcap_import import validate_file_size


def test_fichier_trop_volumineux_est_refuse(monkeypatch):
    monkeypatch.setattr(pcap_import, "MAX_FILE_SIZE", 10)

    fichier = FichierImporte("capture.csv", b"A" * 11)

    with pytest.raises(ValueError, match="taille maximale"):
        validate_file_size(fichier)

def test_fichier_dans_la_limite_est_accepte(monkeypatch):
    monkeypatch.setattr(pcap_import, "MAX_FILE_SIZE", 10)

    fichier = FichierImporte("capture.csv", b"A" * 10)

    validate_file_size(fichier)


class FichierImporte(io.BytesIO):
    """Imite l'objet UploadedFile de Streamlit : .name et .getvalue()."""

    def __init__(self, nom, contenu=b""):
        super().__init__(contenu)
        self.name = nom
PCAP_VALIDE = b"\xd4\xc3\xb2\xa1" + b"0" * 50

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
    flux = load_uploaded_flows(FichierImporte("capture.pcap", PCAP_VALIDE))
    assert len(flux) == len(df_cicflowmeter)
    assert recus["chemin"].name == "capture.pcap"
    assert recus["contenu"] == PCAP_VALIDE


def test_le_dossier_temporaire_est_supprime(monkeypatch, df_cicflowmeter):
    recus = {}

    def faux_convert(chemin):
        recus["chemin"] = Path(chemin)
        return df_cicflowmeter

    monkeypatch.setattr(pcap_import, "convert_pcap", faux_convert)
    load_uploaded_flows(FichierImporte("capture.pcapng", b"\x0a\x0d\x0d\x0a" + b"0" * 50))
    assert not recus["chemin"].parent.exists()


def test_le_dossier_temporaire_est_supprime_meme_en_cas_d_erreur(monkeypatch):
    recus = {}

    def echoue(chemin):
        recus["chemin"] = Path(chemin)
        raise ValueError("échec")

    monkeypatch.setattr(pcap_import, "convert_pcap", echoue)
    with pytest.raises(ValueError):
        load_uploaded_flows(FichierImporte("capture.pcap", PCAP_VALIDE))
    assert not recus["chemin"].parent.exists()


def test_l_erreur_de_conversion_est_transmise(monkeypatch):
    def echoue(chemin):
        raise ValueError("CICFlowMeter est introuvable.")

    monkeypatch.setattr(pcap_import, "convert_pcap", echoue)
    with pytest.raises(ValueError, match="introuvable"):
        load_uploaded_flows(FichierImporte("capture.pcap", PCAP_VALIDE))


def test_un_nom_avec_un_chemin_reste_dans_le_dossier_temporaire(monkeypatch, df_cicflowmeter):
    recus = {}

    def faux_convert(chemin):
        recus["chemin"] = Path(chemin)
        return df_cicflowmeter

    monkeypatch.setattr(pcap_import, "convert_pcap", faux_convert)
    load_uploaded_flows(
    FichierImporte("../../evil.pcap", PCAP_VALIDE)
)
    assert recus["chemin"].name == "evil.pcap"
    assert ".." not in recus["chemin"].parts


def test_le_pcap_converti_passe_dans_le_detecteur(monkeypatch, df_cicflowmeter, detector):
    monkeypatch.setattr(pcap_import, "convert_pcap", lambda chemin: df_cicflowmeter)
    flux = load_uploaded_flows(FichierImporte("../../evil.pcap", PCAP_VALIDE))
    resultats, _ = detector.predict(flux)
    assert len(resultats) == len(df_cicflowmeter)

def test_extension_non_autorisee_est_refusee():
    fichier = FichierImporte("capture.exe", b"contenu")

    with pytest.raises(ValueError, match="Format non autorisé"):
        pcap_import.validate_file_type(fichier)


def test_faux_pcap_est_refuse():
    fichier = FichierImporte("capture.pcap", b"ceci_n_est_pas_un_pcap")

    with pytest.raises(ValueError, match="ne correspond pas"):
        pcap_import.validate_file_type(fichier)


def test_pcap_avec_signature_valide_est_accepte():
    fichier = FichierImporte("capture.pcap", b"\xd4\xc3\xb2\xa1" + b"0" * 20)

    pcap_import.validate_file_type(fichier)


def test_pcapng_avec_signature_valide_est_accepte():
    fichier = FichierImporte("capture.pcapng", b"\x0a\x0d\x0d\x0a" + b"0" * 20)

    pcap_import.validate_file_type(fichier)


def test_pcap_avec_extension_csv_est_refuse():
    fichier = FichierImporte("capture.csv", b"\xd4\xc3\xb2\xa1" + b"0" * 20)

    with pytest.raises(ValueError, match="extension est incorrecte"):
        pcap_import.validate_file_type(fichier)
