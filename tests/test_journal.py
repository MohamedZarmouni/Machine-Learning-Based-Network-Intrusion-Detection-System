"""Tests du journal des détections (PBI-12). Lancer : pytest tests/ -v"""
import pandas as pd

from journal import COLONNES, enregistrer_detection


def _resultats(labels):
    return pd.DataFrame({"label": labels})


def test_cree_le_fichier_avec_en_tete(tmp_path):
    chemin = tmp_path / "journal.csv"
    enregistrer_detection("flux.csv", _resultats([0, 1, 1]), chemin)
    journal = pd.read_csv(chemin)
    assert list(journal.columns) == COLONNES
    assert len(journal) == 1


def test_compte_les_flux_malicious_et_benign(tmp_path):
    chemin = tmp_path / "journal.csv"
    ligne = enregistrer_detection("flux.csv", _resultats([0, 1, 1, 0, 0]), chemin)
    assert ligne["flux_analyses"] == 5
    assert ligne["flux_malicious"] == 2
    assert ligne["flux_benign"] == 3


def test_aucun_flux_malicious(tmp_path):
    chemin = tmp_path / "journal.csv"
    ligne = enregistrer_detection("propre.csv", _resultats([0, 0, 0]), chemin)
    assert ligne["flux_malicious"] == 0


def test_chaque_detection_ajoute_une_ligne_sans_ecraser(tmp_path):
    chemin = tmp_path / "journal.csv"
    enregistrer_detection("a.csv", _resultats([0, 1]), chemin)
    enregistrer_detection("b.csv", _resultats([1, 1, 1]), chemin)
    journal = pd.read_csv(chemin)
    assert list(journal["fichier"]) == ["a.csv", "b.csv"]
    assert list(journal["flux_malicious"]) == [1, 3]


def test_un_seul_en_tete_meme_apres_plusieurs_appels(tmp_path):
    chemin = tmp_path / "journal.csv"
    for _ in range(3):
        enregistrer_detection("a.csv", _resultats([1]), chemin)
    lignes = chemin.read_text(encoding="utf-8").strip().splitlines()
    assert len(lignes) == 4  # 1 en-tête + 3 détections
