"""Tests du classement des flux suspects (PBI-09)."""
import pandas as pd

from ranking import rank_flows


def _resultats():
    """5 flux : 2 Malicious (0.9 et 0.6) et 3 Benign (0.4, 0.1, 0.05)."""
    probas = [0.1, 0.9, 0.4, 0.6, 0.05]
    return pd.DataFrame(
        {
            "prediction": ["Benign", "Malicious", "Benign", "Malicious", "Benign"],
            "label": [0, 1, 0, 1, 0],
            "malicious_probability": probas,
            "confidence": [0.9, 0.9, 0.6, 0.6, 0.95],
        }
    )


def test_flux_tries_par_probabilite_decroissante():
    ranked = rank_flows(_resultats())
    assert list(ranked["malicious_probability"]) == [0.9, 0.6, 0.4, 0.1, 0.05]


def test_le_flux_le_plus_suspect_est_en_premier():
    ranked = rank_flows(_resultats())
    assert ranked.index[0] == 1  # la ligne 1 a la probabilité 0.9


def test_sans_filtre_tous_les_flux_sont_gardes():
    assert len(rank_flows(_resultats())) == 5


def test_filtre_ne_garde_que_les_flux_malicious():
    ranked = rank_flows(_resultats(), only_malicious=True)
    assert len(ranked) == 2
    assert set(ranked["prediction"]) == {"Malicious"}
    assert list(ranked["malicious_probability"]) == [0.9, 0.6]


def test_filtre_sans_aucun_malicious_donne_un_tableau_vide():
    benign = _resultats()[lambda d: d["label"] == 0]
    ranked = rank_flows(benign, only_malicious=True)
    assert ranked.empty
    assert list(ranked.columns) == list(benign.columns)


def test_numero_de_ligne_d_origine_est_conserve():
    ranked = rank_flows(_resultats(), only_malicious=True)
    assert list(ranked.index) == [1, 3]


def test_le_tableau_d_origine_n_est_pas_modifie():
    original = _resultats()
    copie = original.copy()
    rank_flows(original, only_malicious=True)
    pd.testing.assert_frame_equal(original, copie)


def test_egalite_de_probabilite_garde_l_ordre_d_origine():
    df = _resultats()
    df["malicious_probability"] = 0.5
    assert list(rank_flows(df).index) == [0, 1, 2, 3, 4]


def test_avec_le_detecteur_n_entrees_donnent_n_flux_classes(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    ranked = rank_flows(resultats)
    assert len(ranked) == len(df_modele)
    probas = list(ranked["malicious_probability"])
    assert probas == sorted(probas, reverse=True)


def test_avec_le_detecteur_le_filtre_ne_garde_que_les_malicious(detector, df_modele):
    resultats, _ = detector.predict(df_modele)
    ranked = rank_flows(resultats, only_malicious=True)
    assert (ranked["prediction"] == "Malicious").all()
    assert len(ranked) == int((resultats["label"] == 1).sum())