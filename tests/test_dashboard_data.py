"""Tests des calculs du tableau de bord (sans interface Streamlit)."""
from pathlib import Path

import pandas as pd
import pytest

from machine_learning.dashboard_data import (
    cellules_confusion,
    charger_journal,
    charger_matrice_confusion,
    charger_metriques,
    classement_risque,
    dernieres_analyses_par_fichier,
    evolution_analyses,
    preparer_analyses,
    resume_global,
    taux_erreurs_confusion,
)


def _journal_df():
    return pd.DataFrame(
        [
            {
                "date": "2026-12-11T09:28:50",
                "fichier": "demo_ddos.csv",
                "flux_analyses": "2000",
                "flux_malicious": "1005",
                "flux_benign": "995",
            },
            {
                "date": "2026-12-12T00:20:26",
                "fichier": "traffic.csv",
                "flux_analyses": "3",
                "flux_malicious": "0",
                "flux_benign": "3",
            },
            {
                "date": "2026-12-17T15:46:37",
                "fichier": "demo_ddos.csv",
                "flux_analyses": "2000",
                "flux_malicious": "1000",
                "flux_benign": "1000",
            },
            {
                "date": "2026-12-17T16:02:50",
                "fichier": "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
                "flux_analyses": "225745",
                "flux_malicious": "128227",
                "flux_benign": "97518",
            },
        ]
    )


def test_charger_journal_manquant_retourne_etat_vide(tmp_path):
    journal, erreur = charger_journal(tmp_path / "absent.csv")
    assert journal is None
    assert erreur is None


def test_preparer_analyses_calcule_pourcentage_et_garde_lignes_invalides():
    journal = _journal_df()
    journal.loc[len(journal)] = {
        "date": "date-invalide",
        "fichier": "cassé.csv",
        "flux_analyses": "10",
        "flux_malicious": "3",
        "flux_benign": "8",  # incohérent
    }

    analyses = preparer_analyses(journal)

    assert len(analyses) == 5
    assert analyses.loc[0, "pourcentage_malicious"] == pytest.approx(50.25)
    assert analyses.loc[3, "pourcentage_malicious"] == pytest.approx(56.801705, rel=1e-5)
    invalide = analyses.iloc[-1]
    assert bool(invalide["ligne_valide"]) is False
    assert pd.isna(invalide["pourcentage_malicious"])


def test_dernieres_analyses_par_fichier_ne_garde_que_la_derniere():
    analyses = preparer_analyses(_journal_df())

    recentes = dernieres_analyses_par_fichier(analyses)

    assert len(recentes) == 3
    demo = recentes[recentes["fichier_affichage"] == "demo_ddos.csv"].iloc[0]
    assert demo["date"] == "2026-12-17T15:46:37"
    assert int(demo["flux_malicious_num"]) == 1000


def test_evolution_garde_toutes_les_analyses_valides_dans_l_ordre():
    analyses = preparer_analyses(_journal_df())

    evolution = evolution_analyses(analyses)

    assert list(evolution["fichier_affichage"]) == [
        "demo_ddos.csv",
        "traffic.csv",
        "demo_ddos.csv",
        "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    ]


def test_resume_global_et_classement_sur_dernieres_analyses():
    analyses = preparer_analyses(_journal_df())
    recentes = dernieres_analyses_par_fichier(analyses)

    resume = resume_global(recentes)
    top = classement_risque(recentes, top_n=2)

    assert resume["nb_analyses"] == 3
    assert resume["total_flux"] == 227748
    assert resume["total_malicious"] == 129227
    assert resume["taux_malicious"] == pytest.approx(56.741268, rel=1e-5)
    assert list(top["fichier_affichage"]) == [
        "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "demo_ddos.csv",
    ]


def test_charger_metriques_et_matrice_confusion(tmp_path):
    metrics_path = tmp_path / "evaluation_metrics.json"
    metrics_path.write_text(
        '{"dataset":"ddos.csv","sample_size":10000,"metrics":{"accuracy":0.99,"precision":0.99,"recall":0.99,"f1_score":0.99}}',
        encoding="utf-8",
    )
    confusion_path = tmp_path / "confusion_matrix.csv"
    confusion_path.write_text(
        ",Predicted_Benign,Predicted_Malicious\n"
        "Actual_Benign,4985,15\n"
        "Actual_Malicious,2,4998\n",
        encoding="utf-8",
    )

    metriques, err_m = charger_metriques(metrics_path)
    matrice, err_c = charger_matrice_confusion(confusion_path)

    assert err_m is None
    assert err_c is None
    assert metriques["dataset"] == "ddos.csv"
    assert matrice["fp"] == 15
    assert matrice["fn"] == 2
    assert matrice["vrais_malicious"] == 5000
    assert matrice["total"] == 10000


def test_cellules_confusion_pourcentages_par_classe_reelle():
    matrice = {"tn": 4985, "fp": 15, "fn": 2, "tp": 4998, "total": 10000, "vrais_benign": 5000, "vrais_malicious": 5000}

    cellules = cellules_confusion(matrice)

    assert len(cellules) == 4
    assert cellules.loc[0, "type"] == "Correct"
    assert cellules.loc[1, "pct_reel"] == pytest.approx(0.30)
    assert cellules.loc[2, "pct_reel"] == pytest.approx(0.04)
    assert cellules.loc[3, "valeur"] == 4998


def test_taux_erreurs_confusion_par_classe_reelle():
    matrice = {"tn": 4985, "fp": 15, "fn": 2, "tp": 4998, "total": 10000}

    taux = taux_erreurs_confusion(matrice)

    assert taux["denominateur_fn"] == 5000
    assert taux["denominateur_fp"] == 5000
    assert taux["fn_rate"] == pytest.approx(0.04)
    assert taux["fp_rate"] == pytest.approx(0.30)


def test_taux_erreurs_confusion_denominateur_nul():
    matrice = {"tn": 0, "fp": 0, "fn": 0, "tp": 0, "total": 0}

    taux = taux_erreurs_confusion(matrice)

    assert taux["fn_rate"] is None
    assert taux["fp_rate"] is None


def test_charger_matrice_confusion_invalide(tmp_path):
    chemin = tmp_path / "confusion_matrix.csv"
    chemin.write_text("mauvais,format\n1,2\n", encoding="utf-8")

    matrice, erreur = charger_matrice_confusion(chemin)

    assert matrice is None
    assert erreur
