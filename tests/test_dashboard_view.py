from pathlib import Path

import pandas as pd
from streamlit.testing.v1 import AppTest

from machine_learning.journal import COLONNES


def _write_journal(path: Path, rows: list[dict]) -> None:
    pd.DataFrame(rows, columns=COLONNES).to_csv(path, index=False)


def _write_reports(tmp_path: Path) -> tuple[Path, Path]:
    metrics = tmp_path / "evaluation_metrics.json"
    metrics.write_text(
        '{"dataset":"Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv","sample_size":10000,'
        '"classes":{"0":"Benign","1":"Malicious"},'
        '"metrics":{"accuracy":0.9983,"precision":0.997,"recall":0.9996,"f1_score":0.9983},'
        '"limitations":"Evaluation sur un seul fichier."}',
        encoding="utf-8",
    )
    confusion = tmp_path / "confusion_matrix.csv"
    confusion.write_text(
        ",Predicted_Benign,Predicted_Malicious\n"
        "Actual_Benign,4985,15\n"
        "Actual_Malicious,2,4998\n",
        encoding="utf-8",
    )
    return metrics, confusion


def _run_dashboard(monkeypatch, journal_path: Path, metrics_path: Path, confusion_path: Path):
    import machine_learning.dashboard_data as dashboard_data

    monkeypatch.setattr(dashboard_data, "JOURNAL_PAR_DEFAUT", journal_path)
    monkeypatch.setattr(dashboard_data, "METRICS_PATH", metrics_path)
    monkeypatch.setattr(dashboard_data, "CONFUSION_PATH", confusion_path)

    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "views" / "dashboard.py"), default_timeout=30)
    app.run()
    return app


def test_dashboard_s_affiche_avec_journal_normal(tmp_path, monkeypatch):
    journal = tmp_path / "journal.csv"
    _write_journal(
        journal,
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
        ],
    )
    metrics, confusion = _write_reports(tmp_path)

    app = _run_dashboard(monkeypatch, journal, metrics, confusion)

    assert not app.exception


def test_dashboard_s_affiche_avec_journal_vide(tmp_path, monkeypatch):
    journal = tmp_path / "journal.csv"
    journal.write_text("", encoding="utf-8")
    metrics, confusion = _write_reports(tmp_path)

    app = _run_dashboard(monkeypatch, journal, metrics, confusion)

    assert not app.exception


def test_dashboard_s_affiche_avec_journal_absent(tmp_path, monkeypatch):
    journal = tmp_path / "journal_absent.csv"  # n'existe pas
    metrics, confusion = _write_reports(tmp_path)

    app = _run_dashboard(monkeypatch, journal, metrics, confusion)

    assert not app.exception
