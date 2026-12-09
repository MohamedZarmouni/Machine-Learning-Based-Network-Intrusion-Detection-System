"""PBI-06 : compare les prédictions du modèle avec la colonne Label d'un CSV étiqueté.

Usage (depuis la racine du projet) :
    python compare.py chemin/vers/fichier_avec_attaques.csv
"""
import sys
import time

import pandas as pd

from machine_learning.detector import IntrusionDetector, load_csv


def main(path):
    data = load_csv(path)
    data.columns = [str(c).strip() for c in data.columns]  # " Label" -> "Label"

    if "Label" not in data.columns:
        sys.exit("Erreur : colonne Label introuvable dans le CSV.")

    # Vérité terrain : BENIGN = 0, toute autre étiquette (DoS, PortScan...) = 1
    y_true = (data["Label"].astype(str).str.strip().str.upper() != "BENIGN").astype(int)

    detector = IntrusionDetector()
    start = time.perf_counter()
    results, warnings = detector.predict(data)
    elapsed = time.perf_counter() - start

    # Critère 1 : N lignes en entrée = N prédictions
    assert len(results) == len(data), "Nombre de prédictions différent du nombre de lignes"
    y_pred = results["label"].astype(int)

    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    total = len(data)

    accuracy = (tp + tn) / total
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    print(f"Fichier            : {path}")
    print(f"Flux analysés      : {total}  ({len(results)} prédictions)")
    print(f"Temps de traitement: {elapsed:.2f} s")
    for w in warnings:
        print(f"Avertissement      : {w}")
    print()
    print("Matrice de confusion (lignes = réel, colonnes = prédit)")
    print(f"              Benign  Malicious")
    print(f"  Benign     {tn:>7}  {fp:>9}")
    print(f"  Malicious  {fn:>7}  {tp:>9}")
    print()
    print(f"Accuracy  : {accuracy:.4f}")
    print(f"Precision : {precision:.4f}")
    print(f"Recall    : {recall:.4f}")
    print(f"F1-score  : {f1:.4f}")

    # Taux de détection par type d'attaque
    print("\nDétection par étiquette d'origine :")
    summary = (
        pd.DataFrame({"Label": data["Label"].astype(str).str.strip(), "pred": y_pred})
        .groupby("Label")["pred"]
        .agg(flux="count", detectes_malicious="sum")
    )
    summary["taux_malicious"] = (summary["detectes_malicious"] / summary["flux"]).round(3)
    print(summary.to_string())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage : python compare.py fichier.csv")
    main(sys.argv[1])
