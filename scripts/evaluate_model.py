import json
from pathlib import Path

import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

from machine_learning.detector import IntrusionDetector


# Chemins
DATASET_PATH = Path(
    "datasets/cic_ids_2017/MachineLearningCVE/"
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

REPORT_DIR = Path("reports")


def main():
    print("Chargement du dataset...")

    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Dataset introuvable : {DATASET_PATH}")

    data = pd.read_csv(DATASET_PATH)

    # Nettoyer les noms des colonnes
    data.columns = data.columns.str.strip()

    # Vérifier la présence de la colonne Label
    if "Label" not in data.columns:
        raise ValueError("La colonne Label est absente du dataset.")

    # Convertir les labels en classification binaire
    labels = data["Label"].astype(str).str.strip().str.upper()

    y_true = labels.map(
        lambda label: 0 if label == "BENIGN" else 1
    )

    if y_true.isna().any():
        raise ValueError("Certains labels n'ont pas pu être convertis.")

    # Construire un échantillon équilibré
    evaluation_data = data.copy()
    evaluation_data["binary_label"] = y_true

    sample = (
        evaluation_data.groupby("binary_label", group_keys=False)
        .sample(n=min(5000, evaluation_data["binary_label"].value_counts().min()),
                random_state=42)
    )

    y_true = sample["binary_label"].astype(int)
    X = sample.drop(columns=["Label", "binary_label"])

    print(f"Nombre de lignes sélectionnées : {len(sample)}")
    print("\nRépartition des classes :")
    print(y_true.value_counts().rename(index={0: "Benign", 1: "Malicious"}))

    # Charger le modèle pré-entraîné
    print("\nChargement du modèle...")
    detector = IntrusionDetector()

    # Effectuer les prédictions sans réentraîner le modèle
    print("\nPrédiction en cours...")
    predictions, warnings = detector.predict(X)

    y_pred = predictions["label"].astype(int)

    # Calculer les métriques
    metrics = {
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1_score": f1_score(y_true, y_pred, zero_division=0),
    }

    # Calculer la matrice de confusion
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])

    # Créer le dossier des rapports
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    # Enregistrer les métriques
    report = {
        "dataset": DATASET_PATH.name,
        "sample_size": len(sample),
        "classes": {
            "0": "Benign",
            "1": "Malicious"
        },
        "metrics": metrics,
        "limitations": (
            "Le modèle a été entraîné sur CIC-IDS-2017. "
            "Cette évaluation sur le même dataset ne démontre pas "
            "sa généralisation à d'autres réseaux."
        )
    }

    with open(REPORT_DIR / "evaluation_metrics.json", "w") as file:
        json.dump(report, file, indent=4)

    # Enregistrer la matrice de confusion
    matrix_df = pd.DataFrame(
        matrix,
        index=["Actual_Benign", "Actual_Malicious"],
        columns=["Predicted_Benign", "Predicted_Malicious"]
    )

    matrix_df.to_csv(REPORT_DIR / "confusion_matrix.csv")

    # Afficher les résultats
    print("\n========== RÉSULTATS DE L'ÉVALUATION ==========")

    for name, value in metrics.items():
        print(f"{name}: {value:.4f} ({value * 100:.2f}%)")

    print("\nMatrice de confusion :")
    print(matrix_df)

    if warnings:
        print("\nAvertissements :")
        for warning in warnings:
            print("-", warning)

    print("\nRapports enregistrés dans :", REPORT_DIR)
    print("Évaluation terminée avec succès !")


if __name__ == "__main__":
    main()
