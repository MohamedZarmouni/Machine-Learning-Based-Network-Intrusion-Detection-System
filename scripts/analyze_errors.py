import pandas as pd
from pathlib import Path

from machine_learning.detector import IntrusionDetector


# Configuration
DATASET_PATH = Path(
    "datasets/cic_ids_2017/MachineLearningCVE/"
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

REPORT_DIR = Path("reports")


def main():
    print("Chargement du dataset...")

    data = pd.read_csv(DATASET_PATH)
    data.columns = data.columns.str.strip()

    # Conversion des labels en classification binaire
    labels = data["Label"].astype(str).str.strip().str.upper()

    # Dans ce fichier : BENIGN = 0, DDoS = 1
    y_true = labels.map(
        lambda label: 0 if label == "BENIGN" else 1
    )

    if y_true.isna().any():
        raise ValueError("Labels inconnus dans le dataset.")

    data["binary_label"] = y_true

    # Reprendre exactement le même échantillon que PBI-09
    sample = (
        data.groupby("binary_label", group_keys=False)
        .sample(
            n=min(5000, data["binary_label"].value_counts().min()),
            random_state=42
        )
    )

    print(f"Échantillon sélectionné : {len(sample)} flux")

    # Préparer les données
    y_true = sample["binary_label"].astype(int)

    X = sample.drop(
        columns=["Label", "binary_label"]
    )

    # Charger le modèle pré-entraîné
    print("Chargement du modèle...")
    detector = IntrusionDetector()

    # Effectuer les prédictions
    print("Analyse des prédictions...")
    predictions, warnings = detector.predict(X)

    # Ajouter les résultats au dataset
    results = sample.copy()

    results["actual_label"] = y_true
    results["predicted_label"] = predictions["label"]
    results["prediction"] = predictions["prediction"]
    results["malicious_probability"] = predictions[
        "malicious_probability"
    ]
    results["confidence"] = predictions["confidence"]

    # Identifier les erreurs
    false_positives = results[
        (results["actual_label"] == 0)
        & (results["predicted_label"] == 1)
    ].copy()

    false_negatives = results[
        (results["actual_label"] == 1)
        & (results["predicted_label"] == 0)
    ].copy()

    # Préparer le dossier des rapports
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    # Conserver l'index original du dataset
    for df in [false_positives, false_negatives]:
        df.index.name = "original_row_index"

    # Enregistrer les erreurs
    false_positives.to_csv(
        REPORT_DIR / "false_positives.csv"
    )

    false_negatives.to_csv(
        REPORT_DIR / "false_negatives.csv"
    )

    # Générer le rapport Markdown
    report = [
        "# Analyse des faux positifs et faux négatifs",
        "",
        "## 1. Contexte",
        "",
        f"- Dataset : {DATASET_PATH.name}",
        f"- Nombre de flux analysés : {len(results)}",
        "- Modèle : NIDS-CatBoost pré-entraîné",
        "- Classe 0 : Benign",
        "- Classe 1 : Malicious",
        "- Aucun réentraînement effectué.",
        "",
        "## 2. Résultats",
        "",
        f"- Faux positifs (FP) : {len(false_positives)}",
        f"- Faux négatifs (FN) : {len(false_negatives)}",
        "",
        "## 3. Exemples de faux positifs",
        "",
        "Ces flux sont réellement Benign, mais le modèle les "
        "a classés comme Malicious.",
        "",
        "## 4. Exemples de faux négatifs",
        "",
        "Ces flux sont réellement malveillants, mais le modèle "
        "les a classés comme Benign.",
        "",
    ]

    # Colonnes utiles pour illustrer les erreurs
    useful_columns = [
        "Label",
        "Destination Port",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "actual_label",
        "prediction",
        "malicious_probability",
    ]

    def add_examples(title, df):
        report.append(f"### {title}")
        report.append("")

        if df.empty:
            report.append("Aucune erreur trouvée.")
            report.append("")
            return

        available = [
            col for col in useful_columns if col in df.columns
        ]

        report.append(
            "| Index original | "
            + " | ".join(available)
            + " |"
        )

        report.append(
            "|---|"
            + "|".join(["---"] * len(available))
            + "|"
        )

        for index, row in df.head(5).iterrows():
            values = [
                str(row[col]) for col in available
            ]

            report.append(
                f"| {index} | "
                + " | ".join(values)
                + " |"
            )

        report.append("")

    add_examples("Exemples de faux positifs", false_positives)
    add_examples("Exemples de faux négatifs", false_negatives)

    report.extend([
        "## 5. Limites de l'analyse",
        "",
        "Le modèle a été entraîné sur CIC-IDS-2017. "
        "Cette évaluation utilise également ce dataset. "
        "La séparation entre les données d'entraînement et "
        "d'évaluation n'étant pas vérifiée ici, les résultats "
        "ne prouvent pas une généralisation indépendante.",
        "",
        "Les erreurs identifiées montrent que le modèle peut "
        "confondre certains flux normaux et malveillants. "
        "Une analyse plus approfondie des caractéristiques "
        "des flux est nécessaire pour expliquer les causes "
        "de chaque erreur.",
        "",
    ])

    with open(
        REPORT_DIR / "error_analysis.md",
        "w",
        encoding="utf-8"
    ) as file:
        file.write("\n".join(report))

    # Affichage
    print("\n========== ANALYSE DES ERREURS ==========")

    print(f"Faux positifs : {len(false_positives)}")
    print(f"Faux négatifs : {len(false_negatives)}")

    print("\nExemples de faux positifs :")
    print(
        false_positives[
            [c for c in useful_columns if c in false_positives.columns]
        ].head()
    )

    print("\nExemples de faux négatifs :")
    print(
        false_negatives[
            [c for c in useful_columns if c in false_negatives.columns]
        ].head()
    )

    if warnings:
        print("\nAvertissements :")
        for warning in warnings:
            print("-", warning)

    print("\nFichiers générés dans :", REPORT_DIR)
    print("Analyse terminée !")


if __name__ == "__main__":
    main()
