
import pandas as pd
from pathlib import Path

DATASET_DIR = Path("datasets/cic_ids_2017/MachineLearningCVE")

for csv_file in DATASET_DIR.glob("*.csv"):

    print("\n" + "=" * 70)
    print(f"FICHIER : {csv_file.name}")
    print("=" * 70)

    df = pd.read_csv(csv_file, nrows=5)

    print("\nColonnes :")
    print(df.columns.tolist())

    print("\nExemple de données :")
    print(df.head())

    # Lire uniquement la colonne Label pour connaître les catégories
    labels = pd.read_csv(csv_file, usecols=[" Label"], low_memory=False)

    print("\nDistribution des labels :")
    print(labels[" Label"].value_counts())
