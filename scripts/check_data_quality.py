import pandas as pd
import numpy as np

file_path = (
    "datasets/cic_ids_2017/MachineLearningCVE/"
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

print("Chargement du dataset...")

df = pd.read_csv(file_path, low_memory=False)

# Nettoyer les espaces dans les noms des colonnes
df.columns = df.columns.str.strip()

print("\n========== INFORMATIONS GENERALES ==========")

print("Nombre de lignes :", len(df))
print("Nombre de colonnes :", len(df.columns))

# Séparer les caractéristiques et les labels
X = df.drop(columns=["Label"])
y = df["Label"]

print("\nNombre de features :", X.shape[1])

print("\n========== QUALITE DES DONNEES ==========")

# Valeurs manquantes
print("Valeurs manquantes :", X.isnull().sum().sum())

# Valeurs infinies
numeric_X = X.select_dtypes(include=np.number)

print(
    "Valeurs infinies :",
    np.isinf(numeric_X).sum().sum()
)

# Colonnes non numériques
print(
    "Colonnes non numériques :",
    X.select_dtypes(exclude=np.number).columns.tolist()
)

# Distribution des labels
print("\n========== LABELS ==========")

print(y.value_counts())

print("\n========== CONVERSION DES LABELS ==========")

y_binary = (y.str.strip().str.upper() != "BENIGN").astype(int)

print(y_binary.value_counts().rename(index={
    0: "Benign (0)",
    1: "Malicious (1)"
}))

print("\nVérification terminée.")
