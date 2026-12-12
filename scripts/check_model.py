import sys
from pathlib import Path

# Ajouter la racine du projet au chemin de recherche Python
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from machine_learning.detector import IntrusionDetector

print("Chargement du modèle CatBoost...")

try:
    detector = IntrusionDetector()

    print("\n========== INFORMATIONS DU MODELE ==========")

    print("Modèle chargé avec succès !")

    print("Nombre de features :", len(detector.features))

    print("\nClasses reconnues :")
    print(detector.model.classes_)

    print("\nPremières features :")
    for feature in detector.features[:10]:
        print("-", feature)

    print("\nVérification terminée.")

except Exception as e:
    print("\nErreur lors du chargement du modèle :")
    print(e)
