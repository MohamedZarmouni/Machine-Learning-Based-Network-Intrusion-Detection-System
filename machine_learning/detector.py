import pandas as pd

from catboost import CatBoostClassifier
from huggingface_hub import hf_hub_download


class IntrusionDetector:

    def __init__(self):

        # Télécharger le modèle pré-entraîné
        model_path = hf_hub_download(
            repo_id="pop123ux/pcap-ml-traffic-classifier",
            filename="cicids_catboost.cbm"
        )

        # Charger le modèle
        self.model = CatBoostClassifier()

        self.model.load_model(model_path)

        # Récupérer les caractéristiques attendues
        self.features = self.model.feature_names_

        print("CatBoost model loaded!")
        print("Expected features:", len(self.features))


    def predict(self, csv_file):

        # Lire les données
        data = pd.read_csv(csv_file)

        # Vérifier les caractéristiques
        missing = set(self.features) - set(data.columns)

        if missing:
            raise ValueError(
                f"Missing features: {missing}"
            )

        # Sélectionner les caractéristiques dans le bon ordre
        X = data[self.features]

        # Effectuer les prédictions
        predictions = self.model.predict(X)

        probabilities = self.model.predict_proba(X)

        results = []

        for i, prediction in enumerate(predictions):

            label = int(prediction[0])

            results.append({
                "prediction": (
                    "Malicious" if label == 1 else "Benign"
                ),

                "confidence": float(
                    probabilities[i][label]
                )
            })

        return results