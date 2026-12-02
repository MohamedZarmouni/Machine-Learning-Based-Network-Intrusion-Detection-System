from fastapi import FastAPI, UploadFile, File, HTTPException
from machine_learning.detector import IntrusionDetector

import tempfile
import os


app = FastAPI(
    title="Network Intrusion Detection System",
    description="ML-based network traffic detection API",
    version="1.0"
)

# Charger le modèle au démarrage de l'application
detector = IntrusionDetector()


@app.get("/")
def home():

    return {
        "message": "Network IDS API is running"
    }


@app.get("/health")
def health():

    return {
        "status": "OK",
        "model": "CatBoost"
    }


@app.post("/detect")
async def detect(file: UploadFile = File(...)):

    # Vérifier le format du fichier
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a CSV file."
        )

    temp_file = None

    try:

        # Lire le fichier envoyé
        content = await file.read()

        if not content:
            raise HTTPException(
                status_code=400,
                detail="The uploaded file is empty."
            )

        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(
                status_code=413,
                detail="File too large. Maximum size is 25 MB."
            )

        # Créer un fichier temporaire
        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=".csv",
            delete=False
        ) as temp:

            temp.write(content)
            temp_file = temp.name

        # Effectuer la détection
        results = detector.predict(temp_file)

        # Calculer les statistiques
        total = len(results)

        malicious = sum(
            1 for item in results
            if item["prediction"] == "Malicious"
        )

        benign = total - malicious

        return {
            "total_flows": total,
            "malicious_flows": malicious,
            "benign_flows": benign,
            "results": results
        }

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    finally:

        if temp_file and os.path.exists(temp_file):
            os.remove(temp_file)

        await file.close()