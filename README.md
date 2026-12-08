# ML-NIDS : Machine Learning-Based Network Intrusion Detection System

Détection d'intrusions réseau par classification binaire (Benign / Malicious)
avec le modèle pré-entraîné NIDS-CatBoost (Hugging Face : pop123ux/pcap-ml-traffic-classifier).
Le modèle n'est jamais réentraîné.

## Installation

```bash
python -m venv venv
source venv/bin/activate        # Windows : venv\Scripts\activate
pip install -r requirements.txt
```

## Lancement

```bash
streamlit run app.py
```

Au premier lancement, le modèle est téléchargé depuis Hugging Face (puis mis en cache).

## Utilisation

1. Importer un fichier CSV de flux généré par CICFlowMeter (les 78 caractéristiques du modèle).
2. Cliquer sur « Lancer la détection ».
3. Consulter les résultats et télécharger le CSV.

Le modèle ne lit pas les fichiers PCAP : ils doivent d'abord être convertis en CSV avec CICFlowMeter.

## Structure

- `app.py` : interface Streamlit
- `machine_learning/detector.py` : chargement du modèle, validation des colonnes, prédiction
- `datasets/` : CSV de test
