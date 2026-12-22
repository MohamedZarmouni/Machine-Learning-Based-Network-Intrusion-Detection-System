import numpy as np
import pandas as pd
from catboost import CatBoostClassifier
from huggingface_hub import hf_hub_download

REPO_ID = "pop123ux/pcap-ml-traffic-classifier"
MODEL_FILE = "cicids_catboost.cbm"
MAX_CSV_ROWS = 500_000

# PBI-19 : CICFlowMeter 4.0 n'écrit pas certains noms de colonnes comme le modèle.
# Correspondance {nom produit par CICFlowMeter 4.0 : nom attendu par le modèle}.
# Voir docs/cicflowmeter.md, section 6.
CICFLOWMETER_RENAMES = {
    "Dst Port": "Destination Port",
    "Total Fwd Packet": "Total Fwd Packets",
    "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length",
    "Packet Length Max": "Max Packet Length",
    "CWR Flag Count": "CWE Flag Count",
    "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Bwd Segment Size Avg": "Avg Bwd Segment Size",
    "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk",
    "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk",
    "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate",
    "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}


def adapt_columns(data):
    """Adapte les noms de colonnes d'un CSV de CICFlowMeter 4.0 à ceux du modèle.

    - supprime les espaces autour des noms ;
    - renomme les colonnes listées dans CICFLOWMETER_RENAMES ;
    - recrée "Fwd Header Length.1" (doublon de "Fwd Header Length" dans le dataset d'entraînement).

    Un CSV qui a déjà les bons noms (ex. CIC-IDS-2017) n'est pas modifié.
    """
    data = data.rename(columns=lambda c: str(c).strip())

    # On ne renomme que si le nom cible n'existe pas déjà (évite les colonnes en double)
    renames = {
        old: new
        for old, new in CICFLOWMETER_RENAMES.items()
        if old in data.columns and new not in data.columns
    }
    data = data.rename(columns=renames)

    if "Fwd Header Length.1" not in data.columns and "Fwd Header Length" in data.columns:
        data = data.copy()
        data["Fwd Header Length.1"] = data["Fwd Header Length"]
    return data


def load_csv(source):
    """Lit un CSV en vérifiant son contenu et le nombre maximal de lignes."""
    try:
        data = pd.read_csv(source, nrows=MAX_CSV_ROWS + 1)
    except pd.errors.EmptyDataError:
        raise ValueError("Le fichier est vide.")
    except (pd.errors.ParserError, UnicodeDecodeError):
        raise ValueError("Le fichier n'est pas un CSV valide.")

    if data.empty:
        raise ValueError("Le fichier ne contient aucune ligne de données.")

    if len(data) > MAX_CSV_ROWS:
        raise ValueError(
            f"Le fichier dépasse la limite de {MAX_CSV_ROWS:,} lignes autorisées."
        )

    return data


class IntrusionDetector:
    """Charge le modèle NIDS-CatBoost pré-entraîné et classe des flux réseau.

    Classification binaire : 0 = Benign, 1 = Malicious.
    Le modèle n'est jamais réentraîné.
    """

    def __init__(self, model_path=None):
        # model_path permet d'utiliser un fichier .cbm local (tests, hors-ligne)
        if model_path is None:
            model_path = hf_hub_download(repo_id=REPO_ID, filename=MODEL_FILE)

        self.model = CatBoostClassifier()
        self.model.load_model(model_path)

        # Les 78 caractéristiques attendues, dans l'ordre du modèle
        self.features = list(self.model.feature_names_)

    def prepare(self, data):
        """Valide les colonnes et nettoie les valeurs.

        Retourne (X, avertissements). Lève ValueError si des colonnes manquent.
        """
        data = adapt_columns(data)  # PBI-19 : accepte aussi les CSV de CICFlowMeter 4.0
        missing = [f for f in self.features if f not in data.columns]

        if missing:
            # Certains CSV de CIC-IDS-2017 ont des espaces au début des noms
            stripped = data.rename(columns=lambda c: str(c).strip())
            if all(f in stripped.columns for f in self.features):
                data = stripped
                missing = []

        if missing:
            shown = ", ".join(missing[:10]) + (" ..." if len(missing) > 10 else "")
            raise ValueError(
                f"{len(missing)} caractéristique(s) manquante(s) sur "
                f"{len(self.features)} : {shown}"
            )

        # Seules les 78 caractéristiques, dans le bon ordre (les autres colonnes sont ignorées)
        X = data[self.features].copy()
        warnings = []

        before = int(X.isna().sum().sum())
        X = X.apply(pd.to_numeric, errors="coerce")
        n_text = int(X.isna().sum().sum()) - before
        if n_text:
            warnings.append(f"{n_text} valeur(s) non numérique(s) traitée(s) comme manquante(s).")

        n_inf = int(np.isinf(X.to_numpy(dtype="float64")).sum())
        if n_inf:
            X = X.replace([np.inf, -np.inf], np.nan)
            warnings.append(f"{n_inf} valeur(s) infinie(s) traitée(s) comme manquante(s).")

        n_nan = int(X.isna().sum().sum())
        if n_nan:
            warnings.append(f"{n_nan} valeur(s) manquante(s) au total : les prédictions concernées sont moins fiables.")

        return X, warnings

    def predict(self, data):
        """Classe chaque flux. Retourne (DataFrame des résultats, avertissements)."""
        X, warnings = self.prepare(data)

        labels = np.asarray(self.model.predict(X)).astype(int).ravel()
        proba = self.model.predict_proba(X)
        malicious_col = list(self.model.classes_).index(1)
        p_malicious = proba[:, malicious_col]

        results = pd.DataFrame(
            {
                "prediction": np.where(labels == 1, "Malicious", "Benign"),
                "label": labels,
                "malicious_probability": p_malicious,
                "confidence": np.where(labels == 1, p_malicious, 1 - p_malicious),
            },
            index=X.index,
        )
        return results, warnings
