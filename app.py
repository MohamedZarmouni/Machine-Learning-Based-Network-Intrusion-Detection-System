import os
import time

import pandas as pd
import streamlit as st

from machine_learning.detector import IntrusionDetector, load_csv
from machine_learning.journal import enregistrer_detection

st.set_page_config(page_title="ML-NIDS", layout="wide")


@st.cache_resource(show_spinner="Chargement du modèle...")
def get_detector():
    # NIDS_MODEL_PATH (optionnel) : chemin d'un modèle .cbm local
    return IntrusionDetector(model_path=os.environ.get("NIDS_MODEL_PATH"))


st.title("ML-NIDS : détection d'intrusions réseau")
st.caption(
    "Classification binaire des flux (Benign / Malicious) avec le modèle "
    "pré-entraîné NIDS-CatBoost. Le modèle n'est pas réentraîné."
)

detector = get_detector()

uploaded = st.file_uploader(
    f"Importer un fichier CSV de flux ({len(detector.features)} caractéristiques CICFlowMeter)",
    type=["csv"],
)

if st.button("Lancer la détection", type="primary", disabled=uploaded is None):
    try:
        data = load_csv(uploaded)
        start = time.perf_counter()
        results, warnings = detector.predict(data)
        elapsed = time.perf_counter() - start
        try:
            enregistrer_detection(uploaded.name, results)
        except OSError as error:
            warnings.append(f"Journal des détections non mis à jour : {error}")
        st.session_state["report"] = {
            "results": results,
            "warnings": warnings,
            "elapsed": elapsed,
            "filename": uploaded.name,
        }
    except ValueError as error:
        st.session_state.pop("report", None)
        st.error(str(error))

report = st.session_state.get("report")

if report:
    results = report["results"]
    total = len(results)
    malicious = int((results["label"] == 1).sum())
    benign = total - malicious

    st.subheader(f"Résultats : {report['filename']}")

    if malicious:
        st.error(f"{malicious} flux malveillant(s) détecté(s) sur {total}.")
    else:
        st.success("Aucun flux malveillant détecté.")

    for message in report["warnings"]:
        st.warning(message)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Flux analysés", total)
    c2.metric("Malicious", malicious)
    c3.metric("Benign", benign)
    c4.metric("Temps de traitement", f"{report['elapsed']:.2f} s")

    st.bar_chart(pd.Series({"Benign": benign, "Malicious": malicious}))

    only_malicious = st.checkbox("Afficher seulement les flux Malicious")
    view = results[results["label"] == 1] if only_malicious else results
    view = view.sort_values("malicious_probability", ascending=False)
    st.dataframe(view)

    st.download_button(
        "Télécharger les résultats (CSV)",
        results.to_csv(index_label="ligne").encode("utf-8"),
        file_name="resultats_detection.csv",
        mime="text/csv",
    )
