import streamlit as st

from machine_learning.live_capture import CaptureError
from ui.charts import distribution_chart, donut_chart
from ui.common import (
    COLOR_BENIGN,
    COLOR_MALICIOUS,
    get_monitoring_service,
    kpi_card,
    meta_row,
    page_head,
    section_card,
)

INTERFACES_KEY = "nids_live_interfaces"
LIVE_COLUMNS = [
    "Flow ID",
    "Src IP",
    "Src Port",
    "Dst IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Reason",
    "prediction",
    "label",
    "malicious_probability",
    "confidence",
]


def _load_interfaces(service, force=False):
    if force or INTERFACES_KEY not in st.session_state:
        st.session_state[INTERFACES_KEY] = service.list_interfaces()
    return st.session_state[INTERFACES_KEY]


def _style_live_rows(df):
    def style(row):
        if row.get("label") == "Malicious":
            return ["background-color: rgba(214, 69, 69, 0.14)"] * len(row)
        if row.get("label") == "Benign":
            return ["background-color: rgba(46, 158, 91, 0.07)"] * len(row)
        return [""] * len(row)

    return df.style.apply(style, axis=1)


def _render_results(service, status):
    stats = service.get_statistics()
    capture = stats.get("capture", {})
    state = status["state"]
    running = state == "RUNNING"
    meta_row(
        [
            ("Interface", status.get("interface") or "—"),
            ("Début", status.get("started_at") or "—"),
            ("Dernier arrêt", status.get("stopped_at") or "—"),
        ]
    )
    if status.get("error"):
        st.error(f"Surveillance interrompue : {status['error']}")
    if capture.get("error"):
        st.error(f"Erreur de capture : {capture['error']}")
    for warning in stats.get("last_warnings", [])[-5:]:
        st.warning(warning)

    total = int(stats.get("flows_predicted", 0))
    malicious = int(stats.get("malicious_flows", 0))
    benign = int(stats.get("benign_flows", 0))
    pct_malicious = (malicious / total * 100) if total else 0.0
    cols = st.columns(6)
    for col, label, value, color in [
        (cols[0], "Paquets acceptés", int(stats.get("accepted_packets", 0)), None),
        (cols[1], "Flux analysés", total, None),
        (cols[2], "Benign", benign, COLOR_BENIGN),
        (cols[3], "Malicious", malicious, COLOR_MALICIOUS),
        (cols[4], "% Malicious", f"{pct_malicious:.2f} %", None),
        (cols[5], "Flux actifs", int(stats.get("active_flows", 0)), None),
    ]:
        with col:
            kpi_card(label, value, couleur=color)

    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)
    detail_cols = st.columns(4)
    with detail_cols[0]:
        kpi_card("Paquets capturés", int(capture.get("packets_captured", 0)))
    with detail_cols[1]:
        kpi_card("Paquets en file", int(capture.get("queue_size", 0)))
    with detail_cols[2]:
        kpi_card("Paquets perdus", int(capture.get("packets_dropped", 0)))
    with detail_cols[3]:
        kpi_card("Paquets malformés", int(stats.get("malformed_packets", 0)))

    results = service.get_results(limit=500, newest_first=True)
    if not results.empty:
        st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)
        left, right = st.columns(2, gap="large")
        with left:
            with section_card("Distribution des probabilités (derniers flux)"):
                st.altair_chart(distribution_chart(results), width="stretch")
        with right:
            with section_card("Répartition Benign / Malicious (derniers flux)"):
                st.altair_chart(donut_chart(results), width="stretch")

    with section_card("Flux récents"):
        if results.empty:
            st.info("Aucun flux terminé ou classifié pour le moment.")
            return
        display = results[LIVE_COLUMNS].copy()
        display["label"] = display["label"].map({0: "Benign", 1: "Malicious"}).fillna("—")
        display["Longueur flux (octets)"] = results["Total Length of Fwd Packets"] + results[
            "Total Length of Bwd Packets"
        ]
        st.download_button(
            "Télécharger les derniers résultats (CSV)",
            results.to_csv(index_label="ligne").encode("utf-8"),
            file_name="surveillance_resultats.csv",
            mime="text/csv",
        )
        st.dataframe(
            _style_live_rows(display)
            .format({"malicious_probability": "{:.3f}", "confidence": "{:.3f}"})
            .hide(axis="index"),
            width="stretch",
            column_config={
                "malicious_probability": st.column_config.ProgressColumn(
                    "Probabilité malicious", min_value=0.0, max_value=1.0, format="%.3f"
                ),
                "confidence": st.column_config.NumberColumn("Confiance", format="%.3f"),
                "Longueur flux (octets)": st.column_config.NumberColumn("Longueur flux (octets)"),
            },
        )


def main():
    service = get_monitoring_service()
    status = service.get_status()
    running = status["state"] in ("RUNNING", "STOPPING")

    page_head(
        "Surveillance en direct",
        "Capture locale, extraction CICFlowMeter et classification CatBoost des flux réseau.",
        status=status["state"],
        tone="ok" if status["state"] == "RUNNING" else ("alert" if status["state"] == "ERROR" else None),
    )

    with section_card("Contrôle de la capture"):
        forced = st.button("Rafraîchir les interfaces", disabled=running)
        interfaces = _load_interfaces(service, force=forced)
        names = [item.name for item in interfaces]
        interface = st.selectbox(
            "Interface réseau",
            names,
            index=names.index(status["interface"]) if status.get("interface") in names else 0,
            format_func=lambda name: next(
                (
                    f"{item.name} — {item.description}" if item.description else item.name
                    for item in interfaces
                    if item.name == name
                ),
                name,
            ),
            disabled=running or not names,
        )
        if not names:
            discovery_error = service.get_interface_discovery_error()
            st.warning(
                "Aucune interface réseau détectée."
                + (f" Détail : {discovery_error}" if discovery_error else "")
            )

        start_col, stop_col = st.columns(2)
        with start_col:
            if st.button(
                "Démarrer la surveillance",
                type="primary",
                width="stretch",
                disabled=running or not interface,
            ):
                try:
                    service.start_monitoring(interface)
                except (CaptureError, RuntimeError) as error:
                    st.error(str(error))
                else:
                    st.rerun()
        with stop_col:
            if st.button("Arrêter", width="stretch", disabled=not running):
                try:
                    service.stop_monitoring()
                except (CaptureError, RuntimeError) as error:
                    st.error(str(error))
                else:
                    st.rerun()
        st.caption(
            "La capture utilise dumpcap en mode non promiscuitaire sur l'interface sélectionnée. "
            "dumpcap doit être installé et configuré par l'administrateur système "
            "(Linux : capacités CAP_NET_RAW et groupe wireshark ; Windows : Wireshark et Npcap). "
            "L'application s'exécute en utilisateur normal, ne demande jamais sudo, ne modifie "
            "jamais les interfaces ni le PATH et ne conserve pas les charges utiles."
        )

    if running:
        @st.fragment(run_every=1.0)
        def _refresh_live():
            current = service.get_status()
            st.caption(f"État : {current['state']}")
            _render_results(service, current)

        _refresh_live()
    else:
        _render_results(service, status)


main()
