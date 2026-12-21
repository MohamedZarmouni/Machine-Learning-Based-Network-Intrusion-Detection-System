import altair as alt
import pandas as pd

from ui.common import COLOR_BENIGN, COLOR_MALICIOUS

AXIS_CONFIG = dict(labelColor="#C9D5E5", titleColor="#C9D5E5", gridColor="#1E2A44", labelFontSize=11, titleFontSize=12)


def distribution_chart(results):
    data = pd.DataFrame({"Probabilité malicious": results["malicious_probability"].astype(float)})
    return (
        alt.Chart(data)
        .mark_bar(color="#2F6BFF", opacity=0.85, cornerRadiusEnd=3)
        .encode(
            x=alt.X(
                "Probabilité malicious:Q",
                bin=alt.Bin(maxbins=20),
                title="Probabilité malicious",
                axis=alt.Axis(format="%", labelAngle=0, tickCount=6),
            ),
            y=alt.Y("count():Q", title="Nombre de flux", axis=alt.Axis(tickMinStep=1)),
            tooltip=[
                alt.Tooltip("Probabilité malicious:Q", bin=True, title="Probabilité"),
                alt.Tooltip("count():Q", title="Nombre de flux"),
            ],
        )
        .properties(height=300)
        .configure_axis(**AXIS_CONFIG)
        .configure_view(stroke=None)
    )


def donut_chart(results):
    total = len(results)
    malicious = int((results["label"] == 1).sum())
    benign = total - malicious
    data = pd.DataFrame(
        {
            "Classe": ["Benign", "Malicious"],
            "Nombre": [benign, malicious],
        }
    )
    base = alt.Chart(data).encode(
        theta=alt.Theta("Nombre:Q", stack=True),
        color=alt.Color(
            "Classe:N",
            scale=alt.Scale(domain=["Benign", "Malicious"], range=[COLOR_BENIGN, COLOR_MALICIOUS]),
            legend=alt.Legend(title=None, labelColor="#C9D5E5", labelFontSize=11, orient="bottom", direction="horizontal"),
        ),
        tooltip=[
            alt.Tooltip("Classe:N", title="Classe"),
            alt.Tooltip("Nombre:Q", title="Nombre de flux"),
        ],
    )
    donut = base.mark_arc(innerRadius=78, outerRadius=116, stroke="#0B1220", strokeWidth=2)
    center_total = (
        alt.Chart(pd.DataFrame({"texte": [str(total)]}))
        .mark_text(align="center", baseline="middle", dy=-10, fontSize=30, fontWeight=700, color="#E6EDF7")
        .encode(text="texte:N")
    )
    center_label = (
        alt.Chart(pd.DataFrame({"texte": ["Flux analysés"]}))
        .mark_text(align="center", baseline="middle", dy=16, fontSize=12, color="#9AA7BD")
        .encode(text="texte:N")
    )
    return alt.layer(donut, center_total, center_label).properties(height=300, width=300).configure_view(stroke=None)
