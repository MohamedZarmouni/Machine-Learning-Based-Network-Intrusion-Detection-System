"""Classement des flux du plus suspect au moins suspect (PBI-09)."""


def rank_flows(results, only_malicious=False):
    """Trie les résultats de détection par probabilité Malicious décroissante.

    results : DataFrame retourné par IntrusionDetector.predict
              (colonnes "label" et "malicious_probability").
    only_malicious : si True, ne garde que les flux classés Malicious (label == 1).

    L'index (numéro de ligne du CSV d'origine) est conservé.
    À probabilité égale, l'ordre d'origine est gardé (tri stable).
    """
    ranked = results
    if only_malicious:
        ranked = ranked[ranked["label"] == 1]
    return ranked.sort_values("malicious_probability", ascending=False, kind="mergesort")