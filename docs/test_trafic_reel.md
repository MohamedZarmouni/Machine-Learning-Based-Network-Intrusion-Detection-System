# Test du pipeline sur du trafic réel (PBI-37)

**Ticket :** PBI-37 — validation du pipeline complet hors du dataset CIC-IDS-2017
**Responsable :** Zineb
**Statut :** scénarios prévus, résultat du **trafic normal mesuré** ; les autres scénarios restent à compléter après exécution sur les vrais CSV

## 1. Objectif

Valider la chaîne complète — capture réelle → conversion CICFlowMeter 4.0 → classification par NIDS-CatBoost — afin de mesurer le comportement du modèle sur du trafic qui ne provient pas de CIC-IDS-2017. Pour chaque scénario on relève le nombre de flux et la part prédite `Malicious`, séparément pour le trafic de l'attaquant et pour le reste.

## 2. Scénarios prévus

| Scénario | Origine du trafic | Rôle de l'IP attendue | État |
|---|---|---|---|
| CTU-13 — dossier Botnet-50 | PCAP public étiqueté | 10 hôtes infectés documentés (voir §2.1) | À COMPLÉTER |
| Trafic normal à nous | Capture courte effectuée sur notre propre machine | Aucune attaquant attendu | À COMPLÉTER |
| Scan de ports contre notre machine ou VM | Scan lancé uniquement sur notre infrastructure | IP de la machine qui scanne | À COMPLÉTER |
| CIC-IDS-2017 — lundi normal (optionnel) | Morceau de PCAP officiel | Comparaison de notre conversion CICFlowMeter avec le CSV officiel | À COMPLÉTER |
| CIC-IDS-2017 — vendredi DDoS (optionnel) | Morceau de PCAP officiel | Comparaison de notre conversion CICFlowMeter avec le CSV officiel | À COMPLÉTER |

Les scénarios optionnels servent uniquement à vérifier notre conversion : ils ne démontrent pas la généralisation du modèle.

### 2.1 CTU-13 Botnet-50 : référence et IP vérifiées (16/12/2026)

Le scénario Botnet-50 est le **scénario 9** de CTU-13 (malware probable : Neris). Le [README officiel du scénario](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-50/) liste 10 hôtes infectés, à passer en `--attacker-ip` répétés :

```
147.32.84.165 (SARUMAN), 147.32.84.191, 147.32.84.192, 147.32.84.193,
147.32.84.204, 147.32.84.205, 147.32.84.206, 147.32.84.207, 147.32.84.208, 147.32.84.209
```

Des hôtes normaux sont aussi documentés (par ex. `147.32.84.170`, `147.32.84.134`, `147.32.84.164`) et un PCAP de trafic normal séparé (`normal-capture-20110817.pcap`) est disponible. Le PCAP public `botnet-capture-20110817-bot.pcap` ne contient **que** le trafic botnet ; la capture complète n'a pas été rendue publique pour raisons de confidentialité. La citation est donnée en section 7.

## 3. Méthode

1. Stocker les PCAP et les CSV issus de la conversion dans `data_local/` (hors du dépôt Git, voir section 5).
2. Convertir chaque PCAP en CSV avec **CICFlowMeter 4.0** selon la procédure de [docs/cicflowmeter.md](cicflowmeter.md). Les renommages de colonnes et la recréation de `Fwd Header Length.1` sont déjà pris en charge par `machine_learning/detector.py`.
3. Classer le CSV avec le script du ticket (aucune colonne `Label` n'est nécessaire) :

```powershell
.\.venv\Scripts\python.exe scripts\evaluate_real_traffic.py --csv data_local\botnet50.pcap_Flow.csv --attacker-ip 147.32.84.165 --name "CTU-13 Botnet-50"
```

Répéter l'option `--attacker-ip` pour couvrir les 10 hôtes infectés listés en §2.1 ; l'exemple ci-dessus ne montre que le premier (SARUMAN). Ne pas recopier de chevrons `<` ou `>` dans la commande PowerShell.

Pour un fichier homogène sans attaquant connu :

```powershell
.\.venv\Scripts\python.exe scripts\evaluate_real_traffic.py --csv data_local\trafic_normal.csv --name "Trafic normal local" --expected BENIGN --md-out data_local\resultat_trafic_normal.md
```

Le modèle utilisé est, par ordre de priorité : `--model-path`, puis la variable `NIDS_MODEL_PATH`, puis le téléchargement HuggingFace. Le script ne modifie jamais le CSV d'entrée ; `--md-out` n'écrit qu'un tableau récapitulatif, jamais de flux individuel.

4. Recopier les chiffres obtenus dans le tableau ci-dessous. Tant que le script n'a pas été lancé sur les vrais CSV, toutes les cases restent `À COMPLÉTER`.

## 4. Résultats

| Scénario | Flux totaux | Flux attaquant | % Malicious (attaquant) | Flux reste | % Malicious (reste) | Accord avec l'attendu | Remarques |
|---|---:|---:|---:|---:|---:|---|---|
| CTU-13 Botnet-50 | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER |
| Trafic normal à nous | 234 | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | 234/234 (100 %) | PCAP fourni par Hanae (`test (1).pcap`, 25 354 paquets), converti avec CICFlowMeter 4.0 et JDK 8 ; 0 `Malicious` au total, aucun avertissement. |
| Scan de ports (notre machine / VM) | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER |
| CIC-IDS-2017 lundi normal (optionnel) | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER |
| CIC-IDS-2017 vendredi DDoS (optionnel) | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER | À COMPLÉTER |

Aucun chiffre n'est pré-rempli volontairement : les valeurs ci-dessus doivent provenir des exécutions réelles du script.

## 5. Limites

- **Étiquettes approximatives :** le trafic de l'attaquant est déduit des adresses IP (source **ou** destination égale à une IP fournie), pas d'une vérité terrain. Une IP partagée, du NAT, une réponse envoyée à l'attaquant ou une IP réutilisée par une autre machine peuvent classer à tort des flux comme attaquants ou comme normaux.
- **Sens des étiquettes CTU-13 :** le README officiel précise que seuls les flux `From-Botnet` sont à considérer comme malicious ; les flux `To-Botnet` envoyés par des machines inconnues ne le sont pas forcément. Notre règle source **ou** destination les inclut : la part de `Malicious` mesurée est donc une borne haute. Le PCAP public `botnet-capture-20110817-bot.pcap` ne contient que le trafic botnet (capture sur l'interface de la VM infectée) ; la capture complète n'est pas publique.
- **Modèle entraîné sur CIC-IDS-2017 :** des erreurs sur du trafic réel mesurent un écart de distribution ; elles ne prouvent pas une faille du modèle sur son dataset d'entraînement, et inversement un bon résultat ne prouve pas sa généralisation.
- **Version de CICFlowMeter :** les résultats dépendent de CICFlowMeter 4.0 et des correspondances de colonnes documentées dans [docs/cicflowmeter.md](cicflowmeter.md). Une version différente doit être notée dans les remarques du tableau.
- **Petits échantillons :** quelques minutes de capture donnent peu de flux ; les pourcentages peuvent varier fortement d'une capture à l'autre. Aucun intervalle de confiance n'est calculé.
- **Pas de vérité terrain pour le trafic à nous :** `--expected` n'est qu'une hypothèse de homogénéité, pas une étiquette vérifiée flux par flux.
- **Comparaison CIC-IDS-2017 optionnelle :** elle valide surtout notre conversion de colonnes ; les CSV officiels restent la référence.

## 6. Sécurité et éthique

- Aucun PCAP ni CSV de trafic réel n'est versionné dans Git : `data_local/`, `*.pcap`, `*.pcapng` et les CSV de résultats réels sont ignorés via `.gitignore` (`datasets/traffic.csv`, déjà suivi, reste exclu de cette règle).
- Les PCAP de malware sont ouverts **uniquement dans une machine virtuelle isolée**, sans exécuter le moindre échantillon.
- Aucun test n'est effectué sur du matériel qui ne nous appartient pas : le scan de ports cible uniquement notre propre machine ou notre VM.
- Les captures peuvent contenir des adresses IP et des destinations visitées : elles restent sur le poste local et ne sont pas publiées dans le dépôt.

## 7. Sources

- Sharafaldin, Lashkari, Ghorbani, **« Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization »**, ICISSP 2018 (CIC-IDS-2017).
- CTU-13, dossier Botnet-50 (scénario 9) — **référence à vérifier avant le rendu**. Vérification préliminaire effectuée le 16/12/2026 : Garcia, Grill, Stiborek, Zunino, **« An empirical comparison of botnet detection methods »**, Computers and Security 45 (2014) 100-123, DOI `10.1016/j.cose.2014.05.011`. Sources : [page officielle CTU-13](https://www.stratosphereips.org/datasets-ctu13) et [README Botnet-50](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-50/). Licence CC-BY ; mots de passe des archives : `infected`.
- Lashkari et al., documentation de **CICFlowMeter 4.0** et notes de conversion dans [docs/cicflowmeter.md](cicflowmeter.md) (procédure interne du projet).
