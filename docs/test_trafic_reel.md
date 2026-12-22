# Test du pipeline sur du trafic réel (PBI-37)

**Ticket :** PBI-37 — validation du pipeline complet hors du dataset CIC-IDS-2017
**Responsable :** Zineb
**Statut :** pipeline validé de bout en bout sur **3 captures réelles/publiques** (1 trafic normal + 2 captures d'attaque pédagogiques non-malware) ; CTU-13 Botnet-50 non réalisé faute de VM isolée.

## 1. Objectif

Valider la chaîne complète — capture réelle → conversion CICFlowMeter 4.0 → classification par NIDS-CatBoost — afin de mesurer le comportement du modèle sur du trafic qui ne provient pas de CIC-IDS-2017. Pour chaque scénario on relève le nombre de flux et la part prédite `Malicious`, séparément pour le trafic de l'attaquant et pour le reste.

## 2. Scénarios prévus

| Scénario | Origine du trafic | Rôle de l'IP attendue | État |
|---|---|---|---|
| CTU-13 — dossier Botnet-50 | PCAP public étiqueté (malware) | 10 hôtes infectés documentés (voir §2.1) | Non réalisé (pas de VM isolée) |
| Trafic normal à nous | Capture courte effectuée sur notre propre machine | Aucun attaquant attendu | Mesuré (voir §4) |
| Scan de ports Nmap (lab public) | Capture pédagogique publique (`nmap -sS -sV`, hors malware) | Hôte de scan documenté dans le README du dépôt source | Mesuré (voir §4) |
| TCP SYN Flood (capture publique) | Capture pédagogique publique (hors malware, trafic mixte) | Aucune IP d'attaquant documentée dans le dépôt source | Mesuré (voir §4) |
| CIC-IDS-2017 — lundi normal (optionnel) | Morceau de PCAP officiel | Comparaison de notre conversion CICFlowMeter avec le CSV officiel | Non réalisé (optionnel) |
| CIC-IDS-2017 — vendredi DDoS (optionnel) | Morceau de PCAP officiel | Comparaison de notre conversion CICFlowMeter avec le CSV officiel | Non réalisé (optionnel) |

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
.\.venv\Scripts\python.exe scripts\evaluate_real_traffic.py --csv data_local\trafic_normal.csv --name "Trafic normal local" --expected BENIGN --md-out data_local\resultat_normal.md
```

Le modèle utilisé est, par ordre de priorité : `--model-path`, puis la variable `NIDS_MODEL_PATH`, puis le téléchargement HuggingFace. Le script ne modifie jamais le CSV d'entrée ; `--md-out` n'écrit qu'un tableau récapitulatif, jamais de flux individuel.

4. Recopier les chiffres obtenus dans le tableau ci-dessous. Tant que le script n'a pas été lancé sur les vrais CSV, toutes les cases restent `À COMPLÉTER`.

## 4. Résultats

| Scénario | Flux totaux | Flux attaquant | % Malicious (attaquant) | Flux reste | % Malicious (reste) | Accord avec l'attendu | Remarques |
|---|---:|---:|---:|---:|---:|---|---|
| CTU-13 Botnet-50 | Non réalisé | — | — | — | — | — | Non téléchargé ni ouvert : aucune VM isolée disponible (règle de sécurité §6 respectée). |
| Trafic normal à nous | 234 | — | — | — | — | 234/234 (100.00 %) | PCAP fourni par Hanae (`test (1).pcap`, 25 354 paquets), converti avec CICFlowMeter 4.0 et JDK 8 ; 0 `Malicious` (`p_malicious` médiane `0.000054`, max `0.456856`), 0 avertissement. |
| Scan de ports Nmap (lab public) | 2 080 | 2 079 | 0.00 % | 1 | 0.00 % | — | Capture `nmap_scan.pcap` (`7 021` paquets, `7 015` valides, `6` ignorés ; CICFlowMeter annonce `2 081` flux pour `2 080` lignes CSV). `1 001` ports dst distincts, `SYN>0` = `2 063`, `RST>0` = `2 028`, durée médiane ≈ `2,0 s`. `p_malicious` médiane `0.000002`, max `0.281105`, 0 avertissement. |
| TCP SYN Flood (capture publique) | 4 538 | — | — | — | — | — | Capture `syn_flood.pcap` (`65 090` paquets, `65 084` valides, `6` ignorés ; `4 539` flux annoncés pour `4 538` lignes CSV). **9 `Malicious` (0.20 %)** sur les ports 80 (4), 25 (3), 22 (1) et 21 (1) ; `p_malicious` de `0.5007` à `0.9787` (médiane `0.000050`, p95 `0.003188`, max `0.978726`), 0 avertissement. Trafic mixte (326 IP sources, 1 249 IP destinations ; port 443 : 3 406 flux, port 53 : 368). |
| CIC-IDS-2017 lundi normal (optionnel) | Non réalisé | — | — | — | — | — | Scénario optionnel non exécuté. |
| CIC-IDS-2017 vendredi DDoS (optionnel) | Non réalisé | — | — | — | — | — | Scénario optionnel non exécuté. |

Toutes les valeurs ci-dessus proviennent d'exécutions réelles de CICFlowMeter 4.0 (OpenJDK Temurin `1.8.0_514`) et de `scripts/evaluate_real_traffic.py` sur des fichiers stockés localement dans `data_local/` (non versionnés).

### 4.1 Constats principaux

- **Généralisation limitée sur le scan de ports réel :** alors que le modèle atteint **100.00 %** de rappel sur `PortScan` dans CIC-IDS-2017 (`results_portscan.txt` : `158 926 / 158 930`), il classe **0 / 2 079 (0.00 %)** des flux du scan Nmap public comme `Malicious` (`p_malicious` max = `0.281105`). Les caractéristiques du scan réel (`nmap -sS -sV`, durée médiane ≈ `2,0 s` avec retransmissions/temporisations en réseau virtuel) diffèrent fortement de la distribution d'entraînement.
- **Faible taux d'alerte sur la capture SYN Flood mixte :** **9 flux sur 4 538 (0.20 %)** sont classés `Malicious`, tous sur des ports de service classiques (`80`, `25`, `22`, `21`), mais l'absence d'étiquette flux par flux et d'IP d'attaquant documentée empêche de distinguer vrais positifs et faux positifs.
- **Aucun faux positif sur le trafic normal mesuré :** `0 / 234` (`0.00 %`) flux `Malicious` sur la capture locale fournie par Hanae.
- **Aucun avertissement de qualité des données** sur les 3 CSV produits par CICFlowMeter 4.0 (0 valeur manquante, non numérique ou infinie signalée par `detector.py`).
- **Écart constant de 1 flux dans les journaux de CICFlowMeter 4.0 :** observé sur les trois conversions (`254` annoncés / `253` lignes dans `docs/cicflowmeter.md`, `2 081` / `2 080` pour `nmap_scan.pcap`, `4 539` / `4 538` pour `syn_flood.pcap`).

## 5. Limites

- **Étiquettes approximatives :** le trafic de l'attaquant est déduit des adresses IP (source **ou** destination égale à une IP fournie), pas d'une vérité terrain. Une IP partagée, du NAT, une réponse envoyée à l'attaquant ou une IP réutilisée par une autre machine peuvent classer à tort des flux comme attaquants ou comme normaux.
- **Sens des étiquettes CTU-13 :** le README officiel précise que seuls les flux `From-Botnet` sont à considérer comme malicious ; les flux `To-Botnet` envoyés par des machines inconnues ne le sont pas forcément. Notre règle source **ou** destination les inclut : la part de `Malicious` mesurée est donc une borne haute. Le PCAP public `botnet-capture-20110817-bot.pcap` ne contient que le trafic botnet (capture sur l'interface de la VM infectée) ; la capture complète n'est pas publique.
- **Modèle entraîné sur CIC-IDS-2017 :** des erreurs sur du trafic réel mesurent un écart de distribution ; elles ne prouvent pas une faille du modèle sur son dataset d'entraînement, et inversement un bon résultat ne prouve pas sa généralisation.
- **Version de CICFlowMeter :** les résultats dépendent de CICFlowMeter 4.0 et des correspondances de colonnes documentées dans [docs/cicflowmeter.md](cicflowmeter.md). Une version différente doit être notée dans les remarques du tableau.
- **Petits échantillons :** quelques minutes de capture donnent peu de flux ; les pourcentages peuvent varier fortement d'une capture à l'autre. Aucun intervalle de confiance n'est calculé.
- **Pas de vérité terrain pour le trafic à nous :** `--expected` n'est qu'une hypothèse de homogénéité, pas une étiquette vérifiée flux par flux.
- **Origine des captures d'attaque testées :** faute de VM isolée pour ouvrir CTU-13 Botnet-50, les deux captures d'attaque testées proviennent de dépôts GitHub pédagogiques publics (hors malware) et non d'un scan lancé sur notre propre infrastructure. Elles valident le pipeline complet (PCAP → CICFlowMeter 4.0 → `detector.py` → `evaluate_real_traffic.py`), pas la performance en environnement de production.
- **Capture `syn_flood.pcap` non étiquetée et hétérogène :** le dépôt source ne documente ni l'IP de l'attaquant ni la vérité terrain par flux, et le fichier mélange du trafic web/DNS (`3 406` flux port 443, `368` port 53) avec des paquets SYN. La part `0.20 %` mesurée n'est donc pas un taux de rappel.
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
- Captures pédagogiques publiques (non-malware) utilisées pour le test technique hors CIC-IDS-2017 :
  - `Gaurav-S-Mahajan/Network-Scanning-Nmap-Wireshark` (`wireshark_capture.pcap`, laboratoire Nmap `-sS -sV` en réseau virtuel local) : https://github.com/Gaurav-S-Mahajan/Network-Scanning-Nmap-Wireshark
  - `Noam-shushan/syn-flood` (`SYNflood.pcap`, capture réseau pour l'analyse de SYN flood) : https://github.com/Noam-shushan/syn-flood
