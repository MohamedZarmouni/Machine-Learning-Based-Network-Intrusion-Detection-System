# Analyse des faux positifs et faux négatifs

## 1. Contexte

- Dataset : Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
- Nombre de flux analysés : 10000
- Modèle : NIDS-CatBoost pré-entraîné
- Classe 0 : Benign
- Classe 1 : Malicious
- Aucun réentraînement effectué.

## 2. Résultats

- Faux positifs (FP) : 15
- Faux négatifs (FN) : 2

## 3. Exemples de faux positifs

Ces flux sont réellement Benign, mais le modèle les a classés comme Malicious.

## 4. Exemples de faux négatifs

Ces flux sont réellement malveillants, mais le modèle les a classés comme Benign.

### Exemples de faux positifs

| Index original | Label | Destination Port | Flow Duration | Total Fwd Packets | Total Backward Packets | actual_label | prediction | malicious_probability |
|---|---|---|---|---|---|---|---|---|
| 6491 | BENIGN | 80 | 75467007 | 9 | 8 | 0 | Malicious | 0.6830720239793437 |
| 15057 | BENIGN | 80 | 87 | 2 | 0 | 0 | Malicious | 0.9597554217431461 |
| 7411 | BENIGN | 80 | 233341 | 3 | 0 | 0 | Malicious | 0.7001931159426495 |
| 1570 | BENIGN | 8080 | 995751 | 3 | 3 | 0 | Malicious | 0.7250537832665825 |
| 130250 | BENIGN | 8080 | 991828 | 3 | 3 | 0 | Malicious | 0.7184567470284356 |

### Exemples de faux négatifs

| Index original | Label | Destination Port | Flow Duration | Total Fwd Packets | Total Backward Packets | actual_label | prediction | malicious_probability |
|---|---|---|---|---|---|---|---|---|
| 145861 | DDoS | 80 | 7011054 | 2 | 0 | 1 | Benign | 0.4562495806735156 |
| 26875 | DDoS | 80 | 1125982 | 3 | 0 | 1 | Benign | 0.37431812096711753 |

## 5. Limites de l'analyse

Le modèle a été entraîné sur CIC-IDS-2017. Cette évaluation utilise également ce dataset. La séparation entre les données d'entraînement et d'évaluation n'étant pas vérifiée ici, les résultats ne prouvent pas une généralisation indépendante.

Les erreurs identifiées montrent que le modèle peut confondre certains flux normaux et malveillants. Une analyse plus approfondie des caractéristiques des flux est nécessaire pour expliquer les causes de chaque erreur.
