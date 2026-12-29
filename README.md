# ML-NIDS : Machine Learning-Based Network Intrusion Detection System

Détection d'intrusions réseau par classification binaire (Benign / Malicious)
avec le modèle pré-entraîné NIDS-CatBoost (Hugging Face : pop123ux/pcap-ml-traffic-classifier).
Le modèle n'est jamais réentraîné.

## Installation

- Python 3.11 : validé (installation et tests).
- Python 3.13 : validé par Oumaima (3.13.3, installation et tests : 153 passed, 1 skipped).
- Autres versions : non testées. En cas d'échec de pip install -r requirements.txt, installer Python 3.11 et créer l'environnement avec : py -3.11 -m venv .venv

```bash
python -m venv venv
source venv/bin/activate        # Windows : venv\Scripts\activate
pip install -r requirements.txt
```

> **Dépannage (Windows)** : si l'installation d'un paquet récent est bloquée par Windows avec un message du type « stratégie de contrôle d'application », ne pas contourner le blocage : signaler le problème à l'équipe (en indiquant le paquet et le message exact).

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

## Surveillance en direct

La page **Surveillance en direct** capture le trafic local via le binaire
système `dumpcap` lancé en sous-processus (mode non promiscuitaire, interface
sélectionnée uniquement), construit les caractéristiques CICFlowMeter en Python
puis classe les flux avec le même modèle CatBoost. L'application s'exécute en
utilisateur normal : elle ne demande jamais `sudo`, n'ajoute aucune capacité à
Python ou au virtualenv et ne conserve aucune charge utile applicative.

`dumpcap` doit être installé et configuré par l'administrateur système. La
découverte de l'exécutable utilise `PATH` (`dumpcap` sur Linux, `dumpcap.exe`
sur Windows), les emplacements standard Wireshark sous Windows
(`C:\Program Files\Wireshark\dumpcap.exe` et
`C:\Program Files (x86)\Wireshark\dumpcap.exe`) et la variable optionnelle
`DUMPCAP_PATH`. Aucune modification du `PATH` ni des permissions système n'est
effectuée par l'application.

### Linux (Ubuntu)

Installation et vérification par l'administrateur (`wireshark-common` fournit
`dumpcap`, capacités `cap_net_admin,cap_net_raw=eip`, groupe `wireshark`) :

```bash
sudo apt install wireshark-common
sudo usermod -aG wireshark "$USER"   # puis se déconnecter/reconnecter
getcap /usr/bin/dumpcap              # attendu : cap_net_admin,cap_net_raw=eip
id -nG | tr ' ' '\n' | grep -x wireshark
dumpcap -D                           # liste les interfaces (ex. wlp3s0)
streamlit run app.py                 # utilisateur normal, jamais sudo
```

### Windows

1. Installer **Wireshark** (qui fournit `dumpcap.exe`) et **Npcap** (pilote de
   capture Windows).
2. Ouvrir une nouvelle invite de commandes (ou PowerShell) puis vérifier :

```powershell
where.exe dumpcap.exe
& "C:\Program Files\Wireshark\dumpcap.exe" -D
```

Si Wireshark est installé dans un autre dossier, définir la variable
d'environnement `DUMPCAP_PATH` vers le chemin complet de `dumpcap.exe` avant de
lancer Streamlit :

```powershell
$env:DUMPCAP_PATH = "D:\Wireshark\dumpcap.exe"
dumpcap.exe -D
streamlit run app.py
```

L'application sélectionne l'interface avec l'identifiant exact retourné par
`dumpcap -D` (souvent `\Device\NPF_{...}` sous Windows) et le transmet tel quel
à `dumpcap.exe -i`. Elle ne demande jamais `sudo`, ne lance pas de script
d'administration et n'élève pas les privilèges automatiquement.

Voir `docs/surveillance_directe.md` pour l'installation administrateur, le
pipeline, les conventions de compatibilité, les limites et les commandes de
vérification.

## Structure

- `app.py` : interface Streamlit
- `machine_learning/detector.py` : chargement du modèle, validation des colonnes, prédiction
- `machine_learning/live_capture.py` : service de capture réseau locale
- `machine_learning/dumpcap_capture.py` : backend `dumpcap` non privilégié
- `machine_learning/flow_generator.py` : génération de flux à partir des métadonnées de paquets
- `machine_learning/live_features.py` : extraction CICFlowMeter compatible
- `machine_learning/live_detection.py` : prédiction des flux en direct
- `machine_learning/live_monitoring.py` : orchestration de la surveillance
- `views/surveillance.py` : page Streamlit de surveillance en direct
- `docs/surveillance_directe.md` : documentation de la surveillance en direct
- `datasets/` : CSV de test



## PBI-06 : Comparaison du classifieur avec de vraies attaques

Le modèle CatBoost pré-entraîné (`cicids_catboost.cbm`, Hugging Face) est testé sur des fichiers
étiquetés de CIC-IDS-2017 avec `compare.py`. Classification binaire : BENIGN = 0, attaque = 1.

### Utilisation

    python compare.py datasets/cic-ids-2017/<fichier>.csv

Les CSV de CIC-IDS-2017 ne sont pas versionnés (`.gitignore`). Résultats bruts : `results_*.txt`.

### Résultats

| Fichier | Flux | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|---|
| Friday-Morning (Bot) | 191 033 | 0.9991 | 0.9518 | 0.9634 | 0.9575 |
| Friday-Afternoon-DDoS | 225 745 | 0.9988 | 0.9982 | 0.9998 | 0.9990 |
| Friday-Afternoon-PortScan | 286 467 | 0.9977 | 0.9959 | 1.0000 | 0.9979 |
| Thursday-Morning-WebAttacks | 170 366 | 0.9994 | 0.9593 | 0.9940 | 0.9763 |
| Thursday-Afternoon-Infiltration | 288 602 | 0.9961 | 0.0236 | 0.7500 | 0.0458 |

### Analyse

- DDoS, PortScan, WebAttacks et Bot : recall > 0.96, faux positifs entre 0.1 % et 0.5 % du trafic BENIGN.
- Infiltration est le point faible : seulement 36 flux malveillants sur 288 602, donc 1 115 faux
  positifs écrasent la précision (0.02), même si 27 attaques sur 36 sont détectées.
- Traitement rapide : moins de 3 s par fichier.



### Limite

Le modèle a été entraîné sur CIC-IDS-2017 : ces chiffres sont probablement optimistes et ne
mesurent pas la généralisation. Le test indépendant se fera avec la sortie de CICFlowMeter (PBI-19).

### Vérification croisée

Les effectifs obtenus avec `compare.py` sur `Friday-WorkingHours-Afternoon-DDos` (225 745 flux :
128 027 DDoS, 97 718 BENIGN) sont identiques à ceux de l'EDA de PBI-03
(`notebooks/exploration_cic_ids_2017.ipynb`).

Les valeurs manquantes (4) et infinies (64) relevées dans l'EDA concernent `Flow Bytes/s` et
`Flow Packets/s`, qui ne font pas partie des 78 caractéristiques du modèle : elles n'affectent pas
les prédictions.



## Tests

pytest tests/ -v

Les tests utilisent un petit modèle local (pas besoin d'Internet).
Pour tester avec le vrai modèle Hugging Face :

NIDS_REAL_MODEL=1 pytest tests/ -v      # Linux/Mac
$env:NIDS_REAL_MODEL=1; pytest tests/ -v   # Windows PowerShell
