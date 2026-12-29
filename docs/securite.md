# Sécurité — PBI-26

## Périmètre

Ce document couvre les contrôles du ticket PBI-26 (secrets, dépendances, checklist d'essais).
Les limites d'authentification PBI-24 sont reprises ici car elles font partie de la surface de sécurité.

## 1) Secrets / historique Git

### Vérifications réalisées (2026-12-27)

Commandes exécutées (lecture seule) :

```powershell
git ls-files
git grep -n "password|token|secret|api_key|API_KEY" -- "*.py" "*.md" "*.txt" "*.toml" "*.yml" "*.yaml" ".gitignore"
git log --all --full-history --name-only -- "data_local/auth_users.json" "auth_users.json" ".env" ".streamlit/secrets.toml"
git log --all --oneline --max-count=200
```

Résultat :
- Aucun mot de passe, token, clé API ou secret trouvé dans les fichiers suivis par Git.
- Aucun fichier `.env` ni `.streamlit/secrets.toml` suivi.
- Aucun fichier réel d'utilisateurs `data_local/auth_users.json` n'a été trouvé dans l'historique Git.
- Le seul fichier lié à l'auth présent dans l'historique est `docs/auth_users.example.json` (exemple sans vrai hash, avec placeholders).

### Décision / action
- Aucune fuite de secret confirmée dans le dépôt ou l'historique audité.
- Si un secret était découvert plus tard : il faudrait le **révoquer/changer immédiatement** (suppression du fichier seule insuffisante), puis nettoyer l'historique Git si nécessaire.

### `.gitignore` (compléments PBI-26)
Ajouts ciblés (sans dupliquer les règles existantes `.pcap` / `catboost_info/` / `journal_detections.csv`) :
- `.venv*/` (venvs locaux temporaires, ex. `.venv-audit`)
- `.env.*`
- `.streamlit/secrets.toml`
- `*.pem`, `*.key`, `*.p12`
- `data_local/auth_users.json` (déjà présent, conservé)

## 2) Dépendances (`requirements.txt`)

### Versions fixées (exactes)

```text
pandas==3.1.2
numpy==2.4.6
catboost==1.2.10
huggingface_hub==2.8.0
streamlit==1.69.0
plotly==7.3.0
scikit-learn==1.9.1
pytest==9.2.0
scapy==2.8.0
```

### Pourquoi ces versions
- Versions exactes (`==`) pour rendre les installations reproductibles (PBI-26).
- Versions alignées sur l'environnement `.venv` du projet déjà validé par les tests (référence locale), puis **revalidées dans un environnement neuf séparé**.
- Les dépendances listées correspondent aux imports/usages réels du projet (pandas/numpy/catboost/huggingface_hub/streamlit/plotly/scikit-learn/pytest).
- `scikit-learn` est conservé car des scripts de métriques/évaluation l'utilisent.
- `scapy` est utilisé uniquement par le backend de compatibilité (non sélectionné par défaut) ; son archive est `py3-none-any` et disponible sous Windows/Linux.

### Validation en environnement neuf (séparé)

- Date : 2026-12-27
- Python : 3.11 (venv neuf temporaire sous `%TEMP%`, séparé de `.venv`)
- Commandes :

```powershell
py -3.11 -m venv $env:TEMP\opencode\nids-pbi26-clean
& $env:TEMP\opencode\nids-pbi26-clean\Scripts\python.exe -m pip install -r requirements.txt
& $env:TEMP\opencode\nids-pbi26-clean\Scripts\python.exe -m pytest tests -q
```

- Résultat : `152 passed, 1 skipped` (installation + tests OK).
- Prérequis vérifiés (`Requires-Python` des paquets fixés) : `pandas`/`numpy`/`streamlit`/`scikit-learn`/`pillow` exigent Python >= 3.11 ; `huggingface_hub`/`plotly`/`pytest` >= 3.10.
- Python 3.11 : validé (installation et tests).
- Python 3.13 : validé par Oumaima (3.13.3, installation et tests : 153 passed, 1 skipped).
- Autres versions : non testées. En cas d'échec de pip install -r requirements.txt, installer Python 3.11 et créer l'environnement avec : py -3.11 -m venv .venv
- Validation Python 3.13.3 : environnement temporaire propre, pip install -r requirements.txt OK, pytest : 153 passed, 1 skipped (testé par Oumaima).
- Dépannage Windows : si l'installation d'un paquet récent est bloquée (message « stratégie de contrôle d'application »), ne pas contourner le blocage et signaler le problème à l'équipe (paquet + message exact).

## 3) `pip-audit`

- Date : 2026-12-27
- Environnement : venv d'audit séparé temporaire (jamais `.venv` du projet)
- Outil : `pip-audit 2.10.1`
- Commandes :

```powershell
py -3.11 -m venv $env:TEMP\opencode\nids-pbi26-audit
& $env:TEMP\opencode\nids-pbi26-audit\Scripts\python.exe -m pip install pip-audit
& $env:TEMP\opencode\nids-pbi26-audit\Scripts\pip-audit.exe -r requirements.txt --progress-spinner off
```

### Résultat observé
`pip-audit` a signalé 1 vulnérabilité connue :

| Paquet | Version | ID | Correctif indiqué |
|---|---:|---|---|
| pillow | 13.0.0 | CVE-2026-137940 | (aucune version corrigée disponible au moment du contrôle) |

Vérification complémentaire (2026-12-27) :
- `pip index versions pillow` / tentative `pip install pillow==13.1.0` : aucune version > 13.0.0 disponible sur l'index au moment du test.
- Contrainte `streamlit==1.69.0` : `pillow<14,>=9.2.0` (compatible en théorie avec un correctif 13.x, mais aucun correctif publié n'était disponible).

### Décision (PBI-26)
- `pillow` n'est pas une dépendance directe du projet (dépendance transitive de `streamlit`).
- Aucune version corrigée n'était disponible au moment du contrôle ; impossible de fixer un `pillow` corrigé sans inventer de version.
- **Risque accepté temporairement (justifié)** : l'application n'ouvre ni ne modifie aucune image et n'utilise pas `ImageMath` ; la faille n'est pas atteignable par un utilisateur de l'application (impact limité à un déni de service, gravité moyenne selon le contexte d'exposition).
- Action recommandée (ticket suivant) : retester `pip-audit` après publication d'un correctif Pillow / mise à jour Streamlit compatible, puis revalider par tests.

### Note d'exécution
- Avertissement `venv` (redirection/jonction Windows sur dossier temp) observé, sans impact sur le résultat de l'audit.

## 4) Checklist d'essais (sécurité)

Légende : **OK** = comportement observé conforme / protection en place. **Limite** = comportement connu non bloquant pour ce PBI.

| # | Essai | Attendu | Observé (2026-12-27) | Statut | Preuve / note |
|---|---|---|---|---|---|
| 1 | Accès sans connexion | Aucune page/fonction accessible sans login | Formulaire de connexion affiché, contenu protégé non affiché | OK | `tests/test_auth.py`, `tests/test_securite.py` (AppTest) |
| 2 | Mauvais mot de passe | Message générique, pas de fuite (identifiant vs mot de passe) | Message identique : `Identifiant ou mot de passe incorrect.` | OK | `machine_learning/auth.py`, tests auth/sécurité |
| 3 | Fichier utilisateurs absent/invalide | Accès refusé (fail closed) + aide création compte | Accès bloqué, commande `python scripts/create_user.py` affichée | OK | `tests/test_auth.py`, `tests/test_securite.py` |
| 4 | Blocage après 5 échecs | Ralentir/brider les tentatives | Blocage temporaire actif (compteur serveur en mémoire) | OK / Limite | `tests/test_securite.py`; limite : global, reset au redémarrage |
| 5 | Fichier trop gros (CSV/PCAP) | Refus avec message clair | Refus au-delà de 100 Mo côté code (`MAX_FILE_SIZE`) | OK | `machine_learning/pcap_import.py`, `tests/test_pcap_import.py`, `tests/test_securite.py` |
| 6 | Faux PCAP (extension `.pcap` mais contenu non PCAP) | Refus | Refus par signature PCAP/PCAPNG | OK | `machine_learning/pcap_import.py`, tests PBI-25/PBI-26 |
| 7 | PCAP avec extension incorrecte / contenu PCAP sous `.csv` | Refus | Refus (contrôle extension + signature) | OK | `machine_learning/pcap_import.py`, `tests/test_pcap_import.py` |
| 8 | Nom de fichier avec chemin (`../../...`) | Pas d'écriture hors dossier temporaire | Nom neutralisé via `Path(uploaded.name).name` avant écriture | OK | `machine_learning/pcap_import.py`, `tests/test_pcap_import.py`, `tests/test_securite.py` |
| 9 | CSV vide | Refus | `ValueError` "Le fichier est vide." | OK | `machine_learning/detector.py` / `load_csv`, tests validation/sécurité |
| 10 | CSV colonnes manquantes | Refus avec message clair | `ValueError` listant les colonnes manquantes | OK | `machine_learning/detector.py`, tests validation/sécurité |
| 11 | CSV valeurs extrêmes / infinies / NaN / non numériques | Pas de crash, traitement contrôlé | Nettoyage + avertissements (valeurs non numériques / infinies / manquantes) | OK | `machine_learning/detector.py`, `tests/test_validation.py` |
| 12 | CSV très grand (nombre de lignes) | Refus au-delà de la limite | Refus au-delà de `MAX_CSV_ROWS = 500_000` | OK | `machine_learning/detector.py`, `tests/test_validation.py` |
| 13 | Très grand nombre de colonnes | Pas d'injection/exécution ; traitement sûr | 5000 colonnes supplémentaires ajoutées : pas de plantage, seules les colonnes du modèle sont utilisées | OK | `tests/test_securite.py::test_tres_grand_nombre_de_colonnes_sans_plantage` ; `prepare()` sélectionne `data[self.features]` |
| 14 | Injection de formules dans `journal_detections.csv` | Le nom de fichier ne doit pas s'exécuter dans Excel | Préfixes `=`, `+`, `-`, `@`, tab, CR neutralisés (`'` préfixé) | OK | `machine_learning/journal.py`, `tests/test_journal.py`, `tests/test_securite.py` |

### Tests automatisés ajoutés / utilisés (PBI-26)
- `tests/test_securite.py` : auth (accès sans connexion, mauvais mot de passe, blocage 5 échecs, fichier absent), fichier trop gros, faux PCAP, CSV vide, colonnes manquantes, nom de fichier traversant, injection formule CSV.
- Tests existants réutilisés : `tests/test_auth.py`, `tests/test_pcap_import.py`, `tests/test_validation.py`, `tests/test_journal.py`.

## 5) Limites connues (résiduelles)

- Compte admin partagé : pas de traçabilité par personne.
- Pas d'expiration automatique de session.
- Pas de HTTPS géré par l'application (à prévoir si déploiement réseau).
- Pas de double authentification (MFA).
- Blocage anti-bruteforce global en mémoire serveur : après 5 échecs, blocage temporaire de 30 s ; compteur réinitialisé au redémarrage de l'application.
- Le fichier `data_local/auth_users.json` ne doit jamais être partagé, copié dans un cloud ni envoyé ; utiliser `scripts/create_user.py` sur chaque PC.
- `pip-audit` (2026-12-27) : vulnérabilité `CVE-2026-137940` signalée sur `pillow 13.0.0` (transitif via Streamlit), sans correctif indiqué par la sortie au moment du contrôle ; risque accepté temporairement.
- Validation dépendances : Python 3.11 validé (venv neuf, installation + tests). Python 3.13.3 validé par Oumaima (environnement temporaire propre, installation + tests : 153 passed, 1 skipped).

## 6) Surveillance en direct (Phases 2.5 à 8)

| Contrôle | Mise en œuvre | Preuve |
|---|---|---|
| Aucune élévation de privilèges automatique | La capture échoue proprement si les droits réseau manquent ; aucun appel `sudo` ; `dumpcap` est configuré par l'administrateur | `machine_learning/live_capture.py`, `machine_learning/dumpcap_capture.py`, `tests/test_live_monitoring.py`, `tests/test_dumpcap_capture.py` |
| Aucune modification d'interface | `dumpcap` est lancé avec `-p` (non promiscuité) sur l'interface sélectionnée uniquement ; aucune commande système de configuration | `machine_learning/dumpcap_capture.py`, `tests/test_dumpcap_capture.py` |
| Aucune charge utile conservée | Seules des métadonnées numériques (IP, ports, tailles, drapeaux, fenêtre, horodatage) entrent dans les flux et résultats ; `dumpcap` est limité à `-s 256` | `machine_learning/dumpcap_capture.py`, `machine_learning/live_features.py`, `tests/test_live_features.py`, `tests/test_dumpcap_capture.py` |
| Bornes mémoire | File de capture 10 000 paquets, 10 000 flux actifs, 1 000 résultats, 1 000 flux émis récents | `machine_learning/live_monitoring.py`, `machine_learning/live_detection.py`, `machine_learning/live_features.py` |
| Un seul worker | Double démarrage refusé, thread unique, arrêt idempotent | `tests/test_live_monitoring.py` |
| Journal sûr | Le nom `surveillance:<interface>` passe par la neutralisation de formules existante | `machine_learning/journal.py`, `tests/test_live_monitoring.py` |
| Accès protégé | La page de surveillance est chargée derrière `require_login()` | `app.py`, `tests/test_auth.py`, `tests/test_securite.py` |
| Aucun trafic forgé | Le module ne génère ni n'injecte de paquets | revue de code des modules `live_*` et `cicflow_scapy.py` |

Limites : la capture en direct dépend de `dumpcap` installé et configuré par
l'administrateur système. Sous Linux : paquet `wireshark-common`, capacités
`cap_net_admin,cap_net_raw=eip` et groupe `wireshark`. Sous Windows :
Wireshark (`dumpcap.exe`) et Npcap installés par l'administrateur. La
découverte de l'exécutable ne modifie jamais le `PATH`, n'élève jamais les
privilèges et n'utilise pas `shell=True` ; elle consulte `DUMPCAP_PATH`, `PATH`
et les emplacements standard Wireshark sous Windows. Streamlit doit être lancé
en utilisateur normal, jamais en root/administrateur. Les tests automatisés du
backend utilisent des sous-processus simulés ; la capture réelle a été vérifiée
sur `wlp3s0` sous Linux. La capture réelle de paquets sous Windows n'a pas été
validée sur une machine Windows. Aucun serveur réseau supplémentaire n'est
ouvert par les modules de surveillance.
