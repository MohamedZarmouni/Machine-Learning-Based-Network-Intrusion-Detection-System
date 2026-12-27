# S\u00e9curit\u00e9 \u2014 PBI-26

## P\u00e9rim\u00e8tre

Ce document couvre les contr\u00f4les du ticket PBI-26 (secrets, d\u00e9pendances, checklist d'essais).
Les limites d'authentification PBI-24 sont reprises ici car elles font partie de la surface de s\u00e9curit\u00e9.

## 1) Secrets / historique Git

### V\u00e9rifications r\u00e9alis\u00e9es (2026-12-27)

Commandes ex\u00e9cut\u00e9es (lecture seule) :

```powershell
git ls-files
git grep -n "password|token|secret|api_key|API_KEY" -- "*.py" "*.md" "*.txt" "*.toml" "*.yml" "*.yaml" ".gitignore"
git log --all --full-history --name-only -- "data_local/auth_users.json" "auth_users.json" ".env" ".streamlit/secrets.toml"
git log --all --oneline --max-count=200
```

R\u00e9sultat :
- Aucun mot de passe, token, cl\u00e9 API ou secret trouv\u00e9 dans les fichiers suivis par Git.
- Aucun fichier `.env` ni `.streamlit/secrets.toml` suivi.
- Aucun fichier r\u00e9el d'utilisateurs `data_local/auth_users.json` n'a \u00e9t\u00e9 trouv\u00e9 dans l'historique Git.
- Le seul fichier li\u00e9 \u00e0 l'auth pr\u00e9sent dans l'historique est `docs/auth_users.example.json` (exemple sans vrai hash, avec placeholders).

### D\u00e9cision / action
- Aucune fuite de secret confirm\u00e9e dans le d\u00e9p\u00f4t ou l'historique audit\u00e9.
- Si un secret \u00e9tait d\u00e9couvert plus tard : il faudrait le **r\u00e9voquer/changer imm\u00e9diatement** (suppression du fichier seule insuffisante), puis nettoyer l'historique Git si n\u00e9cessaire.

### `.gitignore` (compl\u00e9ments PBI-26)
Ajouts cibl\u00e9s (sans dupliquer les r\u00e8gles existantes `.pcap` / `catboost_info/` / `journal_detections.csv`) :
- `.venv*/` (venvs locaux temporaires, ex. `.venv-audit`)
- `.env.*`
- `.streamlit/secrets.toml`
- `*.pem`, `*.key`, `*.p12`
- `data_local/auth_users.json` (d\u00e9j\u00e0 pr\u00e9sent, conserv\u00e9)

## 2) D\u00e9pendances (`requirements.txt`)

### Versions fix\u00e9es (exactes)

```text
pandas==3.1.2
numpy==2.4.6
catboost==1.2.10
huggingface_hub==2.8.0
streamlit==1.69.0
plotly==7.3.0
scikit-learn==1.9.1
pytest==9.2.0
```

### Pourquoi ces versions
- Versions exactes (`==`) pour rendre les installations reproductibles (PBI-26).
- Versions align\u00e9es sur l'environnement `.venv` du projet d\u00e9j\u00e0 valid\u00e9 par les tests (r\u00e9f\u00e9rence locale), puis **revalid\u00e9es dans un environnement neuf s\u00e9par\u00e9**.
- Les d\u00e9pendances list\u00e9es correspondent aux imports/usages r\u00e9els du projet (pandas/numpy/catboost/huggingface_hub/streamlit/plotly/scikit-learn/pytest).
- `scikit-learn` est conserv\u00e9 car des scripts de m\u00e9triques/\u00e9valuation l'utilisent.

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
- Python 3.13 : validé par [oumaima] (3.13.3, installation et tests : 153 passed, 1 skipped).
- Autres versions : non testées. En cas d'échec de pip install -r requirements.txt, installer Python 3.11 et créer l'environnement avec : py -3.11 -m venv .venv
- Validation Python 3.13.3 : environnement temporaire propre, pip install -r requirements.txt OK, pytest : 153 passed, 1 skipped (testé par [prénom]).
- Dépannage Windows : si l'installation d'un paquet récent est bloquée (message « stratégie de contrôle d'application »), ne pas contourner le blocage et signaler le problème à l'équipe (paquet + message exact).

## 3) `pip-audit`

- Date : 2026-12-27
- Environnement : venv d'audit s\u00e9par\u00e9 temporaire (jamais `.venv` du projet)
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

### Note d'ex\u00e9cution
- Avertissement `venv` (redirection/jonction Windows sur dossier temp) observ\u00e9, sans impact sur le r\u00e9sultat de l'audit.

## 4) Checklist d'essais (s\u00e9curit\u00e9)

L\u00e9gende : **OK** = comportement observ\u00e9 conforme / protection en place. **Limite** = comportement connu non bloquant pour ce PBI.

| # | Essai | Attendu | Observ\u00e9 (2026-12-27) | Statut | Preuve / note |
|---|---|---|---|---|---|
| 1 | Acc\u00e8s sans connexion | Aucune page/fonction accessible sans login | Formulaire de connexion affich\u00e9, contenu prot\u00e9g\u00e9 non affich\u00e9 | OK | `tests/test_auth.py`, `tests/test_securite.py` (AppTest) |
| 2 | Mauvais mot de passe | Message g\u00e9n\u00e9rique, pas de fuite (identifiant vs mot de passe) | Message identique : `Identifiant ou mot de passe incorrect.` | OK | `machine_learning/auth.py`, tests auth/s\u00e9curit\u00e9 |
| 3 | Fichier utilisateurs absent/invalide | Acc\u00e8s refus\u00e9 (fail closed) + aide cr\u00e9ation compte | Acc\u00e8s bloqu\u00e9, commande `python scripts/create_user.py` affich\u00e9e | OK | `tests/test_auth.py`, `tests/test_securite.py` |
| 4 | Blocage apr\u00e8s 5 \u00e9checs | Ralentir/brider les tentatives | Blocage temporaire actif (compteur serveur en m\u00e9moire) | OK / Limite | `tests/test_securite.py`; limite : global, reset au red\u00e9marrage |
| 5 | Fichier trop gros (CSV/PCAP) | Refus avec message clair | Refus au-del\u00e0 de 100 Mo c\u00f4t\u00e9 code (`MAX_FILE_SIZE`) | OK | `machine_learning/pcap_import.py`, `tests/test_pcap_import.py`, `tests/test_securite.py` |
| 6 | Faux PCAP (extension `.pcap` mais contenu non PCAP) | Refus | Refus par signature PCAP/PCAPNG | OK | `machine_learning/pcap_import.py`, tests PBI-25/PBI-26 |
| 7 | PCAP avec extension incorrecte / contenu PCAP sous `.csv` | Refus | Refus (contr\u00f4le extension + signature) | OK | `machine_learning/pcap_import.py`, `tests/test_pcap_import.py` |
| 8 | Nom de fichier avec chemin (`../../...`) | Pas d'\u00e9criture hors dossier temporaire | Nom neutralis\u00e9 via `Path(uploaded.name).name` avant \u00e9criture | OK | `machine_learning/pcap_import.py`, `tests/test_pcap_import.py`, `tests/test_securite.py` |
| 9 | CSV vide | Refus | `ValueError` "Le fichier est vide." | OK | `machine_learning/detector.py` / `load_csv`, tests validation/s\u00e9curit\u00e9 |
| 10 | CSV colonnes manquantes | Refus avec message clair | `ValueError` listant les colonnes manquantes | OK | `machine_learning/detector.py`, tests validation/s\u00e9curit\u00e9 |
| 11 | CSV valeurs extr\u00eames / infinies / NaN / non num\u00e9riques | Pas de crash, traitement contr\u00f4l\u00e9 | Nettoyage + avertissements (valeurs non num\u00e9riques / infinies / manquantes) | OK | `machine_learning/detector.py`, `tests/test_validation.py` |
| 12 | CSV tr\u00e8s grand (nombre de lignes) | Refus au-del\u00e0 de la limite | Refus au-del\u00e0 de `MAX_CSV_ROWS = 500_000` | OK | `machine_learning/detector.py`, `tests/test_validation.py` |
| 13 | Très grand nombre de colonnes | Pas d'injection/exécution ; traitement sûr | 5000 colonnes supplémentaires ajoutées : pas de plantage, seules les colonnes du modèle sont utilisées | OK | `tests/test_securite.py::test_tres_grand_nombre_de_colonnes_sans_plantage` ; `prepare()` sélectionne `data[self.features]` |
| 14 | Injection de formules dans `journal_detections.csv` | Le nom de fichier ne doit pas s'ex\u00e9cuter dans Excel | Pr\u00e9fixes `=`, `+`, `-`, `@`, tab, CR neutralis\u00e9s (`'` pr\u00e9fix\u00e9) | OK | `machine_learning/journal.py`, `tests/test_journal.py`, `tests/test_securite.py` |

### Tests automatis\u00e9s ajout\u00e9s / utilis\u00e9s (PBI-26)
- `tests/test_securite.py` : auth (acc\u00e8s sans connexion, mauvais mot de passe, blocage 5 \u00e9checs, fichier absent), fichier trop gros, faux PCAP, CSV vide, colonnes manquantes, nom de fichier traversant, injection formule CSV.
- Tests existants r\u00e9utilis\u00e9s : `tests/test_auth.py`, `tests/test_pcap_import.py`, `tests/test_validation.py`, `tests/test_journal.py`.

## 5) Limites connues (r\u00e9siduelles)

- Compte admin partag\u00e9 : pas de tra\u00e7abilit\u00e9 par personne.
- Pas d'expiration automatique de session.
- Pas de HTTPS g\u00e9r\u00e9 par l'application (\u00e0 pr\u00e9voir si d\u00e9ploiement r\u00e9seau).
- Pas de double authentification (MFA).
- Blocage anti-bruteforce global en m\u00e9moire serveur : apr\u00e8s 5 \u00e9checs, blocage temporaire de 30 s ; compteur r\u00e9initialis\u00e9 au red\u00e9marrage de l'application.
- Le fichier `data_local/auth_users.json` ne doit jamais \u00eatre partag\u00e9, copi\u00e9 dans un cloud ni envoy\u00e9 ; utiliser `scripts/create_user.py` sur chaque PC.
- `pip-audit` (2026-12-27) : vuln\u00e9rabilit\u00e9 `CVE-2026-137940` signal\u00e9e sur `pillow 13.0.0` (transitif via Streamlit), sans correctif indiqu\u00e9 par la sortie au moment du contr\u00f4le ; risque accept\u00e9 temporairement.
- Validation dépendances : Python 3.11 validé (venv neuf, installation + tests). Python 3.13.3 validé par [prénom] (environnement temporaire propre, installation + tests : 153 passed, 1 skipped).
