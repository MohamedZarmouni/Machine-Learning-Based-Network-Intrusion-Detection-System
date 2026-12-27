# Authentification (PBI-24)

## Principe

- L'accès à l'interface est refusé tant que l'utilisateur n'est pas connecté.
- Un seul compte administrateur est partagé par l'équipe.
- Le mot de passe n'est jamais stocké en clair. Le fichier local contient uniquement :
  - le nom d'utilisateur,
  - un sel aléatoire,
  - le hash PBKDF2-HMAC-SHA256,
  - le nombre d'itérations.
- Le fichier d'utilisateurs est hors dépôt Git.

## Fichier utilisé

- Chemin par défaut : `data_local/auth_users.json` (ignoré par Git).
- Surcharge possible avec la variable d'environnement `NIDS_AUTH_FILE`.

Exemple PowerShell :

```powershell
$env:NIDS_AUTH_FILE = "C:\chemin\prive\auth_users.json"
```

## Créer ou remplacer le compte administrateur

Chaque coéquipier crée le compte sur son propre PC (le fichier n'est pas versionné).
Le mot de passe se demande à l'équipe.

Depuis la racine du projet, avec l'environnement virtuel activé :

```powershell
.\.venv\Scripts\Activate.ps1
python scripts/create_user.py
```

Le script demande :
- l'identifiant,
- le mot de passe (saisie cachée, minimum 12 caractères),
- la confirmation du mot de passe (saisie cachée).

Il ne faut jamais passer le mot de passe en argument de ligne de commande.

## Lancer l'application

```powershell
.\.venv\Scripts\Activate.ps1
streamlit run app.py
```

## Déconnexion

Un bouton **Déconnexion** est disponible dans la barre latérale. Il vide l'état de session
de l'utilisateur connecté.

## Comportement de sécurité

- Si le fichier d'utilisateurs est absent ou invalide : l'accès est refusé et l'application
  affiche la commande à utiliser pour créer le compte.
- En cas d'échec de connexion, le message est toujours le même :
  `Identifiant ou mot de passe incorrect.`
- Après plusieurs échecs, un blocage temporaire est appliqué.

## Limites connues

- Compte partagé : pas de traçabilité par personne.
- Pas d'expiration automatique de session.
- Pas de HTTPS géré par l'application (à prévoir si déploiement réseau).
- Pas de double authentification (MFA).
- Le blocage temporaire est global et en mémoire côté serveur : après 5 échecs, toute
  tentative est bloquée pendant 30 secondes (une personne peut donc bloquer temporairement
  l'administrateur). Le compteur est réinitialisé si l'application redémarre.
- Le fichier `data_local/auth_users.json` ne doit jamais être partagé, copié dans un cloud
  ni envoyé. Seul le script `scripts/create_user.py` doit le recréer sur chaque PC.
