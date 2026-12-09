# CICFlowMeter : installation, conversion PCAP → CSV et compatibilité avec le modèle

**Ticket :** PBI-19 (Spike), Sprint 1
**Auteure :** Hanae
**Objectif :** installer CICFlowMeter, convertir un PCAP de test en CSV et vérifier la compatibilité du CSV avec les 76 caractéristiques du modèle NIDS-CatBoost.

## 1. Résumé

- CICFlowMeter 4.0 a été compilé et utilisé avec succès sous Windows. Un PCAP de test (24 Mo, 26 606 paquets) a produit **253 flux** (l'outil en annonce 254 dans son journal) dans un CSV de **84 colonnes**.
- Le CSV n'est **pas utilisable tel quel** par le modèle : sur les 76 caractéristiques attendues, 55 ont le même nom, **20 ont un nom différent** et **1 est absente** (`Fwd Header Length.1`).
- Toutes les informations nécessaires sont présentes. Il suffit de **renommer 20 colonnes**, **recopier 1 colonne** et **sélectionner les colonnes par nom** dans l'ordre du modèle (voir section 6). Ce traitement est repris dans le PBI-05.
- L'installation est longue et fragile : l'outil est distribué en code source et dépend de versions anciennes (Java 8, Gradle 4.2, jnetpcap 1.4).

## 2. Prérequis

| Élément | Version utilisée | Remarque |
|---|---|---|
| Windows | 11 | |
| Java | **Temurin JDK 8** (1.8.0_514), 64 bits | Java 11 et Java 25 ne fonctionnent pas (voir section 4) |
| Git | 2.56.1 | pour cloner le dépôt |
| Npcap | 1.90, **mode « WinPcap API-compatible »** | `wpcap.dll` doit exister dans `C:\Windows\System32` |
| Python + catboost | catboost 1.2.10 | uniquement pour lire les noms de colonnes du modèle |

Java 8 n'est activé que dans la fenêtre PowerShell utilisée, pour ne pas modifier le Java du système :

```powershell
$jdk = (Get-ChildItem "C:\Program Files\Eclipse Adoptium" -Directory | Where-Object Name -like "jdk-8*" | Select-Object -First 1).FullName
$env:JAVA_HOME = $jdk
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
java -version    # doit afficher 1.8.0_xxx
```

## 3. Procédure d'installation

CICFlowMeter n'a pas d'installateur : c'est du code source Java à compiler.

**3.1 Cloner le dépôt**

```powershell
cd $HOME\Documents
git clone https://github.com/ahlashkari/CICFlowMeter.git
cd CICFlowMeter
```

**3.2 Installer la bibliothèque jnetpcap dans le dépôt Maven local**

La dépendance `org.jnetpcap:jnetpcap:1.4.1` n'est pas disponible sur Maven Central. On utilise le jar fourni dans le dépôt :

```powershell
$dest = "$HOME\.m2\repository\org\jnetpcap\jnetpcap\1.4.1"
New-Item -ItemType Directory -Force $dest
Copy-Item .\jnetpcap\win\jnetpcap-1.4.r1425\jnetpcap.jar "$dest\jnetpcap-1.4.1.jar"

@"
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.jnetpcap</groupId>
  <artifactId>jnetpcap</artifactId>
  <version>1.4.1</version>
</project>
"@ | Set-Content "$dest\jnetpcap-1.4.1.pom"
```

**3.3 Compiler (avec Java 8 actif)**

```powershell
.\gradlew.bat distZip
```

Résultat attendu : `BUILD SUCCESSFUL` et le fichier `build\distributions\CICFlowMeter-4.0.zip`.

**3.4 Décompresser et copier les DLL**

```powershell
Expand-Archive .\build\distributions\CICFlowMeter-4.0.zip -DestinationPath $HOME\Documents\cfm -Force
$bin = "$HOME\Documents\cfm\CICFlowMeter-4.0\bin"
Copy-Item .\jnetpcap\win\jnetpcap-1.4.r1425\jnetpcap.dll $bin
Copy-Item .\jnetpcap\win\jnetpcap-1.4.r1425\jnetpcap-pcap100.dll $bin
```

Le dossier `bin` contient alors `cfm.bat` (ligne de commande) et `CICFlowMeter.bat` (interface graphique).

## 4. Obstacles rencontrés et solutions

| Problème | Message ou symptôme | Cause | Solution |
|---|---|---|---|
| Java 25 par défaut | Version de Java trop récente | L'outil est ancien | Utiliser Java 8, activé par `$env:JAVA_HOME` |
| Gradle avec Java 11 | `Could not determine java version from '11.0.33.1'` | Gradle 4.2 (2017) ne supporte que Java 8 | Utiliser Java 8 |
| jnetpcap introuvable | `Could not find org.jnetpcap:jnetpcap:1.4.1` | Absent de Maven Central | Copie manuelle du jar dans `~/.m2` (section 3.2) |
| `wpcap.dll` absent | `UnsatisfiedLinkError: NativeLibrary.dlopen` | Npcap installé sans le mode de compatibilité WinPcap (cas de l'installation fournie avec Wireshark) | Réinstaller Npcap avec l'option « WinPcap API-compatible Mode » |
| Échec de l'installation de Npcap | `Failed to create the npcap service: 0x80070002` | Cause exacte non identifiée (restes d'une installation précédente probables) | Redémarrer, supprimer `C:\Program Files\Npcap`, vérifier avec `sc query npcap` qu'aucun service ne reste, puis réinstaller |

## 5. Conversion d'un PCAP en CSV

```powershell
mkdir $HOME\Documents\sortie -Force
cd $HOME\Documents\cfm\CICFlowMeter-4.0\bin
.\cfm.bat $HOME\Documents\test.pcap $HOME\Documents\sortie
```

Le PCAP a été capturé avec Wireshark au format `.pcap` (pas `.pcapng`) pendant quelques minutes de navigation.

**Résultat :**

- `Packet stats: Total=26606, Valid=26341, Discarded=265`
- `test.pcap is done. total 254 flows`
- Fichier produit : `test.pcap_Flow.csv`, 253 lignes de flux (le journal de l'outil annonce 254, écart non expliqué), **84 colonnes**

Les messages `Forward flow closed due to FIN Flag` sont des journaux normaux, pas des erreurs.

## 6. Écarts entre le CSV de CICFlowMeter 4.0 et le modèle

Les 76 noms attendus ont été lus dans le fichier du modèle (`cicids_catboost.cbm`, via `model.feature_names_`) et comparés aux 84 colonnes du CSV.

| Catégorie | Nombre |
|---|---|
| Noms identiques | 55 |
| Noms différents (même mesure) | 20 |
| Colonne du modèle absente du CSV | 1 |
| Colonnes du CSV inutiles au modèle | 9 |
| Ordre des colonnes communes | identique |

Contrôle : 55 + 20 + 9 = 84 (CSV) et 55 + 20 + 1 = 76 (modèle).

### 6.1 Colonnes à renommer (20)

| Nom attendu par le modèle | Nom produit par CICFlowMeter 4.0 |
|---|---|
| `Destination Port` | `Dst Port` |
| `Total Fwd Packets` | `Total Fwd Packet` |
| `Total Backward Packets` | `Total Bwd packets` |
| `Total Length of Fwd Packets` | `Total Length of Fwd Packet` |
| `Total Length of Bwd Packets` | `Total Length of Bwd Packet` |
| `Min Packet Length` | `Packet Length Min` |
| `Max Packet Length` | `Packet Length Max` |
| `CWE Flag Count` | `CWR Flag Count` |
| `Avg Fwd Segment Size` | `Fwd Segment Size Avg` |
| `Avg Bwd Segment Size` | `Bwd Segment Size Avg` |
| `Fwd Avg Bytes/Bulk` | `Fwd Bytes/Bulk Avg` |
| `Fwd Avg Packets/Bulk` | `Fwd Packet/Bulk Avg` |
| `Fwd Avg Bulk Rate` | `Fwd Bulk Rate Avg` |
| `Bwd Avg Bytes/Bulk` | `Bwd Bytes/Bulk Avg` |
| `Bwd Avg Packets/Bulk` | `Bwd Packet/Bulk Avg` |
| `Bwd Avg Bulk Rate` | `Bwd Bulk Rate Avg` |
| `Init_Win_bytes_forward` | `FWD Init Win Bytes` |
| `Init_Win_bytes_backward` | `Bwd Init Win Bytes` |
| `act_data_pkt_fwd` | `Fwd Act Data Pkts` |
| `min_seg_size_forward` | `Fwd Seg Size Min` |

### 6.2 Colonne à recréer (1)

Le modèle attend `Fwd Header Length.1`, absente du CSV. C'est un doublon de `Fwd Header Length` (défaut connu du dataset CIC-IDS-2017, le suffixe `.1` étant ajouté par pandas aux colonnes en double).
**Solution :** copier `Fwd Header Length` sous ce nom.

### 6.3 Colonnes en trop (9)

| Colonnes | Solution |
|---|---|
| `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Protocol`, `Timestamp` | Ignorées pour la prédiction, conservées pour l'affichage des alertes |
| `Flow Bytes/s`, `Flow Packets/s` | Ignorées (le modèle ne les utilise pas) |
| `Label` | Ignorée (vide pour du trafic non étiqueté) |

Observation : le modèle ne contient pas `Flow Bytes/s` et `Flow Packets/s` mais contient le doublon `Fwd Header Length.1`. Cela explique probablement pourquoi il compte 76 caractéristiques et non 78 (hypothèse à confirmer avec la fiche du modèle).

### 6.4 Ordre

Les colonnes communes sont dans le même ordre, mais comme des noms changent, la sélection doit se faire **par nom** dans l'ordre de `model.feature_names_`.

### 6.5 Solution retenue (reprise dans le PBI-05)

```python
RENOMMAGE = {
    "Dst Port": "Destination Port",
    "Total Fwd Packet": "Total Fwd Packets",
    "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length",
    "Packet Length Max": "Max Packet Length",
    "CWR Flag Count": "CWE Flag Count",
    "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Bwd Segment Size Avg": "Avg Bwd Segment Size",
    "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk",
    "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk",
    "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate",
    "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}

df = df.rename(columns=RENOMMAGE)
df["Fwd Header Length.1"] = df["Fwd Header Length"]
X = df[model.feature_names_]   # bon ordre, colonnes en trop ignorées
```

## 7. Valeurs infinies ou manquantes

Sur le CSV de test, la recherche de `Infinity` et `NaN` donne **0 occurrence**. Ce résultat vient d'un seul fichier de 253 flux : la validation du PBI-05 doit quand même gérer ces valeurs, car elles peuvent apparaître avec d'autres captures (flux très courts, divisions par zéro).

## 8. Limites et suite

- Les correspondances de noms de la section 6.1 reposent sur la ressemblance des noms et leur position, pas sur une comparaison des valeurs. Elles doivent être confirmées en classant un CSV réel avec le modèle (PBI-06).
- Un seul PCAP a été testé, de trafic normal. Aucun trafic d'attaque n'a été converti.
- Le PCAP et le CSV de test contiennent du trafic réseau réel (adresses IP, sites visités) : ils ne sont **pas** versionnés dans le dépôt.
- Suite : coder le renommage, la recopie de `Fwd Header Length.1` et la sélection par nom dans `detector.py`, avec les tests du PBI-05.
