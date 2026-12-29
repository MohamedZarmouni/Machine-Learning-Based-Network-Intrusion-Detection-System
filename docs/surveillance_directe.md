# Surveillance réseau en direct (Phases 2.5 à 8)

Ce document décrit le pipeline de détection en temps réel ajouté à ML-NIDS :
capture locale via le sous-processus `dumpcap`, extraction de caractéristiques
compatible avec le modèle NIDS-CatBoost, prédiction des flux, orchestration et
interface Streamlit.

## 1. Vue d'ensemble

```text
dumpcap (sous-processus, -i <interface> -p -P -s 256)
  -> DumpcapCaptureBackend / CICDumpcapCaptureBackend (lecture PCAP bornée)
  -> PacketMetadata ou CICPacketMetadata (métadonnées numériques uniquement)
  -> CaptureService (file bornée, statistiques, erreurs)
  -> FlowGenerator ou CICFlowFeatureGenerator (71+5 caractéristiques)
  -> LiveFlowProcessor (une prédiction CatBoost par lot de flux émis)
  -> LiveMonitoringService (thread unique, cycle de vie, journal optionnel)
  -> views/surveillance.py (indicateurs, graphiques, résultats récents)
```

Le sous-processus `dumpcap` est lancé par le processus Python non privilégié.
Aucun appel `sudo` n'est fait, aucune capacité n'est ajoutée à Python ou au
virtualenv, et seule l'interface explicitement sélectionnée est capturée, sans
promiscuité. La sortie PCAP est lue en flux et seuls les en-têtes utiles sont
décodés ; la charge utile n'est jamais conservée.

Modules :

- `machine_learning/live_capture.py` : service de capture générique (Phase 1).
- `machine_learning/dumpcap_capture.py` : backend `dumpcap` par défaut
  (`DumpcapCaptureBackend` pour `PacketMetadata`, `CICDumpcapCaptureBackend`
  pour les métadonnées CICFlowMeter).
- `machine_learning/scapy_capture.py` : ancien backend Scapy conservé pour
  compatibilité ; il n'est plus le backend par défaut.
- `machine_learning/cicflow_scapy.py` : ancien extracteur Scapy pour
  CICFlowMeter conservé pour compatibilité.
- `machine_learning/flow_generator.py` : générateur de flux générique à partir
  de `PacketMetadata`.
- `machine_learning/live_features.py` : générateur de caractéristiques (Phases 2.5/3).
- `machine_learning/live_detection.py` : processeur de prédiction (Phases 3/4).
- `machine_learning/live_monitoring.py` : orchestration de la surveillance (Phase 5).
- `views/surveillance.py` : page « Surveillance en direct » (Phase 7).

## 2. Compatibilité CICFlowMeter / CIC-IDS-2017

La compatibilité a été établie à partir du code source Java de CICFlowMeter et
de contrôles empiriques sur les CSV CIC-IDS-2017 présents localement (non
versionnés). Aucun binaire Windows CICFlowMeter n'est requis à l'exécution.

Conventions reprises :

- Durées, IAT, actif/inactif en microsecondes.
- Timeout de flux 120 s, timeout d'activité 5 s.
- Statistiques de longueur/IAT avec écart-type d'échantillon (`n-1`).
- Le premier paquet est compté deux fois dans les statistiques de longueur du
  flux (comportement de CICFlowMeter), ce qui reproduit la relation
  `Average Packet Size = Packet Length Mean * (n + 1) / n` observée dans les CSV.
- Les compteurs globaux de drapeaux (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`,
  `CWE`, `ECE`) sont des indicateurs 0/1 sur l'ensemble du flux, conformément
  au dataset.
- `Fwd PSH/URG Flags` dépendent du premier paquet uniquement ; `Bwd PSH/URG`
  restent à 0 (convention empirique du dataset).
- `Down/Up Ratio` utilise une division entière.
- `Init_Win_bytes_forward` vient de la fenêtre TCP du premier paquet ;
  `Init_Win_bytes_backward` est la dernière fenêtre TCP observée en arrière ;
  la valeur `-1` est utilisée quand la fenêtre est indisponible ou hors TCP.
- Les caractéristiques de sous-flux égalent les totaux directionnels.
- `Fwd Header Length.1` duplique `Fwd Header Length` pour le modèle entraîné.
- `Flow Bytes/s` et `Flow Packets/s` sont calculés en plus mais restent hors
  des 76 entrées utilisées par le modèle, conformément à `IntrusionDetector`.

### Divergence documentée : métriques de bulk

Dans tous les CSV CIC-IDS-2017 contrôlés, les six colonnes de bulk sont à zéro
(comportement défaillant de la génération d'origine). Conformément à la règle
du projet de ne pas fabriquer de zéros artificiels, l'extraction en direct
calcule les métriques de bulk par direction (bloc de 4 paquets avec charge
utile, fenêtre de 1 s, réinitialisation lors d'un paquet inverse). C'est le
seul écart assumé avec les valeurs historiques du dataset.

## 3. Cycle de vie et bornes

- `LiveMonitoringService.start_monitoring(interface)` :
  - refuse un second démarrage simultané (`MonitoringAlreadyRunningError`) ;
  - réinitialise les flux/résultats de la session précédente ;
  - démarre la capture puis un unique thread de traitement.
- Le thread :
  - draine la file de capture, prédit les flux émis et expire les flux
    inactifs selon l'horloge ;
  - détecte les erreurs de capture et passe en état `ERROR` ;
  - à l'arrêt, draine les derniers paquets puis flushe les flux restants
    (les flux à un seul paquet sont ignorés).
- `stop_monitoring()` est idempotent, attend le thread avec un timeout et
  enregistre une ligne de journal si au moins un flux a été prédit.
- Bornes par défaut : file de capture 10 000 paquets, 10 000 flux actifs,
  1 000 résultats récents, 1 000 enregistrements émis récents.
- Les flux à un seul paquet ne sont jamais envoyés au modèle.

## 4. Utilisation de l'interface

1. Se connecter à l'application (authentification obligatoire).
2. Ouvrir **Surveillance en direct** dans la barre latérale.
3. Choisir une interface réseau détectée (bouton **Rafraîchir les interfaces**
   si besoin).
4. Cliquer sur **Démarrer la surveillance**.
5. Suivre les indicateurs (paquets, flux, Benign/Malicious, flux actifs,
   pertes) et les graphiques ; la page se rafraîchit automatiquement pendant
   la capture.
6. Cliquer sur **Arrêter** : les derniers flux sont flushés et une ligne
   `surveillance:<interface>` est ajoutée au journal des détections.

## 5. Permissions et sécurité

- `dumpcap` doit être installé et configuré par l'administrateur système. Il
  possède les capacités `cap_net_admin,cap_net_raw=eip` et appartient au groupe
  `wireshark` ; l'utilisateur qui lance Streamlit doit être membre de ce groupe.
- L'application **ne demande jamais sudo**, ne modifie aucune interface et
  n'active pas le mode promiscuité (`dumpcap -p`).
- Aucune capacité n'est accordée à Python, au virtualenv ou à Streamlit.
- Seule l'interface explicitement sélectionnée est capturée (`-i <interface>`).
- La taille de capture est bornée (`-s 256`) : seuls les en-têtes sont lus et la
  charge utile n'est pas conservée dans les objets de flux, les résultats ou
  l'interface.
- La lecture PCAP, la file de capture et les archives de flux sont bornées ;
  les enregistrements malformés sont ignorés sans arrêter la capture.
- Les erreurs sont distinguées et remontées lisiblement dans l'interface :
  `dumpcap`/`dumpcap.exe` absent/introuvable, Npcap/WinPcap absent ou pilote
  indisponible, permissions de capture insuffisantes, interface inconnue. Aucun
  repli silencieux vers une exécution privilégiée n'est effectué.
- La découverte de l'exécutable vérifie `DUMPCAP_PATH` s'il est défini, puis
  `PATH` (`dumpcap` sous Linux, `dumpcap.exe` sous Windows), puis les
  emplacements standard Wireshark sous Windows
  (`C:\Program Files\Wireshark\dumpcap.exe` et
  `C:\Program Files (x86)\Wireshark\dumpcap.exe`). Le processus est toujours
  lancé avec le chemin résolu et sans `shell=True`.
- Pour la surveillance CICFlowMeter, seul l'IPv4 est traité ; les paquets non
  TCP/UDP sont normalisés avec protocole 0 et des ports nuls.
- Le journal utilise la neutralisation de formules existante de
  `machine_learning/journal.py`.

### Installation et vérification par l'administrateur système

#### Linux (Ubuntu)

Exemple sur Ubuntu (à exécuter par l'administrateur, pas par l'application) :

```bash
sudo apt install wireshark-common
sudo usermod -aG wireshark "$USER"
getcap /usr/bin/dumpcap
ls -l /usr/bin/dumpcap
id -nG | tr ' ' '\n' | grep -x wireshark
```

`getcap /usr/bin/dumpcap` doit afficher
`/usr/bin/dumpcap cap_net_admin,cap_net_raw=eip`. Après l'ajout au groupe
`wireshark`, l'utilisateur doit se déconnecter puis se reconnecter. Test manuel
sans privilèges :

```bash
dumpcap -D
dumpcap -i wlp3s0 -p -P -c 1 -w /tmp/test-dumpcap.pcap
```

L'application Streamlit doit être lancée en utilisateur normal, jamais avec
`sudo` ni `root` :

```bash
streamlit run app.py
```

Ne pas exécuter `setcap` sur `python`, le virtualenv ou Streamlit : seul le
binaire système `dumpcap` porte les capacités réseau.

#### Windows

Prérequis installés par l'administrateur système :

1. **Wireshark** (inclut `dumpcap.exe`, généralement dans
   `C:\Program Files\Wireshark\`).
2. **Npcap** (pilote de capture Windows ; cocher l'installation Npcap proposée
   par Wireshark ou l'installer séparément). Sans Npcap, `dumpcap.exe` ne peut
   pas énumérer ni capturer sur les interfaces.
3. Lancer ensuite une nouvelle invite de commandes/PowerShell et vérifier :

```powershell
where.exe dumpcap.exe
& "C:\Program Files\Wireshark\dumpcap.exe" -D
```

`dumpcap.exe -D` doit lister les interfaces avec leur identifiant complet, par
exemple :

```text
1. \Device\NPF_{...} (Ethernet)
2. \Device\NPF_{...} (Wi-Fi)
```

L'application utilise ces identifiants tels quels pour `-i` (elle ne suppose
pas le format Linux `wlp3s0`). Test manuel de capture sans élever
l'application (arrêter avec Ctrl+C) :

```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -i "\Device\NPF_{...}" -p -P -c 1 -w "$env:TEMP\test-dumpcap.pcap"
```

Découverte de l'exécutable :

- `shutil.which("dumpcap.exe")` recherche d'abord `dumpcap.exe` dans `PATH`.
- Si absent du `PATH`, l'application vérifie
  `C:\Program Files\Wireshark\dumpcap.exe` puis
  `C:\Program Files (x86)\Wireshark\dumpcap.exe`.
- Pour une installation personnalisée, définir `DUMPCAP_PATH` avant de lancer
  Streamlit :

```powershell
$env:DUMPCAP_PATH = "D:\Wireshark\dumpcap.exe"
streamlit run app.py
```

L'application ne modifie jamais le `PATH`, les permissions ou le pilote Npcap,
et ne s'exécute jamais elle-même en administrateur.

## 6. Vérification

Tests ajoutés :

- `tests/test_dumpcap_capture.py` : commande non promiscuite et interface
  unique, absence de sudo, extraction et intégration `PacketMetadata` vers
  `FlowGenerator`, extraction CIC réelle, enregistrements malformés/tronqués,
  permissions, exécutable absent, débordement de file, terminaison inattendue,
  cycles démarrage/arrêt répétés, découverte cross-platform de `dumpcap`
  (Linux/Windows, PATH, chemins standard Wireshark, `DUMPCAP_PATH`), absence de
  Npcap distincte des permissions, énumération `dumpcap -D` sous Windows,
  descriptions contenant des parenthèses imbriquées, décodage UTF-8 avec
  remplacement et transmission inchangée des identifiants `\Device\NPF_{...}`.
- `tests/test_live_features.py` : schéma exact, formules, premier paquet
  dupliqué, écart-type d'échantillon, drapeaux, fenêtres, headers, bulk,
  sous-flux, actif/inactif, timeouts, FIN/RST, éviction, flush, malformed,
  thread safety.
- `tests/test_cicflow_scapy.py` : extraction TCP/UDP/ICMP, options TCP,
  paquets IPv6/ARP ignorés, horodatage (ancien backend conservé).
- `tests/test_live_detection.py` : prédiction par lot, bornes, avertissements,
  erreurs, intégration avec le détecteur local.
- `tests/test_live_monitoring.py` : cycle de vie, double démarrage, erreurs
  de permission/backend, redémarrage, journal, horloge invalide.

Commande exécutée :

```bash
venv/bin/python -m pytest tests -q
```

Résultat : `381 passed, 1 skipped`.

### Limites de vérification

- Les tests unitaires du backend `dumpcap` utilisent des sous-processus
  simulés. La capture réelle a été vérifiée sur `wlp3s0` sous Linux en
  utilisateur normal avec `dumpcap` configuré, mais aucune campagne de mesure
  de performance ni validation statistique du modèle en direct n'a été
  réalisée.
- La découverte de `dumpcap.exe` sous Windows (PATH, chemins standard Wireshark,
  `DUMPCAP_PATH`) et l'énumération/transmission des identifiants
  `dumpcap.exe -D` sont couvertes par des tests simulés. La capture réelle de
  paquets sous Windows n'a pas été validée sur une machine Windows dans ce
  changement.
- Aucune comparaison bit à bit avec le binaire Windows CICFlowMeter n'a été
  réalisée ; la compatibilité repose sur le code source et les CSV du dataset.
- Les métriques de bulk diffèrent volontairement des zéros du dataset.
