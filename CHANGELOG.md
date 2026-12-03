# Journal des versions

Notes publiques : uniquement les fonctions de l'application, jamais d'information
sur les audits, les équipements ou les configurations analysés.

## 1.0.23
- FortiGate : une règle « tous services » vers des publications à redirection de port n'ouvre que les ports publiés ; le constat nomme désormais le service réellement exposé (Bureau à distance, SSH, enregistreur vidéo…) au lieu de « tous les services ».
- Objets connectés et caméras publiés sur Internet sans restriction d'adresses (tout Internet ou pays entier) : signalés en majeur, quel que soit le port.
- Nouveau constat : règles probablement sans effet, dont la destination appartient au réseau d'une autre interface que celle de la règle.
- Contrôle de cohérence : règle vers des redirections de ports analysée comme « tous les services ».

## 1.0.22
- Stormshield : les règles limitées à certains pays (« geo ») sont lues comme telles et non plus comme « tout vers tout » ; elles ne masquent plus les règles suivantes (faux constats « jamais appliquée » et « redondante » supprimés).

## 1.0.21
- Règles sans effet possible : règles activées dont toutes les interfaces source ou destination sont désactivées (signalées, et exclues de l'analyse d'exposition).
- Règles non utilisées depuis plus de 90 jours (lecture en direct par API).
- FortiGate multi-VDOM : compteurs d'utilisation lus pour chaque VDOM.
- FortiGate : exposition des VIP sans redirection de port calculée d'après les services des règles qui les citent ; liaisons inter-VDOM classées selon le routage ; extrait de configuration des règles fiabilisé.
- Contrôle de cohérence : même constat grave répété en masse.
- Identifiants des constats stables d'un lancement à l'autre : le suivi (« Fait », commentaires) et les comparaisons entre analyses ne sont plus perdus pour les services publiés.
- Services publiés : rattachés au constat de la règle qui les ouvre (plus de doublon), publications ouvertes par les mêmes règles regroupées ; libellé « NAT 1:1 ».
- Outils de télémaintenance (RMM : N-able, ConnectWise ScreenConnect, Kaseya, NinjaOne, TeamViewer, AnyDesk…) joignables depuis Internet : constat dédié.
- Titre « tout autoriser depuis Internet » lorsque la règle part d'une interface Internet.
- Rapport PDF : pour les grandes configurations, seules les règles concernées par un constat sont listées.

## 1.0.20
- Contrôle de cohérence enrichi : publication vers une adresse hors des réseaux du pare-feu, zones ou interfaces inconnues, lecture partielle de la configuration, tests réels lancés hors des réseaux du pare-feu.
- « Ré-analyser » liste les constats apparus, disparus ou changés de gravité depuis l'analyse précédente du même audit.
- FortiGate : réseaux joints par route statique pris en compte.

## 1.0.19
- WatchGuard : une zone sans interface active (ex. Any-Optional) n'est plus comptée comme « toute adresse » (sources des règles plus justes, moins de faux constats d'exposition et de redondance).
- L'IP publique du poste d'audit n'est retenue comme IP du client que s'il est branché sur un de ses réseaux.
- Fiche du pare-feu : interfaces désactivées signalées.
- WatchGuard : alias d'interface résolus en réseaux de l'interface ; adresses internes sans zone rattachées à leur réseau (plus de faux « accès depuis Internet »).
- WatchGuard : une règle avec inspection (proxy, IPS) couverte par une règle sans inspection n'est plus proposée à la suppression.
- Règle « tout autoriser » détectée aussi quand elle couvre des réseaux entiers.
- Contrôle de cohérence de l'analyse : la page Résultats signale les points où la lecture de la configuration est peut-être incomplète (objets non résolus, zones sans réseau, constat « Internet » sur des zones internes, IP publique absente de la configuration). Jamais inclus dans le rapport PDF.

## 1.0.18
- Correction : l'application ne démarrait plus en 1.0.17 (module manquant dans l'exécutable).

## 1.0.17
- Points d'attention pour chaque correction proposée : impact, à faire avant, retour arrière (avec les valeurs d'origine).
- Page Audit simplifiée : liste des formats de configuration acceptés.

## 1.0.16
- Corrections proposées pour chaque constat, dans la syntaxe de l'équipement : commandes (FortiGate, MikroTik, Windows)
  ou chemin dans l'interface (Stormshield, WatchGuard, UniFi, Sophos). Bouton « Copier » et annexe du rapport PDF.
- FortiGate : détection des objets inutilisés fiabilisée (objets référencés par des groupes ou des règles locales).

## 1.0.15
- Une source limitée à un pays (géolocalisation) n'est plus considérée comme restreinte.
- Ports des caméras et enregistreurs vidéo ajoutés aux services sensibles.
- Le pays autorisé est toujours affiché dans les sources des règles.

## 1.0.14
- FortiGate : prise en charge des sauvegardes d'un seul VDOM (points globaux signalés « non vérifiés »).
- FortiGate : liens privés d'opérateur (MPLS) et tunnels IPsec reconnus comme réseaux internes.
- Administration du pare-feu : port réel, restrictions par pays et services mal définis mieux détectés.
- VPN SSL : sources autorisées affichées, version TLS obsolète signalée.

## 1.0.13
- Tests sortants évalués selon le réseau du poste d'audit ; cas du poste raccordé en VPN.

## 1.0.12
- Relance de l'application après mise à jour réparée.
- Préparation de la signature de code (licence MIT, compilation automatisée).

## 1.0.11
- Rapport PDF : marges réduites, plan d'action plus lisible.

## 1.0.10
- Plus de fenêtres de console pendant la mise à jour de la version portable.

## 1.0.9
- Tests sortants rattachés à la bonne règle, suivi des constats plus stable.

## 1.0.8
- Mise à jour de la version portable réparée.

## 1.0.7
- Lecteur FortiGate amélioré (zones SD-WAN, règles local-in, redirections).

## 1.0.6
- Mise à jour automatique proposée au démarrage.

## 1.0.5
- Tests réels derrière un proxy ou un déchiffrement SSL ; conditions des règles affichées.

## 1.0.4
- Lecteur Stormshield : sauvegardes chiffrées SNS 4.x prises en charge.

## 1.0.3
- Tests sortants confrontés à la configuration.

## 1.0.2
- Chemin de sortie vers Internet vérifié ; affichage des expositions amélioré.

## 1.0.1
- Lecteurs UniFi et WatchGuard améliorés.

## 1.0.0
- Audit de pare-feu (FortiGate, Stormshield, Sophos, WatchGuard, UniFi, MikroTik, Windows), tests réels de sortie, cloisonnement et exposition externe, rapport PDF à cocher.
