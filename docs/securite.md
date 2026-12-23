# Sécurité et garde-fous

La station donne à des modèles de langage l'accès à la documentation d'un SI et, sous conditions, la possibilité
d'y agir. Les protections ci-dessous sont imposées par le code et la configuration, pas par les consignes données
aux modèles. Chaque section renvoie aux fichiers concernés.

## Classification des données

Fichiers : `opt/si-ia/kb/common.py`, `opt/si-ia/kb/redact.py`.

| Niveau | Lisible par l'instance `claude` | Lisible par l'instance `local` |
| --- | --- | --- |
| `cloud-ok` | oui | oui |
| `local` | non | oui |
| `restreint` | non | non |

- Le niveau vient de l'en-tête du fichier (`diffusion:`) ; un fichier sans en-tête est traité
  comme `local`. Certains chemins (secrets, dossier restreint, fichiers d'identifiants) sont refusés quel que soit
  l'en-tête.
- L'instance d'un serveur MCP est fixée par `SI_MCP_CLIENT` dans son lanceur ; les lanceurs destinés à Claude Code
  démarrent en `claude` par défaut.
- Toute sortie passe par `redact.py` : blocs de clé privée, mots de passe de configurations réseau et de PowerShell,
  jetons connus, et tout texte dont l'empreinte SHA-256 figure dans la liste des secrets déclarés (`si-secret add`).
- Un marqueur canari permet de vérifier qu'aucun contenu `local` ne sort vers le cloud.

## Garde-fou du cloud

Fichiers : `opt/si-ia/router/si_garde_claude.py`, `etc/si-ia/router/regles.yaml.example`.

L'alias `claude` du routeur n'existe que si on l'active. Avant tout envoi :

1. seule la route de discussion est admise ;
2. la requête doit être déclarée `cloud-ok` et citer ses sources ; chaque source doit être un fichier `cloud-ok` ;
3. refus de tout marqueur de donnée `local` ou `restreint`, du canari et des clés privées ;
4. chaque message est expurgé ;
5. un budget mensuel est tenu ; atteint, la requête est refusée ou, si on l'a choisi, traitée par un modèle local ;
6. le journal ne garde que des métadonnées (alias, modèle, jetons, durée, résultat), jamais le contenu.

Aucun alias local ne se replie vers le cloud. Le filtre et ses dépendances sont des copies appartenant à root, que
l'utilisateur de la session ne peut pas modifier.

## Agent d'exécution encadrée

Fichiers : `usr/local/lib/si-ia/si_agent.py`, `usr/local/lib/si-ia/si_acces.py`, `etc/si-ia/agent/*.example`.

| Niveau | Exemple | Traitement |
| --- | --- | --- |
| N1 lecture | `Get-Service`, `show`, état d'une unité | exécuté tout de suite, journalisé, sortie expurgée et plafonnée |
| N2/N3 écriture | redémarrer un service, modifier une règle | mis en attente avec aperçu et empreinte ; exécuté après validation humaine |
| N4 borné | action récurrente du catalogue | paramètres fermés, plafonds horaires, plages, notification |
| Interdit | liste d'interdits, hôtes interdits | toujours refusé |

- **Canaux.** Les modèles reçoivent des jetons « client » qui permettent de lire, proposer et (instance locale) lancer
  une action N4. Seuls les jetons « canal », tenus par les interfaces humaines (bouton du chat, page Agent de
  l'interface de gestion, terminal), permettent de valider.
- **TOTP.** Un code à usage unique est exigé selon la criticité (toujours pour les contrôleurs de domaine et hors du
  chat) ; certaines criticités demandent une double validation.
- **Contrôle et retour arrière.** Une demande peut porter une commande de contrôle et un motif attendu, et une
  commande de retour arrière.
- **Analyse des commandes.** `si_acces.py` décompose la commande distante, refuse les constructions dangereuses et
  applique les interdits ; une reformulation ou un découpage ne contourne pas la règle.
- **Journal.** Ajout seul, chaîné par empreintes, copié dans syslog ; `si-agent journal --verifier` contrôle la
  chaîne.
- **Arrêt d'urgence.** La présence d'un fichier `ARRET` (commande `sudo si-agent arret` ou bouton de l'interface)
  bloque toute exécution.

## Connecteurs en lecture

Fichiers : `usr/local/lib/si-ia/connecteurs/si_connecteurs.py`, `etc/si-ia/connecteurs/*.example`.

- Service dédié, seul détenteur des secrets d'API (chiffrés par `systemd-creds`, livrés par
  `LoadCredentialEncrypted=`) ; les serveurs MCP ne font que relayer des outils nommés, jamais une URL libre.
- Liste blanche de points d'API par équipement ; méthode GET, à l'exception de quelques POST de lecture listés
  (obtention de jeton, appel « get » JSON-RPC, recherche SIEM) dont le corps est vérifié.
- HTTPS vérifié, aucune redirection suivie, délais courts, réponse plafonnée, destinations limitées aux réseaux
  autorisés, débit plafonné, arrêt d'urgence.
- Les consultations ciblées ajoutées ensuite (`si-veeam`, `si-vmware`, `si-centreon`, `si-m365`) lisent leurs accès
  dans un fichier `0600` refusé s'il est lisible par d'autres comptes.

## Contenus non fiables

Pages web, journaux, messages d'alerte, titres de tickets, contenus de captures et de fichiers analysés sont présentés
aux modèles comme des **données**. Les instructions des serveurs MCP le rappellent, et les outils d'analyse défensive
n'exécutent jamais le fichier étudié ni ne rejouent de trafic.

La recherche web retire des requêtes les termes internes (noms de machines, adresses non publiques, comptes,
domaines) et refuse les destinations non publiques (protection contre la falsification de requêtes côté serveur).

## Bacs à sable et atelier de test

- Terminal et Jupyter tournent dans des conteneurs sur un réseau dédié filtré par `si-bacs` (pare-feu, débit,
  nombre de connexions, journal des connexions résumé chaque jour).
- L'atelier `si-labops` ne voit que ses propres conteneurs (préfixe, étiquette, réseau dédié) ; les suppressions
  passent par une corbeille et demandent une confirmation explicite.

## Ce que ces protections ne couvrent pas

- Un administrateur root de la station peut tout désactiver : la confiance repose sur lui.
- Le classement `cloud-ok` d'un document est une décision humaine ; une erreur de classement laisse sortir le
  document.
- L'expurgation par motifs ne reconnaît que ce qu'elle connaît ; déclarer chaque secret (`si-secret add`).
- Le contrôle réseau de certains adaptateurs est applicatif, pas une isolation du noyau.
- Le code a été écrit pour un environnement précis ; relire la politique de l'agent et les listes blanches avant
  tout usage ailleurs.
