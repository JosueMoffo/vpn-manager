# Interface VPN / SecTraffic

| Champ | Valeur |
|---|---|
| Projet | Data Center ENSPY (GANDAL), cellule Réseau |
| Parties | Sous-cellule VPN (N4) et sous-cellule SecTraffic (N3, Traffic) |
| Statut | **Brouillon à valider** : accord d'interface non signé |
| Preuve associée | Scénario INT-01, métriques M15, M09, M08 |
| Version | 0.3 (ajout de la fourniture de l'IP utilisateur) |

## 0. Lire ce document

| Marque | Sens |
|---|---|
| **[DOC]** | Décidé dans les documents du projet (conception, guides phase 1 et 2) |
| **[AGENT]** | Implémenté dans l'agent VPN Manager (configuration, fonctionnalités, tests) |
| **[HYP]** | Proposition du VPN, à valider avec SecTraffic |

## 1. Objet et limites

Ce document définit : les échanges entre la passerelle VPN et SecTraffic, les données qui circulent, la façon dont SecTraffic s'appuie sur l'agent VPN, et la sauvegarde.

| Hors périmètre | Responsable |
|---|---|
| Inspection du trafic, détection, définition de la matrice | SecTraffic |
| Isolation entre VM, routage de fond | VNet/SDN, Network Services |
| Identité, rôles, révocation de compte | IAM |
| Supervision et alertes d'exploitation | Monitoring |

## 2. Rôles

| Acteur | Rôle dans l'interface | Statut |
|---|---|---|
| Passerelle `vpn-gw` | Applique le filtrage `nftables` (refus par défaut), duplique le trafic déchiffré | [DOC] |
| Agent VPN Manager (sur `vpn-gw`) | Gère les pairs WireGuard, la base des correspondances, l'API interne, le journal des handshakes | [AGENT] |
| Backend | Seul appelant de l'API de l'agent (secret partagé) ; relais des demandes | [AGENT] |
| IAM | Source de vérité des comptes et profils | [DOC] |
| SecTraffic | Fournit la matrice, reçoit les handshakes et la copie du trafic, signale les événements | [DOC] |

Deux limites de l'agent à garder en tête :
- Il **n'applique pas** les règles `nftables` : aucune fonction de filtrage n'en fait partie, il choisit seulement l'interface selon le profil [AGENT].
- Il corrige seul toute modification faite directement sur WireGuard (voir 4.6) [AGENT].

## 3. Vue des échanges

```text
   SecTraffic                                         Backend
      |  (1) matrice des flux                           |
      v                                                 | (4) demande d'action
   règles nftables (vpn-gw, hors agent)                 v
                                                  Agent VPN Manager
   vpn-gw --(2) copie du trafic déchiffré--> SecTraffic      |
   Agent  --(3) enregistrements de handshake (POST)--> SecTraffic, Monitoring
   Agent  --(3) métriques, journaux --------------> Monitoring
```

| N° | Sens | Nature | Statut |
|---|---|---|---|
| 1 | SecTraffic vers VPN | Matrice des flux (politique) | [DOC] besoin, [HYP] format |
| 2 | VPN vers SecTraffic | Copie du trafic déchiffré | [DOC] conditionnel, [HYP] mécanisme |
| 3 | Agent vers SecTraffic et Monitoring | Handshakes, métriques, journaux | [AGENT] |
| 4 | SecTraffic vers VPN, via le Backend | Demande d'action sur un pair ou un compte | [HYP] |

## 4. Données échangées

### 4.1 Matrice des flux (SecTraffic vers VPN)

Base actuelle **[DOC]** : refus par défaut, seuls les flux de la matrice sont autorisés, tout le reste est bloqué et journalisé. Les réponses aux connexions établies sont acceptées.

| Source | VLAN VM | Services communs | VLAN gestion | Autres pools VPN |
|---|---|---|---|---|
| `wg-user` | Ses VM | Oui | Non | Non |
| `wg-admin` | Non | Non | Bastion seul | Non |
| `wg-s2s` | Convenu | Convenu | Non | Non |
| Internet sans profil | Non | Non | Non | Non |

Format d'échange proposé **[HYP]** : un fichier versionné, une règle par ligne.

| Champ | Type | Exemple | Rôle |
|---|---|---|---|
| `id` | texte | `R-USR-001` | Référence stable |
| `profil` | énum | `user`, `admin`, `s2s` | Profil source (même nom que dans l'agent) |
| `destination` | CIDR | `10.0.200.0/24` | Réseau cible |
| `proto` | texte | `tcp`, `udp`, `icmp` | Protocole |
| `ports` | liste | `22,443` | Ports cibles |
| `action` | énum | `accept`, `drop` | Décision |
| `journal` | booléen | `true` | Journaliser ou non |
| `version` | entier | `3` | Version de la matrice |

Application **[DOC]** : par le VPN sur la passerelle, hors agent. Vérification de syntaxe (`nft -c -f`), puis chargement d'un bloc (`nft -f`). Une matrice invalide est refusée et l'ancien jeu de règles reste en vigueur **[HYP]**.

### 4.2 Copie du trafic (VPN vers SecTraffic)

Contenu **[DOC]** : copie du trafic **déchiffré**, après vérification de l'adresse source et des règles de profil. SecTraffic voit donc le contenu des échanges en clair. L'agent n'intervient pas dans cette copie **[AGENT]**.

Le mécanisme n'est **pas tranché** dans les documents. Options **[HYP]** :

| Option | Principe | Avantage | Limite |
|---|---|---|---|
| A | Duplication `nftables` vers une interface dédiée | Reste dans la pile existante, sélective par pool | Ajoute de la charge sur la passerelle |
| B | Miroir de trafic du noyau (`tc`) sur l'interface WireGuard | Copie complète, simple | Peu sélectif |
| C | SecTraffic capture lui-même sur un point de transit | Aucune charge ajoutée sur `vpn-gw` | Voit le trafic après routage, source possiblement masquée en phase provisoire |

Décision à prendre avec SecTraffic : **option retenue : à définir**. Recommandation du VPN : option A, car elle conserve la source réelle (adresse du tunnel).

Règles communes **[HYP]** :
- La copie ne contient que le trafic des profils, jamais le plan de contrôle ni le réseau de gestion.
- La copie est en lecture seule pour SecTraffic : aucune réinjection dans la passerelle.
- Si SecTraffic est indisponible, le trafic des utilisateurs continue (la copie n'est pas sur le chemin critique).
- Interface de livraison : non prévue dans le plan d'adressage actuel, à ajouter avec Network Services.

### 4.3 Enregistrements de handshake (Agent vers SecTraffic)

L'agent envoie un enregistrement JSON par handshake à chaque URL listée dans `handshake.sink_urls` (méthode POST) **[AGENT]**. La liste est vide par défaut : SecTraffic doit fournir son URL de réception.

| Champ | Contenu | Exemple |
|---|---|---|
| `event` | Type d'enregistrement | `vpn.handshake` |
| `kind` | `session_start` ou `rekey` | `session_start` |
| `client_ip`, `client_port` | Adresse publique et port UDP source du client | `198.51.100.7`, `40123` |
| `iam_id` | Identifiant IAM du compte | `josue` |
| `device` | Nom de l'appareil | `PC maison` |
| `tunnel_ip` | Adresse du tunnel (pool du profil) | `10.8.0.2` |
| `profile` | `user`, `admin` ou `s2s` | `user` |
| `endpoint_changed` | Le client a changé d'adresse (itinérance) | `false` |
| `via_relay` | L'adresse source est un relais connu | `false` |
| `node` | Nœud qui émet | `vpn-gw-1` |

L'enregistrement contient aussi un horodatage **[AGENT]**.

Règles de génération **[AGENT]** :

| Règle | Valeur |
|---|---|
| Nouvelle session | Handshake après un silence de plus de `session_gap_s` (300 s) |
| Renégociation (`rekey`) | Journalisée si `log_rekeys: true` ; désactivable |
| Changement d'adresse du client | **Toujours** journalisé, même si les `rekey` sont désactivés |
| Relais | Les adresses de `relay_ips` produisent `via_relay: true` ; `client_ip` est alors celle du relais, pas celle de l'utilisateur |
| Nœud passif (haute disponibilité) | N'émet aucun handshake ; seul le nœud actif le fait |
| Cadence de détection | Toutes les 15 s (`wg_watch_interval_s`) |

Garanties de livraison **[AGENT]** : envoi en arrière-plan, file de 2000 enregistrements, **sans nouvelle tentative**. Un enregistrement est perdu (et compté) si la file est pleine ou si SecTraffic est injoignable ; il reste dans le journal local `handshakes.jsonl`. Aucun en-tête d'authentification n'est joint à cet envoi : la réception doit être limitée au réseau de gestion **[HYP]**.

### 4.4 IP de l'utilisateur fournie par le VPN

Besoin : le destinataire (agent récepteur, voir P10) doit connaître l'IP de l'utilisateur et le compte qui lui correspond. Deux adresses sont concernées :

| Adresse | Connue | Sert à | Fournie par |
|---|---|---|---|
| IP du tunnel (`tunnel_ip`) | Dès l'enrôlement | Relier la copie du trafic (source conservée) à un compte | Événements `vpn.tunnel.open` et `vpn.tunnel.close`, et handshake [AGENT] |
| IP publique (`client_ip`) | Au premier handshake | Suivi côté Internet, détection d'itinérance | Enregistrement de handshake **seulement** [AGENT] |

Écart constaté **[AGENT]** :
- Les événements `open` et `close` ne portent pas l'IP publique : elle est inconnue à l'enrôlement.
- L'IP publique part dans le handshake vers `sink_urls`, sans authentification. Les événements `open` et `close` partent vers `notify_url` avec un jeton Bearer.
- Aucun enregistrement de fin de session n'est émis (types observés : `session_start`, `rekey`).

Options pour fournir l'IP publique **[HYP]** :

| Option | Principe | Limite |
|---|---|---|
| 1 | Ajouter l'URL de l'agent récepteur à `handshake.sink_urls` | Configuration seule ; canal sans authentification ni reprise |
| 2 | L'agent émet un événement de session (début, changement d'adresse) sur `notify_url`, avec les champs de la section 4.3 | Évolution de l'agent à développer |

Recommandation : option 1 en attendant, option 2 comme cible. Corrélation côté récepteur **[HYP]** : une table `tunnel_ip` vers `iam_id` tenue par `open` et `close`, la `client_ip` rattachée à chaque handshake, la fin de session déduite d'un silence supérieur à `session_gap_s` ou d'un `close`. Avec un relais, `client_ip` est celle du relais (`via_relay`). L'IP publique est une donnée personnelle : accès restreint.

### 4.5 Métriques et journaux (VPN vers Monitoring et SecTraffic)

| Donnée | Origine | Destinataire | Statut |
|---|---|---|---|
| Compteurs de règles (dont la règle `drop`), refus journalisés | `nftables` | Monitoring, SecTraffic | [DOC] |
| Journal d'audit (enrôlements, révocations, écarts de rapprochement) | Agent (`audit.jsonl`) | Monitoring | [AGENT] |
| Pairs actifs, refus, révocations, latence des opérations | Agent | Monitoring | [DOC] |
| Santé : interface WireGuard, IAM, pairs non gérés, écart entre nœuds | Agent (`vpn_wg_up`, `vpn_iam_up`, `vpn_unmanaged_peers`, `vpn_ha_drift`) | Monitoring | [AGENT] |
| Flux observés : UDP 51820 entrant, `wg-user` vers cible | Passerelle | SecTraffic | [DOC] à communiquer |

Les journaux contiennent des adresses IP : accès restreint, durée de conservation à fixer **[DOC]**.

### 4.6 Demandes d'action (SecTraffic vers VPN)

Cas d'usage **[HYP]** : SecTraffic détecte un comportement anormal et demande une réaction. Les demandes passent par le Backend, seul appelant de l'agent.

| Demande | Chemin | Effet |
|---|---|---|
| Couper un appareil | Backend appelle `DELETE /peers/<clé>` | Pair retiré, adresse libérée, base mise à jour [AGENT] |
| Couper un compte | Suspension dans l'IAM ; événement du Backend, ou rapprochement IAM (300 s par défaut) | Tous les pairs du compte retirés [AGENT] |
| Bloquer un flux | Nouvelle version de la matrice | Règle `drop` ajoutée côté passerelle [DOC] |
| Lever un blocage | Rétablissement dans l'IAM puis nouvel enrôlement, ou retrait de la règle | Selon le cas |

Deux effets à connaître **[AGENT]** :
- Retirer un pair **directement** avec `wg set ... remove` est inefficace : la surveillance (15 s) le restaure tant qu'il est actif dans la base. Il faut passer par `DELETE /peers/<clé>`.
- Retirer un appareil ne bloque pas le compte : l'utilisateur peut enrôler une nouvelle clé tant que le compte reste actif dans l'IAM.

## 5. Utilisation de l'agent par SecTraffic

### 5.1 Principe

SecTraffic **n'appelle pas l'agent directement**. L'API de l'agent n'accepte qu'un secret partagé unique avec le Backend (`X-API-Key`) : le remettre à SecTraffic lui donnerait aussi les droits d'enrôlement et de révocation **[HYP]**.

```text
SecTraffic --> Backend --> API de l'agent --> WireGuard
               (contrôle IAM)   (réseau de gestion)
```

SecTraffic dispose de deux canaux :
1. **Réception** : l'agent lui envoie les handshakes (section 4.3).
2. **Demande** : il sollicite le Backend, qui agit sur l'agent (section 4.6).

### 5.2 API de l'agent

| Appel | Action | Appelant |
|---|---|---|
| `POST /peers` | Enrôler un pair | Backend |
| `DELETE /peers/<clé>` | Révoquer un pair | Backend |
| `PUT /peers/<clé>` | Renouveler la clé d'un pair | Backend |
| `GET /peers` | Lister les pairs actifs | Backend |
| `GET /peers/<identifiant_iam>` | Lister les appareils d'un compte | Backend |

Source : fonctionnalités de l'agent, section 9 **[AGENT]**. Une lecture de la liste des pairs par SecTraffic passe aussi par le Backend **[HYP]**.

### 5.3 Contraintes de l'agent

| Contrainte | Détail |
|---|---|
| Réseau | L'API écoute sur l'adresse du réseau de gestion, jamais sur l'adresse publique |
| Authentification | Secret `X-API-Key` ; vide uniquement en laboratoire |
| Mode laboratoire | Avec `iam.enabled: false`, aucun jeton utilisateur n'est vérifié : **interdit en production** |
| Mode strict | Jeton IAM vérifié, chaque utilisateur n'agit que sur ses appareils, rapprochement actif |
| Résilience IAM | IAM indisponible : sessions maintenues, aucun nouvel enrôlement |
| Coupe-circuit | Le rapprochement s'arrête s'il doit révoquer plus de 20 pairs d'un coup (réponse IAM suspecte) |

Toutes ces lignes : **[AGENT]**. Chaque appel de demande doit être journalisé (qui, quoi, quand, résultat) **[HYP]**.

## 6. Sauvegarde

Le document traite la sauvegarde de l'**état du VPN** et des **données échangées**. L'agent ne contient aucune fonction de sauvegarde : elle est assurée à côté **[AGENT]**. La copie de trafic n'est pas archivée par le VPN **[HYP]**.

### 6.1 Ce qui est sauvegardé

| Élément | Contenu | Sensibilité | Sauvegarde |
|---|---|---|---|
| Base de l'agent (`/var/lib/vpn-manager/vpn-manager.db`) | Clé publique, compte, appareil, profil, adresse, échéance, dernier handshake | Moyenne | Oui, copie cohérente [HYP] |
| Configuration (`/etc/vpn-manager/config.yaml`) | Réglages et secrets (clé API, secrets IAM et Backend) | Très élevée | Oui, chiffrée [HYP] |
| Clés privées du serveur WireGuard | Une paire par interface ; **la même sur les deux nœuds** en haute disponibilité | Très élevée | Oui, chiffrée [HYP] |
| Journaux (`audit.jsonl`, `handshakes.jsonl`) | Événements et handshakes | Moyenne (adresses IP) | Collecte vers un stockage tiers [HYP] |
| Matrice et règles `nftables` | Politique de filtrage | Moyenne | Oui, versionnée [DOC] |
| Image de la VM | Disque complet | Très élevée | Snapshot XCP-ng [DOC] |
| Clés privées des clients | Sur les appareils | Très élevée | **Jamais** [DOC] [AGENT] |
| Copie du trafic déchiffré | Flux en clair | Très élevée | Non, pas par le VPN [HYP] |

Points propres à l'agent **[AGENT]** :
- Journaux : rotation à 50 Mio, 10 fichiers conservés. La conservation est donc bornée en volume, pas en durée.
- Chaque nœud a ses propres journaux : le passif n'écrit aucun handshake. Après une bascule, collecter les deux.
- Le nœud passif reçoit une réplique de la base (toutes les 30 s). C'est une copie de continuité, pas une sauvegarde : une suppression s'y propage.

### 6.2 Méthodes

| Méthode | Usage | Limite |
|---|---|---|
| Snapshot XCP-ng de la VM (`xe vm-snapshot`) | Retour arrière rapide avant un changement [DOC] | Restaure le disque entier : perd les pairs créés après ; contient la clé privée du serveur |
| Copie cohérente de la base SQLite | Restauration ciblée de l'état des pairs [HYP] | À planifier |
| Rapprochement IAM et pairs | Réparer un écart après restauration | Actif seulement avec `iam.enabled: true` [AGENT] |
| Collecte des journaux | Garder les handshakes perdus à l'envoi | Fréquence à fixer |

Le snapshot ne remplace pas la copie de la base : il sert de filet de sécurité, la copie sert à reconstruire.

### 6.3 Restauration

| Cas | Procédure |
|---|---|
| Redémarrage de l'agent | Il recharge la base ; la surveillance restaure en 15 s les pairs absents de WireGuard [AGENT] |
| Règles `nftables` perdues | Recharger la dernière matrice validée, vérifier le compteur de la règle `drop` [HYP] |
| Base perdue ou ancienne | Restaurer la base **avant** de démarrer l'agent. Avec `unmanaged_peers: revoke` (réglage de production), tout pair inconnu de la base est retiré : un démarrage sur base vide coupe tous les utilisateurs [AGENT] |
| VM détruite | Restaurer le snapshot, la configuration, les clés serveur et la base, puis laisser le rapprochement IAM corriger [HYP] |
| Nœud passif désynchronisé | Comparer les empreintes des deux nœuds ; l'écart est signalé (`vpn_ha_drift`) après deux contrôles consécutifs, soit environ 2 min [AGENT] ; objectif M16 : zéro écart [DOC] |
| Handshakes perdus côté SecTraffic | Rejouer depuis `handshakes.jsonl` [HYP] |

Point clé **[DOC]** : l'IAM est la source de vérité des appareils actifs. Après toute restauration, le rapprochement décide quels pairs subsistent.

### 6.4 Règles

- Les sauvegardes contenant des clés privées du serveur ou des secrets sont chiffrées, à accès restreint.
- Un appareil révoqué ne doit pas réapparaître après restauration : le rapprochement le retire.
- Le snapshot de sécurité est supprimé une fois le changement validé **[DOC]**.
- Fréquence, lieu de stockage et durée de conservation : **à fixer**.

## 7. Vérification

| Réf. | Test | Résultat attendu |
|---|---|---|
| INT-01 | Essai croisé avec SecTraffic : flux réels comparés à l'accord et à la matrice | Conformité totale (M15 = 100 %) |
| SEC-06 | Provoquer connexions, refus, révocations, chercher les traces | Complétude de la journalisation (M09 = 100 %) |
| SEC-05 | Suspendre un compte pendant une session | Coupure en 60 s au plus (M08) |
| À créer | SecTraffic reçoit un handshake réel (`client_ip`, `iam_id`, `tunnel_ip` corrects) | Enregistrement conforme à la section 4.3 |
| À créer | Corrélation : `tunnel_ip` vers `iam_id` vers `client_ip` sur un appareil enrôlé, puis révoqué | Table du récepteur cohérente, entrée retirée au `close` |
| À créer | Demande de coupure d'un appareil via le Backend | Pair retiré, non restauré à 15 s, appel journalisé |
| À créer | Perte puis restauration de la base | Zéro écart après rapprochement |

Au niveau de l'agent, les tests unitaires couvrent déjà l'envoi vers la destination, la tolérance à une destination injoignable, la détection d'itinérance et le comportement du nœud passif **[AGENT]**.

## 8. Points ouverts

| N° | Point | Avec qui | Bloquant |
|---|---|---|---|
| P1 | Mécanisme et interface de la copie du trafic | SecTraffic, Network Services | Oui |
| P2 | Format de la matrice des flux | SecTraffic | Oui |
| P3 | Qui bloque : passerelle (proposé) ou SecTraffic | SecTraffic | Oui |
| P4 | URL de réception des handshakes (`sink_urls`) et protection de ce canal | SecTraffic | Oui |
| P5 | Récupération des handshakes perdus (l'envoi n'a pas de nouvelle tentative) | SecTraffic, VPN | Non |
| P6 | Conservation de la copie du trafic côté SecTraffic | SecTraffic | Non |
| P7 | Fréquence, lieu et durée des sauvegardes | VPN, System | Non |
| P8 | Filtrage de l'ouverture vers Internet à définir | Network Services, SecTraffic | Oui |
| P9 | Handshakes via relais : `client_ip` est celle du relais (lien avec P4 et les essais) | VPN, SecTraffic | Non |
| P10 | Identité du destinataire de l'IP utilisateur (agent de SecTraffic ou `gandal-agent`), URL et choix de l'option 1 ou 2 | SecTraffic, VPN | Oui |

## 9. Journal des décisions

| Date | Décision | Validée par |
|---|---|---|
| | | |
