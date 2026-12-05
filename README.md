# VPN Manager

Agent de gestion des pairs WireGuard de `vpn-gw` (Data Center ENSPY, cellule Réseau, sous-cellule VPN).

WireGuard identifie un pair par sa seule clé publique. L'agent fait le pont entre l'identité métier (IAM) et cette clé : il enrôle, révoque, renouvelle, surveille les échéances, restaure les pairs après un redémarrage, journalise l'adresse IP publique de chaque client et réplique son état vers le second nœud.

Les fonctionnalités validées sont listées dans [`docs/FONCTIONNALITES.md`](docs/FONCTIONNALITES.md).

| | |
|---|---|
| Langage | Python 3.10 ou plus (Ubuntu 22.04 fournit 3.10) |
| API | FastAPI + uvicorn, un seul processus |
| Base | SQLite (un fichier, mode WAL) |
| Tâches périodiques | APScheduler 3.x |
| Service | systemd (`vpn-manager.service`), journaux vers journald et fichiers JSON |

## 1. Essayer l'agent sur un poste, sans WireGuard

Utile pour la simulation locale de la sous-cellule : le backend `memory` simule WireGuard en mémoire, rien n'est créé sur la machine.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m vpn_manager --config config/config.dev.yaml serve
```

Dans un autre terminal (la documentation interactive est sur `http://127.0.0.1:8080/docs`) :

```bash
H='X-API-Key: dev-key'
PUB=$(wg genkey | wg pubkey)        # ou toute autre clé WireGuard valide

# Enrôler un appareil : la réponse contient le fichier .conf à remettre au client
curl -s -X POST http://127.0.0.1:8080/peers -H "$H" -H 'Content-Type: application/json' \
  -d "{\"iam_id\":\"josue\",\"public_key\":\"$PUB\",\"device_name\":\"PC maison\",\"profile\":\"user\"}"

curl -s http://127.0.0.1:8080/peers -H "$H"                     # tous les pairs actifs
curl -s http://127.0.0.1:8080/peers/josue -H "$H"               # appareils d'un compte
curl -s -X DELETE "http://127.0.0.1:8080/peers/$PUB" -H "$H"    # révocation
curl -s -X POST http://127.0.0.1:8080/events -H "$H" -H 'Content-Type: application/json' \
  -d '{"type":"account.suspended","iam_id":"josue"}'            # événement IAM
```

Les journaux d'audit sont dans `data/logs/audit.jsonl` et `data/logs/handshakes.jsonl`.

## 2. Installation sur `vpn-gw`

Prérequis : Ubuntu 22.04, `wireguard-tools`, `python3-venv`, interfaces `wg-user` (et `wg-admin`, `wg-s2s` si utilisées) montées par `wg-quick`.

```bash
sudo apt install -y python3-venv wireguard-tools
sudo bash deploy/install.sh              # copie dans /opt/vpn-manager, crée le venv et le service
sudoedit /etc/vpn-manager/config.yaml    # voir section 3
sudo python3 -c 'import secrets; print(secrets.token_hex(32))'   # valeur pour security.api_key
sudo systemctl enable --now vpn-manager 
journalctl -u vpn-manager -f
```

Vérifier une configuration sans démarrer l'agent : `python -m vpn_manager --config <fichier> check-config`. # puisqu'on est en environnement virtuel, executer plutot la commande suivante: 

cd /opt/vpn-manager && sudo /opt/vpn-manager/venv/bin/python -m vpn_manager --config /etc/vpn-manager/config.yaml check-config. 

Le service refuse de démarrer si la configuration est invalide (`ExecStartPre`).

L'unité tourne en root car `wg set` et `wg show ... dump` exigent `CAP_NET_ADMIN`. Une variante avec un utilisateur dédié et `AmbientCapabilities=CAP_NET_ADMIN` est possible mais n'est pas fournie, faute d'avoir pu la vérifier sur une vraie machine.

## 3. Configuration

Aucune valeur dynamique n'est codée en dur : tout est dans `/etc/vpn-manager/config.yaml`, modèle commenté dans [`config/config.example.yaml`](config/config.example.yaml). Une clé inconnue est refusée au démarrage (une faute de frappe est une erreur, pas un oubli silencieux). Tout changement demande `sudo systemctl restart vpn-manager`.

| Section | Contenu |
|---|---|
| `security` | `api_key` : secret partagé avec le Backend (en-tête `X-API-Key`) |
| `iam` | interrupteur `enabled` et paramètres de connexion à l'IAM (section 4) |
| `profiles` | un profil par interface : pool d'adresses, adresses réservées, port public, `allowed_ips` remis au client, plafond d'appareils, durée de validité |
| `client` | ce que contient le `.conf` : `endpoint_host` (IP de la DMZ ou du relais AWS), DNS, MTU, keepalive |
| `wireguard` | `backend: command` (vrai WireGuard) ou `memory` (simulation) |
| `jobs`, `expiry`, `reconcile` | périodicité des tâches, jours de préavis, politique pour les pairs inconnus, coupe-circuit |
| `handshake` | journal des IP clientes : rekeys, adresses de relais, destinations de transmission |
| `backend` | URL et clé pour notifier le Backend des échéances |
| `ha` | haute disponibilité (section 9) |
| `logging`, `database`, `http` | chemins, rotation, autorité de certification interne |

## 4. L'interrupteur IAM (`iam.enabled`)

Une seule valeur règle la rigueur de l'agent, pour ne pas dépendre de l'avancement de la cellule IAM.

| | `iam.enabled: false` (laboratoire) | `iam.enabled: true` (production) |
|---|---|---|
| Droits du compte | tout compte est actif avec tous les profils | l'IAM doit confirmer : compte existant, actif, profil autorisé |
| Connexion utilisateur (`require-login`) | aucun jeton vérifié, l'identité annoncée est acceptée | `Authorization: Bearer <jeton IAM>` obligatoire et vérifié (401 sinon) |
| Isolation entre comptes | non contrôlée | un utilisateur n'agit que sur ses propres appareils ; le rôle `iam.admin_role` peut tout révoquer et consulter |
| IAM indisponible | sans objet | enrôlement et renouvellement refusés (503), sessions existantes maintenues, aucune révocation |
| Rapprochement périodique | désactivé | actif (section 6) |
| `security.api_key` | facultative (avertissement au démarrage) | obligatoire |

La clé de service `X-API-Key` (le Backend est bien le Backend) est indépendante et s'applique dès qu'elle est définie. Le mode laboratoire ne doit jamais être exposé : l'agent le signale au démarrage.

Toute la communication avec l'IAM est isolée dans [`vpn_manager/iam.py`](vpn_manager/iam.py). L'intégration finale consiste à aligner ce seul fichier sur l'API réelle. Contrat implémenté par `HttpIam` :

1. Introspection de jeton (RFC 7662) : `POST iam.introspect_url`, corps `token=<jeton>`, authentification Basic (`client_id`, `client_secret`), réponse `{"active": true, "sub": "...", "roles": [...]}`. Les champs se règlent par `subject_claim` et `roles_claim` (chemin pointé possible : `realm_access.roles`). `subject_claim` doit valoir l'`iam_id` envoyé par le Backend.
2. Lecture d'un compte : `GET iam.account_url` (avec `{iam_id}`), 404 si inconnu, sinon `{"active": true, "vpn_profiles": ["user"]}` (champs réglables).
3. Toute autre réponse ou erreur réseau vaut "IAM indisponible".

Pour une autre technologie, il suffit d'écrire une classe qui implémente `IamClient` (`verify_token`, `get_account`, et `get_accounts` si l'IAM offre une lecture groupée) et de l'ajouter dans `build_iam`.

## 5. API

Réseau de gestion uniquement. Toutes les routes, sauf `/health`, exigent `X-API-Key`. Les erreurs métier ont la forme `{"error": "<code stable>", "message": "...", "details": {...}}` ; un corps de requête mal formé reçoit le 422 standard de FastAPI (`detail`).

| Route | Action | Connexion utilisateur (si `iam.enabled`) |
|---|---|---|
| `POST /peers` | Enrôler : `{iam_id, public_key, device_name, profile}`. Retourne le pair et le fichier `.conf` | oui, `iam_id` = utilisateur connecté |
| `GET /peers?status=active\|all` | Tous les pairs | non (service seul) |
| `GET /peers/{iam_id}` | Appareils d'un compte | oui, propriétaire ou administrateur |
| `PUT /peers/{clé}` | Renouveler : `{new_public_key}`, même adresse de tunnel | oui, propriétaire ou administrateur |
| `DELETE /peers/{clé}` | Révoquer | oui, propriétaire ou administrateur |
| `POST /events` | Événement IAM relayé par le Backend : `account.suspended`, `account.deleted`, `subscription.expired`, révoque tous les appareils du compte | non (service seul) |
| `GET /health` | État : nœud, actif ou passif, IAM | aucune authentification |
| `GET /metrics` | Métriques Prometheus | non (service seul) |
| `PUT /internal/replica`, `GET /internal/fingerprint` | Réplication entre les deux nœuds | non (service seul) |

La clé publique dans le chemin peut contenir `/`, `+` et `=` : l'envoyer telle quelle ou encodée en pourcentage.

Codes d'erreur métier fréquents : `invalid_public_key`, `unknown_profile`, `invalid_device_name` (422) ; `account_unknown`, `account_inactive`, `profile_not_allowed`, `not_account_owner` (403) ; `key_already_enrolled`, `key_in_use`, `device_limit`, `device_name_taken`, `pool_exhausted` (409) ; `peer_not_found` (404) ; `login_required`, `invalid_token`, `invalid_api_key` (401) ; `iam_unavailable`, `not_active_node` (503) ; `wireguard_error` (502).

## 6. Ce que fait l'agent

**Enrôlement** : vérifie le compte et le profil auprès de l'IAM, l'unicité de la clé (en base et dans WireGuard), le plafond d'appareils, puis réserve la première adresse `/32` libre du pool. Les adresses déjà prises par des pairs créés à la main (comme le pair de test du guide de la phase 2) sont évitées. La base et WireGuard sont modifiés ensemble : si `wg set` échoue, rien n'est conservé. Chaque pair est limité à son adresse `/32`.

**Fichier remis au client** : le `.conf` contient `PrivateKey = COLLER_VOTRE_CLE_PRIVEE_ICI` ; l'agent ne voit jamais de clé privée. La réponse JSON fournit aussi les champs séparés (adresse, DNS, MTU, clé du serveur, endpoint, AllowedIPs) pour que le portail puisse les afficher à coller dans un tunnel vide, au cas où l'application cliente refuserait d'importer un fichier à clé privée invalide (à valider avec l'application choisie). Pas de QR code.

**Révocation** : l'intention est écrite en base d'abord, puis `wg set ... remove` est appelé. Si WireGuard échoue, la réponse porte `enforced: false` et la tâche de surveillance retire le pair au plus tard 15 s plus tard. Une cause de révocation est toujours enregistrée.

**Renouvellement** : le nouveau pair reçoit la même adresse, l'ancien passe à l'état `replaced` et est retiré de WireGuard. L'échéance repart de zéro.

**Surveillance WireGuard (toutes les 15 s)** : compare le noyau et la base, et
- restaure les pairs manquants (après un redémarrage de `wg-quick`, qui repart sans les pairs ajoutés par `wg set`) ;
- corrige un `allowed-ips` modifié ;
- retire tout pair révoqué encore présent, et tout pair apparu sur une autre interface que la sienne ;
- traite les pairs inconnus selon `reconcile.unmanaged_peers` : `warn` (défaut, signalé une fois), `revoke` (recommandé en production), `ignore` ;
- journalise les handshakes (section 7).

**Échéances (toutes les 10 min)** : notifie le Backend à J-7, J-3 et J-1 (une fois chacun, `expiry.notify_days`), puis révoque à l'échéance. Une notification non livrée est retentée au passage suivant.

**Rapprochement IAM (toutes les 5 min, mode strict)** : révoque les pairs dont le compte est absent, suspendu, ou n'a plus le droit au profil. Si l'IAM ne répond pas, rien n'est révoqué. Un coupe-circuit (`max_revocations_per_run`) interrompt l'opération et alerte quand trop de révocations sont demandées d'un coup, pour qu'une réponse IAM défectueuse ne coupe pas tous les utilisateurs. Un compte actif sans pair n'est jamais signalé : demander un accès distant est le choix de l'utilisateur.

## 7. Journaux et métriques

Format JSON, une ligne par événement, avec rotation (50 Mio, 10 fichiers par défaut).

- `audit.jsonl` (et journald) : `peer.enrolled`, `peer.revoked`, `peer.renewed`, `peer.enrol_refused`, `peer.restored`, `peer.drift_fixed`, `peer.revocation_enforced`, `peer.unmanaged_detected`, `iam.event`, `reconcile.mismatch`, `reconcile.aborted`, `ha.*`, `agent.started`... La clé publique n'apparaît qu'en 8 caractères.
- `handshakes.jsonl` : une ligne par handshake détecté, pour la sous-cellule Traffic.

```json
{"ts":"2026-11-01T06:10:05Z","event":"vpn.handshake","node":"vpn-gw-1","kind":"session_start",
 "endpoint_changed":false,"iam_id":"josue","device":"PC maison","profile":"user","interface":"wg-user",
 "tunnel_ip":"10.8.0.2","client_ip":"198.51.100.7","client_port":40123,"via_relay":false,
 "handshake_at":"2026-11-01T06:10:04Z","key":"AgICAgIC","level":"INFO"}
```

`kind` vaut `session_start` (premier handshake, ou après `session_gap_s` de silence) ou `rekey` (renégociation périodique de WireGuard, environ toutes les 2 minutes en activité). `endpoint_changed` signale un client qui change de réseau. `handshake.log_rekeys: false` ne garde que les débuts de session et les changements d'adresse. Les enregistrements peuvent aussi être envoyés en POST JSON vers `handshake.sink_urls` (file d'attente en arrière-plan, sans jamais bloquer l'agent).

Deux limites à connaître : la détection se fait par sondage toutes les 15 s, deux handshakes dans cet intervalle n'en donnent qu'un ; et derrière le relais AWS de la phase 2 bis, l'adresse vue par `vpn-gw` est celle du relais, pas celle du client (`handshake.relay_ips` la marque par `via_relay: true`). L'IP réelle n'est journalisée qu'avec une IP publique sur la DMZ.

Métriques (`GET /metrics`) : `vpn_peers_active{profile}`, `vpn_enrolments_total`, `vpn_renewals_total`, `vpn_revocations_total{reason}`, `vpn_refusals_total{operation,reason}`, `vpn_operation_seconds` (durée), `vpn_wg_up{interface}`, `vpn_iam_up`, `vpn_unmanaged_peers`, `vpn_reconcile_aborted_total`, `vpn_job_runs_total{job,result}`, `vpn_job_last_success_timestamp{job}`, `vpn_handshakes_logged_total{kind}`, `vpn_ha_push_total`, `vpn_ha_drift`, `vpn_node_active`.

## 8. Passer du relais AWS à la DMZ

Modifier `client.endpoint_host` (et `profiles.*.endpoint_port` si le port change), vider `handshake.relay_ips`, redémarrer l'agent. Rien d'autre ne change dans l'agent. Les clients déjà enrôlés gardent l'ancien `Endpoint` dans leur fichier : ils doivent le mettre à jour (l'agent ne pousse aucune configuration).

## 9. Haute disponibilité (deux nœuds, keepalived)

Chaque nœud exécute l'agent. Le nœud qui porte la VIP est actif (`ha.role: auto` et `ha.vip`), l'autre est passif.

- Le nœud actif envoie un instantané cohérent de sa base au passif (`PUT /internal/replica`) à chaque modification et toutes les `push_interval_s` secondes. Le passif l'applique et restaure les pairs dans son WireGuard.
- Le passif refuse toute écriture (503 `not_active_node`) et ne journalise pas de handshakes. Un nœud actif refuse tout instantané (409), ce qui évite qu'un ancien actif écrase le nouveau en cas de double activation, et le signale (`ha.split_brain_suspected`).
- Toutes les `verify_interval_s`, l'actif compare l'empreinte de l'état réel de WireGuard des deux nœuds (`vpn_ha_drift`, objectif 0).
- En cas de doute sur son rôle (commande `ip` en échec), un nœud se considère passif.
- Une bascule perd au plus les modifications faites depuis le dernier envoi (quelques secondes).

Prérequis indispensables : les deux nœuds doivent partager la même clé privée WireGuard pour chaque interface (sinon les clients ne peuvent pas se reconnecter après la bascule) ; l'API de chaque nœud doit être joignable par l'autre sur le réseau de gestion ; `security.api_key` identique des deux côtés ; les interfaces `wg-*` montées sur les deux nœuds.

## 10. Sécurité : points à retenir

- L'API n'écoute que sur le réseau de gestion (`api.host`). Elle n'est jamais exposée côté DMZ ou Internet.
- Les secrets (`api_key`, `client_secret`) sont dans un fichier en `0600` ; `check-config` avertit si les droits sont trop larges.
- Aucune clé privée ne transite ni n'est stockée. Les journaux ne contiennent que 8 caractères des clés publiques.
- Les commandes `wg` sont lancées sans shell, avec clé et nom d'interface validés avant.
- Un seul processus uvicorn : le verrou et l'état des tâches sont en mémoire. Ne pas lancer plusieurs workers.
- La base ne purge pas les anciens pairs révoqués (utile pour l'audit, volume négligeable). Une purge manuelle reste possible.

## 11. Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Les 128 tests de la logique (configuration, WireGuard, base, enrôlement, révocation, renouvellement, tâches, IAM HTTP contre un faux serveur local, sécurité, HA avec deux nœuds simulés, journaux, métriques) tournent avec le backend `memory` et un IAM factice. `tests/test_api.py` (couche FastAPI) et `tests/test_scheduler.py` (APScheduler) s'activent d'eux-mêmes quand `fastapi`, `httpx` et `apscheduler` sont installés.

Ce qui a été exécuté pendant la réalisation : toute la logique ci-dessus, sous Python 3.13. Ce qui n'a pas pu l'être : la couche FastAPI, APScheduler, un vrai `wg`, systemd et un vrai IAM (le réseau de l'environnement de développement refusait l'accès à PyPI). Lancer `python -m pytest` sur `vpn-gw` ou sur un poste, puis les essais de la section 1, vérifie ces couches. Le code cible Python 3.10 mais n'a été exécuté que sous 3.13.

## 12. Dépannage

| Symptôme | Piste |
|---|---|
| Le service ne démarre pas | `journalctl -u vpn-manager -n 50` ; `python -m vpn_manager --config /etc/vpn-manager/config.yaml check-config` |
| `wireguard_error` sur toutes les opérations | interface `wg-*` non montée (`wg show`), binaire absent, droits insuffisants (service lancé sans root) |
| `vpn_wg_up{interface="..."} 0` | l'interface de ce profil n'existe pas ou est arrêtée |
| 401 `invalid_api_key` | `X-API-Key` absent ou différent de `security.api_key` |
| 401 `login_required` | `iam.enabled: true` : joindre `Authorization: Bearer <jeton>` |
| 503 `iam_unavailable` | IAM injoignable ou identifiants de client refusés (introspection) ; vérifier `iam.*` et l'URL |
| 503 `not_active_node` | requête envoyée au nœud passif : viser la VIP |
| Pair test de la phase 2 signalé `peer.unmanaged_detected` | normal : pair créé à la main ; le retirer de `wg-user.conf` ou garder `reconcile.unmanaged_peers: warn` |
| `pool_exhausted` | pool trop petit pour le nombre de comptes : agrandir le pool du profil (et la route retour côté Network Services) |

## 13. Arborescence

```
vpn-manager/
  README.md  requirements.txt  requirements-dev.txt  pytest.ini
  config/    config.example.yaml (production)  config.dev.yaml (simulation)
  deploy/    vpn-manager.service  install.sh
  docs/      FONCTIONNALITES.md
  vpn_manager/
    config.py      configuration YAML validée
    iam.py         tout ce qui parle à l'IAM (seul fichier à adapter)
    security.py    clé de service, connexion utilisateur, droits
    service.py     enrôlement, révocation, renouvellement, événements
    jobs.py        surveillance WireGuard, échéances, rapprochement IAM, contrôle HA
    wireguard.py   pilotage de wg (réel) et simulation en mémoire
    db.py          SQLite
    ha.py          rôle actif/passif, réplication, empreinte
    outbound.py    notifications Backend, transmission des handshakes
    journal.py     journaux JSON       metrics.py   métriques Prometheus
    api.py         routes FastAPI      scheduler.py APScheduler
    bootstrap.py   assemblage          __main__.py  ligne de commande
  tests/
```
