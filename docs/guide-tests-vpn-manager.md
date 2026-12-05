# Guide : tests de recette de `vpn-manager` sur `vpn-gw`

| Champ | Valeur |
|---|---|
| Projet | Data Center ENSPY, cellule Réseau, sous-cellule VPN |
| Cible | Agent `vpn-manager` (FastAPI, SQLite, APScheduler) installé dans `/opt/vpn-manager` sur `vpn-gw` |
| Client de test | Second PC sous Ubuntu, WireGuard installé, connexion créée par l'interface NetworkManager |
| Prérequis | Base de `vpn-gw` validée (phase 1), tunnel WireGuard prouvé (phase 2), agent installé et démarré |
| Objectif | Exercer tous les endpoints, partie par partie, sans IAM (partie S) puis avec IAM (partie I) |
| Durée estimée | 2 h (partie S), 1 h (partie I) |
| Résultat | Agent entièrement fonctionnel sans IAM : un client reçoit son `.conf`, se connecte, tout est journalisé, la base montre le client, les métriques sont lisibles |

Source des comportements attendus : le README du dépôt. Quand le README ne précise pas une valeur (nom de table, nom de champ JSON, chemin de journal), le guide demande de la **relever** au lieu de la supposer. Le journal des essais (section 14) reçoit alors la valeur observée.

## 0. Conventions et précautions

### Où taper les commandes

| Étiquette | Ressource | Accès |
|---|---|---|
| `[VM]` | VM `vpn-gw` | `ssh vpn-gw@192.168.123.172` |
| `[CLIENT]` | Second PC Ubuntu. D'abord sur le réseau de la box (enrôlement), puis sur un autre réseau, par exemple le partage de connexion d'un téléphone (connexion) | Terminal local et Paramètres, Réseau, VPN |
| `[BOX]` | Routeur TP-Link du labo | Interface web |
| `[XCP]` | Hôte XCP-ng | `xe` ou Xen Orchestra |

### Règles

1. Un test à la fois, résultat noté dans le journal (section 14) avant de passer au suivant.
2. L'API n'écoute que sur `127.0.0.1:8080` : tous les `curl` se tapent sur `[VM]`, sauf l'enrôlement du client réel (section 7, par tunnel SSH).
3. Les pairs de test portent des `iam_id` préfixés `t-` : ils sont tous révoqués en section 13.
4. Toute modification de `/etc/vpn-manager/config.yaml` est précédée d'une sauvegarde et suivie de `check-config`.
5. Aucun test de ce guide n'envoie de clé privée à l'agent.

### Snapshot de sécurité `[XCP]`

Même méthode que le guide de la phase 1, nom `avant-tests-manager` (un seul UUID, sans virgule, avant toute commande destructive).

### Outils et variables `[VM]`

```bash
sudo apt install -y jq sqlite3
export API=http://127.0.0.1:8080
read -rs KEY; export KEY            # coller la valeur de security.api_key
api()     { curl -s -w '\n[HTTP %{http_code}]\n' -H "X-API-Key: $KEY" "$@"; }
apijson() { api -H 'Content-Type: application/json' "$@"; }
enc()     { python3 -c 'import sys,urllib.parse as u;print(u.quote(sys.argv[1],safe=""))' "$1"; }
newpub()  { wg genkey | wg pubkey; }
enrol()   { apijson -X POST $API/peers -d "{\"iam_id\":\"$1\",\"public_key\":\"$2\",\"device_name\":\"$3\",\"profile\":\"$4\"}"; }
bk() { sudo mkdir -p /var/backups/base-vm && sudo cp -a "$1" "/var/backups/base-vm/$(basename "$1").$(date +%Y%m%d-%H%M%S)"; }
```

### Outils du client `[CLIENT]`

WireGuard est déjà installé. Le guide a besoin de `wg` (génération de clé), de `jq`, de `curl` et de `ssh` :

```bash
sudo apt install -y wireguard-tools jq curl openssh-client
wg --version && jq --version
```

Le PC client doit pouvoir joindre `192.168.123.172` en SSH quand il est sur le réseau de la box (enrôlement), puis disposer d'un second réseau hors de la box (connexion).

## 1. Pré-vérifications (P)

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| P01 | `systemctl is-active vpn-manager` | `active` |
| P02 | `sudo /opt/vpn-manager/venv/bin/python -m vpn_manager --config /etc/vpn-manager/config.yaml check-config` | `configuration valide`, `IAM active : False`, 3 profils (user, admin, s2s) |
| P03 | `sudo ss -lntp \| grep 8080` | Écoute sur `127.0.0.1:8080` uniquement |
| P04 | `for i in wg-user wg-admin wg-s2s; do sudo wg show $i >/dev/null 2>&1 && echo "$i OK" \|\| echo "$i ABSENT"; done` | Trois `OK` (voir P06 sinon) |
| P05 | `sudo journalctl -u vpn-manager -n 40 --no-pager \| grep '"level":"ERRO' \| tail -n 3` | Aucune erreur récente |

### P06. Erreurs `ERRO` toutes les 15 s (constat de l'installation)

Le statut du service montre des lignes `ERRO` à chaque cycle de 15 s, cadence de la surveillance WireGuard. Hypothèse la plus probable : une interface de profil (`wg-admin` ou `wg-s2s`) n'est pas montée. Le README précise que `vpn_wg_up{interface} 0` et les erreurs `wireguard_error` ont cette cause. Vérifier avant de continuer :

```bash
sudo journalctl -u vpn-manager -n 60 --no-pager | grep '"level":"ERRO' | tail -n 2   # lire le message complet
curl -s -H "X-API-Key: $KEY" $API/metrics | grep '^vpn_wg_up'
```

Si une interface est absente, la monter (valeurs conformes au `check-config` ; clés propres à chaque interface) :

```bash
for p in "wg-admin 10.9.0.1/28 51821" "wg-s2s 10.10.0.1/28 51822"; do
  set -- $p
  [ -f /etc/wireguard/$1.conf ] && continue
  sudo sh -c "umask 077; wg genkey > /etc/wireguard/$1.key"
  sudo tee /etc/wireguard/$1.conf >/dev/null <<CONF
[Interface]
Address = $2
ListenPort = $3
PrivateKey = $(sudo cat /etc/wireguard/$1.key)
CONF
  sudo chmod 600 /etc/wireguard/$1.conf
  sudo wg-quick up $1
done
sudo wg show interfaces
```

Attendu : `wg-user wg-admin wg-s2s`, puis plus d'`ERRO` au cycle suivant (attendre 20 s, relancer P05). Retour arrière : `sudo wg-quick down <if>` puis supprimer les fichiers `/etc/wireguard/<if>.*`.

### P07. Chemins à relever `[VM]`

```bash
sudo grep -nA8 -E '^(logging|database|handshake):' /etc/vpn-manager/config.yaml
export DB=<chemin du fichier SQLite>
export LOGDIR=<dossier des journaux JSON>
sudo ls -l "$DB" "$LOGDIR"
sudo sqlite3 -readonly "$DB" '.tables'
```

Noter le nom de la table des pairs : `export TBL=<nom>`. `sudo sqlite3 -readonly "$DB" ".schema $TBL"` donne les colonnes à lire dans les tests.

## Partie S : tests sans IAM (`iam.enabled: false`)

Mode laboratoire : tout compte est actif avec tous les profils, aucun jeton n'est vérifié. L'agent signale ce mode au démarrage (`journalctl -u vpn-manager | grep -i iam`).

### 2. Santé, documentation, clé de service (S01 à S09)

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| S01 | `curl -s -w '\n[HTTP %{http_code}]\n' $API/health` | 200 sans clé ; JSON avec nœud `vpn-gw-1`, rôle actif, état IAM |
| S02 | `curl -s -o /dev/null -w '%{http_code}\n' $API/docs` | 200 (documentation interactive) |
| S03 | `curl -s -w '\n[HTTP %{http_code}]\n' $API/metrics` | 401 `invalid_api_key` |
| S04 | `curl -s -w '\n[HTTP %{http_code}]\n' -H 'X-API-Key: faux' $API/peers` | 401 `invalid_api_key` |
| S05 | `curl -s -w '\n[HTTP %{http_code}]\n' $API/peers` | 401 `invalid_api_key` |
| S06 | `api $API/peers` | 200, liste vide ou pairs existants (pair de test de la phase 2 non géré, absent de la liste) |
| S07 | `api "$API/peers?status=all"` | 200, inclut les pairs non actifs |
| S08 | `api $API/metrics \| head -n 40` | 200, format Prometheus, métriques `vpn_*` listées en section 8 |
| S09 | `api -X PUT $API/internal/fingerprint` et `api $API/internal/fingerprint` | Comportement avec `HA : desactivee` à **relever** (informatif, non bloquant) |

### 3. Enrôlement : validations et refus (S10 à S24)

Générer les clés de test : `K1=$(newpub); K2=$(newpub); K3=$(newpub); K4=$(newpub); K5=$(newpub)`.

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| S10 | `enrol t-alice "pasunecle" PC user` | 422 `invalid_public_key` |
| S11 | `enrol t-alice $K1 PC inconnu` | 422 `unknown_profile` |
| S12 | `enrol t-alice $K1 "<x>;ls" user` | 422 `invalid_device_name` |
| S13 | `apijson -X POST $API/peers -d '{"iam_id":"t-alice"}'` | 422 standard FastAPI (`detail`) |
| S14 | `apijson -X POST $API/peers -d 'pas du json'` | 422 |
| S15 | `enrol t-alice $K1 PC-maison user` | 200 ou 201 : pair + fichier `.conf` (voir S20) |
| S16 | `enrol t-bob $K1 PC-bob user` (même clé) | 409 `key_already_enrolled` |
| S17 | `enrol t-alice $K2 PC-maison user` | 409 `device_name_taken` |
| S18 | `enrol t-alice $K2 PC-bureau user` puis `enrol t-alice $K3 Tel user` | 200 (2e et 3e appareils) |
| S19 | `enrol t-alice $K4 Tablette user` | 409 `device_limit` (plafond user : 3) |
| S20 | Voir ci-dessous | Contenu du `.conf` conforme |
| S21 | `enrol t-admin $K4 PC-admin admin` | 200, adresse dans 10.9.0.0/28 |
| S22 | `enrol t-site $K5 Site-B s2s` | 200, adresse dans 10.10.0.0/28 |
| S23 | `sudo wg set wg-user peer $(newpub) allowed-ips 10.8.0.200/32` ; noter la clé ; `enrol t-carol <cette clé> PC user` | 409 `key_in_use` (clé présente dans WireGuard, absente de la base) ; retirer ensuite le pair manuel |
| S24 | `enrol t-dan $(newpub) PC admin` puis `enrol t-dan $(newpub) PC2 admin` puis `enrol t-dan $(newpub) PC3 admin` | 3e demande en 409 `device_limit` (plafond admin : 2) |

### S20. Contrôle du fichier de configuration

Rejouer l'enrôlement nominal avec une clé neuve et conserver la réponse brute :

```bash
K6=$(newpub)
curl -s -X POST $API/peers -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d "{\"iam_id\":\"t-erin\",\"public_key\":\"$K6\",\"device_name\":\"PC-erin\",\"profile\":\"user\"}" > /tmp/enrol-erin.json
jq 'keys' /tmp/enrol-erin.json        # relever le nom du champ contenant le .conf
```

Attendus sur le `.conf` (README sections 3 et 6) :

| Champ | Valeur attendue |
|---|---|
| `PrivateKey` | `COLLER_VOTRE_CLE_PRIVEE_ICI` (jamais une vraie clé) |
| `Address` | `/32` tirée du pool 10.8.0.0/24, différente de 10.8.0.1 et des pairs manuels |
| `DNS`, `MTU` | Valeurs de la section `client` de la configuration |
| `PublicKey` (pair) | Clé publique de `wg-user` : `sudo cat /etc/wireguard/wg-user.pub` |
| `Endpoint` | `56.228.102.242:51820` (valeur de `endpoint_host`) |
| `AllowedIPs` | Valeur de `allowed_ips` du profil `user` (doit contenir 10.8.0.1/32 et la cible de test) |
| `PersistentKeepalive` | 25 |

La réponse contient aussi les champs séparés (adresse, DNS, MTU, clé serveur, endpoint, AllowedIPs) : vérifier leur cohérence avec le `.conf`.

### 4. Lecture, noyau et base (S25 à S29)

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| S25 | `api $API/peers \| head -n 60` | Les pairs actifs créés (alice x3, admin, site, erin...) avec leur profil et adresse |
| S26 | `api $API/peers/t-alice` | 3 appareils de `t-alice` |
| S27 | `api $API/peers/t-inconnu` | Liste vide ou 404 (à relever) |
| S28 | `sudo wg show wg-user allowed-ips` ; idem `wg-admin`, `wg-s2s` | Chaque pair sur **sa** seule interface, `allowed-ips` = son `/32` |
| S29 | `sudo sqlite3 -readonly "$DB" "select * from $TBL;" \| head -n 20` | Une ligne par pair, statut actif, aucune clé privée |

### 5. Cycle de vie : renouvellement, révocation, événements (S30 à S39)

Enrôlement et connexion du client réel : section 7. Ici, tests de l'API seule.

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| S30 | `apijson -X PUT $API/peers/$(enc $K6) -d "{\"new_public_key\":\"$(newpub)\"}"` | 200, **même adresse** de tunnel ; ancien pair `replaced` et retiré de `wg show` ; échéance remise à zéro |
| S31 | `apijson -X PUT $API/peers/$(enc $K6) -d "{\"new_public_key\":\"$(newpub)\"}"` (ancienne clé) | Refus (404 `peer_not_found` attendu : ancienne clé plus active) |
| S32 | `api -X DELETE $API/peers/$(enc $K3)` | 200, `enforced: true` ; pair absent de `wg show wg-user` |
| S33 | Rejouer S32 | 404 `peer_not_found` |
| S34 | `enrol t-alice $K3 Tel user` après S32 | 200 : la place libérée est réutilisable, clé révoquée réenrôlable (à relever) |
| S35 | `apijson -X POST $API/events -d '{"type":"account.suspended","iam_id":"t-alice"}'` | 200 ; les 3 appareils de `t-alice` révoqués ; `GET /peers/t-alice` sans pair actif |
| S36 | Enrôler `t-fred` (1 appareil) puis `{"type":"account.deleted","iam_id":"t-fred"}` | Pair révoqué |
| S37 | Enrôler `t-gil` puis `{"type":"subscription.expired","iam_id":"t-gil"}` | Pair révoqué |
| S38 | `{"type":"inconnu","iam_id":"t-alice"}` | Refus clair (code à relever) |
| S39 | `api -X DELETE $API/peers/$(enc $(newpub))` | 404 `peer_not_found` |

Après chaque révocation : `sudo grep -c peer.revoked "$LOGDIR"/audit.jsonl` augmente et la cause est renseignée.

### 6. Tâches périodiques (S50 à S56)

| ID | Action `[VM]` | Attendu (après au plus 20 s) |
|---|---|---|
| S50 | `sudo wg set wg-user peer <clé d'un pair actif> remove` | Pair restauré ; événement `peer.restored` dans `audit.jsonl` |
| S51 | `sudo wg set wg-user peer <clé d'un pair actif> allowed-ips 10.8.0.250/32` | `allowed-ips` corrigé ; `peer.drift_fixed` |
| S52 | `sudo wg set wg-user peer $(newpub) allowed-ips 10.8.0.251/32` | Signalé une seule fois : `peer.unmanaged_detected` ; `vpn_unmanaged_peers` à 1 (politique `warn`) ; retirer ensuite le pair |
| S53 | Révoquer un pair puis le rajouter à la main (`wg set ... allowed-ips`) | Retiré à nouveau (pair révoqué encore présent) |
| S54 | Ajouter à la main sur `wg-admin` la clé d'un pair du profil `user` | Retiré (pair apparu sur une autre interface que la sienne) |
| S55 | `sudo wg-quick down wg-user && sudo wg-quick up wg-user`, attendre 20 s, `sudo wg show wg-user peers` | Pairs actifs restaurés (le redémarrage de `wg-quick` les efface) |
| S56 | `sudo systemctl restart vpn-manager`, attendre 5 s, `api $API/peers` | Mêmes pairs qu'avant : la base persiste |

Échéances (optionnel) : la validité par défaut est de 90 jours. Pour tester les notifications J-7, J-3, J-1 et la révocation, lire `config/config.example.yaml` (section `expiry` et durée de validité), copier la configuration (`bk`), réduire temporairement la validité d'un profil, redémarrer, observer l'audit (toutes les 10 min), puis restaurer.

### 7. Bout en bout avec un client réel : PC Ubuntu et NetworkManager (S40 à S49c)

**Prérequis `[VM]`** : `sysctl net.ipv4.ip_forward` vaut 1 ; règles `nftables` de transfert de `wg-user` vers la cible de test et masquerade (guide de la phase 2, section 3.3, pool 10.8.0.0/24) ; cible de test joignable (`ping`) ; `AllowedIPs` du profil `user` contient la cible. Chemin UDP 51820 jusqu'à `vpn-gw` : relais d'endpoint `56.228.102.242` ou redirection de la box.

**Principe** : l'enrôlement se fait sur le réseau de la box (réseau interne), la connexion sur un autre réseau. L'agent ne voit jamais la clé privée : elle est générée sur le PC client et saisie à la main dans NetworkManager.

| ID | Étape | Attendu |
|---|---|---|
| S40 | `[CLIENT]` sur le réseau de la box, dans un terminal dédié : `ssh -N -L 8080:127.0.0.1:8080 vpn-gw@192.168.123.172` (laisser ouvert) | Tunnel SSH vers l'API de gestion, aucune sortie |
| S41 | `[CLIENT]` : `umask 077; wg genkey \| tee cle.key \| wg pubkey > cle.pub; cat cle.pub` | Clé privée restée sur le poste, clé publique affichée |
| S42 | `[CLIENT]` : `read -rs KEY; curl -s -X POST http://127.0.0.1:8080/peers -H "X-API-Key: $KEY" -H 'Content-Type: application/json' -d "{\"iam_id\":\"t-client\",\"public_key\":\"$(cat cle.pub)\",\"device_name\":\"PC-ubuntu\",\"profile\":\"user\"}" > rep.json` puis `jq 'keys' rep.json` | 200 ; `rep.json` contient le pair, le `.conf` et les champs séparés ; noter les noms de champs |
| S43 | `[CLIENT]` : lire les valeurs à saisir avec `jq . rep.json` (voir tableau ci-dessous), puis créer la connexion : Paramètres, Réseau, VPN, bouton `+`, **WireGuard** | Connexion `vpn-gw` créée et enregistrée |
| S44 | `[CLIENT]` : quitter le réseau de la box (partage de connexion du téléphone), vérifier `curl -s https://ifconfig.me`, puis activer l'interrupteur de la connexion VPN dans Paramètres, Réseau | Adresse publique différente de la box ; VPN affiché comme connecté |
| S45 | `[CLIENT]` : `sudo wg show` et `ip -br addr show` puis `[VM]` : `sudo wg show wg-user` | Interface WireGuard portant le nom de la connexion, `latest handshake` récent des deux côtés |
| S46 | `[CLIENT]` : `ping -c 3 10.8.0.1` puis `ping -c 3 <IP_CIBLE>` | Réponses |
| S47 | `[CLIENT]` : `ip route get 1.1.1.1` et `ping -c 2 1.1.1.1` | Route par l'interface normale (pas par l'interface WireGuard) : split tunnel |
| S48 | `[VM]` : `sudo tail -n 3 "$LOGDIR"/handshakes.jsonl \| jq .` | Ligne `vpn.handshake`, `kind: session_start`, `iam_id: t-client`, `device: PC-ubuntu`, `tunnel_ip`, `client_ip`, `via_relay` (true derrière le relais AWS) |
| S49 | `[VM]` : `api $API/peers/t-client` et `sudo sqlite3 -readonly "$DB" "select * from $TBL where iam_id='t-client';"` | Le client apparaît, actif, avec son adresse |

#### S43. Saisie dans NetworkManager (Paramètres, Réseau, VPN, WireGuard)

La clé privée de l'agent est un texte à remplacer : **ne pas importer** le `.conf` brut, qui contient `COLLER_VOTRE_CLE_PRIVEE_ICI` (l'import risque d'être refusé). Saisir les champs à la main :

| Champ de l'interface | Valeur | Source |
|---|---|---|
| Nom de la connexion | `vpn-gw` (15 caractères au plus, devient le nom de l'interface) | Libre |
| Clé privée (Interface) | Contenu de `cle.key` : `cat cle.key` | S41 |
| Adresse IPv4 (onglet IPv4, méthode **Manuelle**), masque `/32` ou 255.255.255.255 | Champ `Address` du `.conf` (adresse du pool) | `rep.json` |
| DNS (onglet IPv4) | Valeur de `DNS` du `.conf` ; laisser **vide** si le DNS interne n'existe pas encore | `rep.json` |
| MTU (si le champ existe) | Valeur de `MTU` du `.conf` | `rep.json` |
| Clé publique (Pair) | Clé publique de `wg-user` du serveur | `rep.json` ou `sudo cat /etc/wireguard/wg-user.pub` |
| Endpoint (Pair) | `56.228.102.242:51820` | `rep.json` |
| Allowed IPs (Pair) | Valeur de `AllowedIPs` du `.conf` (séparateur indiqué par le champ) | `rep.json` |
| Persistent keepalive (Pair) | 25 | `rep.json` |

Remarques :

- NetworkManager pose lui-même les routes à partir des `Allowed IPs` : aucune route manuelle à ajouter.
- Si la résolution Internet se dégrade à l'activation, vider le champ DNS et réactiver (le DNS interne n'est pas indispensable aux tests par adresse IP).
- Selon la version d'Ubuntu, le formulaire de création WireGuard peut ne pas exister dans Paramètres. Dans ce cas, relever la version (`nmcli --version`, `lsb_release -d`) et utiliser `nm-connection-editor` (même formulaire), ou importer en ligne de commande un fichier dont la clé privée a été remplacée : `nmcli connection import type wireguard file vpn-gw.conf`.

#### Fin de parcours avec le client réel

| ID | Étape | Attendu |
|---|---|---|
| S49b | `[CLIENT]` : afficher `cat cle.pub`. `[VM]` : `api -X DELETE $API/peers/$(enc <cette clé publique>)` ; `[CLIENT]` : `ping -c 2 -W 2 10.8.0.1` après 20 s | `ping` échoue ; `peer.revoked` dans l'audit ; pair absent de `wg show wg-user` ; connexion NetworkManager encore « active » mais sans handshake |
| S49c | Renouvellement : réenrôler (S42) avec une nouvelle clé, puis sur le réseau de la box `PUT /peers/<ancienne clé>` avec `{"new_public_key":"<nouvelle clé>"}` ; remplacer la clé privée dans la connexion NetworkManager ; reconnecter (S44) | Même adresse de tunnel, handshake retrouvé, ancien pair `replaced` |

Avec le relais AWS, `client_ip` est l'adresse du relais (limite documentée) ; `handshake.relay_ips` doit la contenir pour que `via_relay` soit vrai. Le client s'enrôle toujours depuis le réseau interne, conformément à la conception.

### 8. Journaux, base et métriques (S60 à S69)

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| S60 | `sudo jq -r .event "$LOGDIR"/audit.jsonl \| sort \| uniq -c` | Présents : `peer.enrolled`, `peer.enrol_refused`, `peer.renewed`, `peer.revoked`, `peer.restored`, `peer.drift_fixed`, `peer.unmanaged_detected`, `iam.event`, `agent.started` |
| S61 | `sudo grep -c . "$LOGDIR"/audit.jsonl` puis comparer au nombre d'opérations faites | Chaque opération a sa ligne |
| S62 | `sudo grep -E 'PrivateKey\|COLLER_VOTRE' "$LOGDIR"/*.jsonl \| head` | Aucune clé privée dans les journaux |
| S63 | `sudo jq -r .key "$LOGDIR"/audit.jsonl \| awk '{print length}' \| sort -u` | Clés tronquées à 8 caractères |
| S64 | `sudo ls -l "$LOGDIR"` | Fichiers JSON ; rotation configurée (50 Mio, 10 fichiers par défaut) |
| S65 | `sudo journalctl -u vpn-manager -n 20 --no-pager` | Mêmes événements dans journald |

Métriques (`api $API/metrics \| grep '^vpn_'`), valeurs à comparer aux opérations réalisées :

| Métrique | Contrôle |
|---|---|
| `vpn_peers_active{profile}` | Égale au nombre de pairs actifs par profil (`GET /peers`) |
| `vpn_enrolments_total`, `vpn_renewals_total`, `vpn_revocations_total{reason}` | Cohérents avec S15 à S37 |
| `vpn_refusals_total{operation,reason}` | Augmente après S10 à S19 |
| `vpn_operation_seconds` | Présente (histogramme de durée) |
| `vpn_wg_up{interface}` | 1 pour `wg-user`, `wg-admin`, `wg-s2s` |
| `vpn_unmanaged_peers` | 0 hors S52 |
| `vpn_job_runs_total{job,result}`, `vpn_job_last_success_timestamp{job}` | Dernier succès de moins de 1 min pour la surveillance |
| `vpn_handshakes_logged_total{kind}` | Augmente après S45 |
| `vpn_iam_up`, `vpn_node_active`, `vpn_ha_push_total`, `vpn_ha_drift` | Valeurs à relever (IAM et HA inactifs) |

### Critères de fin de la partie S

- [ ] P01 à P05 réussis, plus aucune erreur `ERRO` périodique.
- [ ] S01 à S39 conformes (écarts expliqués dans le journal).
- [ ] S40 à S49 réussis : PC Ubuntu enrôlé, connecté par NetworkManager, handshake journalisé, présent en base.
- [ ] S49b et S49c conformes (révocation et renouvellement avec le client réel).
- [ ] S50 à S56 conformes (surveillance, restauration, persistance).
- [ ] S60 à S65 et métriques cohérentes.
- [ ] Nettoyage de la section 13 effectué.

## Partie I : tests avec IAM (`iam.enabled: true`)

### 9. Mise en place (I00)

Choisir un IAM : Keycloak du labo, ou le faux IAM de l'annexe A (contrat du README : introspection RFC 7662 et lecture de compte). Lire `config/config.example.yaml` pour les noms exacts des clés de la section `iam`.

```bash
bk /etc/vpn-manager/config.yaml
sudoedit /etc/vpn-manager/config.yaml     # iam.enabled: true, introspect_url, account_url, client_id, client_secret, subject_claim, roles_claim, admin_role
sudo /opt/vpn-manager/venv/bin/python -m vpn_manager --config /etc/vpn-manager/config.yaml check-config
sudo systemctl restart vpn-manager
```

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| I00 | `check-config` puis `api $API/health` | `IAM active : True`, état IAM sain ; `api_key` obligatoire (définie) ; `vpn_iam_up 1` |

Avec le faux IAM de l'annexe : jetons `tok-alice` (compte `alice`, actif, profil user), `tok-bob` (compte `bob`, inactif), `tok-carol` (compte `carol`, sans droit d'accès VPN), `tok-admin` (rôle `vpn-admin`, profils user et admin). Variable : `bearer() { echo "Authorization: Bearer $1"; }`.

### 10. Enrôlement avec connexion utilisateur (I01 à I14)

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| I01 | `enrol alice $(newpub) PC user` (sans jeton) | 401 `login_required` |
| I02 | Idem avec `-H "$(bearer tok-faux)"` | 401 `invalid_token` |
| I03 | Jeton `tok-alice`, `iam_id` = `alice`, profil `user` | 200 ; `.conf` remis |
| I04 | Jeton `tok-alice`, `iam_id` = `bob` | 403 `not_account_owner` |
| I05 | Jeton `tok-bob` (compte inactif) | 403 `account_inactive` |
| I06 | Compte inconnu de l'IAM | 403 `account_unknown` |
| I07 | `alice` demande le profil `admin` | 403 `profile_not_allowed` |
| I08 | Jeton `tok-admin`, profil `admin` | 200, adresse dans 10.9.0.0/28 |
| I09 | Sans en-tête `X-API-Key`, avec jeton valide | 401 `invalid_api_key` (clé de service indépendante) |
| I10 | `GET /peers` avec `X-API-Key` seule | 200 (service seul, sans jeton) |
| I11 | `GET /peers/alice` avec `tok-alice` | 200 (propriétaire) |
| I12 | `GET /peers/alice` avec `tok-bob` | 403 (autre utilisateur) |
| I13 | `GET /peers/alice` avec `tok-admin` | 200 (rôle `admin_role`) |
| I14 | `/health` sans clé | 200, état IAM présent |

### 11. Renouvellement, révocation, événements (I20 à I27)

| ID | Commande `[VM]` | Attendu |
|---|---|---|
| I20 | `PUT /peers/{clé d'alice}` avec `tok-alice` | 200, même adresse |
| I21 | Même requête avec `tok-bob` | 403 `not_account_owner` |
| I22 | `DELETE` d'un appareil d'alice avec `tok-alice` | 200, `enforced: true` |
| I23 | `DELETE` d'un appareil d'alice avec `tok-bob` | 403 |
| I24 | `DELETE` d'un appareil d'alice avec `tok-admin` | 200 (administrateur) |
| I25 | `POST /events` `account.suspended` pour `alice` (clé de service seule) | Tous ses appareils révoqués |
| I26 | `POST /events` avec jeton utilisateur seul, sans clé de service | 401 `invalid_api_key` |
| I27 | `peer.revoked` dans l'audit avec cause renseignée | Présent |

### 12. Rapprochement périodique et IAM indisponible (I30 à I39)

Le rapprochement tourne toutes les 5 min (mode strict) : attendre ce délai ou relire `reconcile` dans la configuration.

| ID | Action | Attendu |
|---|---|---|
| I30 | Enrôler `carol`, puis désactiver `carol` dans l'IAM (faux IAM : éditer `/tmp/iam-accounts.json`) | Révoqué au plus 5 min plus tard ; `reconcile.mismatch` ou `peer.revoked` journalisé |
| I31 | Retirer le profil `user` à un compte actif | Pair révoqué (droit au profil perdu) |
| I32 | Compte actif sans pair | **Aucun** signalement (choix de l'utilisateur) |
| I33 | Arrêter l'IAM, puis `enrol` et `PUT` | 503 `iam_unavailable` |
| I34 | IAM arrêté, session d'un client déjà connecté (PC Ubuntu) | Tunnel maintenu (`wg show`, `ping`) |
| I35 | IAM arrêté, attendre un cycle de rapprochement | **Aucune** révocation ; `vpn_iam_up 0` |
| I36 | IAM relancé | Reprise du rapprochement, `vpn_iam_up 1` |
| I37 | Passer plusieurs comptes à inactif d'un coup (au-delà de `max_revocations_per_run`) | Opération interrompue, `reconcile.aborted`, alerte, métrique `vpn_reconcile_aborted_total` en hausse, aucune révocation en masse |
| I38 | Pair inconnu ajouté à la main (`unmanaged_peers: warn`) | Signalé ; avec `revoke` (si activé pour l'essai) : retiré |
| I39 | Parcours client complet S40 à S49 avec le PC Ubuntu et `tok-alice` (enrôlement de `alice`) | Identique à la partie S, `iam_id: alice` dans `handshakes.jsonl` |

### Critères de fin de la partie I

- [ ] I00 à I14 conformes : authentification, propriété, rôle administrateur.
- [ ] I20 à I27 conformes.
- [ ] I30 à I39 conformes, dont l'indisponibilité de l'IAM sans coupure de session et le coupe-circuit.
- [ ] Mode laboratoire remis ou production confirmée (`iam.enabled` choisi, `check-config` valide).

## 13. Nettoyage et retour arrière

```bash
# [VM] Révoquer tous les pairs de test (iam_id préfixés t-) puis vérifier
for id in t-alice t-admin t-site t-erin t-fred t-gil t-dan t-client; do
  api -X POST $API/events -H 'Content-Type: application/json' \
    -d "{\"type\":\"account.deleted\",\"iam_id\":\"$id\"}" >/dev/null
done
api $API/peers
sudo wg show interfaces
# [VM] Restaurer la configuration d'avant-tests si modifiée
ls -l /var/backups/base-vm/ | grep config.yaml
```

Sur `[CLIENT]` : supprimer la connexion `vpn-gw` (Paramètres, Réseau, VPN, roue dentée, Supprimer la connexion), puis `shred -u cle.key cle.pub rep.json` et fermer le tunnel SSH de S40.

Retour complet : `xe snapshot-revert` du snapshot `avant-tests-manager` (restaure le disque de cette VM seule).

## 14. Journal des essais (à compléter)

| ID | Date | Exécutant | Résultat (OK, KO, écart) | Valeur relevée ou remarque |
|---|---|---|---|---|
| P06 | | | | Interface absente ? Message `ERRO` |
| P07 | | | | Nom de table, chemins `DB` et `LOGDIR` |
| S20 | | | | Nom du champ `.conf` |
| S27 | | | | Réponse pour compte inconnu |
| S38 | | | | Code d'erreur pour événement inconnu |
| S43 | | | | Version d'Ubuntu, formulaire WireGuard disponible, séparateur des Allowed IPs |
| | | | | |

## Annexe A. Faux IAM de test (partie I, sans cellule IAM)

Fichier `[VM]` : `/tmp/iam-stub.py`. Il suit le contrat du README (section 4) et relit ses comptes dans un fichier à chaque requête, pour simuler suspension ou retrait de droit sans redémarrage. Le test I00 valide l'accord avec l'agent ; si l'agent refuse une URL `http`, adapter selon `config.example.yaml`.

```python
#!/usr/bin/env python3
import json, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
F = "/tmp/iam-accounts.json"
TOK = {"tok-alice": ("alice", []), "tok-bob": ("bob", []), "tok-carol": ("carol", []),
       "tok-admin": ("admin1", ["vpn-admin"])}
class H(BaseHTTPRequestHandler):
    def out(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        t = urllib.parse.parse_qs(self.rfile.read(n).decode()).get("token", [""])[0]
        d = TOK.get(t)
        self.out(200, {"active": True, "sub": d[0], "roles": d[1]} if d else {"active": False})
    def do_GET(self):
        a = json.load(open(F)).get(self.path.rsplit("/", 1)[-1])
        self.out(200, a) if a else self.out(404, {})
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", 9000), H).serve_forever()
```

```bash
cat > /tmp/iam-accounts.json <<'JSON'
{"alice":{"active":true,"vpn_profiles":["user"]},
 "bob":{"active":false,"vpn_profiles":["user"]},
 "carol":{"active":true,"vpn_profiles":["user"]},
 "admin1":{"active":true,"vpn_profiles":["user","admin"]}}
JSON
nohup python3 /tmp/iam-stub.py >/tmp/iam-stub.log 2>&1 &
```

Réglages `iam` : `introspect_url: http://127.0.0.1:9000/introspect`, `account_url: http://127.0.0.1:9000/accounts/{iam_id}`, `subject_claim: sub`, `roles_claim: roles`, `admin_role: vpn-admin`, identifiants de client quelconques (non vérifiés par le faux IAM). Arrêt : `pkill -f iam-stub.py`.