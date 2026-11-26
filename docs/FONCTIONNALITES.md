# VPN Manager : Fonctionnalités de l'agent

## 1. Enrôlement

- Recevoir la demande du Backend (clé publique, identifiant IAM, nom appareil, profil)
- Vérifier auprès de l'IAM que le compte a les droits et le bon profil
- Vérifier l'unicité de la clé publique
- Vérifier le plafond d'appareils par compte
- Réserver une adresse `/32` libre dans le pool du profil (`wg-user`, `wg-admin`, `wg-s2s`)
- Appeler `wg set` pour ajouter le pair dans l'interface correspondante
- Persister la correspondance : `clé publique → (identifiant IAM, nom appareil, profil, adresse tunnel, date expiration)`
- Construire et retourner le bloc de configuration client (sans clé privée)
- Journaliser l'enrôlement

## 2. Révocation

- Écouter les événements du Backend / IAM : compte suspendu, souscription expirée, appareil supprimé par l'utilisateur
- Retrouver toutes les clés publiques associées au compte ou à l'appareil concerné
- Appeler `wg set peer <clé> remove` pour chacune, immédiatement
- Libérer l'adresse tunnel dans le pool
- Mettre à jour la base interne
- Journaliser avec horodatage (objectif : moins de 60 s entre l'événement et la coupure)

## 3. Renouvellement des clés

- Recevoir la demande de renouvellement depuis le tunnel actif (via le portail)
- Accepter la nouvelle clé publique pour le même appareil
- Remplacer l'ancien pair par le nouveau dans WireGuard, en conservant la même adresse tunnel
- Mettre à jour la base et prolonger la date d'expiration
- Journaliser

## 4. Gestion des échéances

- Parcourir périodiquement la base pour détecter les pairs dont l'échéance approche
- Notifier le Backend (qui notifie l'utilisateur via le portail) quelques jours avant
- À l'échéance dépassée : révoquer le pair et libérer l'adresse
- Journaliser

## 5. Rapprochement avec l'IAM

- Parcourir périodiquement la liste des pairs actifs dans WireGuard (`wg show`)
- Comparer avec la liste des comptes actifs dans l'IAM
- Pour tout pair présent dans WireGuard mais absent ou suspendu dans l'IAM : révoquer immédiatement
- Journaliser chaque écart et chaque correction

## 6. Synchronisation entre les deux nœuds (haute disponibilité)

- Répliquer la base de correspondances vers le nœud passif
- Après une bascule, le nœud qui reprend l'IP virtuelle dispose d'une table de pairs identique
- Vérifier périodiquement que les deux nœuds ont les mêmes pairs (objectif : 0 écart)

## 7. Gestion des profils et du filtrage

- Lors de l'enrôlement, choisir la bonne interface selon le profil IAM
- S'assurer qu'un pair enrôlé sur `wg-user` ne peut jamais apparaître dans `wg-admin`

## 8. Résilience propre

- IAM indisponible à l'enrôlement : refuser proprement, ne pas créer de pair sans vérification
- IAM indisponible pendant une session active : maintenir les sessions existantes, ne pas révoquer
- Redémarrage de l'agent : recharger la base et réconcilier avec `wg show`

## 9. Exposition vers le Backend

API HTTP interne (réseau de gestion uniquement) :

| Endpoint | Action |
|---|---|
| `POST /peers` | Enrôler un pair |
| `DELETE /peers/<clé>` | Révoquer un pair |
| `PUT /peers/<clé>` | Renouveler la clé d'un pair |
| `GET /peers` | Lister tous les pairs actifs |
| `GET /peers/<identifiant_iam>` | Lister les appareils d'un compte |

## 10. Journalisation de l'IP client et observabilité

- À chaque handshake, récupérer l'endpoint public du pair (`wg show` expose la dernière adresse IP et port UDP source)
- Journaliser : horodatage, identifiant IAM, nom appareil, adresse tunnel, IP publique du client, port source
- Transmettre ces entrées à Monitoring et à SecTraffic pour permettre le suivi du trafic, y compris le trafic Internet hors data center
- Émettre des métriques vers Monitoring : pairs actifs par profil, refus, révocations, latence des opérations
- Objectif : 100 % des événements retrouvables dans les journaux

## Ce que l'agent ne fait pas

- Ne génère pas la clé privée du client
- Ne stocke jamais de clé privée
- Ne gère pas l'authentification des utilisateurs (rôle de l'IAM)
- Ne prend pas de décision sur les droits (rôle de l'IAM)
- Ne signale pas l'absence de pair pour un compte actif qui n'a pas demandé d'accès distant
