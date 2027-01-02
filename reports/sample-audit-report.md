# Audit IAM Active Directory — rapport d'exemple

> Ce rapport a été produit contre un domaine de laboratoire reproductible
> (`lab.local`), peuplé par `lab/seed-test-users.ps1`. Il ne contient aucune
> donnée client. Il illustre le format et la démarche d'un audit mené avec
> l'IAM Toolkit.

## 1. Synthèse

L'audit a porté sur le domaine `lab.local` : 36 comptes utilisateurs activés, 13
groupes d'administration, la racine du domaine et AdminSDHolder, interrogés en lecture
seule par cinq scripts PowerShell de détection dont les résultats ont ensuite été
croisés.

Six écarts ont été retenus, dont deux critiques. Quatre comptes privilégiés — trois
comptes applicatifs et un compte d'administration historique — cumulent des droits
d'administration du domaine, un mot de passe qui n'expire jamais, et aucune
authentification depuis leur création. L'un d'eux, `svc-backup`, est en outre exposé
au Kerberoasting : n'importe quel utilisateur du domaine peut obtenir un ticket
chiffré avec son mot de passe et le casser hors ligne.

Deux comptes sans aucune appartenance à un groupe d'administration disposent néanmoins
d'un contrôle équivalent, par des permissions posées dans l'annuaire : `svc-sync` peut
répliquer les secrets de tous les comptes du domaine, `hd-legacy` peut réécrire les
permissions de tous les groupes d'administration. Aucun rapport fondé sur les
appartenances ne les fait apparaître ; c'est l'audit des permissions qui les révèle.

Le compte d'administration intégré, qui détient l'ensemble des privilèges de la forêt,
n'est pas dormant. Un rôle de direction porte un privilège d'administration de
l'annuaire sans besoin opérationnel. Six comptes de service sans privilège portent un
SPN et sont exposés au même Kerberoasting ; deux d'entre eux reçoivent un ticket
chiffré en RC4, le plus rapide à casser. Enfin, cinq comptes sans privilège ont un mot
de passe à durée illimitée.

Le risque principal tient à deux voies indépendantes vers le contrôle de l'ensemble du
domaine. La première passe par les comptes de F-01 : la compromission d'un seul des
quatre suffit. Deux d'entre eux y parviennent par une voie indirecte — l'appartenance à
`Backup Operators` permet de lire la base de l'annuaire et d'en extraire la clé de
signature des tickets Kerberos. Pour `svc-backup`, la compromission n'exige même pas
d'accès préalable particulier : un compte ordinaire du domaine suffit pour lancer
l'attaque, et la demande de ticket se confond avec le trafic Kerberos légitime. La
seconde passe par les permissions de F-02 : la compromission de `svc-sync` ou de
`hd-legacy` donne le même contrôle, sans qu'aucun groupe d'administration ne soit
touché. Corriger l'une de ces voies laisse l'autre ouverte. F-01 et F-02 sont donc à
traiter en premier, avant toute autre remédiation, `svc-backup` en tête de F-01.

## 2. Périmètre et méthode

**Domaine audité** : `lab.local`, forêt à domaine unique, un contrôleur de domaine,
niveau fonctionnel Windows Server 2016.

**Objets dans le périmètre** : 38 comptes créés par le jeu de test et le compte
d'administration intégré, soit 36 comptes activés, répartis dans 6 unités
d'organisation ; 13 groupes d'administration interrogés ; pour l'audit des
permissions, la racine du domaine, AdminSDHolder et ces 13 groupes, soit 15 objets.

**Date d'exécution** : 29 novembre 2026. Le rapport Kerberoasting et le croisement
ont été régénérés le 2 janvier 2027, après l'ajout au jeu de test de deux comptes de
service (`svc-rc4aes`, `svc-nocipher`) et la mesure du comportement du contrôleur face
à un client qui ne demande que RC4. Ces deux comptes n'apparaissent que dans le
rapport Kerberoasting : les effectifs ci-dessus et les autres rapports sont ceux du
29 novembre.

**Outils** : six scripts PowerShell de l'IAM Toolkit.

| Script | Ce qu'il interroge |
|---|---|
| `Get-InactiveUsers.ps1` | Comptes activés sans authentification récente ou jamais authentifiés |
| `Get-PrivilegedUsers.ps1` | Membres directs et imbriqués des groupes d'administration |
| `Get-PasswordNeverExpires.ps1` | Comptes portant le drapeau `DONT_EXPIRE_PASSWORD` |
| `Get-KerberoastableAccounts.ps1` | Comptes utilisateurs portant un SPN, avec les types de chiffrement Kerberos qu'ils acceptent et leur exposition à RC4, selon l'état déclaré des contrôleurs |
| `Get-DangerousAdPermissions.ps1` | Permissions dangereuses sur la racine du domaine, AdminSDHolder et les groupes d'administration, y compris ce que SDProp recopie |
| `Get-CorrelatedRisks.ps1` | Croisement des quatre rapports de comptes selon des règles explicites |

Aucun de ces scripts ne modifie l'annuaire : les cinq scripts de détection lisent des
attributs LDAP et les descripteurs de sécurité, et produisent des fichiers CSV ;
`Get-CorrelatedRisks.ps1` ne lit que ces fichiers. L'exposition au Kerberoasting est
déduite de la configuration des comptes et de l'état des contrôleurs. Elle a été
complétée par un contrôle défensif, sans cassage : des tickets de service ont été
demandés depuis un serveur membre, avec un client Windows standard puis avec un client
restreint à RC4, et leur chiffrement a été recoupé avec les événements du contrôleur
(voir section 5).

La posture RC4 des contrôleurs a été vérifiée le 12 décembre 2026 et déclarée
protégée (`-DcRc4Posture Protected`). Le domaine ne compte qu'un contrôleur, DC01,
au build 20348.5873 : cumulative de novembre 2026, postérieure à l'application
définitive de juillet 2026. Il n'a aucune valeur `DefaultDomainSupportedEncTypes`,
et aucun événement KDCSVC 205 depuis le dernier démarrage. Son journal Système
couvre ce démarrage : le plus ancien événement date du 12 novembre 2026. Une
posture est un état à une date : une mise à jour, un contrôleur ajouté ou une
valeur forcée la modifie. Elle est à revérifier à chaque audit. Limite : un seul
contrôleur a été mesuré ; dans un domaine qui en compte plusieurs, chacun doit
être vérifié, car un seul contrôleur exposé suffit.

Les quatre rapports de comptes sont ensuite croisés sur le `SamAccountName` par
`Get-CorrelatedRisks.ps1`. Le rapport des permissions n'est pas encore intégré à ce
croisement automatique : il a été rapproché manuellement des quatre autres. Ce
croisement est le cœur de la démarche : un compte qui apparaît dans un seul rapport est
un écart de configuration, un compte qui apparaît dans plusieurs est un chemin
de compromission. C'est lui qui détermine la sévérité et l'ordre de priorité
des remédiations.

## 3. Synthèse des findings

| ID | Intitulé | Sévérité | Comptes |
|---|---|---|---|
| F-01 | Comptes privilégiés à mot de passe permanent, jamais authentifiés — dont un exposé au Kerberoasting en RC4 | Critique | 4 |
| F-02 | Droits d'administration du domaine accordés par des permissions | Critique | 3 (dont 1 Moyen) |
| F-03 | Compte d'administration intégré non dormant | Élevé | 1 |
| F-04 | Privilège d'administration d'annuaire sur un rôle métier | Moyen | 1 |
| F-05 | Comptes de service non privilégiés exposés au Kerberoasting | Moyen | 6 (dont 4 Faible) |
| F-06 | Mot de passe permanent sur des comptes non privilégiés | Faible | 5 |

## 4. Findings détaillés

### F-01 — Comptes privilégiés à mot de passe permanent, jamais authentifiés (Critique)

Quatre comptes apparaissent simultanément dans `privileged-users.csv` et
`password-never-expires.csv` : ils sont membres d'un groupe d'administration du
domaine et portent le drapeau `PasswordNeverExpires`. Le rapport
`inactive-users.csv` indique qu'aucun des quatre ne s'est authentifié depuis sa
création. Trois suivent une convention de nommage indiquant un usage applicatif
(`svc-*`), le quatrième est un compte d'administration historique.

| SamAccountName | Groupe | PasswordNeverExpires | Dernière authentification | SPN (chiffrement) |
|---|---|---|---|---|
| `svc-backup` | Domain Admins | oui | jamais | `MSSQLSvc/bkp-sql01.lab.local:1433` (RC4 seul) |
| `svc-legacy` | Domain Admins | oui | jamais | — |
| `svc-sql` | Backup Operators | oui | jamais | — |
| `sysadmin-legacy` | Backup Operators | oui | jamais | — |

Un compte applicatif conserve son secret dans un fichier de configuration, un
service ou une tâche planifiée. Ce secret est donc lisible par toute personne
ayant accès à ce support. Lui accorder des droits d'administration du domaine
revient à mettre l'annuaire à portée de ce support. Le drapeau
`PasswordNeverExpires` fige ce secret : celui qui a été posé à la création reste
valide indéfiniment, et la liste des personnes l'ayant connu n'est pas
reconstituable.

Deux de ces comptes sont membres de `Backup Operators`. Ce groupe confère le
privilège de sauvegarde sur les contrôleurs de domaine, lequel contourne les
listes de contrôle d'accès par conception. Il permet donc de lire `NTDS.dit`, la
base de l'annuaire, et d'en extraire le condensat du compte `krbtgt` — la clé qui
signe tous les tickets Kerberos du domaine. Quiconque la détient peut forger des
tickets valides pour n'importe quel utilisateur. `Backup Operators` équivaut donc
à `Domain Admins`, sous une forme moins visible.

L'absence totale d'authentification aggrave le constat plutôt qu'elle ne
l'atténue : aucun usage légitime n'est constaté, et une utilisation illégitime ne
serait remarquée par personne.

`svc-backup` est le seul compte du domaine présent dans les quatre rapports de
comptes : il porte en plus un nom de principal de service (SPN) et n'accepte que le
chiffrement RC4.

```csv
"Severity","SamAccountName","DisplayName","ServicePrincipalName","EncryptionType","SupportedEncryptionTypesRaw","Rc4Exposure","Rc4Basis","PasswordAge","PasswordLastSet","AdminCount","Enabled","OU","DistinguishedName"
"Critical","svc-backup","svc-backup","MSSQLSvc/bkp-sql01.lab.local:1433","RC4","4","Exposed","Attribute","36","2026-11-27 12:08:02","1","True","OU=Service Accounts,DC=lab,DC=local","CN=svc-backup,OU=Service Accounts,DC=lab,DC=local"
```

Un SPN permet à n'importe quel utilisateur authentifié du domaine de demander au
contrôleur un ticket de service pour ce compte. C'est le fonctionnement normal de
Kerberos, aucun privilège n'est requis. Une partie de ce ticket est chiffrée avec une
clé dérivée du mot de passe du compte. L'attaquant l'emporte et teste des mots de
passe candidats hors ligne, à son rythme : plus aucune interaction avec l'annuaire,
donc ni verrouillage de compte ni échec d'authentification à détecter. En RC4, cette
clé est un simple condensat MD4 du mot de passe, sans sel ni itérations, ce qui permet
de tester des milliards de candidats par seconde sur une carte graphique. Côté
contrôleur, la demande de ticket ne déclenche rien : pour un compte qui n'accepte que
RC4, un ticket RC4 est la norme, et chaque accès légitime au service en produit un
identique.

La chaîne est donc complète : un compte ordinaire du domaine, un ticket demandé, un
mot de passe cassé hors ligne — et l'attaquant détient un membre de `Domain Admins`
dont le mot de passe, figé par `PasswordNeverExpires`, ne changera jamais.

**Remédiation.** Déterminer d'abord si chacun de ces comptes sert encore ; ceux
dont l'usage n'est pas justifié sont à désactiver, ce qui ne coûte rien. Pour les
autres, migrer vers un compte de service géré par le domaine (gMSA) lorsque
l'application le permet : le mot de passe est alors généré, détenu et renouvelé
par Active Directory, sans intervention humaine. À défaut, remplacer
l'appartenance au groupe d'administration par la délégation la plus restreinte
qui permette le fonctionnement, retirer le drapeau `PasswordNeverExpires`, et
confier la rotation à un coffre-fort à secrets. Pour `svc-sql`, le retrait doit
couper les deux chemins relevés (`MembershipPaths = Direct; via
GG-Backup-Operators-Team`) : retirer seulement l'appartenance directe laisse le
compte dans `Backup Operators` par le groupe d'équipe.

Pour `svc-backup`, sans attendre ces arbitrages : retirer le SPN s'il ne correspond
plus à un service en exploitation. S'il est utilisé, restreindre le compte à AES
(`msDS-SupportedEncryptionTypes = 0x18`), puis réinitialiser son mot de passe avec
une valeur aléatoire d'au moins 25 caractères, ce qui génère ses clés AES.

Cette bascule rend aussi l'attaque détectable. Une fois le compte en AES seul, le
contrôleur refuse toute demande de ticket limitée à RC4. Quatre signaux sont
exploitables par le SIEM, tous observés sur le laboratoire :

1. **Événement 4769 en échec, code `0xE`** (`KDC_ERR_ETYPE_NOTSUPP`), dans le
   journal Sécurité. Il n'existe que si l'audit des échecs est activé sur la
   sous-catégorie « Opérations de ticket du service Kerberos ». Un contrôleur
   Windows Server 2022 laissé par défaut n'audite que les succès, et un refus n'y
   laisse aucun 4769. Recommandation : activer l'audit des échecs sur cette
   sous-catégorie et sur « Service d'authentification Kerberos », par la stratégie
   des contrôleurs de domaine.
2. **Événements KDCSVC 203** (compte sans attribut) **et 208** (compte en AES seul),
   niveau Erreur, journal Système, source
   `Microsoft-Windows-Kerberos-Key-Distribution-Center`. Ils relèvent du journal
   Système et non de la stratégie d'audit : ils devraient donc apparaître même sans
   l'audit des échecs, et rester le signal disponible dans ce cas. Ce point n'a pas
   été observé : l'audit des échecs était activé pendant les mesures.
3. **Événement 4769 réussi dont le champ `ClientAdvertizedEncryptionTypes` ne
   contient que des types RC4.** Il signale une demande qui cherche à forcer RC4,
   même quand le contrôleur répond par un ticket AES (cas de `svc-mixed`, F-05).
   Une alerte sur le seul type de chiffrement du ticket (`0x17`) ne le voit pas.
   Une application ancienne réellement limitée à RC4 produit le même signal : la
   première occurrence se qualifie, puis l'application s'exclut nommément.
4. **Événement KDCSVC 205, niveau Avertissement, sur tout contrôleur.** Il signale
   qu'une valeur `DefaultDomainSupportedEncTypes` autorisant autre chose qu'AES a
   été forcée, ce qui rouvre RC4 pour tous les comptes sans attribut. Il est à
   investiguer systématiquement, avec une gravité qui dépend de la valeur forcée.
   Mesuré avec `0x1C` : les refus sont levés et la clé de session repasse en RC4,
   mais le ticket reste AES pour un compte doté de clés AES. Une valeur sans AES
   n'a pas été testée et doit être traitée comme critique.

L'alerte sur un ticket délivré en `0x17` garde un rôle de garde-fou après la
bascule, contre un retour de RC4 dans l'attribut. Avant la bascule, elle se
déclencherait sur chaque accès légitime. Ces signaux ne détectent que les
tentatives de forcer RC4. Un attaquant qui demande un ticket avec la liste de
chiffrement standard reçoit un ticket AES, sans aucune trace d'échec. Contre ce cas,
seule la robustesse du mot de passe protège : d'où la réinitialisation avec une
valeur aléatoire longue.

**Effort estimé** : de quelques heures pour une désactivation à plusieurs jours
par compte lorsqu'une dépendance applicative doit être identifiée et testée.

### F-02 — Droits d'administration du domaine accordés par des permissions, hors de toute appartenance (Critique)

Trois comptes détiennent des droits sensibles posés directement dans les listes de
contrôle d'accès de l'annuaire. Aucun n'est membre d'un groupe d'administration : ils
n'apparaissent ni dans `privileged-users.csv`, ni dans `correlated-risks.csv`, où ils
ne déclenchent aucune règle. Seul `dangerous-ad-permissions.csv` les fait apparaître.

| SamAccountName | Objet visé | Droit | Origine | Sévérité |
|---|---|---|---|---|
| `svc-sync` | Racine du domaine | `DS-Replication-Get-Changes` et `DS-Replication-Get-Changes-All` | Directe | Critique |
| `hd-legacy` | AdminSDHolder | `WriteDacl` | Directe | Critique |
| `hd-legacy` | 10 groupes protégés (Domain Admins, Enterprise Admins, Administrators…) | `WriteDacl` | Recopié depuis AdminSDHolder | Critique |
| `svc-dirsync` | Racine du domaine | `DS-Replication-Get-Changes` seul | Directe | Moyen |

**`svc-sync` peut répliquer les secrets du domaine.** Ces deux droits, réunis sur la
racine du domaine, sont ceux qu'un contrôleur de domaine utilise pour se synchroniser
avec ses pairs. Le compte qui les détient peut demander une copie des condensats de mot
de passe de tous les comptes, `krbtgt` compris, sans toucher au contrôleur ni à sa
base : la demande passe par le protocole de réplication normal. Avec le condensat de
`krbtgt`, il peut forger des tickets valides pour n'importe quel utilisateur. Ce couple
de droits équivaut donc à `Domain Admins`. Il existe des usages légitimes : l'outil de
synchronisation d'identités vers le cloud (Entra Connect) en a besoin pour synchroniser
les condensats. Ces comptes sont alors aussi sensibles qu'un administrateur du domaine,
et doivent être traités comme tels.

**`hd-legacy` contrôle les permissions de tous les groupes d'administration.**
AdminSDHolder est le modèle de permissions des objets protégés : toutes les 60 minutes,
le processus SDProp le recopie sur les groupes d'administration et sur leurs membres,
en écrasant leurs permissions. Le droit `WriteDacl` posé sur ce modèle se retrouve
ainsi sur Domain Admins et les neuf autres groupes protégés. Avec ce droit, `hd-legacy`
peut s'accorder celui de modifier les membres de `Domain Admins`, puis s'y ajouter.
C'est aussi un mécanisme de persistance : supprimer l'entrée sur un groupe ne sert à
rien, SDProp la rétablit au passage suivant. Le nom du compte suggère un droit accordé
à une ancienne équipe de support pour un besoin ponctuel, puis oublié.

**`svc-dirsync` est à un droit d'une réplication complète.**
`DS-Replication-Get-Changes` seul permet de lire tout l'annuaire par réplication, sans
les secrets. C'est une exposition de données, pas encore une compromission du domaine,
d'où la sévérité moyenne. Mais il suffit que ce compte obtienne le second droit,
directement ou par un groupe dont il est membre, pour rejoindre le cas de `svc-sync`.
L'outillage actuel ne résout pas les droits obtenus par appartenance à un groupe (voir
section 5).

Ces comptes illustrent la limite d'un audit fondé sur les seules appartenances :
contrôler le domaine n'exige pas d'être membre d'un groupe d'administration.

**Remédiation.**

Pour `hd-legacy`, d'abord : retirer l'entrée **sur AdminSDHolder**, puis vérifier,
après le passage suivant de SDProp, qu'elle a disparu des groupes protégés. La retirer
sur les groupes seuls ne tient pas. Établir ensuite quand et depuis quel contrôleur la
modification a été faite (`repadmin /showobjmeta` sur AdminSDHolder, attribut
`nTSecurityDescriptor`), et vérifier si le droit a servi : historique des appartenances
de `Domain Admins` et des autres groupes protégés, journaux de modification d'objets si
l'audit est activé.

Pour `svc-sync` : identifier le service qui utilise ce compte. S'il n'y en a pas,
retirer les deux entrées sur la racine du domaine. S'il s'agit d'un outil de
synchronisation légitime, le traiter comme un compte d'administration du domaine : mot
de passe long et renouvelé, connexion limitée au serveur de synchronisation, et ce
serveur protégé au même niveau qu'un contrôleur de domaine. Une demande de réplication
émise depuis une machine qui n'est ni un contrôleur ni ce serveur est alors une
anomalie à alerter (événement 4662 portant les identifiants des droits de réplication,
si l'audit de l'accès au service d'annuaire est activé).

Pour `svc-dirsync` : identifier l'usage du droit. Le retirer s'il n'est plus utilisé.
S'il l'est, vérifier qu'aucun groupe ne lui accorde le second droit.

**Effort estimé** : une heure pour retirer les entrées. Plusieurs jours si une
dépendance de synchronisation doit être identifiée, ou si l'enquête sur l'usage de
`hd-legacy` révèle une utilisation.

### F-03 — Compte d'administration intégré non dormant (Élevé)

Le compte `labadmin` est membre des cinq groupes d'administration de la forêt et
présente une authentification enregistrée.

| SamAccountName | Groupes |
|---|---|
| `labadmin` | Administrators, Domain Admins, Enterprise Admins, Schema Admins, Group Policy Creator Owners |

Un compte d'administration intégré doit rester dormant. Il constitue le moyen de
reprise en main de dernier recours, celui qui permet de rétablir l'accès quand
tout le reste a échoué, et son usage courant en annule la fonction. Toute
authentification sur ce compte signale qu'il est entré dans le périmètre
opérationnel.

Deux garanties disparaissent alors. La traçabilité individuelle d'abord :
plusieurs administrateurs partageant ce compte produisent des journaux
indiscernables, et aucune action ne peut être attribuée en cas d'incident. La
séparation des usages ensuite : la même session sert aux tâches courantes et aux
opérations les plus sensibles de la forêt, de sorte qu'une compromission de
poste de travail devient une compromission de forêt.

**Remédiation.** Créer un compte d'administration nommé pour chaque
administrateur et y transférer les appartenances aux groupes privilégiés. Traiter
ensuite le compte intégré comme un compte de reprise d'urgence : mot de passe
long, scellé, aucune utilisation courante, et alerte déclenchée à chaque
authentification — une règle de détection d'une ligne dans le SIEM suffit.

**Effort estimé** : quelques jours, proportionnel au nombre d'administrateurs à
équiper.

**Note.** Ce constat ne provient pas du jeu de données de test : il a été
découvert dans l'état réel du domaine.

### F-04 — Privilège d'administration d'annuaire sur un rôle métier (Moyen)

Le compte `aceo` — nom complet « Alex CEO », situé dans l'unité d'organisation
`Management` — est membre direct du groupe `Account Operators`.

| SamAccountName | Nom | OU | Groupe | Appartenance |
|---|---|---|---|---|
| `aceo` | Alex CEO | Management | Account Operators | Directe |

Le signal ici n'est pas le groupe lui-même, qui serait légitime pour un opérateur
du service informatique, mais l'écart entre un rôle métier et un droit
d'administration de l'annuaire.

`Account Operators` permet de créer des comptes et de modifier l'appartenance des
groupes non protégés. Ce n'est pas `Domain Admins`, d'où une sévérité moyenne,
mais cela suffit à ouvrir un chemin d'élévation : créer un compte, l'ajouter à un
groupe non protégé disposant d'une délégation ailleurs dans l'annuaire, puis
exploiter cette délégation. La plupart des annuaires anciens comportent de telles
délégations, accordées puis oubliées.

**Remédiation.** Révoquer l'appartenance, puis identifier la demande qui a conduit
à l'accorder et y répondre par une délégation ciblée sur le périmètre strictement
nécessaire. Sans ce second temps, le droit sera réaccordé par la même voie.

**Effort estimé** : quelques heures.

### F-05 — Comptes de service non privilégiés exposés au Kerberoasting (Moyen)

Six comptes de service sans appartenance à un groupe d'administration portent un
SPN. N'importe quel utilisateur du domaine peut demander leur ticket de service et
tenter de casser leur mot de passe hors ligne (mécanisme décrit en F-01). Le coût
de l'attaque dépend du chiffrement du ticket délivré par le contrôleur. Deux
comptes reçoivent un ticket RC4 et sont classés Moyen. Les quatre autres reçoivent
un ticket AES, ou un refus, y compris face à un client qui ne demande que RC4 : ils
sont classés Faible.

| SamAccountName | SPN | Attribut | Client RC4 seul (mesuré) | Sévérité |
|---|---|---|---|---|
| `svc-web` | `HTTP/intranet.lab.local` | RC4 seul (`0x04`) | ticket RC4 | Moyen |
| `svc-rc4aes` | `HTTP/keytab-app.lab.local` | RC4, clés de session AES (`0x24`) | ticket RC4 | Moyen |
| `svc-mixed` | `MSSQLSvc/app-sql01.lab.local:1433` | RC4 et AES (`0x1C`) | ticket AES256, clé de session RC4 | Faible |
| `svc-nocipher` | `HTTP/session-only.lab.local` | `0x20` seul | refus (traité comme attribut absent) | Faible |
| `svc-default` | `HTTP/legacy-app.lab.local` | non configuré | refus | Faible |
| `svc-modern` | `HTTP/portal.lab.local` | AES seul (`0x18`) | refus | Faible |

```csv
"Severity","SamAccountName","DisplayName","ServicePrincipalName","EncryptionType","SupportedEncryptionTypesRaw","Rc4Exposure","Rc4Basis","PasswordAge","PasswordLastSet","AdminCount","Enabled","OU","DistinguishedName"
"Medium","svc-web","svc-web","HTTP/intranet.lab.local","RC4","4","Exposed","Attribute","36","2026-11-27 12:08:03",,"True","OU=Service Accounts,DC=lab,DC=local","CN=svc-web,OU=Service Accounts,DC=lab,DC=local"
"Medium","svc-rc4aes","svc-rc4aes","HTTP/keytab-app.lab.local","RC4","36","Exposed","Attribute","21","2026-12-12 15:19:08",,"True","OU=Service Accounts,DC=lab,DC=local","CN=svc-rc4aes,OU=Service Accounts,DC=lab,DC=local"
"Low","svc-default","svc-default","HTTP/legacy-app.lab.local","NotConfigured",,"NotExposed","DcPosture:Protected","36","2026-11-27 12:08:03",,"True","OU=Service Accounts,DC=lab,DC=local","CN=svc-default,OU=Service Accounts,DC=lab,DC=local"
"Low","svc-mixed","svc-mixed","MSSQLSvc/app-sql01.lab.local:1433","RC4+AES","28","NotExposed","DcPosture:Protected","36","2026-11-27 12:08:03",,"True","OU=Service Accounts,DC=lab,DC=local","CN=svc-mixed,OU=Service Accounts,DC=lab,DC=local"
"Low","svc-modern","svc-modern","HTTP/portal.lab.local","AES","24","NotExposed","Attribute","36","2026-11-27 12:08:03",,"True","OU=Service Accounts,DC=lab,DC=local","CN=svc-modern,OU=Service Accounts,DC=lab,DC=local"
"Low","svc-nocipher","svc-nocipher","HTTP/session-only.lab.local","NoTicketCipher","32","NotExposed","DcPosture:Protected","21","2026-12-12 15:19:08",,"True","OU=Service Accounts,DC=lab,DC=local","CN=svc-nocipher,OU=Service Accounts,DC=lab,DC=local"
```

- **`svc-web`** n'accepte que RC4 : c'est le cas le plus rapide à casser, décrit en
  F-01.
- **`svc-rc4aes`** porte la valeur `0x24`, documentée pour garder RC4 tout en
  utilisant des clés de session AES. Le ticket, c'est-à-dire la partie que
  l'attaquant casse, reste RC4 : mesuré avec un client standard comme avec un
  client RC4 seul. Ce compte reste kerberoastable sur un domaine entièrement à jour.
- **`svc-mixed`** accepte RC4 et AES : AES a été ajouté sans que RC4 soit retiré, la
  marque d'une migration inachevée. Un client qui ne demande que RC4 a reçu un
  ticket AES256, avec une clé de session RC4 : sur ce contrôleur, le chiffrement du
  ticket suit le compte de service, et la demande du client ne fixe que la clé de
  session. Le compte n'est donc pas exposé au cassage RC4 sur ce contrôleur.
  Retirer RC4 (`0x18`) reste nécessaire pour clore la migration, et pour ne plus
  dépendre du comportement de chaque contrôleur.
- **`svc-nocipher`** porte `0x20` seul, un bit de clé de session sans aucun
  chiffrement de ticket : l'attribut est mal renseigné. Le contrôleur le traite
  comme absent (ticket AES256 avec un client standard, refus avec un client RC4
  seul). À corriger en `0x18`.
- **`svc-default`** n'a pas l'attribut renseigné : le contrôleur applique sa valeur
  par défaut. Sur ce contrôleur, à jour et sans valeur forcée, c'est AES seul, et un
  client RC4 seul est refusé. Ce classement repose sur la posture déclarée des
  contrôleurs (section 2). Sur un contrôleur non à jour, ou dont la valeur par
  défaut a été forcée, le compte redevient exposé.
- **`svc-modern`** n'accepte qu'AES et refuse un client RC4 seul. Le ticket AES reste
  obtenable : seule la robustesse du mot de passe est en jeu.

Sans privilège, un mot de passe cassé donne accès à ce que le service atteint,
typiquement les données de son application, d'où la sévérité moyenne. Cette
évaluation suppose que les droits du compte se limitent à son application. Or
l'attribut `adminCount`, sur lequel repose le classement, ne voit ni un droit
d'administrateur local sur le serveur applicatif, ni une délégation sur une unité
d'organisation. Ces droits sont à vérifier compte par compte avant de clore le
finding.

**Remédiation.** Par ordre de préférence :

1. Retirer le SPN s'il ne sert plus. Les SPN de services décommissionnés sont
   fréquents, et leur retrait supprime l'exposition sans autre effet.
2. Migrer le service vers un gMSA : le mot de passe aléatoire de 120 caractères,
   renouvelé automatiquement, rend l'attaque sans objet.
3. À défaut, passer `svc-web`, `svc-rc4aes`, `svc-mixed` et `svc-nocipher` à
   `msDS-SupportedEncryptionTypes = 0x18`, puis réinitialiser le mot de passe avec
   une valeur aléatoire longue (25 caractères au moins) pour générer les clés AES.
   Tester l'application avant la bascule : un client ancien qui ne parle que RC4 ne
   pourra plus s'authentifier.

Pour `svc-modern`, déjà en AES seul, seule la robustesse du mot de passe reste à
établir : à défaut de gMSA, le réinitialiser avec une valeur aléatoire longue.

**Effort estimé** : quelques heures par compte pour le retrait d'un SPN ou la
bascule AES, davantage lorsqu'une dépendance applicative doit être testée.

### F-06 — Mot de passe permanent sur des comptes non privilégiés (Faible)

Cinq comptes sans appartenance à un groupe d'administration portent le drapeau
`PasswordNeverExpires`.

| SamAccountName | OU | AdminCount |
|---|---|---|
| `alopez` | HR | — |
| `ccfo` | Management | — |
| `pkim` | Finance | — |
| `rmills` | IT | — |
| `svc-monitor` | Service Accounts | — |

Le défaut technique est le même qu'en F-01, sans le privilège : le secret a une
durée de vie illimitée et reste exploitable indéfiniment s'il fuit. Le risque est
borné par ce que chaque compte peut atteindre, d'où la sévérité faible.

`svc-monitor` mérite une mention à part : c'est un compte applicatif, donc le
raisonnement de F-01 s'y applique pour ce qui est du stockage du secret. Seule
l'absence de privilège en limite la portée.

**Remédiation.** Retirer le drapeau et documenter les rares cas où il serait
réellement justifié.

**Effort estimé** : quelques heures.

## 5. Limites de l'audit

**L'inactivité n'est pas mesurable sur ce périmètre.** Les 35 comptes activés du jeu
de test remontent tous comme jamais authentifiés ; seul le compte d'administration
intégré s'est authentifié. Le critère couvre 35 comptes sur 36 (97 %), tous créés
moins de trois jours avant l'audit. Un critère qui correspond à la quasi-totalité du
périmètre ne discrimine rien : ce n'est pas le signe d'un parc dormant, mais celui
d'une donnée d'annuaire non exploitable ici. L'inactivité réelle doit être établie à
partir des événements d'authentification collectés par le SIEM, et non des attributs
d'annuaire. Ce constat explique pourquoi aucun finding de ce rapport ne repose sur
l'inactivité seule.

**L'audit des permissions porte sur quinze objets** : la racine du domaine,
AdminSDHolder et les treize groupes audités. Les unités d'organisation, les objets de
stratégie de groupe, les comptes protégés eux-mêmes et les modèles de certificats ne
sont pas couverts. SDProp recopie aussi AdminSDHolder sur les comptes membres des
groupes protégés : l'entrée de `hd-legacy` y est très probablement présente, mais n'a
pas été mesurée.

**Les droits obtenus par appartenance à un groupe ne sont pas résolus.** Un droit
accordé à un groupe dont un compte est membre n'est pas rattaché à ce compte. Cette
résolution est prévue dans une itération ultérieure.

**Seuls deux types de droits ont été exercés sur un annuaire réel.** En laboratoire,
seuls les droits de réplication et `WriteDacl` ont été mesurés ; les autres droits
détectés (contrôle total, écriture des membres, réinitialisation de mot de passe,
propriétaire inattendu) ne sont couverts que par les tests unitaires.

**Les délégations Kerberos ne sont pas couvertes.** Délégations non contraintes,
délégation contrainte avec transition de protocole et délégation basée sur les
ressources sont hors du périmètre de l'outillage actuel. Cette couverture est prévue
dans une itération ultérieure.

**L'exposition RC4 des comptes de service est mesurée sur un seul contrôleur.** Des
tickets ont été demandés pour les sept comptes depuis un serveur membre, d'abord
avec un client Windows standard, puis avec un client restreint à RC4 par la
stratégie locale. Les résultats ont été recoupés avec les événements 4769 et
KDCSVC du contrôleur. Le contrôleur est au niveau de la cumulative de novembre
2026 (20348.5873), le client à celui de décembre 2026 (20348.6019). Les classements
en Faible de `svc-default`, `svc-mixed` et `svc-nocipher` reposent sur ce
comportement et sur la posture déclarée (section 2) : sur un contrôleur non à jour
ou forcé, ils redeviennent exposés. Une valeur `DefaultDomainSupportedEncTypes`
sans AES n'a pas été testée, car elle s'appliquerait aussi au compte `krbtgt`.

**Un compte `RC4+AES` sans clés AES reste exposé.** Un compte dont le mot de passe
précède le passage du domaine au niveau fonctionnel Windows Server 2008 n'a pas de
clé AES : le contrôleur ne peut lui délivrer qu'un ticket RC4, malgré son
attribut. Ces clés ne sont pas lisibles par LDAP, si bien qu'un tel compte apparaît
classé Faible. L'âge du mot de passe, exporté par l'outillage, est le seul indice :
tout compte de service dont le mot de passe précède cette date est à réinitialiser.

**Observation d'hygiène.** Le compte de DC01 porte
`msDS-SupportedEncryptionTypes = 0x1F`, qui inclut DES. C'est sans effet sur le
Kerberoasting, puisque le mot de passe machine est aléatoire. La valeur est à
revoir dans le cadre du retrait de RC4 et de DES, après vérification des
dépendances.

**La langue de l'annuaire n'est validée qu'en simulation.** Les groupes privilégiés
sont identifiés par leur SID et non par leur nom, pour que l'audit ne dépende pas de
la langue d'installation du contrôleur. Cette résolution a été validée sur le
contrôleur du laboratoire, installé en anglais, après avoir renommé quatre groupes
sous leurs noms français : Admins du domaine, Opérateurs de sauvegarde,
Administrateurs de l'entreprise et Administrateurs du schéma. On retrouve les mêmes
seize appartenances et le même croisement qu'avec les noms anglais. Il s'agit
toutefois d'une simulation, pas d'un contrôleur installé en français : les autres
groupes gardent leur nom anglais. Par ailleurs, le groupe DnsAdmins n'a pas de SID
fixe et reste recherché par son nom ; ce nom n'a pas été vérifié sur un contrôleur
localisé.

**Le domaine ne comporte qu'un contrôleur.** Aucun écart de réplication n'est donc
observable, et le mode `-AccurateMode` de `Get-InactiveUsers.ps1` n'apporte rien
sur ce périmètre.

**Les âges de mot de passe ne sont pas représentatifs.** L'attribut `pwdLastSet`
n'accepte que deux valeurs en écriture et ne peut pas être antidaté : la colonne
`PasswordAge` reflète la date de création du laboratoire, non un vieillissement
réel. Le raisonnement des findings porte sur le drapeau
`PasswordNeverExpires` lui-même, pas sur l'âge observé.

## Annexe A — Commandes exécutées

```powershell
.\scripts\powershell\Get-InactiveUsers.ps1 -IncludeNewlyCreated -OutputPath .\outputs\sample-results\inactive-users.csv
.\scripts\powershell\Get-PrivilegedUsers.ps1 -OutputPath .\outputs\sample-results\privileged-users.csv
.\scripts\powershell\Get-PasswordNeverExpires.ps1 -OutputPath .\outputs\sample-results\password-never-expires.csv
# 2 janvier 2027 : posture vérifiée le 12 décembre 2026 (section 2)
.\scripts\powershell\Get-KerberoastableAccounts.ps1 -DcRc4Posture Protected -OutputPath .\outputs\sample-results\kerberoastable-accounts.csv
.\scripts\powershell\Get-DangerousAdPermissions.ps1 -OutputPath .\outputs\sample-results\dangerous-ad-permissions.csv
# 2 janvier 2027 : recalculé sur les quatre rapports de comptes (ni les permissions, ni l'annuaire)
.\scripts\powershell\Get-CorrelatedRisks.ps1 -InactiveCsv .\outputs\sample-results\inactive-users.csv -PrivilegedCsv .\outputs\sample-results\privileged-users.csv -PneCsv .\outputs\sample-results\password-never-expires.csv -KerberoastableCsv .\outputs\sample-results\kerberoastable-accounts.csv -TotalEnabledAccounts 36 -OutputPath .\outputs\sample-results\correlated-risks.csv
```

## Annexe B — Données brutes

Les six fichiers CSV complets (cinq rapports de détection et le croisement) sont
disponibles dans
[`outputs/sample-results/`](../outputs/sample-results/).