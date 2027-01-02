# Méthodologie d'audit IAM

## Objet

Ce document décrit la démarche suivie pour auditer la gestion des identités et
des accès dans un environnement Active Directory : le déroulé des opérations, les
règles de jugement appliquées aux résultats, et ce qui relève explicitement du
hors-périmètre.

Il est indépendant de tout audit particulier. Le rapport d'exemple
[`reports/sample-audit-report.md`](../reports/sample-audit-report.md) en montre
l'application sur un domaine de laboratoire.

## Objectifs

L'audit vise à identifier les écarts de configuration et les chemins de
compromission dans l'annuaire : comptes dormants ou jamais utilisés, privilèges
excessifs ou mal placés, secrets à durée de vie illimitée, appartenances
imbriquées qui masquent un droit d'administration. Chaque constat est assorti
d'une remédiation et d'un ordre de grandeur d'effort, de façon que le
destinataire puisse arbitrer.

## Déroulé

1. **Cadrage** — périmètre de l'annuaire, comptes exclus et raison de
   l'exclusion, compte de lecture utilisé, fenêtre d'exécution.
2. **Collecte** — exécution des scripts de détection en lecture seule. Aucune
   modification de l'annuaire n'est effectuée à aucun moment.
3. **Croisement** — jointure des rapports sur l'identifiant de compte.
   `Get-CorrelatedRisks.ps1` automatise cette étape par des règles explicites et
   nommées (R1 à R10, sans score numérique), et n'applique le critère
   d'inactivité que lorsqu'il discrimine le périmètre.
4. **Qualification** — application des règles de jugement ci-dessous, puis
   classement par sévérité.
5. **Rédaction** — findings avec constat, mécanisme de risque, remédiation et
   effort ; limites explicitées ; synthèse destinée à un lecteur non technique.

## Règles de jugement

Ces règles sont ce qui distingue un audit d'une extraction de données. Elles
s'appliquent au moment de la qualification.

**Valider l'outillage avant de croire ses résultats.** Un outil d'audit se valide
contre un annuaire réel, pas en relisant son code. Sur la version initiale de
l'IAM Toolkit, quatre chemins de code jamais exécutés ont été testés et trois se
sont révélés défectueux — dont un qui produisait un faux positif sur le compte le
plus privilégié du domaine. Un script qui ne remonte rien peut aussi bien
signifier qu'il n'y a rien à trouver que qu'il est cassé ; seule l'exécution
contre un jeu de données dont on connaît le contenu attendu permet de trancher.

**Juger la donnée avant de juger le finding.** Quand un critère correspond à la
totalité du périmètre, il ne discrimine plus rien. La bonne réaction est de
chercher pourquoi plutôt que de conclure : une colonne d'inactivité qui remonte
tous les comptes ne signale pas un parc dormant, mais une donnée d'annuaire non
exploitable sur ce périmètre — qu'il faut alors aller chercher ailleurs, par
exemple dans les événements d'authentification collectés par le SIEM.

**Un rapport donne un écart, plusieurs donnent un chemin.** Un compte qui
apparaît dans un seul rapport est un écart de configuration. Le même compte
présent dans deux ou trois rapports est un chemin de compromission : les
contrôles ont échoué successivement sur la même identité. La différence n'est pas
d'intensité mais de nature, et c'est elle qui commande la sévérité.

**Le signal se lit au regard de ce qu'on attend du compte.** Un compte de service
doit s'authentifier, c'est sa raison d'être : son silence signale un service mort
ou un compte oublié. Un compte d'administration de secours ne doit pas
s'authentifier, c'est sa définition : toute authentification signale qu'il est
entré dans le périmètre opérationnel. Le même signal produit donc deux findings
opposés selon la nature du compte.

**Nommer le mécanisme, pas seulement la gravité.** Écrire qu'un finding est
critique n'apprend rien au lecteur. Ce qui l'informe, c'est la chaîne qui mène du
constat à la compromission — par exemple : appartenance à `Backup Operators`,
donc privilège de sauvegarde sur les contrôleurs de domaine, donc lecture de
`NTDS.dit`, donc extraction du condensat `krbtgt`, donc forge de tickets Kerberos
arbitraires.

## État RC4 des contrôleurs de domaine

L'exposition au Kerberoasting d'un compte de service qui ne renseigne pas
`msDS-SupportedEncryptionTypes` ne dépend pas du compte mais des contrôleurs de
domaine. Depuis les mises à jour liées à CVE-2026-20833 (KB5073381), un contrôleur à
jour n'accorde plus que AES-SHA1 à ces comptes : retour arrière possible à partir
d'avril 2026, impossible depuis juillet 2026. Un contrôleur non à jour, ou dont la
valeur `DefaultDomainSupportedEncTypes` a été fixée à la main avec RC4, continue de
délivrer des tickets RC4. C'est le contrôleur qui délivre le ticket qui applique sa
configuration, et l'attaquant choisit le contrôleur qu'il interroge : **un seul
contrôleur exposé suffit**. Cette dernière règle découle du fonctionnement du KDC ;
Microsoft ne l'écrit pas en une phrase.

Deux autres valeurs de l'attribut relèvent aussi de l'état des contrôleurs, d'après
les mesures faites sur le laboratoire en décembre 2026, avec un client restreint à
RC4 :

- `0x1C` (RC4 et AES) : le client a reçu un ticket AES256, avec une clé de session
  RC4. Le contrôleur choisit le chiffrement du ticket d'après le compte de service ;
  la demande du client ne fixe que la clé de session.
- `0x20` seul (bit de clé de session, sans chiffrement de ticket) : le contrôleur l'a
  traité comme un attribut absent.

Les valeurs qui autorisent RC4 sans AES (`0x04`, `0x24`) ont donné un ticket RC4 :
elles restent classées exposées d'après leur seul attribut. Ces mesures portent sur
un contrôleur au niveau de novembre 2026 ; c'est pourquoi `0x1C` et `0x20` suivent la
posture déclarée au lieu d'être classés d'après l'attribut. Un compte `RC4+AES` dont
le mot de passe précède le passage au niveau fonctionnel Windows Server 2008 n'a pas
de clé AES et reçoit un ticket RC4 : LDAP ne permet pas de le voir, l'âge du mot de
passe est le seul indice.

`Get-KerberoastableAccounts.ps1` ne lit que l'annuaire, sans privilège. Il lit le
système d'exploitation de chaque contrôleur, RODC compris, et en déduit seulement
une exposition certaine : système absent de la liste « Applies To » du KB, ou
contrôleur non Windows. Il ne peut pas établir qu'un contrôleur est protégé. Cet
état s'établit avec le client, avec des droits d'administration sur chaque
contrôleur, puis se déclare au script par `-DcRc4Posture` :

- `Protected` : chaque contrôleur est vérifié selon les deux contrôles ci-dessous ;
- `Exposed` : au moins un contrôleur est exposé ;
- `Unknown` (par défaut) : la vérification n'a pas été faite, ou un contrôleur n'a
  pas pu être vérifié. L'état inconnu est traité comme exposé.

Le script n'assouplit jamais la déclaration : un système hors support relevé dans
l'annuaire fait passer `Unknown` ou `Protected` à `Exposed`, avec un avertissement
si `Protected` a été déclaré.

**1. Registre de chaque contrôleur.** Clé
`HKEY_LOCAL_MACHINE\System\CurrentControlSet\services\KDC`, valeur
`DefaultDomainSupportedEncTypes` (REG_DWORD) - chemin donné par la page Microsoft
Learn « Detect and remediate RC4 usage in Kerberos ».

- Une valeur qui contient le bit RC4 (`0x4`) suffit à classer le contrôleur exposé.
- **Une valeur absente ne prouve rien sans le niveau de correctifs.** Sur un
  contrôleur antérieur aux mises à jour d'avril 2026, l'absence de valeur vaut
  l'ancien comportement par défaut, qui autorise RC4. Il faut donc relever aussi le
  niveau de correctifs : `CurrentBuild` et `UBR` sous
  `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, ou la liste des
  mises à jour installées, à comparer avec l'historique des mises à jour Microsoft
  du système concerné.
- Sur un contrôleur mis à jour entre avril et juillet 2026, relever aussi
  `RC4DefaultDisablementPhase` sous
  `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`
  : elle permettait encore le retour arrière. Elle n'est plus lue depuis les mises
  à jour de juillet 2026.
- Droits et dépendances : lecture distante du registre (service RemoteRegistry
  démarré, accès réservé par défaut aux administrateurs), ou exécution à distance
  par WinRM (`Invoke-Command`, administrateur du contrôleur).

**2. Journal Système de chaque contrôleur.** L'événement KDCSVC **205** signale une
valeur `DefaultDomainSupportedEncTypes` explicite qui autorise autre chose
qu'AES-SHA1. Il est journalisé au démarrage du service KDC.

- Sa présence depuis le dernier démarrage prouve l'exposition. Mesuré sur le
  laboratoire : niveau Avertissement, source
  `Microsoft-Windows-Kerberos-Key-Distribution-Center`.
- **Son absence ne prouve rien** : le journal a pu tourner depuis ce démarrage, et
  un contrôleur jamais mis à jour ne le journalise pas.
- Droits et dépendances : membre de *Event Log Readers* ou administrateur, règles
  de pare-feu de gestion à distance du journal, ou WinRM.

Le même journal porte les refus : 203 (client RC4 seul, compte sans attribut), 208
(client RC4 seul, compte AES seul), 204 / 209 (compte sans clé AES). 203 et 208 ont
été mesurés au niveau Erreur. Un refus laisse aussi un 4769 en échec, code `0xE`,
dans le journal Sécurité, mais seulement si l'audit des échecs est activé sur
« Opérations de ticket du service Kerberos » : un contrôleur Windows Server 2022
laissé par défaut n'audite que les succès. La collecte de ces événements par le SIEM
fait partie des recommandations.

**Contrôleur injoignable.** Un contrôleur qui n'a pas pu être vérifié rend l'état
global inconnu : la déclaration reste `Unknown`, et le rapport le dit.

**Une posture est un état à une date.** Une mise à jour, un contrôleur ajouté ou une
valeur forcée la modifie. Le rapport indique la date de la vérification, et la
posture est revérifiée à chaque audit.

La colonne `Rc4Basis` du rapport indique, pour chaque compte, si le classement
vient de son attribut (`Attribute`) ou de l'état déclaré des contrôleurs
(`DcPosture:Protected`, `DcPosture:Exposed`, `DcPosture:Unknown`). Le lecteur
sait ainsi quelles lignes reposent sur cette vérification.

## Les limites font partie du livrable

Ce que l'audit ne couvre pas s'écrit dans le rapport au même titre que les
findings. Un lecteur qui ignore le périmètre réel conclura qu'un domaine est sain
alors qu'une partie n'a simplement pas été regardée.

Trois catégories de limites sont à déclarer systématiquement : les zones hors du
périmètre de l'outillage, les données non exploitables sur l'environnement audité
et la manière d'aller les chercher, et les contraintes propres à l'environnement
qui empêchent de valider certains contrôles.