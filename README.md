# DirtyWrap (CVE-2026-145930)

[![CVE-2026-145930](https://img.shields.io/badge/CVE-2026--145930-red?style=flat-square)](https://github.com/34zY/DirtyWrap)
[![Linux Kernel](https://img.shields.io/badge/Linux%20Kernel-kTLS%20%2F%20tls-007ec6?style=flat-square&logo=linux&logoColor=white)](https://www.kernel.org/doc/html/latest/networking/tls.html)
[![LPE](https://img.shields.io/badge/Impact-local%20privilege%20escalation-orange?style=flat-square)](#impact)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Distros](https://img.shields.io/badge/validated-7%20distro%20targets-brightgreen?style=flat-square)](#matrice-de-validation)

> Page cache corruption in the Linux kernel TLS module (kTLS): an unprivileged
> local user overwrites the in-memory page cache of a root-owned setuid binary
> (CVE-2026-145930). Full Linux kernel privilege escalation proof of concept,
> validated on Debian, Ubuntu, Fedora, Arch Linux, openSUSE Leap and Alpine.

Une corruption du page cache Linux via le module kernel `tls` (kTLS), démontrée par un
PoC d'élévation de privilèges local.

Le PoC exploite la mauvaise gestion du curseur de copie dans `sk_msg_clone()` sur le
chemin d'envoi kTLS logiciel : des octets splicés depuis le page cache d'un fichier
root-owned peuvent être écrasés sans que la page ne soit marquée dirty. En pratique,
les pages du page cache d'un binaire setuid sont corrompues en mémoire ; le fichier
sur disque n'est pas modifié.

**Deux routes atteignent la même primitive :**

| Route | Kernels | Mécanisme |
|---|---|---|
| `deterministic` | >= 6.5 (`splice_to_socket`) | splice + enregistrement TLS maintenu ouvert par `MSG_MORE` |
| `race` | plus anciens | thread d'aide entrelace des `send()` avec les splice pour obtenir la même coalescence de scatterlist |

## Impact

Exécuté en utilisateur non privilégié, le PoC :

1. corrompt les premières octets du page cache de `/bin/su` (ou `/usr/bin/su`) avec
   un shellcode 34 octets x86-64 (`setuid(0)` puis `execve("/bin/sh")`) ;
2. exec le binaire corrompu : le prochain `su` lancé devient un shell root.

La corruption vit uniquement dans le page cache. Elle ne marque pas les pages dirty,
ne touche pas au disque, et disparaît avec `echo 3 > /proc/sys/vm/drop_caches`
(ou par eviction normale). Le PoC ne fait donc aucun dommage permanent par lui-même.

## Usage

```bash
# utilisateur NON root requis
python3 dirtywrap.py
```

Sortie attendue sur succès :

```
uid=0(root) gid=1000(test) groups=1000(test)
```

Options :

```bash
SU_TARGET=/usr/bin/passwd python3 dirtywrap.py   # cibler un autre ELF setuid-root
```

Le script détecte automatiquement `/bin/su` ou `/usr/bin/su` selon le layout de la
distribution. Sur Alpine, `su` est un applet busybox : corrompre busybox casserait
tous ses applets (y compris `/bin/sh`), le script refuse donc explicitement et
demande `SU_TARGET` vers un vrai binaire setuid-root.

### Prérequis kernel

- `CONFIG_TLS=m` (module `tls` chargeable). Le script tente de le charger
  automatiquement (`modprobe`, puis autoload via bonding dans un namespace
  utilisateur+réseau) et affiche un diagnostic complet si le module est absent
  (`CONFIG_TLS=n`, kernel mismatch modules/kernel, etc.).
- `splice()`/`splice_to_socket()` pour la route déterministe, sinon bascule
  automatique sur la route `race`.
- Python 3 (stdlib uniquement, `ctypes` pour `splice`/`vmsplice`).

### Matrice de validation

Testée le 2026-12-17, utilisateur non root, sur kernel hôte
`6.18.58.1-microsoft-standard-WSL2` (tous les conteneurs partagent le kernel de
l'hôte ; la diversité kernel n'est pas couverte par cette matrice) :

| Cible | Résultat | Preuve |
|---|---|---|
| WSL Kali (direct) | PASS | `uid=0(root)`, md5 su changé, drop_caches restauré |
| Debian 12 | PASS | `uid=0(root)`, md5 su avant/après loggé |
| Ubuntu 24.04 | PASS | `uid=0(root)`, md5 su avant/après loggé |
| Fedora 42 | PASS | `uid=0(root)`, md5 su avant/après loggé |
| Arch Linux | PASS | `uid=0(root)`, md5 su avant/après loggé |
| openSUSE Leap 15.6 | PASS | `uid=0(root)`, md5 su avant/après loggé |
| Alpine (edge, via `SU_TARGET=/usr/bin/passwd`) | PASS | `uid=0(root)`, md5 passwd avant/après loggé |

Chaque cible a été testée avec un utilisateur non root : `uid=0(root)` obtenu,
md5 du binaire cible loggé avant/après (corruption du page cache visible),
`drop_caches` exécuté après chaque test (restauration vérifiée).

Note : les conteneurs Docker partagent le kernel de l'hôte ; cette matrice
couvre la portabilité userspace (layout su, packagers), pas la diversité des
kernels.

## Détection / mitigation

- Indésirable : `CONFIG_TLS` peut être désactivé (`CONFIG_TLS=n`) si kTLS n'est pas
  utilisé.
- Le write-in-place du page cache sans marquage dirty est en soi un signal :
  divergence entre `md5sum /bin/su` lu via le cache et le fichier sur disque
  (relire après `drop_caches`).
- Audit des chemins `sk_msg_clone()` / coalescence de scatterlist sur le chemin
  d'envoi kTLS logiciel.

## Nettoyage

```bash
sync; echo 3 > /proc/sys/vm/drop_caches   # root : restaure le fichier d'origine en cache
```

Vérification : le md5 du binaire cible revient à sa valeur d'origine.

## Avertissement

PoC de recherche sur vulnérabilité locale. À utiliser exclusivement sur des systèmes
que vous possédez ou pour lesquels vous avez une autorisation d'audit. L'auteur
décline toute responsabilité de l'usage qui en est fait.

## Licence

MIT, voir le header SPDX de `dirtywrap.py`.

---

## In English (summary)

**DirtyWrap** is a proof of concept for CVE-2026-145930, a page cache corruption
bug in the Linux kernel TLS module (kTLS). An unprivileged local user can abuse
`sk_msg_clone()`'s copy-cursor handling on the software kTLS send path to
overwrite the in-memory page cache pages of a root-owned setuid binary
(default: `/bin/su`). The write never marks the page dirty, so the on-disk
file is untouched: `drop_caches` restores it. Running the corrupted binary
executes attacker-chosen shellcode as root.

- Two exploitation routes: deterministic (kernels >= 6.5, `splice_to_socket`)
  and race-based (older kernels).
- Requires `CONFIG_TLS=m` and an unprivileged local account.
- Validated as a non-root user on 7 targets: WSL Kali, Debian 12, Ubuntu 24.04,
  Fedora 42, Arch Linux, openSUSE Leap 15.6, Alpine.
- Keywords: Linux kernel exploit, kTLS, page cache corruption, local privilege
  escalation, LPE PoC, CVE-2026-145930, setuid, sk_msg_clone, splice.

Research use only: test exclusively on systems you own or are authorized to audit.