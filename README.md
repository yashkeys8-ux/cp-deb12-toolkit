# cpkit: Debian 12 practice-image hardening toolkit

For authorized CyberPatriot-style **practice** images only. Run it inside the practice VM, never on your own computer. It refuses to start on anything that is not Linux, and its system-changing modes refuse anything that is not Debian 12.

**Status: not runtime-tested.** Every file passes a parse check and was reviewed by hand, but nothing has been executed. Read [docs/AUDIT_PHASE2.md](docs/AUDIT_PHASE2.md) (independent Phase 2 audit, change log, VM test plan) and [docs/STATIC_VALIDATION.md](docs/STATIC_VALIDATION.md), and follow [docs/RUNBOOK.md](docs/RUNBOOK.md) for the first run, on a snapshot.

## Workflow

```
sudo bash cpkit readme /path/to/README     # 1. import the README into a draft config
sudo bash cpkit config edit                # 2. correct it against the README
sudo bash cpkit config confirm             # 3. confirm (required before any fix)
sudo bash cpkit forensics all              # 4. forensics first; fixes can move evidence
sudo bash cpkit audit                      # 5. read-only scan
sudo bash cpkit review                     # 6. approve or skip each fixable finding
sudo bash cpkit apply --measured           # 7. apply approved fixes, record score after each
sudo bash cpkit verify                     # 8. independent re-check
sudo bash cpkit score report               # 9. which fixes earned points
sudo bash cpkit rollback                   #    undo, by run or by finding
```

`sudo bash cpkit` with no arguments opens a menu with the same choices. `sudo bash cpkit users` opens the interactive account auditor.

## What changes the system and what does not

| Mode | Changes the system? |
|---|---|
| `readme`, `config`, `audit`, `report`, `review`, `verify`, `forensics`, `score`, `status` | No. They write only inside `/var/lib/cpkit` (root-only). |
| `apply`, `users`, `rollback` | Yes. Require Linux, Debian 12, root, bash 5, toolkit files not writable by others, a confirmed configuration, and a typed phrase. |

## Layout

| Path | Purpose |
|---|---|
| `cpkit` | Launcher and menu. Platform guard runs before anything is loaded. |
| `lib/` | Guards, state, UI, finding registry, backups and journal, service policy, text editors, fixer primitives, README importer |
| `modes/` | audit, review, apply, verify, rollback, score |
| `modules/` | users, pam, ssh, persistence, network, packages, docker, database, web_ftp, system, forensics |
| `docs/` | Phase 2 audit, gap analysis, coverage matrix, runbook, recovery, limitations, static validation |
| `tests/` | Synthetic README fixtures for the importer (never run during development) |
| `cpkit.conf.example` | Configuration format |

## How a finding is described

Every finding has a class, a scoring basis and a fix risk.

- **Class:** `malicious` (strong indicator such as reverse-shell syntax), `suspicious` (needs your judgement), `policy` (configuration).
- **Scoring basis:** T1 verified on your own images by the score tracker; T2 appeared on another image's scoring report in a write-up; T3 claimed by the earlier tr2 script, unverified; T4 good practice with no scoring evidence. Nothing ships at T1.
- **Fix risk:** how likely the fix is to interfere with something the README requires.

Review orders findings by scoring basis, then class, then risk.

## State directory (`/var/lib/cpkit`, mode 0700)

| Path | Content |
|---|---|
| `conf/cpkit.conf`, `conf/confirmed.sha256` | Configuration and its confirmation record |
| `runs/<id>/` | Findings, evidence, report, approvals, what was applied |
| `backups/<id>/`, `pristine/` | Verified backups; first-ever copy of each file |
| `journal.tsv`, `rolled.tsv` | Every change with its inverse; what has been rolled back |
| `quarantine/<id>/` | Files moved aside (nothing is deleted) |
| `pam/<id>/` | PAM backup tree and standalone `restore.sh` |
| `score/` | Score snapshots, events, verification results, knowledge base |
| `conf/generated-passwords.txt` | Only if you chose generated passwords. Root-only. Delete it when done. |
| `log/cpkit.log` | Commands run and their results. Never contains passwords. |

## Environment switches

| Variable | Effect |
|---|---|
| `CPKIT_FAST=1` | Skip slow whole-filesystem scans (SUID, capabilities, `dpkg -V`, media, world-writable) |
| `CPKIT_STATE=/path` | Use a different state directory |
