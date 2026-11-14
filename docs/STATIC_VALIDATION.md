# Static validation report

## Phase 2 re-validation (2026-11-13)

Same host and limits as below (macOS `/bin/bash` 3.2.57; ShellCheck not installed; nothing executed).

| Check | Result |
|---|---|
| `bash -n`, one file per invocation, all 27 code files (6,686 lines) | **0 parse failures** |
| Registry: type names unique | **148 types, 0 duplicates** |
| Registry: every non-`none` fixer is a defined function | **Pass** (text cross-check, not by sourcing) |
| Registry: every type is emitted somewhere, every emitted type is registered | **Pass** |
| Emit argument lists vs fixer signatures | **Manually traced** for all 148 types, including the 9 new ones (`fx_kv` FILE STYLE KEY VALUE SCOPE; `fx_remove_line` FILE N SHA; `fxm_quarantine_post` POST PATH; `fxm_conffile_restore` PKG PATH) |
| Every journal operation written by `jr_add` has a `rb_op` handler | **Pass** (22 operations) |
| New `eval` / new `sed -i` / new `rm -rf` | **None** |
| Originals | SHA-256 unchanged (see below) |

Phase 2 defects and fixes are listed in [AUDIT_PHASE2.md](AUDIT_PHASE2.md). Everything added in Phase 2 is **statically validated and manually reviewed only — not runtime-tested; requires Debian 12 VM verification.**

## Phase 1 report

Date of validation: 2026-11-13. Host used: macOS, `/bin/bash` 3.2.57. No generated script, module, launcher or test was executed at any point.

## Summary

| Check | Result |
|---|---|
| `bash -n` on `cpkit`, 9 files in `lib/`, 6 in `modes/`, 11 in `modules/` (27 files, 6,299 lines) | **0 parse failures** |
| ShellCheck | **Not run.** Not installed on the host; installing software was out of bounds |
| Registry cross-check: every fixer named by a finding type is a defined function | **Pass** (grep-based) |
| Coverage matrix vs registry | **139 types in both, no differences** |
| Stub scan: empty function bodies, TODO/FIXME | **None** (the only matches were `mktemp` templates, a variable named `todo`, and a search pattern) |
| `eval` | **None** |
| Writes to a literal `/tmp` path | **None** (temp files use `mktemp` under the root-only state directory) |
| `rm -rf` | **One**, in `core_cleanup`, guarded to paths matching the toolkit's own temp directory |
| `ufw --force reset`, wholesale file templates for PAM/sudoers/hosts | **None** |
| Hardcoded passwords | **None** |
| Every `fx_`/`fxm_` function reaches the apply guard | **Pass** (grep-based: each calls `fx_begin`, `pam_txn_begin` or a primitive that does) |
| Launcher marked executable | **No**, deliberately |
| Originals unchanged | **Pass**: SHA-256 of both scripts, `message.txt` and the ZIP are identical before and after |

Original checksums (unchanged):

```
60a97d484b3b57a43a44cc44cee64206471b3d1a2c6596876873c67b8977a80d  cp19_tr2_deb12_harden.sh
1a4197dc935a64f7b23a6af7560f4a7a7c0e2adedcf80dc2141c68bd950428c7  cp_debian12_harden.sh
48b7ba0a830cb9b78c3f011cbc25332008d48aa1bee71b1df9292292e1b6ab86  message.txt
c27bc7cd078ba8b2319837acf76d87bdd974d09bd99fe69afaad9648d43df41e  cp19_tr2_m_deb12.zip
```

## What these checks do and do not show

- `bash -n` proves the files parse. It says nothing about whether they behave correctly.
- The parser was bash 3.2, not the bash 5.2 that Debian 12 ships and the toolkit requires. A clean parse under 3.2 is good evidence the syntax is valid, but bash-5-only runtime features (associative arrays, `mapfile`, `${var,,}`-style expansions are avoided, `local -A`) were not exercised.
- The grep-based checks are heuristics. They can miss a call made through a variable.
- Nothing here measures detection accuracy, false-positive rate, or scoring effect.

## Status by component

Legend: **S** statically validated (parses) · **M** manually reviewed against the checklist below · **NR** not runtime-tested · **VM** specifically requires isolated Debian 12 VM testing before use.

| Component | S | M | Runtime | Notes |
|---|---|---|---|---|
| `cpkit` launcher and platform guard | S | M | NR | The non-Linux refusal is the first statement in the file |
| `lib/guard.sh`, `core.sh`, `ui.sh` | S | M | NR | |
| `lib/findings.sh` (registry) | S | M | NR | Per-instance overrides rely on prefix-assignment scoping |
| `lib/backup.sh` (backups, journal) | S | M | NR, VM | Restore paths need a deliberate rollback test |
| `lib/edit.sh` (`kv_edit`, line and YAML edits) | S | M | NR, VM | awk programs written for mawk compatibility; unverified |
| `lib/fixers.sh` | S | M | NR, VM | |
| `lib/policy.sh` (service database) | S | M | NR | Unit and package names from memory of Debian 12; verify on the VM |
| `lib/readme.sh` (importer) | S | M | NR, VM | No real README was available |
| `modes/audit.sh`, `review.sh`, `verify.sh` | S | M | NR | Read-only |
| `modes/apply.sh` | S | M | NR, VM | |
| `modes/rollback.sh` | S | M | NR, VM | |
| `modes/score.sh` | S | M | NR | |
| `modules/10_users.sh` | S | M | NR, VM | UID 0 reassignment and account deletion especially |
| `modules/20_pam.sh` | S | M | NR, VM | Highest risk; test last, on a fresh snapshot |
| `modules/30_ssh.sh` | S | M | NR, VM | |
| `modules/40_persistence.sh` | S | M | NR | Baselines will need tuning |
| `modules/50_network.sh` | S | M | NR, VM | UFW output parsing |
| `modules/60_packages.sh` | S | M | NR | `apt list` / `dpkg -V` parsing |
| `modules/70_docker.sh`, `71_database.sh`, `72_web_ftp.sh` | S | M | NR, VM | Only active when the component exists |
| `modules/80_system.sh` | S | M | NR | |
| `modules/90_forensics.sh` | S | M | NR | Read-only |
| `tests/` fixtures | n/a | M | NR | Expected output was predicted, not generated |

## Manual review checklist and findings

Reviewed against the Part 6 list. Defects found during review and fixed before delivery:

| # | Defect found | Fix |
|---|---|---|
| 1 | Validated line-edit findings passed `file, line, sha` before `kind, primitive`, so the validating wrapper would have received the wrong arguments | Added `emit_vline`; corrected Docker, database and web modules |
| 2 | Two fixers were invoked at the end of a pipeline, which would lose backup/journal sequence counters in a subshell | Content is built first, then passed by here-string or here-document |
| 3 | A `case` inside `$( … )` in `apply.sh` did not parse under bash 3.2 | Rewritten without it |
| 4 | Prefix-stripping pattern for systemd `Exec` lines was a character range by mistake | Corrected bracket expression |
| 5 | README importer treated any short line after "Critical Services" as a service, and matched "authorized users" inside sentences as a header | List ends at a blank line; headers must be short lines |
| 6 | README importer did not decode `&ldquo;`/`&rdquo;` | Added |
| 7 | The password-rotation finding could never verify as fixed | Rotated accounts are recorded and no longer offered |
| 8 | Disabling SSH as an "unrequired service" had no guard for remote sessions | Added an explicit confirmation showing current logins |
| 9 | `cpkit.conf.example` had comments after values, which the parser would read as part of the value | Comments moved to their own lines |
| 10 | Imported score-knowledge rows were overwritten by the next report | Stored separately and merged |
| 11 | Scratch awk block left in the Nginx insert helper | Removed |

Checklist results:

| Item | Result |
|---|---|
| Syntax errors | None under `bash -n` |
| Incorrect Debian 12 assumptions | Avoided where known (no `PASS_MIN_LEN`, `firefox-esr`, `ssh.service`, merged `/usr`, pam-auth-update, deb822 sources). Unit/package names and command output formats remain **unverified** |
| Unquoted variables | Expansions are quoted. Deliberate word-splitting occurs only on toolkit-defined lists (package lists, service-database fields, port lists) and on `stat` output of three numeric fields |
| Broken conditionals | None found on read-through; `[ a ] && b || c` forms were limited to cases where precedence is intended |
| README parsing | Draft-only, with UNRESOLVED lines and mandatory confirmation; logic unverified against real READMEs |
| Destructive account management | Typed per-account confirmation; never the invoking user, "(you)", root or an authorized account; no `userdel -f`; home removed only after safety checks and a verified archive |
| Unsafe PAM modification | No file templates; transaction with verified backup, lint, live test, timer, standalone restore |
| Dangerous service termination | Required and scoring units are refused; no blanket `pkill`; process kill is per-executable and approved |
| Incomplete backups | A fix does not proceed unless its backup was made and verified; pristine copy kept |
| Rollback logic | Reverse replay with named operations; conflict prompt; manual list. Unverified at runtime |
| Insecure temp files | `mktemp` under a 0700 root-owned directory |
| Password exposure | Read with `read -s`, passed on stdin, never logged or echoed; generated ones go only to a 0600 file you opted into |
| Idempotence | Fixers return "already absent" or do nothing when the target state holds; apply re-checks each finding first |

## Testing procedure for later

See [RUNBOOK.md](RUNBOOK.md). In short: snapshot, lock permissions, `help` and `status`, import and confirm the README, forensics, audit only and compare with a manual look, review a few low-risk items, apply in measured mode with a second root shell open, verify, deliberate rollback, then widen group by group with PAM last on a fresh snapshot.
