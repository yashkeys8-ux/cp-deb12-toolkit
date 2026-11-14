# Phase 2 independent audit

Date: 2026-11-13. Scope: every file under `cp-deb12-toolkit/`, the two original Debian 12 scripts, `message.txt` (X-Men write-up notes), and the Week 09 "Linux Round 2 Prep" slides (22 pages).

**Method.** Static only. Every library, mode and module was read in full. Nothing in the toolkit, its tests, or any generated script was executed; no system (Mac or VM) was changed; no software was installed. Checks used: `bash -n` (macOS bash 3.2 — the only bash available; weaker than a bash 5.2 parse), text-based registry cross-checks, manual tracing of data flow and of every emit → fixer argument list. ShellCheck is not installed and was not run.

Status words used below: **Static** = parses and cross-checks pass · **Reviewed** = read and traced by hand · **Fixed** = confirmed defect corrected · **NR** = not runtime-tested · **VM** = requires isolated Debian 12 VM verification. Every item in this report is NR.

## 1. What held up

- **Registry integrity.** 139 types, no duplicates, every fixer defined, every type emitted, every emitted type registered. All emit argument lists match their fixer's signature (traced by hand, not inferred from a grep match).
- **Data flow.** README import → draft → confirm (SHA of the config recorded) → audit (writes `runs/<id>`) → review (approvals header binds machine-id, audit id and config SHA) → apply (rejects approvals from another machine/audit/config; re-runs detection and skips anything no longer present; re-checks the config gate per finding) → verify (re-detects independently) → rollback (reverse journal replay, named operations, never `eval`). No component consumes data another never produces. All 22 journal operations have a rollback handler.
- **Approval safety.** Approvals cannot apply to a different machine, audit or configuration. High-risk and non-reversible fixes require a typed confirmation at review and a second prompt at apply.
- **Account safety.** Deletion requires a confirmed README list, never targets root, "(you)", the invoking `SUDO_USER` or any listed account, and needs the account name typed. UID ≥ 1000 alone never proposes deletion.
- **PAM transaction.** Verified directory backup, standalone `/bin/sh` restore script, dead-man timer, lint, mandatory live login test, interruption hook. The faillock profiles are the standard Debian pam-auth-update pair. Trustworthy only after VM testing (see §5).
- **Config handling.** `cpkit.conf` is parsed, never sourced; names and services are validated; README text never reaches a command line.
- **Secrets.** Passwords are read with `read -s`, passed on stdin, never logged; generated ones go only to a 0600 file.

## 2. Defects found

| ID | Sev | Where | Problem | Status |
|---|---|---|---|---|
| H1 | High | `modules/80_system.sh` | GDM3 `AutomaticLoginEnable=true` / `TimedLoginEnable` were never detected (regex required `AutomaticLogin=`); `User=` matched unrelated keys; no `greeter.dconf-defaults` checks; no active-display-manager detection, so a GDM file could be judged on a LightDM system | Fixed |
| H2 | High | `modules/40_persistence.sh` `_scan_cron` | Root/user crontab lines without a reverse-shell indicator or an existing unowned target went to the inventory only. The documented X-Men case (root cron running a dropped script) is missed once the script is deleted. `/etc/anacrontab` not scanned | Fixed |
| H3 | High | `40_persistence.sh`, `60_packages.sh` | `/etc/init.d` had only an "unowned file" check; modified packaged init scripts (dpkg conffiles) were filed as "normal modified config" inventory; quarantining an init script did not `daemon-reload`; rc?.d links not inspected | Fixed |
| M1 | Med | `80_system.sh` | LightDM files read in the wrong order (conf.d after `lightdm.conf`, which is actually read last and wins) → false positives and fixes reported "STILL DETECTED"; `/usr/share/lightdm` and `/etc/xdg/lightdm` ignored; no `greeter-hide-users`, `autologin-guest` checks | Fixed |
| M2 | Med | `20_pam.sh` | Lockout detection only looked for `pam_faillock` in common-auth; ignored common-account and `faillock.conf`; no `fail_interval` | Fixed |
| M3 | Med | `lib/fixers.sh` | Install temp `$path.cpkit-new.$$` was predictable and written with `cat >` — a planted symlink in a user-writable directory could redirect a root write. `_fx_resolve` followed symlinks in user-owned directories (e.g. `~/.ssh/authorized_keys -> /etc/shadow` would make a key removal edit `/etc/shadow`) | Fixed |
| M4 | Med | `20_pam.sh` `fxm_pam_remove_line` | Removing a PAM line did not adjust earlier `[success=N]` jumps that skip over it; lint only catches jumps past the end | Fixed |
| M5 | Med | `10_users.sh` `_sudoers_scan` | `#1001 ALL=(ALL) NOPASSWD: ALL` (numeric-UID rule) was treated as a comment | Fixed |
| M6 | Med | `50_network.sh`, `90_forensics.sh` | Listeners were flagged only when the executable is unpackaged, so `python3 -m http.server`, perl/php/socat/busybox backdoors were never surfaced; no `ss -ln` / `lsof -i -n -P` helper | Fixed |
| M7 | Med | `30_ssh.sh` | Your own account's authorized_keys entries were offered for removal at medium risk with no lockout warning; symlinked key files were parsed through the link | Fixed |
| L1 | Low | `lib/core.sh` | SIGHUP not trapped, so the PAM abort hook might not run when the terminal closes (dead-man timer still covers it) | Fixed |
| L2 | Low | `lib/readme.sh` | A ≤ 6-word sentence containing "authorized users" became a list header (the repo's own `readme_ambiguous.txt` fixture contains one) | Fixed |
| L3 | Low | `lib/core.sh` | `GROUP_ADD` names unvalidated; a README task granting `sudo`/`docker`/… to a non-admin was accepted | Fixed (now blocks confirmation) |
| L4 | Low | `20_pam.sh` | pwquality fix always wrote the main file; a `pwquality.conf.d` override kept the finding "STILL DETECTED" | Fixed |
| L5 | Low | `30_ssh.sh` | Only `sshd_config.d/*.conf` is scanned; other `Include` paths are not | Documented, not changed |
| L6 | Low | — | Only bash 3.2 was available for `bash -n` | Documented |

No **Critical** defect (lockout, data loss, security bypass) was substantiated statically. That is not the same as "none exists": the PAM, UID-0 and account-deletion paths remain the highest-risk code and are untested.

## 3. Decisions that were challenged and kept

**SSH edits `sshd_config` directly.** Phase 1's reason ("scoring engines read that file") is unproven. The independent reason it is still the better design: Debian 12's `sshd_config` starts with `Include /etc/ssh/sshd_config.d/*.conf`, and sshd uses the first value it reads. The fixer sets the value in *every* file that defines the directive (drop-ins included) and in `sshd_config` (before any `Match`), runs `sshd -t`, reloads, then re-reads `sshd -T` and reports if the effective value still differs. A drop-in alone would change behaviour but leave the insecure literal line in `sshd_config`. Remaining uncertainty: which file a particular scoring engine reads.

**PDF's faillock instruction is not implemented literally.** The slides say to change `account required pam_permit.so` and `auth required pam_permit.so` to `pam_faillock.so`. On Debian 12, common-auth is `[success=1 default=ignore] pam_unix.so` → `requisite pam_deny.so` → `required pam_permit.so`. A wrong password fails pam_unix, falls to `requisite pam_deny.so` and returns immediately, so a faillock module in the `pam_permit` position never sees failures and nothing is counted. Hand-editing those files also stops `pam-auth-update` from managing them. The toolkit keeps its guarded pam-auth-update profiles (`requisite pam_faillock.so preauth`, `[default=die] pam_faillock.so authfail`, `required pam_faillock.so` in common-account). Values now follow the slides (deny 3, fail_interval 900, unlock_time 600), overridable in `cpkit.conf`.

**vsftpd in init.d does not mean "remove vsftpd".** The init.d scan reports which service a script belongs to and whether the confirmed README requires it. Disabling stays with the services module (README-gated); purging is limited to the legacy/insecure category.

**GDM changes are not activated automatically.** The fix writes the file; `dpkg-reconfigure gdm3` and the reboot are left to you, because a broken greeter is only recoverable from a text console.

## 4. Change log

| Change | Files | Severity addressed | Validation |
|---|---|---|---|
| Active DM detection; section-aware INI reader; GDM3 `daemon.conf` and `greeter.dconf-defaults` checks; LightDM read order and new settings; new types `dm.gdm_setting`, `dm.lightdm_setting` | `modules/80_system.sh`, `lib/ui.sh` (tier-3 wording) | H1, M1 | Static, Reviewed, NR, VM |
| Every spool crontab line becomes `cron.root_entry` / `cron.user_entry`; `/etc/anacrontab`; cron.allow/deny and owners in inventory | `modules/40_persistence.sh` | H2 | Static, Reviewed, NR |
| `_scan_initd`: `initd.unowned` (quarantine + daemon-reload), `initd.modified` (conffile md5), `initd.rc_link`, service inventory; new fixer `fxm_conffile_restore`; init.d conffiles removed from the generic inventory line; apply asks about forensics before it runs | `40_persistence.sh`, `lib/fixers.sh`, `60_packages.sh`, `modes/apply.sh` | H3 | Static, Reviewed, NR, VM |
| Faillock defaults 3/900/600 with `FAILLOCK_*` config keys; profile writes fail_interval; detection covers common-account; new `pam.faillock_conf` | `lib/policy.sh`, `lib/core.sh`, `modules/20_pam.sh`, `cpkit.conf.example` | M2 | Static, Reviewed, NR, VM |
| `mktemp` install temp; symlink refusal in non-root-owned directories | `lib/fixers.sh` | M3 | Static, Reviewed, NR |
| Jump-aware PAM line removal (`pam_remove_renumber`), falls back with a warning on `@include`/continuations | `20_pam.sh` | M4 | Static, Reviewed, NR, VM |
| Numeric-UID sudoers rules | `10_users.sh` | M5 | Static, Reviewed |
| `net.interpreter_listener`; `cpkit forensics ports` (`ss -ln`, `ss -tulnp`, `lsof -i -n -P`, port→pid→exe→package→unit table) | `50_network.sh`, `90_forensics.sh` | M6 | Static, Reviewed, NR |
| Own-account SSH keys raised to high risk; symlinked key files skipped | `30_ssh.sh` | M7 | Static, Reviewed |
| HUP trap; GROUP_ADD validation; stricter README header rule; pwquality fix targets the file that sets the value | `lib/core.sh`, `lib/readme.sh`, `20_pam.sh` | L1–L4 | Static, Reviewed |
| Docs: this report, coverage matrix (148 types + PDF mapping), static validation, limitations, recovery | `docs/`, `cpkit.conf.example` | — | Reviewed |

Net: 9 new finding types (139 → 148), 1 new fixer, ~500 changed lines; no module rewritten; architecture, registry format and journal operations unchanged.

## 5. Unresolved technical risks (highest first)

1. **PAM transaction end-to-end** — profile output order from `pam-auth-update --package`, the dead-man timer, and restore on interruption are untested. A defect here can lock every account out.
2. **Self-lockout with deny=3** during practice; root is exempt, but your admin account is not.
3. **UID-0 reassignment and account deletion/recreation** — direct `/etc/passwd` edit and the rollback recreate sequence.
4. **`kv_edit` and the new `_ini_get` under mawk** (Debian's default awk). Both were written to POSIX awk; not executed.
5. **Display-manager detection and GDM greeter activation** on the actual practice image.
6. **`pam_remove_renumber`** correctness on real service files with mixed types.
7. **Output-format parsing** (`ss -H`, `ufw show added`, `dpkg-query ${Conffiles}`, `sshd -T`, `apt list`).
8. **Baselines** (SUID, capabilities, services) producing false positives on the specific image.
9. **Scoring alignment** — which files a scoring engine reads (sshd_config vs drop-in; literal `pam_faillock` lines; explicit `AutomaticLoginEnable=false`). Not knowable without the image's score report.
10. **README importer** against a real CyberPatriot README.

## 6. Safe testing plan for an isolated Debian 12 practice VM

Do this on a copy of the practice VM with networking set to host-only or NAT, never on a scored image.

1. **Snapshot** the clean VM ("S0"). Copy the toolkit in; `chmod -R go-w cp-deb12-toolkit`; `sudo bash cpkit help` and `status`.
2. **README.** `sudo bash cpkit readme <README>`; compare the draft line by line against the README; `config confirm`. Also feed `tests/fixtures/*` and compare with `tests/expected/`.
3. **Forensics first.** `sudo bash cpkit forensics all` and `forensics ports`; compare `ports` with your own `ss -tulnp` and `lsof -i -n -P`.
4. **Audit only.** `sudo bash cpkit audit`, then read the report. For each module, check five findings by hand (true positive?) and look for anything you know is wrong that is missing. Run `CPKIT_FAST=1` once to compare timing.
5. **Display manager.** Confirm the inventory line names the right DM. On a LightDM image confirm no `dm.gdm_setting` appears. If you can, build a second VM with GDM3 and confirm the reverse. Apply one `dm.*` fix, run `dpkg-reconfigure gdm3` / reboot as appropriate, check the login screen, then roll it back.
6. **Cron / init.d.** Plant a test line in a user crontab and a modified copy of a harmless packaged init script on the test VM; confirm detection, apply, verify, roll back, and confirm the original content returns.
7. **Low-risk apply.** Review and approve a handful of low-risk policy items; `apply --measured`; `verify`; `rollback --run <id>`; confirm files match the backups (`diff`).
8. **Snapshot "S1".** Then accounts and sudoers: one unlisted-account deletion and its rollback; one sudoers line removal.
9. **PAM last, on a fresh snapshot "S2"**, with a second root shell open: pwquality, pwhistory, then faillock. Test `sudo -k; sudo -v`, `su - <you>`, a wrong password three times on a test account, `faillock --user test --reset`. Separately, kill the terminal mid-transaction and confirm the abort/dead-man restore.
10. **SSH and firewall** with a console open: one `ssh.setting` fix, then `ufw.inactive`; confirm SSH and every required service still answer.
11. Record outcomes in the score tracker only from the image's own scoring report; revert to S0 between full runs.
