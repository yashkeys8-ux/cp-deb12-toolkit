# Gap analysis of the source materials

## What was and was not inspected

| Material | How it was read | Limit |
|---|---|---|
| `cp_debian12_harden.sh` (general script, 525 lines) | Read in full | None |
| `cp19_tr2_deb12_harden.sh` (image-specific script, 324 lines) | Read in full | Its statements about what is on the image could not be checked |
| `message.txt` (X-Men Ubuntu write-up) | Read in full | Ubuntu, not Debian |
| BotForge write-up (GitHub README) | Read through a web fetch that summarises the page | Secrets were omitted by the fetch; the two score-report images were not read; point values are as the write-up states them |
| `cp19_tr2_m_deb12.zip` | Archive listing only | Contains one `.vmx`, one `.nvram` and eight `.vmdk` files (5.69 GB unpacked). No README or other document. The disk was not extracted, mounted or booted |

Consequences:

- There is **no README for this image** in the materials. None was invented. The toolkit takes a README you supply.
- Everything the tr2 script says it found "on the image" is labelled **claimed by existing script, unverified** (tier 3).

## Part 1: dangerous behaviour in the existing scripts

| # | Behaviour | Where | Why it matters | What the toolkit does instead |
|---|---|---|---|---|
| 1 | One hardcoded password for every user, written to `/root/cp_new_passwords.txt` | both scripts, `NEWPASS` | Shared secret in source and on disk | Prompted or per-user random; never in source, log or terminal |
| 2 | Built-in account lists from another image used when no README is given | general script, `ADMINS`/`USERS` defaults | On any other image every real user is "unauthorized" and deleted | No built-in names; account fixes are blocked until a README-derived config is confirmed |
| 3 | One `YES` (or `--yes`) authorises `pkill -KILL` and `userdel -rf` for every unlisted account | general script step 1b | No per-account decision, no evidence review | Per-account typed confirmation; home archived; sessions ended only with consent |
| 4 | `common-auth` overwritten with a hand-written template when lockout is on | both scripts | A guessed stack can lock out every account; drops modules the image had | pam-auth-update profiles and single-line edits inside a guarded transaction |
| 5 | Every `pam_exec` line commented out | general script step 10 | Breaks legitimate uses; no validation | Reported as suspicious, removed one at a time with a login test |
| 6 | `/etc/sudoers` replaced and every file in `sudoers.d` quarantined | general script step 2 | Removes rules the README may require | One line at a time, `visudo`-checked, with a check that you keep sudo |
| 7 | `ufw --force reset` | both scripts | Destroys existing rules, including evidence of a planted rule and rules for required services | Never reset; rules added or deleted individually |
| 8 | `/etc/hosts` and `sources.list` overwritten; all of `sources.list.d` removed | general script steps 5, 13 | Breaks vendor repositories a required service needs | Per-line and per-file findings |
| 9 | `rm -f` of media; `crontab -r` for root; every `authorized_keys` emptied | tr2 step 11 and 2; general step 4 | Irreversible; destroys forensic evidence and legitimate keys | Quarantine with metadata; one cron line or one key at a time |
| 10 | Forensic question files answered automatically | tr2 step 0 | Edits evidence; answers are image-specific | Read-only forensics module; question files are never written |
| 11 | Backups with no timestamp | tr2 `backup()` | A second run overwrites the pristine copy with the modified file | Per-run numbered backups plus a never-overwritten pristine copy |
| 12 | Backups with flattened names, no manifest, no restore tool | general `backup()` | Cannot be restored reliably; `HHMMSS` repeats daily | Manifest with mode, owner, checksum; journal; rollback mode |
| 13 | SSH failure path restores `sshd_config` only | general step 4 | The drop-ins it edited stay modified | Every file changed in a fix is restored together |
| 14 | Predictable root-written temp files `/tmp/cp_sudoers`, `/tmp/cp_cron` | general steps 2, 3 | Symlink/race exposure | `mktemp` inside a root-only directory |
| 15 | SUID/SGID and capabilities removed by basename regex | general step 12, `DANGER_SUID_RE` | Broad filename matching | Full-path Debian baseline plus package ownership |
| 16 | apache2, nginx, samba, bind9, postfix and anything in `/usr/games` treated as prohibited | general `HACK_PKGS` | These may be the image's required service | Service database with required/unrequired decided by the README |
| 17 | Critical-service protection by substring on a mangled token | general `is_critical` | Over- and under-matches | Exact unit and package names per service key |
| 18 | README parsed and acted on without review | general, README parsing | Lowercase-only names, fixed phrases, first-word service names | Draft, review table, UNRESOLVED lines, explicit confirmation |
| 19 | Usernames interpolated into `sed` regex; `for x in $(...)` word-splitting | several | Wrong matches on unusual names | awk field comparison; arrays |
| 20 | Crontab rewrite drops comments; `SUSP` flags any `python -c` or `base64 -d` | general step 3 | False positives silently disabled | Strong and weak indicator sets; removal is per line and approved |
| 21 | `Port`, `ListenAddress`, `AllowUsers` commented out; `PasswordAuthentication yes` forced | general step 4 | Contradicts READMEs that restrict SSH | Reported; changed only with a README basis |
| 22 | `net.ipv4.ip_forward=0` unconditionally | both | Breaks Docker networking | Reported instead of fixed when Docker is present |
| 23 | Chromium installed and made default; LightDM assumed | general steps 5, 13 | Image-specific assumptions | Not automated; listed as a remaining opportunity |
| 24 | `apt-get autoremove --purge` after purges | tr2 step 5 | Removes packages nobody reviewed | No autoremove; purge is simulated and guarded |

## Part 2: detection blind spots

Present in the write-ups, missed by both scripts:

| Area | Missed pattern | Source |
|---|---|---|
| Cron | Hidden file in `/etc/cron.d` (the `*` glob skips dotfiles); `at` jobs | BotForge |
| systemd | `ExecStartPre` injected into **package-owned** units (the scripts only looked at files dpkg does not own) | X-Men |
| systemd | Socket unit with no service to activate; timers; drop-ins | BotForge |
| Startup | MOTD scripts; tmpfiles.d removing the sticky bit; XDG autostart | BotForge |
| Privilege | polkit rule granting passwordless root | BotForge |
| Boot | Non-stock file in `/etc/grub.d` with `init=/bin/bash` | X-Men |
| PATH | Hidden directory with a fake `sudo` | X-Men |
| sudoers | Rule hidden inside `/etc/sudoers.d/README` | X-Men |
| Accounts | Account named `..`; AccountsService leftovers; docker group; service account with a shell | BotForge, X-Men |
| SSH | Second `Port`; banner with encoded text; world-readable host key and regeneration | BotForge, X-Men |
| APT | deb822 `.sources` files; local repository served from the web root; stray `backup.txt` | X-Men |
| Whole categories | Docker compose/daemon, MariaDB, nginx, Apache, PHP, vsftpd options, Redis, xinetd | BotForge, X-Men |
| Forensics | Webshells, git history secrets, auth-log analysis, whitespace-encoded data, files whose type does not match their extension | BotForge, X-Men |

## Part 3: what was worth keeping

| Idea | From | Kept as |
|---|---|---|
| "Not owned by any package" filter for media and tool files | general script `not_owned` | `not_owned_filter`, `is_owned` |
| Simulate a purge and refuse if protected packages would go | general script step 6 | `fx_pkg_purge` |
| `sshd -t` before restarting | both | `sshd -t` before reload, plus effective-value check |
| Move suspect files instead of deleting | general script `quarantine` | `fx_quarantine` with journal |
| Effective SSH port from `sshd -T` for the firewall | general script step 9 | `fxm_ufw_enable` |
| sysctl and pwquality value sets | both | `SYSCTL_TABLE`, pwquality findings |
| Replace-or-uncomment-or-append config editing | both, `set_conf`/`set_kv` | `kv_edit` (no regex interpolation, scoped, duplicate-aware) |

## Part 4: Ubuntu behaviour in the X-Men write-up that differs on Debian 12

| X-Men item | Debian 12 difference |
|---|---|
| `ubuntu.sources` deb822 files | Debian 12 normally uses `/etc/apt/sources.list`; both formats are checked |
| `firefox` package | `firefox-esr` |
| Stock `/etc/grub.d` file list (`10_linux_zfs`, `35_fwupd`, `25_bli`) | Debian's list differs; the toolkit uses package ownership instead of a fixed list |
| `sudo dpkg-reconfigure -plow unattended-upgrades` | Interactive; the toolkit writes `20auto-upgrades` and enables the apt timers |
| `PASS_MIN_LEN` in `login.defs` | Ignored by Debian's PAM-based tools; not set, and noted in the inventory |
| `adduser` vs `useradd` | Same on Debian; `adduser` is used |
