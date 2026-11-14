# Known limitations and remaining scoring opportunities

## 1. The toolkit has never been run

Every statement about behaviour in this folder is a statement about what the code is written to do. Expect defects on first execution. The parts most likely to need correction are listed in section 3.

## 2. Limits of what was analysed

- The practice ZIP holds only virtual-disk files. Its README and disk contents were not read. No image-specific fix is built in.
- The tr2 script's claims about this image are unverified and labelled as such.
- The BotForge write-up was read through a summarising fetch; its score-report images were not.
- No real README was available, so the importer is built from the format implied by the existing scripts ("Authorized Administrators", "Authorized Users", "(you)", "password:" lines, "Critical Services").

## 3. Requires testing on an isolated Debian 12 VM before it can be trusted

| Area | What is unverified | Risk if wrong | Mitigation in place |
|---|---|---|---|
| PAM profiles | That `pam-auth-update --package --enable` on bookworm produces the intended pwhistory and faillock line order; how it reacts to a hand-edited stack | Lockout | Transaction with backup, lint, live login test, dead-man timer, standalone restore; faillock is opt-in |
| PAM dead-man timer | `systemd-run --on-active` transient timer and its cancellation | Old config restored unexpectedly, or not restored | Marker file and restore log are checked before a change is recorded as kept |
| PAM lint | The `success=N` jump check and module-existence check against real stacks | False alarm aborts a good change, or a bad stack passes | Operator login test is mandatory regardless |
| UID 0 reassignment | Direct, checked edit of `/etc/passwd` | Damaged passwd file | Line-count, root-entry, single-line-diff and UID-0-count checks; backup; journal |
| Account recreate on rollback | `useradd`/`chpasswd -e`/tar sequence | Account not restored exactly | Saved lines and archive remain for manual recovery |
| README importer | Real README layouts, HTML variants, service wording | Wrong lists | Draft only; review table; UNRESOLVED lines; confirmation required |
| Config editor (`kv_edit`) | Behaviour under Debian's default awk (mawk) on every file style | Mis-edited config | Service validators (`sshd -t`, `nginx -t`, `apache2ctl configtest`, `visudo -c`, `testparm`) and restore on failure; files without a validator (login.defs, sysctl, pwquality, php.ini, vsftpd) rely on backup and rollback |
| Compose YAML edits | List-item removal heuristic | Broken compose file | `docker compose config` check when available, else a warning; backup |
| Nginx alias heuristic | Detecting `location /x {` + `alias …/;` | False positive or miss | Fix is validated with `nginx -t` |
| MariaDB root password | `IDENTIFIED VIA unix_socket OR mysql_native_password` syntax; not valid on Oracle MySQL | Statement fails | Failure is reported; nothing else changes |
| Output parsing | `ufw show added`, `ufw status verbose`, `apt list`, `dpkg -V`, `ss -H`, `sshd -T`, `getcap` formats | Missed or wrong findings | Audit is read-only; compare with a manual look on first run |
| Baselines | Debian 12 SUID/SGID and capability lists | False positives on legitimately installed software | Class "suspicious", never auto-approved; packaged files are only un-SUID'd, not removed |
| Rollback replay | Reverse-order journal replay across mixed operations | Partial undo | Each entry is independent; failures stay in the journal; pristine copies exist |
| Per-instance overrides | `EMIT_CLASS=… emit_line …` relies on bash passing prefix assignments through nested function calls | Wrong class or tier shown | Display only; does not affect what a fixer does |

### Added in Phase 2 (all unverified at runtime)

| Area | What is unverified | Risk if wrong | Mitigation in place |
|---|---|---|---|
| Display-manager detection | `/etc/X11/default-display-manager` / `display-manager.service` on the practice image; images with both GDM3 and LightDM | Wrong DM checked, or checks skipped | Only the detected active DM is touched; ambiguity is reported, nothing changed |
| GDM3 greeter settings | Whether `dpkg-reconfigure gdm3` + reboot is what applies `greeter.dconf-defaults` on bookworm, and whether `/etc/dconf/db/gdm.d` overrides it | Setting written but not effective | Fix only edits the file (backed up); overrides are listed in inventory |
| LightDM read order | `/usr/share/lightdm/lightdm.conf.d` → `/etc/xdg` → `/etc/lightdm/lightdm.conf.d` → `lightdm.conf` | False positive or miss | Fix writes `lightdm.conf`, which is read last |
| init.d conffile restore | `apt-get install --reinstall -o Dpkg::Options::=--force-confmiss` restoring a moved conffile | Script not restored | Modified copy is backed up and journaled; put back automatically if the reinstall does not recreate the file |
| PAM jump renumbering | awk renumbering of `[x=N]` controls when a PAM line is removed | A jump lands on the wrong line | Refuses (falls back to plain removal with a warning) when the file uses `@include` or continuations; lint and the mandatory login test still decide |
| Lockout values 3/900/600 | Self-lockout during practice | You are locked out of your own account for 10 minutes | Root is never locked; typed opt-in; `faillock --user NAME --reset` in RECOVERY.md; values overridable |
| Crontab entry findings | Every spool crontab line becomes a finding | A README-required job is offered for removal | Never auto-approved (medium risk); line removal is backed up and reversible |
| Interpreter listeners | A legitimate Python/Node service the README requires | Noise | Report-only, labelled "unclassified" |
| Symlink refusal | `_fx_resolve` refuses symlinks in non-root-owned directories | A legitimate symlinked user file cannot be fixed automatically | Error tells you to inspect by hand |

## 4. Design limits (intentional)

- **The PDF's literal faillock recipe is not implemented** (replacing `pam_permit.so` lines with `pam_faillock.so`). On Debian 12 the `pam_permit` line in common-auth is only reached after pam_unix succeeds, so a bare faillock there never counts failures, and hand edits break `pam-auth-update`. If a scoring engine only greps for `pam_faillock.so` in those two files, the profile approach satisfies that too; if it checks for that exact line shape, it may not (unverified).
- **The SSH fixer edits `sshd_config` (and any drop-in that sets the same directive) rather than adding a drop-in.** Debian 12 reads `/etc/ssh/sshd_config.d/*.conf` first and the first value wins, so a drop-in alone would work for sshd but leave the insecure line in `sshd_config`. Editing every defining file and checking `sshd -T` afterwards covers both. Which file a given scoring engine reads is unverified. `Include` paths other than `sshd_config.d` are not scanned.
- **Root's password is never locked.** On Debian a locked root account can make recovery mode unusable. If your README or scoring asks for it, do it by hand after everything else works.
- **No bulk approval** for account deletion, package purge, key removal or anything not automatically reversible.
- **Report-only by design:** unowned PAM modules, Match blocks and access restrictions in sshd_config, non-standard single SSH port, GRUB command line, untrusted compose images, Docker TCP exposure, running containers, PostgreSQL trust, BIND options, unexpected listeners, duplicate UIDs, multi-line sudoers rules.
- **Password strength cannot be read from a hash.** The toolkit offers to rotate authorized users' passwords; it cannot tell you which ones were weak.
- **Verification is detector-based.** "Fixed" means the detector no longer fires, not that points were awarded.
- **Git on untrusted repositories:** the forensics helper disables hooks, pager and fsmonitor, but git still reads the repository's own configuration.
- **Fixers must be called directly,** not at the end of a pipeline (a subshell would lose backup and journal counters). The code follows this; keep to it if you extend it.
- After a password rollback, the account stays marked as already rotated in `conf/rotated-users`; remove its line there to be offered it again.
- `/home` on a separate filesystem is covered by the scans that walk `/` with a prune list, but the world-writable scan uses `-xdev` per starting directory.

## 5. Not covered: remaining scoring opportunities

Check these by hand; several are common on practice images.

| Opportunity | Why it is not automated |
|---|---|
| Free-text README instructions (shown as NOTE lines) | Cannot be interpreted safely |
| Default browser, browser security settings, updating Chromium/Firefox beyond `--only-upgrade` | Image-specific; the tr2 script's Chromium assumption is unverified |
| SSH `AllowUsers`/`AllowGroups` from the README; Ciphers/MACs/KexAlgorithms | Needs README intent; lockout risk |
| GRUB password; boot-loader file modes beyond the table | Recovery risk |
| auditd rules, AIDE/file-integrity tooling, sudo logging options | No scoring evidence; large surface |
| `/etc/issue`, `/etc/issue.net`, `/etc/motd` content; `/etc/shells` | No scoring evidence |
| Kernel module blacklists, USB storage, IPv6 disablement, `/etc/security/limits.conf` core limits | No scoring evidence |
| Hidden tool directories inside home directories (for example a C2 client's dot-directory) | Home dot-directories are too noisy to flag; use `cpkit forensics hidden` and `recent` |
| NFS exports, Samba share permissions beyond guest access, BIND zone settings, PostgreSQL roles | Only basic checks exist |
| Docker: removing a whole untrusted service block, user namespaces, image updates | Structural edits to compose files are left to you |
| Application-level secrets in files other than compose, `.env` in web roots and `.my.cnf` | Too application-specific |
| Steganography and image-based forensics | Only metadata, type mismatch and trailing-byte helpers exist |
| Snap/Flatpak packages, pip/npm-installed tools | Not inspected |
| Accounts that were deleted before the toolkit ran but left files (`find / -nouser`) | Reported as a hint only |
