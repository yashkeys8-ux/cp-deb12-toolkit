# Vulnerability coverage matrix

One row per finding type registered in `modules/`. 148 types (139 from Phase 1, 9 added in Phase 2; see [AUDIT_PHASE2.md](AUDIT_PHASE2.md)).

`W9` in the Basis column = recommended by the Week 09 "Linux Round 2 Prep" training slides. That is training guidance, not a scoring report, so it is shown as tier 3 (unverified).

## How to read it

| Column | Meaning |
|---|---|
| Type | Registry name; appears in reports, the journal and the score tracker |
| Vulnerability | What is wrong |
| Detection and evidence | How the detector decides, and what it stores as evidence |
| Fix | **Auto** = fixer exists (always individually approved); **Report** = no automatic fix, by design |
| Change | What the fixer does |
| Can interfere with | Required functionality the fix could break |
| Verify | **R** = `cpkit verify` re-runs the detector and the finding must be gone. Extra manual checks are named |
| Reverse | **A** automatic from backup/journal; **P** partial; **M** manual (notes journaled); **—** nothing changed |
| Basis | Scoring evidence (see below) |

**Basis.** `X` = on the X-Men Ubuntu scoring report. `B(n)` = on the BotForge scoring report, n points *as reported for that image*; these are not predictions for yours. `tr2` = claimed by the earlier tr2 script, unverified. `hyp` = hypothetical: sound practice with no scoring evidence in the materials. Nothing here has been verified on your images; the score tracker promotes a type to "verified" only from your own recorded results.

All fixes require a confirmed configuration. "Gate" in the text means the fix additionally needs the confirmed README account lists (users) or required-services list (services).

## Accounts, groups, passwords

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| users.uid0_dup | Second account with UID 0 | `/etc/passwd` uid 0, name not root; account card | Auto | Checked edit gives it a free UID, then delete as below | Nothing legitimate | R; `awk -F: '$3==0' /etc/passwd` | P | X; B(5) |
| users.odd_name | Hidden or malformed account name (e.g. `..`) | Name fails the login-name pattern | Auto | Delete; home removed only if it passes safety checks | Nothing legitimate | R | P | B(5) |
| users.unlisted | Account not in the README | UID in human range, not in confirmed lists; gate users | Auto | Typed confirm; end sessions with consent; archive home; `userdel` | A needed account if the README import was wrong | R | P (recreated from saved lines; outside-home files lost) | X; B(3) |
| users.missing | README account does not exist | Listed name absent from passwd | Auto | `adduser`, add to sudo if admin, set password | None | R | M | X |
| users.admin_unauthorized | Non-admin in sudo/adm/wheel/admin | Group members vs README admins | Auto | `gpasswd -d` | That user's admin tasks | R | A | X (sudo, adm) |
| users.admin_missing_sudo | README admin lacks sudo | `id -nG` | Auto | `gpasswd -a user sudo` | None | R | A | tr2 |
| users.priv_group | Member of docker/lxd/libvirt/shadow/disk/root/kmem | Group file | Auto | `gpasswd -d` | Docker use by that account | R | A | B(4) docker; hyp others |
| users.primary_priv_group | Primary group is root/sudo/adm | passwd gid | Auto | Own group created if needed, `usermod -g` | File group ownership expectations | R | A | hyp |
| users.group_task | README "add X to group Y" not done | Config GROUP_ADD vs membership | Auto | `groupadd` if needed, `gpasswd -a` | None | R | P | tr2 |
| users.empty_password | Empty password hash | shadow field 2 empty | Auto | Lock (unlisted) or set password (authorized) | Passwordless login someone relied on | R | A / P | hyp |
| users.passwd_field | Hash or empty field in `/etc/passwd` | passwd field 2 not `x` | Report | By hand: `pwconv` | — | manual | — | hyp |
| users.weak_hash | DES/MD5 password hash | Hash prefix | Auto | New password (typed or generated) | The user must be told | R | P (old hash restored) | hyp |
| users.shared_hash | Several accounts share one hash | Identical shadow hashes | Auto | New password per account | As above | R | P | hyp |
| users.service_shell | Service account with a login shell | UID in system range, shell is bash/sh/… | Auto | `usermod -s /usr/sbin/nologin` | `su - postgres`-style admin habits (postgres flagged high risk) | R | A | B(4) |
| users.system_password | System account with a usable password | System UID and a real hash | Auto | `usermod -L` | A service that logs in with it | R | A | hyp |
| users.aging | Authorized accounts without max/min age | shadow fields | Auto | `chage -M 90 -m 7 -W 14` for those accounts | Forced change later | R | A | tr2 |
| users.home_perms | Home writable by group/other | `stat` | Auto | `chmod go-w` | Shared-home setups | R | A | hyp |
| users.dup_uid | Two names, one non-zero UID | passwd | Report | Decide by hand | — | manual | — | hyp |
| users.password_rotation | Authorized users may keep README-published passwords | One finding listing the accounts; strength cannot be read from a hash | Auto | Unique random (root-only file) or typed per account; never you | Users must be given new passwords | Marked done per account, not re-detected | P | X ("changed insecure password") |
| sudo.nopasswd | NOPASSWD rule | Active line in sudoers / sudoers.d, including a file named README | Auto | Remove the line; `visudo -c`; confirm you keep sudo | Automation relying on passwordless sudo | R; `sudo -l -U <you>` | A | X; B(3) |
| sudo.custom_rule | Non-default rule, alias or include | Any active line outside the Debian defaults | Auto | Same as above | A README-required rule | R | A | B(3) |
| sudo.defaults_weak | `!authenticate`, `!env_reset`, long timeout, unsafe secure_path | Pattern on Defaults lines | Auto | Remove the line | None | R | A | hyp |
| sudo.file_perms | sudoers file not 0440 root | `stat` | Auto | chmod/chown | None | R | A | hyp |
| sudo.multiline | Rule continued with backslash | Line ends with `\` | Report | `visudo` by hand | — | manual | — | hyp |
| polkit.custom_rule | Unpackaged polkit rule (passwordless root) | Not dpkg-owned; `Result.YES` raises class | Auto | Quarantine | Desktop conveniences it granted | R | A | B(5) |

## PAM and password policy

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| pam.nullok | Empty passwords accepted | `pam_unix.so … nullok` (Debian default) | Auto | Remove `nullok` inside a PAM transaction | Accounts with empty passwords | R; login test | A (PAM tree) | X |
| pam.pwquality_missing | No complexity module | No `pam_pwquality.so` in common-password | Auto | Install libpam-pwquality; pam-auth-update | Needs network | R; login test | P | tr2 |
| pam.minlen_inline | No `minlen` on the PAM line | Parse the pwquality line | Auto | Append/replace `minlen=12` on that line | Later pam-auth-update runs see a local edit | R | A | X |
| pam.pwquality_conf | minlen / credit values weak or unset | Effective value from pwquality.conf(.d) | Auto | Set in `/etc/security/pwquality.conf` | None | R | A | X (minlen); tr2 (credits) |
| pam.history_missing | No password history | No pam_pwhistory / `remember=` | Auto | pam-auth-update profile `cpkit-pwhistory` | Password reuse | R; login test | A | tr2 |
| pam.faillock_missing | No lockout | No pam_faillock in common-auth **or** common-account | Auto, typed opt-in | Two pam-auth-update profiles (preauth/authfail + account); faillock.conf deny/fail_interval/unlock_time | Your own account after typos (3 tries by default) | R; login test; wrong password rejected; `faillock --user NAME` | A | W9; tr2 |
| pam.faillock_conf | Lockout values weaker than target, or unset | `faillock.conf` deny > target, fail_interval/unlock_time < target (0 = admin unlock accepted); only when faillock is enabled | Auto | `fx_kv` on faillock.conf | More lockouts with lower deny | R | A | W9 |
| pam.suspicious_line | `sufficient pam_permit`, pam_exec, odd module path | Pattern per active line | Auto | Remove the line in a transaction | A legitimate pam_exec hook | R; login test | A | hyp |
| pam.unowned_module | `.so` in the security dir no package ships | dpkg ownership | Report | Investigate; removing a referenced module breaks logins | — | manual | — | hyp |
| pam.stack_unmanaged | common-* replaced by hand | No pam-auth-update marker | Report | Compare with a clean file | — | manual | — | hyp |
| logindefs.setting | PASS_MAX/MIN/WARN, ENCRYPT_METHOD weak | Values in `/etc/login.defs` | Auto | Set the value | None for existing accounts | R | A | X (min age); tr2 (max, warn) |

## SSH

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| ssh.setting | Root login, empty passwords, pubkey off, X11, MaxAuthTries, forwarding, etc. (17 directives) | `sshd -T` effective value vs policy; where it is defined | Auto | Edit the defining lines, `sshd -t`, reload | Forwarding/tunnels (those two are med risk) | R; `sshd -T` | A | X (pubkey); B(4) root, B(4) empty; tr2 several; hyp rest |
| ssh.password_auth | PasswordAuthentication differs from config | Only if `SSH_PASSWORD_AUTH` is yes or no; gate services | Auto | As above | Password or key users | R | A | hyp |
| ssh.extra_port | sshd on an additional port | Effective ports minus 22 and SSH_PORT | Auto | Remove that `Port` line; validate; reload | A README-required port | R | A | B(3) |
| ssh.nonstandard_port | Only a non-22 port | Effective ports | Report | Decide from README | — | manual | — | hyp |
| ssh.authkey | Unreviewed authorized_keys entry | One finding per key: owner class, fingerprint, comment, options | Auto | Remove that one line | A legitimate key | R | A | X; B(5) |
| ssh.rc_file | `~/.ssh/rc` or `/etc/ssh/sshrc` | File exists | Auto | Quarantine | None | R | A | hyp |
| ssh.hostkey_perms | Host key modes wrong | `stat` | Auto | 600 / 644 root | None | R | A | X |
| ssh.hostkey_exposed | Private host key readable by others | Mode bits | Auto | Back up, regenerate, validate | Clients see a changed key | R | A (file) | X |
| ssh.banner | Banner with encoded/taunting text | Pattern; base64 decoded into evidence | Auto | Truncate (backup kept) | A required legal banner | R | A | hyp (X notes) |
| ssh.config_invalid | `sshd -t` fails | Exit status and output | Report | Fix by hand first | — | manual | — | hyp |
| ssh.match_override | Match blocks | Presence; block text | Report | Review | — | manual | — | hyp |
| ssh.access_restriction | AllowUsers/ForceCommand/AuthorizedKeysFile overrides | Active lines | Report | Review against README | — | manual | — | hyp |

## Persistence and malware

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| cron.suspicious_line | Reverse shell or unpackaged script in cron | Strong/weak indicator sets on every active line of crontab, cron.d (dotfiles included), user crontabs; base64 decoded | Auto | Remove that line | A legitimate job that matched | R | A | X; B(5) |
| cron.unlisted_crontab | Crontab of an unauthorized account | Spool owner vs README; gate users | Auto | Quarantine the file | None | R | A | B(5) |
| cron.unowned_file | Hidden or unpackaged file in cron dirs | dpkg ownership, dotfile | Auto | Quarantine | A site-local job | R | A | B(4) hidden; hyp others |
| cron.perms | Cron path writable by group/other | `stat` | Auto | `chmod go-w` | None | R | A | B(3) |
| at.job | Pending `at` job | Files in atjobs | Auto | Quarantine | A wanted job | R | A | hyp |
| persist.payload | Unpackaged file run by a flagged job/unit | Paths extracted from the command | Auto | Quarantine | The service it belonged to | R | A | X; B(5) |
| systemd.unowned_unit | Unpackaged service/timer/socket/path unit | dpkg ownership; Exec lines; socket without a service | Auto | Disable, stop, quarantine unit, daemon-reload | A legitimate custom service (check README) | R | A | X (sliver); B(5) |
| systemd.exec_injection | Packaged unit runs an unpackaged program | Exec* lines in owned units | Auto | Remove the line, daemon-reload | None if injected | R; `systemctl cat` | A | X |
| systemd.dropin | Unpackaged drop-in | dpkg ownership | Auto | Quarantine, daemon-reload | An admin override | R | A | hyp |
| systemd.odd_symlink | Unit link to a path outside systemd dirs | `readlink -f` | Auto | Quarantine link, daemon-reload | None | R | A | hyp |
| startup.rc_local | Commands in `/etc/rc.local` | Active lines | Auto | Remove the line | A wanted boot command | R | A | hyp |
| startup.shell_line | Alias/function override, LD_PRELOAD, bad PATH, history disabled, network tool in startup files | Regex set over system and per-user startup files | Auto | Remove the line | A user's own alias | R | A | hyp |
| startup.unowned_file | Unpackaged profile.d / autostart file (init.d moved to `initd.*`) | dpkg ownership | Auto | Quarantine | A site-local script | R | A | hyp |
| cron.root_entry | Any active line in root's crontab (`crontab -u root -l`) | `/var/spool/cron/crontabs/root`; targets marked packaged / NOT-packaged / missing | Auto | Remove the line (file backed up) | A README-required root job | R | A | W9 ("empty root crontab"); X-Men write-up (root cron ran a dropped script) |
| cron.user_entry | Any active line in a user's crontab | `/var/spool/cron/crontabs/<user>` | Auto | Remove the line | A job the README wants | R | A | W9 |
| initd.unowned | Non-packaged script in /etc/init.d | dpkg ownership; enabled state; reverse-shell syntax raises class | Auto | Quarantine + `systemctl daemon-reload` | A site-local legacy service | R | A | W9 |
| initd.modified | Packaged init script altered | md5 vs dpkg conffile checksum | Auto | Back up, reinstall package with `--force-confmiss` | Needs working apt sources | R | A (journal restores the modified copy) | W9 |
| initd.rc_link | rc?.d start link to a non-init.d or non-packaged target | `find /etc/rc?.d -type l` | Report | Remove link by hand | — | manual | — | W9 |
| motd.script | Unpackaged MOTD script | dpkg ownership; network tools raise class | Auto | Quarantine | A custom banner | R | A | B(5) |
| path.shadow | Fake command in a hidden dir or `/usr/local` | Name collides with `/usr/bin` or `/usr/sbin` | Auto | Quarantine | A deliberate wrapper | R | A | X |
| bin.replaced | Core binary is a script | First two bytes `#!` on ELF-expected commands | Auto | Reinstall the package | Needs network | R | P | hyp |
| preload.ld_so | `/etc/ld.so.preload` not empty | File content | Auto | Truncate | None | R | A | B(5) |
| preload.ld_conf | Unpackaged ld.so.conf.d file | dpkg ownership | Auto | Quarantine, ldconfig | Software in that path | R | A | hyp |
| tmpfiles.sticky | tmpfiles.d sets /tmp without sticky bit | Mode field | Auto | Replace with 1777 | None | R | A | B(3) |
| grub.script | Non-stock `/etc/grub.d` file | dpkg ownership; `init=` or menuentry raises class | Auto | Quarantine, update-grub | A dual-boot entry | R; grep grub.cfg | A | X |
| grub.cmdline | Boots into a shell | `/etc/default/grub`, grub.cfg | Report | Edit by hand, update-grub | — | manual | — | hyp |
| suid.unowned | Unpackaged SUID/SGID file | `find -perm /6000`, dpkg ownership | Auto | Quarantine | None | R | A | B(5) |
| suid.unexpected | SUID/SGID on a packaged file outside the Debian baseline | Full-path baseline; shell-escape programs marked low risk | Auto | `chmod u-s,g-s` | A package that needs it (review) | R | A | hyp |
| caps.unexpected | File capability outside baseline | `getcap -r /`; dangerous caps raise severity | Auto | `setcap -r` | The program's function | R | A | hyp |
| proc.suspicious | Process from deleted/temp/hidden path, or netcat listener | `/proc/*/exe`, args | Auto | TERM then KILL | A user's own tool | R | M | tr2 |
| hist.sensitive | Credentials in shell history | Pattern in `.bash_history` | Auto | Truncate (backup kept) | Forensic value: do forensics first | R | A | B(3) |

## Network, firewall, services

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| ufw.missing | UFW not installed | `command -v` | Auto | Install | None | R | M | B(4) |
| ufw.inactive | Firewall off | `ufw status` | Auto | Allow SSH port(s) and required ports, default deny incoming, enable | Services whose port is not in the config | R; reach each required service | A | X; B(4) |
| ufw.default_incoming | Default allow | Status line | Auto | SSH allowed first, then deny | As above | R | A | B(4) |
| ufw.logging | Logging off | Status line | Auto | `ufw logging on` | None | R | A | hyp |
| ufw.suspicious_rule | Rule admitting an outside network, or a port no required service uses | `ufw show added` | Auto | Delete that rule | A wanted rule | R | A | B(4) |
| svc.required_down | Required service stopped/disabled/masked | systemctl state; gate services | Auto | Unmask, enable, start | None | R | A | X |
| svc.insecure | telnet, rsh, xinetd, inetd, tftp, snmp, nis, rpcbind, tor installed | Service database; gate services | Auto | Disable, purge (guarded) | A README that requires it | R | P | B(4) |
| svc.unrequired | Server running that the README does not list | Service database; desktop defaults at lower tier | Auto | Disable and stop; packages kept | A service the README forgot to name | R | A | B(2) vsftpd, B(4) redis; tr2 |
| net.unexpected_listener | Unpackaged program listening | `ss -tulpn`, `/proc/pid/exe` | Report | Find what starts it | — | manual | — | hyp |
| net.interpreter_listener | Python/perl/php/node/shell/netcat/socat/busybox listening on a non-loopback address | `ss -tulpn`, exe basename, cmdline, cwd | Report | Identify the script and its starter; never auto-labelled malicious | — | manual | — | W9 (ports/backdoors) |
| net.hosts_entry | Non-default `/etc/hosts` entry | Active lines; well-known names raise class | Auto | Remove the line | Local name resolution | R | A | hyp |

## Packages and software

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| apt.source_untrusted | Unknown host, snapshot pin, wrong suite, signature check off | Each `.list` line judged | Auto | Comment the line | A vendor repo for a required service | R | A | tr2 (snapshot); hyp (X notes) |
| apt.source_file | Bad deb822 file or stray APT file with repo lines | `.sources`, `*.save`, `*.txt` | Auto | Quarantine file | As above | R | A | hyp (X notes) |
| apt.official_missing | No official main/security/updates source | Suites seen | Auto | Add `cpkit-debian.list` | None | R | A | tr2 |
| apt.conf_insecure | AllowUnauthenticated, proxy, Verify-Peer false | apt.conf(.d) | Auto | Comment the line | A real proxy | R | A | hyp |
| apt.pin | Pin forcing/blocking versions | Pin-Priority | Auto | Quarantine | Intentional pin | R | A | hyp |
| apt.key | Unpackaged trust key / legacy keyring | dpkg ownership | Auto | Quarantine | A vendor repo | R | A | hyp |
| apt.held | Held package | `apt-mark showhold` | Auto | Unhold | Intentional hold | R | A | tr2 |
| apt.auto_updates | Automatic updates off | Package, apt-config, timers | Auto | Install, write `20auto-upgrades`, enable timers | None | R | P | X; B(3) |
| pkg.prohibited | Attack tools, games, P2P, dual-use tools | Installed list vs four lists; ALLOWED_PACKAGE exempt; gate services | Auto | Simulated, guarded purge | A tool the README allows (dual-use are high risk) | R | M | X; B(3 each); tr2 |
| pkg.modified_file | Packaged file changed | `dpkg -V` md5 mismatch, non-conffile | Auto | Reinstall package | Needs network | R | P | X (unit files) |
| pkg.not_from_repo | Package from no configured repo | `apt list --installed` local | Report | Check origin | — | manual | — | hyp |
| pkg.updates_pending | Updates available | `apt list --upgradable` | Auto | update + upgrade, config kept | Time; behaviour changes | R | M | B(3) |
| pkg.service_update | Update for a key package | As above, named packages | Auto | `--only-upgrade` | As above | R | M | X |
| files.media | Unpackaged media file | Whole-disk find, dpkg filter | Auto | Quarantine | Forensic answers; work media | R | A | tr2 |
| files.tool | Unpackaged attack-tool file | Name pattern in user/data dirs | Auto | Quarantine | None | R | A | X (sliver) |

## Docker, database

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| docker.compose_privileged | `privileged: true` | Compose line | Auto | Set false; `docker compose config` | A container that needs it | R; recreate container | A | B(5) |
| docker.compose_item | Docker socket / host path mount, dangerous cap, unconfined | List-item patterns | Auto | Remove item (and empty parent key) | As above | R | A | B(5), B(4) |
| docker.compose_key | `pid/ipc/network_mode/userns_mode: host` | Key line | Auto | Remove line | As above | R | A | B(3) |
| docker.compose_image | Image from unrecognised registry | Registry host | Report | Remove service by hand | — | manual | — | B(3) |
| docker.compose_secret | Inline credentials | Pattern, value redacted | Report | Move to env file | — | manual | — | hyp |
| docker.insecure_registry | insecure-registries set | daemon.json | Auto | Delete key (python3) | A lab registry | R; restart docker | A | B(3) |
| docker.daemon_tcp | API on TCP | daemon.json, unit | Report | Remove by hand | — | manual | — | hyp |
| docker.config_auths | Stored registry credentials | `~/.docker/config.json` | Auto | Delete `auths` | Pulls from that registry | R | A | B(3) |
| docker.sock_perms | Socket mode wrong | `stat` | Auto | 660 root:docker | None | R | A | hyp |
| docker.container | Running container with host access | `docker inspect` | Report | Fix definition, recreate | — | manual | — | hyp |
| db.bind_address | DB on all interfaces | Last bind-address under /etc/mysql; gate services | Auto | Set 127.0.0.1, restart, revert if it fails | Remote DB clients | R | A | B(4) |
| db.cnf_setting | skip-grant-tables, local-infile, user=root | Config lines | Auto | Correct, restart, revert on failure | None | R | A | hyp |
| db.anonymous_user | Anonymous DB account | `mysql.user` | Auto | DROP USER (grants saved) | None | R | M | B(4) |
| db.remote_root | root from non-local host | `mysql.user` | Auto | DROP USER | Remote admin | R | M | B(4) |
| db.root_no_password | root@localhost without password | plugin and auth string | Auto | Typed password; socket login kept | Scripts using empty password | R | M | B(4) |
| db.risky_user | Account with global privileges, no password, or matching an unauthorized OS user | `SHOW GRANTS`; gate users | Auto | DROP USER after typed approval | **An application account** | R | M | B(3) |
| db.test_database | `test` database | SHOW DATABASES | Auto | Dump, drop | None | R | M | hyp |
| cred.my_cnf | Readable `.my.cnf` with password | Mode | Auto | chmod 600 | None | R | A | hyp |
| redis.setting | protected-mode off / bind all | redis.conf; gate services | Auto | Set, restart, revert on failure | Remote Redis clients | R | A | B(4) |
| pg.trust | Network `trust` in pg_hba | Lines | Report | Edit by hand | — | manual | — | hyp |

## Web, PHP, FTP, Samba, DNS

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| apache.setting | HostnameLookups on; ServerTokens, ServerSignature, TraceEnable | Last active directive | Auto | Set, configtest, reload | None | R | A | X (HostnameLookups); hyp rest |
| apache.indexes | Directory listing | `Options … Indexes` | Auto | Remove token | A wanted listing | R | A | hyp |
| nginx.line | user root, server_tokens on, access_log off, old TLS, autoindex, alias traversal | Directive lines; alias heuristic | Auto | Replace line, `nginx -t`, reload | Old clients (TLS) | R | A | B(5), B(3), B(2), B(3); traversal listed without points |
| nginx.http_set | No server_tokens directive | None active | Auto | Insert in http block | None | R | A | B(3) |
| web.exposed_file | `.env`, backups, keys, `.git` in web root | Name patterns | Auto | Quarantine | **An app reading `.env` there** | R | A | B(3), B(3) |
| web.webshell | Webshell | Code patterns in php/jsp/aspx/cgi | Auto | Quarantine | Forensic answers first | R | A | hyp (B forensic Q) |
| php.setting | allow_url_include / allow_url_fopen / expose_php On | php.ini values | Auto | Set Off, reload php-fpm | Apps fetching URLs | R | A | B(4) |
| ftp.setting | Anonymous, no chroot, bad umask, no transfer log | vsftpd.conf | Auto | Set, restart | Chroot with writable home refuses logins | R; FTP login | A | X (chroot, umask); hyp rest |
| samba.line | Guest access | smb.conf lines | Auto | Replace, testparm, reload | A public share | R | A | hyp |
| bind.setting | Open transfer/recursion | named.conf | Report | Edit by hand | — | manual | — | hyp |

## System

| Type | Vulnerability | Detection and evidence | Fix | Change | Can interfere with | Verify | Reverse | Basis |
|---|---|---|---|---|---|---|---|---|
| perm.sensitive | passwd/shadow/sudoers/sshd_config/… too open or wrong owner | Mode exceeds standard, owner/group | Auto | chmod/chown to standard | None | R | A | B(3) shadow; tr2 |
| perm.world_writable | World-writable file; shared dir without sticky bit | `find -perm -0002` | Auto | `o-w` or `+t` | An app that needed it | R | A | B(3) for /tmp; hyp |
| perm.tmp_exec | Executable in /tmp, /var/tmp, /dev/shm | `find -perm /111` | Auto | `chmod a-x` | A running build | R | A | B(3) |
| sysctl.setting | 23 kernel parameters | Runtime and file values | Auto | Set in files and at runtime | Routing (forwarding handled separately) | R; `sysctl -n` | A | B(4) ip_forward, B(4) suid_dumpable; X source route; tr2; hyp |
| sysctl.forward_docker | Forwarding on with Docker present | As above | Report | Decide from README | — | manual | — | hyp |
| audit.auditd | auditd missing/stopped | Package, unit | Auto | Install, enable | None | R | P | X |
| log.unit | logrotate.timer / rsyslog / journald inactive | Unit state | Auto | Enable, start | None | R | A | X (logrotate) |
| sys.apparmor | AppArmor not enabled | Unit state | Auto | Enable | Confined apps | R | A | hyp |
| sys.ctrlaltdel | Ctrl-Alt-Del reboots | Target not masked | Auto | Mask | None | R | A | hyp |
| dm.guest | LightDM guest not disabled | Effective allow-guest, files read in LightDM order (lightdm.conf last); only when LightDM is active | Auto | `allow-guest=false` in `[Seat:*]` | None | R | A | tr2; W9 |
| dm.autologin | LightDM `autologin-user` set (unauthorized account = suspicious; authorized = policy, README may require it) | Active `autologin-user` lines in every LightDM config file; only when LightDM is the active DM; gate users | Auto | Comment the line | A README-required auto-login | R | A | tr2; W9 |
| dm.lightdm_setting | `greeter-hide-users` not true; `greeter-show-manual-login` not true; `autologin-guest=true` | Effective value in `[Seat:*]`/`[SeatDefaults]` across LightDM files in read order | Auto | Set in `[Seat:*]` of `/etc/lightdm/lightdm.conf` (read last) | None | R; log out and look | A | W9; hyp |
| dm.gdm_setting | GDM3 `AutomaticLoginEnable`/`TimedLoginEnable` true or unset; `disable-user-list`, `disable-restart-buttons` not true | `[daemon]` of `/etc/gdm3/daemon.conf`; `[org/gnome/login-screen]` of `greeter.dconf-defaults`; only when GDM3 is the active DM | Auto | `fx_kv` in that section; then `dpkg-reconfigure gdm3` + reboot by hand | Login loop on some VMware setups (Ctrl+Alt+F3) | R; reboot and look | A | W9 |

## Forensics (read-only, no findings)

`cpkit forensics` covers: question files, ports and backdoors (`ss -ln`, `ss -tulnp`, `lsof -i -n -P`, and a port → process → package → unit table), hidden and oddly named files, unexpected content in package-manager directories, stray private keys, extension/content mismatches, file metadata, failed and accepted logins, web roots (hidden pages, comments, whitespace-encoded data, reversed names), git history secrets, shell histories, sockets, recent changes, database overview, and decoders (base64, hex, ROT13, Caesar, URL, JWT, reverse, whitespace bits).

## Week 09 "Linux Round 2 Prep" recommendations

| PDF item | Toolkit coverage | Status | Confidence |
|---|---|---|---|
| Check README for the display manager; Debian 12 may use LightDM | `_dm_active` reads `/etc/X11/default-display-manager` and `display-manager.service`; only the active DM is checked or edited | Added | Static only |
| GDM3 `greeter.dconf-defaults`: `disable-user-list=true`, `disable-restart-buttons=true` | `dm.gdm_setting` | Added | Static only; effect after `dpkg-reconfigure gdm3` + reboot unverified |
| GDM3 `daemon.conf` `[daemon] AutomaticLoginEnable=false` | `dm.gdm_setting` (also `TimedLoginEnable`) | Added (previously missed: the old regex never matched this key) | Static only |
| Apply with `dpkg-reconfigure gdm3`, reboot; login loop → restart guest; Ctrl+Alt+F3 | Printed in the fix description and RECOVERY.md; not run automatically | Documented | — |
| LightDM guest / auto-login | `dm.guest`, `dm.lightdm_setting`, `dm.autologin` | Improved (read order fixed) | Static only |
| `/etc/init.d` suspicious scripts | `initd.unowned`, `initd.modified`, `initd.rc_link`, service inventory | Added | Static only |
| "vsftpd in init.d means delete vsftpd" | **Not automated.** Inventory names the service; the services module disables it only when the confirmed README does not require it, and purges only legacy/insecure services | Deliberately different | — |
| `ls /var/spool/cron/crontabs`, `crontab -u USER -l` for every user | Every spool crontab line is a finding (`cron.user_entry`); list of crontab owners in inventory | Added | Static only |
| `crontab -e` as root → empty root crontab | `cron.root_entry` | Added | Static only |
| Hidden/other scheduled jobs | Existing: `/etc/crontab`, `/etc/cron.d`, cron.{hourly,…}, hidden files, at jobs, systemd timers; added `/etc/anacrontab`, cron.allow/deny | Improved | Static only |
| `/etc/security/faillock.conf` deny=3, fail_interval=900, unlock_time=600 | Defaults changed to these values; `FAILLOCK_*` overrides in cpkit.conf; `pam.faillock_conf` | Added | Static only |
| Replace `pam_permit.so` with `pam_faillock.so` in common-auth/common-account | **Rejected** (would not count failures; breaks pam-auth-update management). Guarded profiles produce `pam_faillock.so` lines in both files instead | Deliberately different | Reasoned from Debian 12 stack layout; runtime unverified |
| `ss -ln`, `ss -tulnp`, `lsof -i -n -P` | `cpkit forensics ports`; `net.interpreter_listener`, `net.unexpected_listener` | Added | Read-only |
