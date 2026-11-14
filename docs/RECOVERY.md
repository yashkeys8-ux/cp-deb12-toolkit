# Recovery

Read this before the first `apply`. Keep it open in a second window.

## The three layers, in the order to try them

| Layer | Use when | Command |
|---|---|---|
| 1. Toolkit rollback | You can still get a root shell | `sudo bash cpkit rollback` |
| 2. Standalone PAM restore | Logins fail after a PAM change but a root shell is still open | `sh /var/lib/cpkit/pam/<id>/restore.sh` |
| 3. VM snapshot | Anything else, or you are unsure | Revert the snapshot in the hypervisor |

The snapshot is the only layer that always works. Take one before every session and another before any PAM change.

## Before any change

1. VM snapshot.
2. A second terminal with a root shell: `sudo -i`. Leave it open.
3. Forensics questions answered, or their evidence copied.

## If you cannot log in after a PAM change

**A root shell is still open (the normal case):**

```bash
cat /var/lib/cpkit/pam/IN_PROGRESS
```

```bash
sh "$(cat /var/lib/cpkit/pam/IN_PROGRESS)/restore.sh"
```

If `IN_PROGRESS` does not exist, the change was either committed or already restored. List the backups and restore the newest:

```bash
ls -1dt /var/lib/cpkit/pam/*/ | head
```

**No root shell is open:**

1. Wait. If the safety timer was armed it restores the previous PAM configuration ten minutes after the change started. It does not survive a reboot.
2. Otherwise reboot, hold Shift (BIOS) or press Esc (UEFI) for the GRUB menu, press `e` on the Debian entry, append `init=/bin/bash` to the line that starts with `linux`, and press Ctrl-X.
3. At the prompt:

```bash
mount -o remount,rw /
```

```bash
sh /var/lib/cpkit/pam/<newest id>/restore.sh
```

```bash
sync; exec /sbin/reboot -f
```

4. If the restore script reports errors, copy by hand: `cp -a /var/lib/cpkit/pam/<id>/tree/etc/pam.d/. /etc/pam.d/` and the same for `/etc/security`.
5. If that fails, revert the VM snapshot.

**Locked out by faillock (3 wrong passwords lock a non-root account for 10 minutes by default):** wait 10 minutes, or from a root shell:

```bash
faillock --user NAME
```

```bash
faillock --user NAME --reset
```

**What restoring PAM configuration does not undo:** passwords that were changed while the new policy was active; entries in `/etc/security/opasswd`; accounts locked by faillock (clear with `faillock --user NAME --reset`).

## If the login screen breaks after a display-manager change

GDM3 settings take effect after `dpkg-reconfigure gdm3` and a reboot. The training material reports that a login loop at this point is usually a VMware display issue: restart the guest from VMware first.

If you are stuck at the login screen, press Ctrl+Alt+F3 for a text console, log in as an administrator, then:

```bash
sudo bash cpkit rollback --finding <the dm.* finding id>
```

or restore by hand from the newest backup under `/var/lib/cpkit/backups/` (paths mirror the original, e.g. `.../etc/gdm3/daemon.conf`). Ctrl+Alt+F1 or F2 returns to the graphical session.

## If a restored init.d script must go back

`initd.modified` replaced a modified `/etc/init.d` script with the package's copy. The modified copy is in the backups and in the journal:

```bash
sudo bash cpkit rollback --finding <the initd.modified finding id>
```

## If sudo stops working

From the open root shell:

```bash
visudo -c
```

```bash
bash cpkit rollback
```

Without a root shell: `pkexec visudo` if polkit still allows it, otherwise the `init=/bin/bash` route above and restore `/etc/sudoers` from `/var/lib/cpkit/pristine/etc/sudoers`.

## If SSH stops accepting connections

SSH fixes reload rather than restart, so your existing session should stay up. From it:

```bash
sshd -t
```

```bash
systemctl status ssh
```

```bash
bash cpkit rollback
```

## If a required service stops

```bash
systemctl status <unit>
```

```bash
journalctl -u <unit> -n 50 --no-pager
```

Roll back the finding that touched it: `sudo bash cpkit rollback --finding <id>` (the id is in `cpkit report` and in the journal).

## If the firewall blocks you

At the VM console:

```bash
ufw disable
```

Then `sudo bash cpkit rollback` to restore the previous rules.

## If a deleted account must come back

`cpkit rollback --finding <id>` recreates it from the saved passwd and shadow lines, re-adds its groups, restores its crontab and unpacks the home archive. Files it owned outside its home directory are not restored.

## Where the originals are

| What | Where |
|---|---|
| First-ever copy of every file the toolkit changed | `/var/lib/cpkit/pristine/<original path>` |
| Per-run backups with manifest | `/var/lib/cpkit/backups/<run>/` |
| Quarantined files | `/var/lib/cpkit/quarantine/<run>/<original path>` (metadata in `META.txt`) |
| PAM trees | `/var/lib/cpkit/pam/<id>/tree/` |
| Saved account records and home archives | `/var/lib/cpkit/backups/<run>/users/` |
| Saved database account definitions | `/var/lib/cpkit/backups/<run>/db.*.sql` |

## What rollback cannot reverse

- Package upgrades and the data of purged packages (config files are saved; reinstall with `apt-get install`).
- Processes that were terminated.
- A regenerated host key as seen by clients (the old key file is restored, but clients that connected in between will warn again).
- Database accounts and the `test` database (recreate from the saved `.sql`).
- Anything changed outside the toolkit between apply and rollback. Rollback asks before overwriting a file that changed since the toolkit edited it.
