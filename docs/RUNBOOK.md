# Runbook: first use on an isolated practice VM

The toolkit has never been executed. Treat the first run as a test of the toolkit, not as a scoring attempt. Do it on a VM you can revert.

## 0. Preconditions

- An authorized practice image, isolated from anything you care about.
- A hypervisor snapshot taken **before** copying the toolkit in.
- The image's own README saved as a text or HTML file inside the VM.

## 1. Copy the toolkit in and lock its permissions

Copy the `cp-deb12-toolkit` folder into the VM (shared folder, `scp`, or a drag-and-drop). Then, inside the VM:

```bash
sudo cp -r cp-deb12-toolkit /root/cpkit && sudo chown -R root:root /root/cpkit && sudo chmod -R go-w /root/cpkit
```

```bash
cd /root/cpkit
```

The system-changing modes refuse to run if any toolkit file is writable by group or other.

## 2. Smoke test (read-only)

```bash
sudo bash cpkit help
```

```bash
sudo bash cpkit status
```

If either prints a bash error, stop: that is a toolkit defect. Note the line and do not continue to apply.

## 3. Import and confirm the README

```bash
sudo bash cpkit readme /path/to/README
```

Compare every line of the table it prints with the README. Fix anything wrong:

```bash
sudo bash cpkit config edit
```

Delete each `UNRESOLVED=` line only after dealing with what it says. Then:

```bash
sudo bash cpkit config confirm
```

## 4. Forensics first

```bash
sudo bash cpkit forensics all
```

Answer the forensics questions by hand now. Later fixes quarantine files and delete accounts.

## 5. Audit only, and check it against a manual look

```bash
sudo bash cpkit audit
```

```bash
sudo bash cpkit report
```

For this first run, check a sample of findings by hand (for example `getent group sudo`, `sshd -T | grep permitrootlogin`, `crontab -l -u root`). Record false positives and misses; they are toolkit defects to fix before trusting it.

Use `sudo CPKIT_FAST=1 bash cpkit audit` to skip the slow whole-disk scans while iterating.

## 6. Review

```bash
sudo bash cpkit review
```

Approve only a few low-risk, automatically reversible items for the first apply. Skip everything in PAM, account deletion and package removal.

## 7. Second root shell, then apply in measured mode

In another terminal: `sudo -i`, and leave it open. Then:

```bash
sudo bash cpkit apply --measured
```

Enter the score from the scoring report when asked. After each fix, wait for the report to refresh before entering the new score.

## 8. Verify and test by hand

```bash
sudo bash cpkit verify
```

Then confirm yourself: a fresh login works, `sudo -v` works, each README-required service answers.

## 9. Deliberate rollback test

```bash
sudo bash cpkit rollback
```

Choose "most recent run". Check that the files are back to their original content (`diff` against `/var/lib/cpkit/pristine/...`) and that the score returns to the baseline. If rollback misbehaves, revert the snapshot and record what went wrong.

## 10. Widen step by step

Suggested order, one group per apply, score recorded between groups:

| Step | Group | Why this order |
|---|---|---|
| 1 | File permissions, sysctl, login.defs, pwquality.conf | Low risk, fully reversible |
| 2 | SSH settings, UFW | Validated; keep your session open |
| 3 | Group membership, sudoers lines, service accounts | Needs the confirmed README lists |
| 4 | Persistence (cron, units, startup files, SUID) | Quarantine-based |
| 5 | Services and packages | Check required services after each |
| 6 | Account deletion and password changes | Typed confirmation per account |
| 7 | PAM | Last, on a fresh snapshot, with the second root shell open |

## 11. Record what you learn

```bash
sudo bash cpkit score report
```

```bash
sudo bash cpkit score export /root/cpkit-kb.tsv
```

Import the exported file on the next practice image (`cpkit score import`) so fix types with confirmed gains are reviewed first.

## What to send back if something fails

- The exact command and the full terminal output.
- `/var/lib/cpkit/log/cpkit.log`.
- For a wrong finding: the block from `cpkit report` and the real state of the system.
