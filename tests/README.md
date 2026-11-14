# Importer fixtures

These files exercise `lib/readme.sh`. They were **written but not run** during development.

Every name in the fixtures is synthetic. They are not taken from any real image and must never be used as a configuration.

The "expected" file was predicted by reading the parser, not produced by running it. A difference on first run may be a fixture error rather than a parser bug; inspect before trusting either.

| Fixture | Purpose | Expected result |
|---|---|---|
| `fixtures/readme_plain.txt` | Plain-text README with both lists, a "(you)" marker, password lines, one critical service, one group task | `expected/readme_plain.conf` (compare ignoring `#` comment lines) |
| `fixtures/readme_html.html` | Same content as HTML with entities and smart quotes | Same keys as the plain fixture |
| `fixtures/readme_ambiguous.txt` | No "(you)", a capitalised display name, an unknown service, no users section | Draft contains `UNRESOLVED=` lines and `config confirm` refuses |

## How to run them later, inside the practice VM

```bash
sudo CPKIT_STATE=/root/cpkit-test bash cpkit readme tests/fixtures/readme_plain.txt
```

```bash
sudo grep -v '^#' /root/cpkit-test/conf/cpkit.conf | diff - tests/expected/readme_plain.conf
```

`CPKIT_STATE` points the toolkit at a scratch state directory so the test does not replace a real configuration. Note that service mapping for generic words ("FTP", "web server") depends on which packages are installed on the VM.
