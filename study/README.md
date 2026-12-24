# Pilot study: which clients still expose TLS session keys?

[RFC 9850](https://www.rfc-editor.org/rfc/rfc9850.html) says `SSLKEYLOGFILE` must not be
used in a production system, and recommends conditional compilation so that shipped
binaries cannot enable it. This pilot checks what installed software does in practice.

Data: [data/pilot-2026-12-24.json](data/pilot-2026-12-24.json)

## Three levels of evidence

| Level | Question | How | Covered here |
|-------|----------|-----|--------------|
| 1. Present | Does the binary contain the switch? | `audit scan` | 105 files |
| 2. Honoured | Does the program write keys when asked? | `audit probe` | 4 clients |
| 3. Decrypted | Can its captured traffic be read? | `keyhole` | not in this pilot |

A result at one level does not imply the next.

## Results

**Present.** 18 of 105 large binaries contain the string. Nine are the main executables of
nine different desktop applications. These nine were **not** run, so this is not evidence
that they write keys. Their names are withheld.

**Honoured.**

| Client | Writes keys | File mode | Readable by other users |
|--------|:-----------:|:---------:|:-----------------------:|
| Brave | yes | 0600 | no |
| curl 8.5.0 | yes | 0664 | **yes** |
| Python 3.12.3 `urllib` | yes | 0664 | **yes** |
| Node.js 22.22.0 `fetch` | no | – | – |

curl and Python created the file with the default permissions for this machine's umask
(0002). Brave's file was private under the same umask.

This is documented behaviour in [curl](https://everything.curl.dev/usingcurl/tls/sslkeylogfile.html)
and [Python](https://docs.python.org/3/library/ssl.html#ssl.create_default_context), not a
newly discovered vulnerability. Node.js offers
[`--tls-keylog`](https://nodejs.org/api/cli.html#--tls-keylogfile) instead.

## Limits

- One Linux machine, a convenience sample, and one run per client.
- A static search misses switches in shared libraries. `/usr/bin/curl` does not contain the
  string, yet curl writes keys: the switch is in `libcurl`, which is also under the 15 MB
  threshold.
- The 105 files are binaries, not applications, so 18/105 is not a prevalence estimate.
- Setting the variable needs control of the program's environment. An attacker with that
  access can often do worse.
- The pilot ran as shell commands (`grep`, then one request per client) before
  `engine/audit` was written. The tool automates the same checks; it did not produce these
  numbers.

## Run it yourself

```bash
cd engine
go build -mod=vendor -o ../keyhole-audit ./audit
cd ..
./keyhole-audit scan /usr/bin/curl /path/to/app
./keyhole-audit probe -- curl -sS -o /dev/null https://example.com
```

`probe` prints counts only. It keeps the key log in a private temporary directory and
deletes it when the program ends. Quit a desktop app fully before probing it, and only
probe software and accounts you are allowed to test.
