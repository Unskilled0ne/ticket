> **Moved.** This guard is now `ticket` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# ticket

**Capability URLs signed and expiring — parameter tampering proven blocked both ways in CI.**

A capability URL grants access by what it carries: `?file=42&exp=...`. Leave the
parameters unsigned and the client edits `file=42` to `file=43` to read someone
else's document, or bumps `exp` to make the link immortal. `ticket` signs the
parameters with an HMAC and enforces the expiry — exactly how S3/GCS pre-signed
URLs work — and proves both directions on every push.

```
validate_unsafe("file=42&exp=…" edited to file=43)      ─► serves file 43        → IDOR (the risk)
validate_safe(  signed link, file id swapped to 43)      ─► rejected              → BLOCK (tamper)
validate_safe(  signed link, exp bumped)                 ─► rejected              → BLOCK (tamper)
validate_safe(  correctly signed but expired link)       ─► rejected              → BLOCK (expiry)
validate_safe(  genuine unexpired link)                  ─► serves file 42        → OK
```

## How it works

[`ticket.py`](ticket.py):

- **`make_url_safe(file_id, exp, secret)`** — emits `file`, `exp` and
  `sig = HMAC-SHA256(secret, "file=…&exp=…")`.
- **`validate_safe(query, secret, now)`** — recomputes the HMAC over the
  received `file`/`exp`, compares it with `hmac.compare_digest` (constant time),
  and rejects an expired link. Any change to `file` or `exp` breaks the
  signature; a past `exp` is refused even if correctly signed.
- **`validate_unsafe`** — trusts the params with no signature, included only to
  demonstrate the tampering in the tests.

## Run it

Requires Docker.

```bash
bash tests/run_signedurl.sh
```

Expected tail:

```
 ticket signed url: 6 passed, 0 failed
```

## Layout

```
ticket.py            make_url_safe + validate_safe (HMAC + expiry, constant-time) + *_unsafe (the demo)
tests/test_ticket.py the two-way proof (file-id swap/expiry-bump/expired/wrong-secret rejected; genuine works)
tests/run_signedurl.sh runs it in a pinned Python image
.github/workflows/   CI: the signed-URL proof + shellcheck
```

## Limits (what this does and does not prove)

- **Sign every parameter the signature should bind.** Here `file` and `exp` are
  covered; if you add `user`, `scope` or a method, include them in the signed
  string too, or they become tamperable. Canonicalize the input before signing
  so re-ordering can't change the message.
- **Keep links short-lived and consider single-use.** A signed URL is a bearer
  capability — anyone who gets it (logs, referers, history) can use it until it
  expires. Use short expiries and, for sensitive downloads, a one-time token on
  top (see the companion `cadence` repo).
- **The URL is not authorization by itself.** Decide *at signing time* that this
  principal may access this file; the signature only proves the link wasn't
  altered, not that issuing it was correct (pairs with the `warrant` object-authz
  repo).
- **`*_unsafe` helpers are a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).
