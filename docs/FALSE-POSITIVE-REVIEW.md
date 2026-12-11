# False-Positive Review — uploaded report `aegis-scn_e565d849a82212ee-2026-12-08T0627`

## Verdict

110 findings. **106 came from ffuf and none of those are actionable.** The target
`app.finstore.by` is a single-page application that answers **HTTP 200 with the same
165,823-byte HTML shell for every path**. `finstore.by` answers **403** for every
path (WAF/CDN). The scanner treated the SPA fallback as "exposed files" and the 403
responses as "exposed but protected" findings.

Only the nikto CORS header observation is grounded in a real response header;
whatweb's three entries are technology metadata, not vulnerabilities.

## Manual verification (GET only, authorized)

| Request | Result | SHA-256 (first 16) |
|---|---|---|
| `https://app.finstore.by/` | 200, 165,823 B, `text/html` | `d250acff28ebc44b` |
| `https://app.finstore.by/aegis-nonexistent-9f3c2a` | 200, 165,823 B | `d250acff28ebc44b` |
| `https://app.finstore.by/.htaccess` | 200, 165,823 B | `d250acff28ebc44b` |
| `https://app.finstore.by/admin` | 200, 165,823 B | `d250acff28ebc44b` |
| `https://app.finstore.by/.env` | 403, 63 B, `text/plain` | — |
| `https://app.finstore.by/.git/config` | 403, 63 B | — |
| `https://finstore.by/` | 403, `text/plain` | — |
| `https://finstore.by/admin` | 403 | — |

The random path, `.htaccess`, `/admin`, `/backup`, `/id_rsa` and the site root are
byte-identical. A file cannot be "exposed" when its body is the SPA shell.

`https://app.finstore.by/` does return `Access-Control-Allow-Origin: *` together with
`Access-Control-Allow-Credentials: true` (invalid combination; browsers refuse the
credentialed form). Treat this as an informational header finding, not a Low
vulnerability.

## Breakdown

| Bucket | Count | Assessment |
|---|---|---|
| ffuf high (200, app SPA) | 6 | False — soft-404 SPA fallback; `.htaccess`, `.htpasswd`, `backup`, `db`, `export`, `id_rsa` all return the shell |
| ffuf medium (200, app SPA) | 28 | False — same soft-404 shell for admin/config/actuator/graphql/etc. |
| ffuf medium (301, finstore.by) | 2 | False — redirect not proof of an admin panel; current target returns 403 |
| ffuf low (403) | 67 | False — 403 is a denial, not exposure; includes `.git`, `.env`, `.sql`, `.zip` |
| ffuf info "discoverable paths" | 3 | False/misleading — 153 "paths" are all SPA fallbacks; `finstore.by` and `:443` are the same origin |
| whatweb info | 3 | Not a vulnerability — technology metadata, should live in scan context, not findings |
| nikto low (CORS `*`) | 1 | Header exists; downgrade to informational (invalid with credentials) |

Host splitting shows the same site was scanned as `finstore.by` and
`finstore.by:443`; URL canonicalization must collapse default ports.

## Required fixes

1. **Soft-404 baseline per origin.** Probe multiple random paths before fuzzing and
   capture status, body length, content hash and redirect target. Discard any hit
   whose signature matches the baseline. Also enable ffuf `-ac` as a second line.
2. **Validate before calling it exposed.** For sensitive paths, fetch the body and
   check its real shape: `.git/config` contains `[core]`; `.env` has `KEY=value`
   lines; private keys start with `-----BEGIN`; archives start with `PK`/gzip magic;
   SQL dumps contain SQL statements; `.htaccess` contains Apache directives;
   `phpinfo` contains `phpinfo()`; `.DS_Store` starts with the Bud1 magic;
   OpenAPI/JSON parses and contains `openapi`/`swagger`.
3. **403/401 are not exposure.** Report only as scan context/counts. Only 200/206
   with validated content can be a finding.
4. **No generic "discoverable paths" findings.** Put path counts and samples in the
   step summary/artifacts; create findings only for validated sensitive resources.
5. **Canonicalize URLs** (strip `:443`/`:80`, fragments; dedupe host aliases).
6. **Technology metadata is not a finding.** whatweb writes to scan summary.
7. **Confidence field.** `confirmed` (content-verified), `likely` (strong heuristic),
   `informational` (observations). UI/report must show it, filters must support it.
8. **Manual gate for sensitive findings.** Never emit high/medium for a path unless
   the body was fetched and validated (or the response status is 200 AND the body
   differs materially from the soft-404 baseline).

## Acceptance

Re-run the scanner against `https://app.finstore.by/` with ffuf only and a
common-content wordlist:

- expected findings: **0 high, 0 medium, 0 low from ffuf**;
- `discovered_paths` in the step summary may list real non-shell paths;
- a synthetic lab with genuine `.git/config`, `.env` and `backup.zip` must still
  produce confirmed high findings (regression fixture).
