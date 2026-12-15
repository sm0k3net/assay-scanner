# Scan types, credentials and authenticated scanning

Implements the 2026-12-14 request: scan types, AWS credentials, PEASS-based
infrastructure audits, the OS-family filter fix and authenticated web scanning.

## 1. Scan types

A scan now declares its intent and may only use that type's tools. The type is
stored on the scan (`scans.scan_type`) and returned by every scan endpoint.

| Type | Tools | Default when `tools` is omitted |
|---|---|---|
| `vulnerability` | nmap, nmap_vuln, subfinder, amass, dnsx, naabu, whatweb, ffuf, nuclei, nikto, zap, searchsploit, param_fuzz, wapiti, sqlmap, hydra | the selected profile |
| `infrastructure` | nmap, nmap_vuln, ssh_inventory, linux_audit, windows_audit, linpeas, winpeas | all of them |
| `cloud` | aws_audit | `aws_audit` |

```http
POST /api/scans
{ "project_id": "prj_…", "scan_type": "cloud", "target_ids": ["tgt_…"],
  "options": { "credential_id": "crd_…" },
  "authorization": { "confirmed": true, "note": "Q1 cloud review" } }
```

A tool outside the type is rejected with 400 (`tools outside the 'cloud' scan type`),
so a cloud audit can never silently run a network scan. The wizard mirrors this: the
scan-type selector filters the tool list and preselects the type's defaults.

## 2. Cloud credentials (AWS)

Credentials gained two types: `aws` and `http`. Everything else is unchanged — the
secret is Fernet-encrypted, write-only, and never returned, logged or written to scan
options.

```http
POST /api/projects/{id}/credentials
{ "name": "AWS audit", "auth_type": "aws",
  "username": "AKIA…",            // access key id
  "secret": "…",                  // secret access key
  "passphrase": "…",              // optional session token
  "target": "eu-central-1" }      // optional region
```

The pipeline decrypts the credential only for the run and passes it to boto3 as
explicit credentials (`aws_access_key_id` / `aws_secret_access_key` /
`aws_session_token`), taking precedence over the host chain. Without a project
credential the collector still uses the standard boto3 chain, and if neither exists it
skips with `no AWS credentials available to this process` rather than reporting a wall
of unknowns.

## 3. Infrastructure audits: nmap + PEASS

`infrastructure` scans include nmap (discovery/service/OS) and the authenticated
collectors. Privilege-escalation enumeration is **opt-in and intrusive**:

* `linpeas_allow_peass` / `winpeas_allow_peass` must be true;
* the script must exist — **PEASS scripts are not bundled** (their licence is not ours
  to redistribute). Place `linpeas.sh` / `winpeas.bat` in `ASSAY_PEASS_DIR`
  (default `app/resources/peass`) and point the adapter at it with
  `linpeas_script` / `winpeas_script`;
* a script path outside `ASSAY_PEASS_DIR` is refused;
* **LinPEAS** is streamed to `bash -s` over the existing SSH session, so Assay writes
  nothing to the target's disk. Only a bounded set of markers (NOPASSWD sudo, docker
  group, writable passwd/shadow, dangerous capabilities, SUID, kernel CVE references)
  becomes findings; the raw output is not persisted, only its digest;
* **WinPEAS** cannot be streamed on Windows: with the same opt-in, Assay base64-stages
  the script into `%TEMP%`, runs it and deletes it in the same PowerShell command
  (`try/finally`), so a failure does not leave it behind.

Both record an assessment (`provider=assay-agent`, `authentication=attested`) with one
observation and evaluation per marker, exactly like the configuration collectors.

## 4. Asset inventory OS filter

Fixed. The family expression treated a stored distro name (`debian`, `ubuntu`) as the
family, so filtering by `linux` matched nothing. Families are now normalised to
`linux` / `windows` / `macos` / `network` / `unknown`, while the specific identity is
returned separately as `os_distro` (and `os_name` still shows "Debian GNU/Linux 13").
Facet counts use the same normalised bucket.

## 5. Authenticated web scanning

Web credentials (`auth_type: "http"`) carry session material without free-form headers:

| `username` | `secret` | Effect |
|---|---|---|
| `Authorization` (any header name) | `Bearer …` | sent as that header |
| `bearer` | token | `Authorization: Bearer <token>` |
| `basic` | `user:password` | `Authorization: Basic <base64>` |
| `cookie` | `session=…` | `Cookie: <value>` |

nuclei receives them as `-H` arguments (masked in the command log); ZAP receives them
as `-config replacer.full_list(n)…replacement=` rules (masked too). The secret never
appears in `scan_steps.command`, logs, findings or reports — covered by a test that
runs the redaction path directly.

## Verification

`pytest -q` → **336 passed, 2 skipped** (new suites: `test_scan_types.py` 9,
`test_asset_family.py` 4, `test_web_auth.py` 4, `test_peass.py` 10). HTTP smoke →
**37/38** with `nmap,ffuf` (only the missing PDF renderer fails).

Live checks against the running instance: 22 tools with `linpeas`/`winpeas` available;
AWS credential stored encrypted and never echoed; cloud scan created with
`scan_type=cloud` and `["aws_audit"]`; `tools:["nmap"]` under `cloud` rejected 400;
a `debian`-family asset returned by `os_family=linux` with `os_distro=debian`; HTTP
credential accepted without leaking its secret.

## 6. Credential selection fixed (2026-12-14 follow-up)

**The bug:** selecting any credential in the scan wizard force-added `ssh_inventory`
to the tool list. For a cloud scan that tool is outside the `cloud` type, so scan
creation failed with `tools outside the 'cloud' scan type: ssh_inventory` — the AWS
credential could be stored but never used.

**Fixes:**

* the wizard never infers a tool from a credential; the tool set comes from the scan type;
* one **grouped credential picker** replaces the SSH-only select: Linux/SSH, Windows/WinRM,
  Cloud/AWS and Web-session groups, multi-select, sent as `credential_ids`;
* scans bind **several credentials** (`credential_ids`, validated per project), and the
  pipeline decrypts them once per run. Each adapter picks only its own transport via
  `credentials.select_credential` — SSH collectors never receive the Windows credential,
  and the AWS collector never receives an SSH key;
* a new `windows` credential type (protocol `winrm`) covers Windows hosts;
* the credentials tab gained **Edit** (PATCH): metadata can change and the secret can be
  rotated without re-entering the rest; leaving the secret blank keeps the stored value;
* the add/edit modal is type-driven (labels, port defaults, required fields) for SSH
  password/key, Windows, AWS keys and web sessions.

**Tests:** `test_scan_types.py` (14) covers transport routing, the exact cloud-scan
regression, mixed SSH+Windows binding, Windows protocol mapping and edit/rotate.
Suite: **341 passed, 2 skipped**.

**Live check:** cloud scan created with `["aws_audit"]` and the AWS credential bound;
infrastructure scan created with both SSH and Windows credentials; credential edit
returned `has_secret: true` with no secret in the response.

## 7. Vulnerability profiles fixed (2026-12-15)

**Bug:** the `standard` and `deep` profiles still listed `ssh_inventory` and
`linux_audit`. A vulnerability scan using either profile therefore carried tools that
belong to the `infrastructure` type, and the API rejected it with
`tools outside the 'vulnerability' scan type: linux_audit, ssh_inventory`. In the
wizard those tools were also invisible (filtered out of the type's tool list), so they
could not be unticked.

**Fix:** audit tools were removed from the `standard`/`deep` profiles in both
`app/config.py` and the wizard's `PROFILES`; the wizard now applies the scan-type
filter to every path that seeds `state.tools` (initial load, profile switch, type
switch); the backend additionally intersects profile defaults with the type's tool
set before validating.

**Verified:** `quick`, `standard` and `deep` vulnerability scans are created without
a credential (201) and contain no audit tools; cloud and infrastructure types are
unchanged. New regression test in `tests/test_scan_types.py`; suite **350 passed,
2 skipped**.
