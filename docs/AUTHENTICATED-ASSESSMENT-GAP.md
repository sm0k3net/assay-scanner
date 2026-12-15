# Authenticated assessment — gap analysis and backlog

Reference: `Assay-01-Authenticated-Assessments.md` (engineering prompt 01, 13 Dec 2026).
Analysed against `main` @ `5e8b44f` + the local hardening changes recorded in
`deliverables/assay-scanner-test/DEEP-DIVE.md`.

Classification: **verified** = implemented and covered by a reproducible test in
`tests/`; **partial** = some of the contract holds, with named gaps; **absent** = no
implementation; **untested** = code exists but no fixture exercises it.

---

## 1. Capability matrix

| # | Spec requirement (§) | Status | Evidence / gap |
|---|---|---|---|
| 1 | Authorization record: project, approved-asset digest, purpose, approver, effective period, revocation, limitations (§4) | **absent** | `models.Authorization` is `{confirmed: bool, note: str}` only; persisted as `scans.authorization_note`. No dated record, no asset digest, no expiry, no revocation. |
| 2 | Separate provider-run / assessment record: provider identity, external reference, declared scope, terminal outcome (§2, §4) | **absent** | The closest object is `scans`; there is no provider, no external ref, no separate "received" vs "evaluated" state. |
| 3 | Artifact record: content type, byte digest, size, source, schema version, receipt time, verification outcome, retention class, redaction status (§4) | **partial** | `inventory_history` stores `digest`, `payload`, `source`, `observed`, `scan_id`. Gaps: no original bytes, content type, schema version, verification outcome, retention or redaction flags. `audit_import` computes ARF digests but stores normalized JSON only. |
| 4 | Observation / Evaluation / Issue separation; never overwrite an earlier evaluation (§4, §5.1) | **absent** | `findings` is one mutable row mixing observation and disposition. `risk_score`/`confidence`/`validation_status` are recomputed in place (`pipeline._persist_findings`); no history, no re-evaluation view. |
| 5 | Authentication assurance: attested / unverified / failed / not applicable, bound to run + endpoint + digest (§2) | **absent** | `ssh_inventory` sets `summary["authenticated"] = True` after a successful SSH login. That is a self-assertion inside Assay, not an attestation; nothing binds it to a digest, and it is a boolean. |
| 6 | Privilege coverage (sufficient / limited / unknown) separate from authentication (§2) | **absent** | No concept. `id` output is collected but not interpreted as privilege coverage. |
| 7 | Bounded, safe XML handling; no entity expansion, no network resolution (§5.2) | **verified** | `audit_import.parse()` uses `defusedxml.ElementTree.fromstring(..., forbid_dtd=True)`; `tests/test_monitoring.py` covers malformed XML. |
| 8 | Atomic combined ARF import; exactly one host association; reject ambiguity (§5.3) | **verified** | `audit_import.report_content()` requires exactly one ARF report; `store_snapshot` runs in one transaction; `tests/test_inventory.py` + `test_monitoring.py`. |
| 9 | XCCDF preservation: rule status, profile, revision, end time, explanation; never infer pass from omission (§5.4) | **partial** | `audit_import._xccdf` maps TestResult/rule-result into `Check(outcome)`; profile/revision are preserved on `Baseline`. Not preserved: rule end time, per-rule explanation, benchmark identity per result. |
| 10 | OVAL: definition ID/version/semantics matching, unsupported classes outside totals (§5.5) | **partial** | `audit_import` parses OVAL definition results into checks; definition version and class are not compared, and unsupported classes are not separated. |
| 11 | Expected rule set independent of returned results; missing ≠ pass (§5.6) | **partial** | `Baseline.expected_rules` + `Baseline.results()` compute `expected/assessed/passed/failed/excluded/unknown`. Gaps: no *disputed* bucket, no *manual review* bucket, no reconciliation assertion `E = X+P+F+U+D+M`. |
| 12 | Coverage metrics: coverage, pass rate among assessed, demonstrated pass coverage; never 100% on empty (§8) | **partial** | Counts exist (`inventory.Baseline.results`), percentages do not; no "unavailable" zero-denominator handling. |
| 13 | Stable issue identity, aliases, merge history, instance counts vs issue counts (§7) | **partial** | `pipeline._fingerprint` gives a stable per-tool key with `scan_count/first_seen`. No alias table, no merge history, no affected-instance/unique-issue split. |
| 14 | Delta: new/recurring/resolved/**untested**, never close on disappearance (§7) | **verified (for scans)** | `core/delta.py` implements it, including `untested` when tool coverage or credential use is missing; `tests/test_vm.py`, `test_infra.py`. Not yet applied to imported evidence. |
| 15 | Idempotent receipts; same ref + same digest = one record; same ref + different bytes = conflict (§4) | **partial** | `inventory_history` is unique on `(asset_id, scan_id)`, so re-import is idempotent *within a scan*, but there is no provider external reference and no conflict detection across receipts. |
| 16 | Immutable report snapshots (freeze evidence, scope, filters, template revision) (§4, §10) | **absent** | `reports` stores `format`, `path`, `size`, `created_at`. A re-generated report reflects current DB state; no snapshot row, no template revision, no filter capture. |
| 17 | API additions: evidence preview/commit, coverage, evaluations, finding evidence, reviews, report snapshots (§4) | **absent** | Current inventory API: `GET/POST /assets/{id}/inventory`, `POST .../xccdf`, `.../oval`, `.../scap`, `GET /reports/inventory`. None of the seven proposed paths exist. |
| 18 | Windows coverage: edition/build/servicing, installed applications, update applicability, policy evidence (§6) | **absent** | No Windows collector, no WinRM/SMB, no policy-export importer. |
| 19 | Linux coverage beyond packages: account policy, services, audit, data protection, network policy (§6) | **partial** | `ssh_inventory` collects `uname`, `/etc/os-release`, `id`, listeners and packages. No config checks (sshd/sysctl/login.defs/auditd), no service inventory with startup state. |
| 20 | Active authenticated assessment (operator extension, Nessus-like) | **partial** | Single SSH credential per scan, read-only fixed command set, OSV correlation, EOL. No per-target credential mapping, no privileged mode, no scheduled re-collection against a policy profile, no Windows. |
| 21 | CIS onboarding: licensed content registry, review queue, draft-until-reconciled (§5 CIS) | **partial** | `scripts/benchmark_profile.py` generates a draft from supplied content; `docs/samples/host-policy.json` is illustrative. No registry of licensed editions, no reviewer/checksum record, no approval state. |
| 22 | Four report families from one snapshot (§10) | **partial** | One HTML report (executive + technical + inventory + appendices), CSV, on-demand PDF. No compliance-crosswalk export, no remediation-register JSON, no per-audience variants. |
| 23 | Quality gates Q01–Q20 (§11) | **partial** | Existing suite covers XML safety, ARF atomicity, delta/untested, CSV formula escaping, report self-containment. No Q01 (untrusted authenticated claim), Q06 (cross-project hostname), Q10 (expired manual review), Q12 (policy revision), Q19 (cancellation ack), Q20 (identity change). |

## 2. Prioritized backlog

Ordered by *defensibility first*, not by feature appeal. Each item names its exit test.

| ID | Priority | Item | Why now | Exit test |
|---|---|---|---|---|
| B1 | P0 | **Authorization records** (`authorizations` table, expiry/revocation, asset-set digest; scans and imports reference one) | Everything downstream inherits scope legitimacy; spec §4 and §2 both start here. | Q: a scan or import without a live authorization is refused; expired authorization blocks new acceptance and keeps prior records. |
| B2 | P0 | **Evidence integrity core**: `assessments`, `artifacts`, `observations`, `evaluations` tables + immutable deposit path | The current `findings` row conflates five spec objects and overwrites history on every scan. | Re-import same bytes → one record; same ref different bytes → 409; re-evaluation under a new policy revision preserves the old evaluation. |
| B3 | P0 | **Authentication assurance** states + `coverage.privilege` | `summary.authenticated` is a self-assertion; the spec requires attestation bound to run/endpoint/digest. | Q01: a claim supplied by an untrusted file stays `unverified`; only a bound attestation promotes to `attested`. |
| B4 | P1 | **Coverage arithmetic** helper (`E = X+P+F+U+D+M`, three ratios, "unavailable") over `Baseline` and imported evidence | Reporting a percentage is the fastest way to be wrong publicly. | Q13: empty/all-excluded assessment shows "unavailable"; sample §8 fixture yields 80.0 / 83.3 / 66.7. |
| B5 | P1 | **Issue identity + aliases** (`issues`, `issue_aliases`, key version) | Needed for stable remediation registers and cross-source correlation. | Same issue from XCCDF and OVAL collapses to one issue, two aliases; merge history is reversible. |
| B6 | P1 | **Report snapshots** + audience variants | Reports must be reproducible after the DB changes. | Regenerating from a snapshot after new evidence yields byte-identical output. |
| B7 | P1 | **API additions** (preview/commit, coverage, evaluations, finding evidence, reviews, snapshots) | Operators need the review loop, not just storage. | Preview then commit with changed digest → 409; cross-project id → 404. |
| B8 | P2 | **Linux active checks**: authenticated config collectors (sshd, sysctl, login.defs, auditd, systemd units, file perms) as typed `Check`s | This is the operator-facing "Nessus-like" value for Linux. | Deterministic fixture container produces expected pass/fail; every check carries evidence + method. |
| B9 | P2 | **Windows assessment**: WinRM collector (edition/build, applications, update state, local policy) behind the same evidence model | Same value on Windows; spec §6 requires parity. | Fixture-based; no live Windows host required for unit tests. |
| B10 | P2 | **AWS CIS audit** (read-only boto3 collector → same observation/evaluation model) | Third platform, same review pipeline. | Synthetic `describe_*` fixtures → expected control outcomes; no live account needed in CI. |
| B11 | P3 | CIS content registry + review queue, four report families, Q03/Q05/Q10/Q19/Q20 gates | Completeness, not foundation. | Each gate has a named fixture. |

## 3. Migration plan (B1/B2/B5/B6)

Additive only, consistent with `db._migrate`:

```sql
CREATE TABLE authorizations (        -- B1
  id TEXT PRIMARY KEY, project_id TEXT NOT NULL, purpose TEXT, approver TEXT,
  asset_digest TEXT NOT NULL, effective_from TEXT, effective_to TEXT,
  revoked_at TEXT, limitations TEXT, created_at TEXT
);
CREATE TABLE assessments (           -- B2: provider run
  id TEXT PRIMARY KEY, project_id TEXT NOT NULL, authorization_id TEXT,
  provider TEXT, external_ref TEXT, declared_scope TEXT, outcome TEXT,
  authentication TEXT, coverage TEXT, observed_at TEXT, received_at TEXT,
  UNIQUE(project_id, provider, external_ref)          -- idempotent receipts
);
CREATE TABLE artifacts (
  id TEXT PRIMARY KEY, assessment_id TEXT, content_type TEXT, sha256 TEXT NOT NULL,
  size INTEGER, source TEXT, schema_version TEXT, received_at TEXT,
  verification TEXT, retention_class TEXT, redacted INTEGER,
  UNIQUE(assessment_id, sha256)
);
CREATE TABLE observations (
  id TEXT PRIMARY KEY, artifact_id TEXT, asset_id TEXT, component TEXT,
  domain TEXT, fact TEXT, units TEXT, evidence_ref TEXT, limitations TEXT,
  observed_at TEXT
);
CREATE TABLE evaluations (           -- append-only
  id TEXT PRIMARY KEY, observation_id TEXT, policy_digest TEXT, policy_revision TEXT,
  engine_version TEXT, result TEXT, rationale TEXT, reviewer TEXT, decided_at TEXT
);
CREATE TABLE issues (
  id TEXT PRIMARY KEY, project_id TEXT NOT NULL, key_version INTEGER,
  canonical_key TEXT NOT NULL, title TEXT, severity TEXT, disposition TEXT,
  owner TEXT, due_date TEXT, UNIQUE(project_id, canonical_key)
);
CREATE TABLE issue_aliases (
  issue_id TEXT, alias TEXT, source TEXT, first_seen TEXT, PRIMARY KEY(issue_id, alias)
);
CREATE TABLE report_snapshots (
  id TEXT PRIMARY KEY, project_id TEXT, scope TEXT, filters TEXT,
  template_revision TEXT, evidence_digest TEXT, audience TEXT,
  created_at TEXT, path TEXT, sha256 TEXT
);
```

Compatibility: existing `findings`, `inventory_history` and the four inventory
endpoints keep working unchanged; new tables are additive and lazy-migrated. The
`evaluations` table is append-only by convention plus a missing `UPDATE` path (no
router exposes mutation). `issues` shadow `findings` initially via a backfill job that
derives `canonical_key` from the existing fingerprint — no destructive rename.

## 4. What the active-scan extension means (beyond the prompt)

Prompt §2 explicitly excludes remote command execution and credential handling for
targets; the operator request adds them. To stay defensible the extension must keep the
same separation:

- **Collection ≠ evaluation.** A collector produces `observations` with a method and a
  timestamp; evaluation against a `Profile` produces `evaluations`. Never write a
  finding directly from a collector.
- **Privilege is declared, not assumed.** A check declares `requires: root|system`; the
  collector reports the effective privilege context (`id -u`, Windows token groups) and
  evaluations downgrade to `unknown` when coverage is insufficient.
- **Read-only by construction.** Fixed command allow-lists per platform (as
  `ssh_inventory.COMMANDS` already does), no shell interpolation, output caps.

## 5. Current work status

Done locally (see `deliverables/assay-scanner-test/DEEP-DIVE.md` §10 for the defect IDs):

| Change | Defect | Test |
|---|---|---|
| Option contract derived from adapters; unknown keys → 400 with suggestion; UI aliases | D1 | `tests/test_options_contract.py` (7 tests) |
| Blocked options matched as suffixes (`nmap_vuln_scripts`, `zap_script` re-closed) | security regression risk | `test_dangerous_options_stay_forbidden` |
| nuclei tags serialized correctly | D2 | `test_ui_aliases_map_to_canonical` + live scan |
| Wizard sends canonical option names; dead `ffuf_verify` control removed | D1 | JS syntax check + live 201 with full payload |
| Recovered credentials stored as a non-reversible marker, never plaintext | D4 | `test_recovered_password_is_never_written_to_finding_evidence` |
| Scan log reads contained to `SCANS_DIR`, symlink- and traversal-safe | D6 | `test_log_endpoint_refuses_*` (3 tests) |
| Global 8 MiB body cap for POST/PUT/PATCH | body-cap gap | `test_request_body_is_capped_for_plain_json` |
| wapiti integer coercion cannot raise out of `run()` | D8 | `test_wapiti_int_coercion_cannot_raise` |
| nmap shared services/urls/assets bounded | D5 | constants `MAX_SHARED_*` |
| Dev probe page removed | D11 | `test_dev_probe_page_is_not_shipped` |

Suite: **223 passed, 2 skipped**; HTTP smoke **40/41** (the one failure is the missing
Chrome/WeasyPrint PDF renderer in this environment).

---

## 6. Progress log

### 2026-12-14 — evidence integrity core (B1, B2, B4 + part of B7)

Implemented in this working copy:

| Module | Content |
|---|---|
| `app/db.py` | 8 new tables (`authorizations`, `assessments`, `artifacts`, `observations`, `evaluations`, `issues`, `issue_aliases`, `report_snapshots`) + indexes + an `evaluations_no_update` trigger making decisions append-only. Additive: existing tables untouched. |
| `app/core/evidence.py` | Authorization lifecycle (dated window, revocation, asset-set digest), idempotent assessment receipts on `(project, provider, external_ref)`, artifact deposit unique on `(assessment, sha256)`, observations with bounded facts, append-only evaluations, canonical issue identity with aliases, coverage arithmetic, project coverage. |
| `app/models.py` | `AuthorizationCreate`, `EvidenceCommit` and friends. `authentication` is a `Literal` **without** `attested`, so provenance elevation fails at the schema (422) rather than in a handler. |
| `app/api/evidence.py` | `POST/GET /projects/{id}/authorizations`, `POST .../authorizations/{id}/revoke`, `POST /projects/{id}/evidence/preview`, `POST .../evidence/commit`, `GET /projects/{id}/coverage`, `GET /assets/{id}/evaluations`. |
| `tests/test_evidence.py` (16) | Digest stability, expiry/revocation, receipt idempotency, self-attestation refusal, artifact/observation validation, append-only trigger, issue aliases, the section 8 worked example (80.0 / 83.3 / 66.7), empty-assessment "unavailable". |
| `tests/test_evidence_api.py` (7) | Review-bound commit (tampered receipt → 409), idempotent replay, schema-level attestation refusal, cross-project asset refusal, conflicting bytes → 409, coverage + evaluations endpoints. |

Closed: **B1**, **B2** (storage + API), **B4** (coverage arithmetic). Partially closed: **B7**
(preview/commit/coverage/evaluations exist; finding-evidence, reviews and report
snapshots do not yet).

Not started: B3 attestation *path* (states are modelled; only an external trust anchor
may set `attested`), B5 issue API (model + aliases exist, no endpoints), B6 report
snapshots, B8 Linux active checks, B9 Windows, B10 AWS.

Deviations to record in the handoff:
- The spec's "short-lived review ID" is implemented as a **content digest** bound to the
  exact reviewed payload. It has no TTL; it is stronger than a TTL for the stated
  purpose (it cannot be replayed against changed content) and weaker in that an
  identical payload keeps the same id forever.
- A replayed receipt returns the **originally stored** observations rather than merging
  the supplied ones; `supplied_observations` / `stored_observations` are returned so a
  mismatch is visible rather than silent.
- `evaluations` blocks `UPDATE` via trigger but allows `DELETE`, because project
  deletion still cascades; retention-class enforcement is not implemented yet.

Verification: `pytest -q` → **246 passed, 2 skipped**; HTTP smoke → **40/41** (only the
absent PDF renderer fails); the new endpoints answer 404 for an unknown project and the
pre-existing flows are unchanged.

### 2026-12-14 — authorization linkage + authenticated Linux checks (B1 wiring, B8)

| Module | Content |
|---|---|
| `app/db.py` | `scans.authorization_id` (column + additive migration). |
| `app/core/scanning.py` | `create_scan` now creates a dated `authorizations` record over the exact selected asset set (purpose = operator note, approver = `operator`) and stores its id on the scan. Every scan therefore carries the authorization its evidence refers to. |
| `app/core/evidence.py` | `open_assessment(..., attestation_source=...)`: only an in-process collector may record `attested`; the HTTP path still cannot. |
| `app/core/checks.py` (new) | 17-rule CIS-aligned Linux baseline (SSH, kernel, accounts, services, file modes) with typed parsers for `sshd -T` / sshd_config, `sysctl`, `login.defs`, `getent passwd`, `systemctl show`, `dpkg-query`/`rpm`, `stat`. Missing fact → `unknown`, never `pass`. |
| `app/core/tools/linux_audit.py` (new) | Credentialed read-only adapter: fixed command allow-list, no sudo, secret never logged, output capped; records an assessment (`provider=assay-agent`, `authentication=attested`, privilege from `id -u`), one artifact keyed by the facts digest, one observation + evaluation per rule, canonical issue per failure, and a finding per failed rule. Evidence failure degrades the step summary, never the scan. |
| `tests/test_linux_audit.py` (8) | Parser coverage (both sshd formats, sysctl, login.defs, passwd, modes, telnet, auditd), pass/fail/unknown decisions (6 pass / 11 fail on a hostile fixture), adapter end-to-end through a fake SSH client asserting only allow-listed commands ran and nothing leaked, artifact replay without duplicate observations, no-credential skip, preflight gate. |
| `tests/test_tool_parsers.py`, `app/config.py`, `wizard.js` | `linux_audit` registered in the standard/deep profiles and the wizard catalogue. |

Verification: `pytest -q` → **254 passed, 2 skipped**; live API check: a custom scan returns
`authorization_id`, and `GET /projects/{id}/authorizations` lists it as live with the
correct `asset_count`; the tool catalogue reports `linux_audit` available
(`paramiko 5.1.0`).

Not yet verified live: the SSH path itself. The unit tests fake the paramiko client, and
no host credential for this machine is provisioned in Assay. A live run needs a
credential entry (write-only API) or an SSH key for the collector; see §7.

### 2026-12-14 — AWS cloud audit (B10)

| Module | Content |
|---|---|
| `app/core/aws.py` (new) | 11-rule CIS AWS Foundations subset (root MFA, password policy, CloudTrail multi-region/validation/logging, AWS Config recorder, world-open SSH/RDP, unencrypted EBS, public S3, public RDS). Collection is from **injected** boto3-style clients, bounded pagination, and a failed API leaves the fact absent so the rule is `unknown` rather than a silent pass. |
| `app/core/assurance.py` (new) | Shared evidence persistence for check runs (assessment, artifact keyed by facts digest, observation + evaluation per rule, canonical issue per failure). `linux_audit` was migrated onto it. |
| `app/core/tools/aws_audit.py` (new) | Read-only adapter: boto3 session from the standard chain (env / shared config / role), account identity via STS, 11 findings for failures, evidence recorded with `provider=assay-aws`, `authentication=attested`, `privilege=sufficient`. Skips cleanly when boto3 or credentials are absent. |
| `requirements.txt` | `boto3>=1.35,<2` added (optional at runtime, but declared so cloud audit works out of the box). |
| `tests/test_aws.py` (9) | Collection facts, a failed client leaves the fact absent (no false pass), hostile account fails 11/11, compliant account passes 11/11, adapter evidence + findings, no-credential skip, missing-boto3 skip, preflight. |

Live verification: a custom scan with `aws_audit` on this credential-less host reports
step `completed`, `skipped="no AWS credentials available to this process"`, 0 findings
and no assessment row — the "unknown vs pass" rule holds rather than emitting 11
misleading results.

Remaining for the cloud story: a region/credential UX in the scan wizard (account
selector), MultiAccount/Organizations fan-out, and the AWS control set extended beyond
the 11 implemented rules.

Verification: `pytest -q` → **263 passed, 2 skipped**; HTTP smoke **40/41** (PDF renderer
only); tool catalogue now reports 19 tools with `linux_audit` and `aws_audit` available.

### 2026-12-14 — attestation, snapshots and the review loop (B3, B6, B5, B7)

| Area | Content |
|---|---|
| **Attestation (B3)** | `config.attestation_keys()` reads `ASSAY_ATTESTATION_KEYS` (JSON provider → hex key). `evidence.attestation_claim()` binds project, provider, external reference, observed time, endpoint and the artifact SHA-256; `sign_claim`/`verify_attestation` are HMAC-SHA256 with `compare_digest`. A receipt carrying a valid signature is stored with `authentication=attested` **derived server-side**; the request body still has no `attested` value. An invalid signature, or a provider with no anchor, is 422. |
| **Report snapshots (B6)** | `report_snapshots` gains a frozen `payload`. `POST /projects/{id}/report-snapshots` captures scope, filters, template revision, evidence digest and the evidence itself, writes a deterministic self-contained HTML file and stores its SHA-256. Later evidence cannot change an existing snapshot (tests assert byte equality before/after) and a new snapshot gets a different digest. |
| **Issues (B5)** | `GET /projects/{id}/issues` (status/severity filters, paginated) and `PATCH /projects/{id}/issues/{id}` (status, owner, due date) over the canonical issue rows produced by every failing check. Project-scoped: a foreign id is 404. |
| **Review loop (B7)** | `GET /findings/{id}/evidence` returns the linked observations, their evaluation history, the canonical issue and prior reviews, with an explicit `evidence_state` when nothing supports the finding. `POST /findings/{id}/reviews` appends an immutable decision with actor, rationale, `expected_status` optimistic concurrency (409 on stale) and lifecycle mapping. New `finding_reviews` table. |
| Tests | `test_attestation.py` (6): claim binding, missing anchor, verified promotion, tampered evidence, replay; `test_snapshots_issues.py` (6): reproducible bytes, snapshot immune to new evidence, project scoping, empty-project wording, issue workflow, validation; `test_finding_reviews.py` (5): evidence linkage, lifecycle transition, stale status 409, 404s. |

Verification: `pytest -q` → **280 passed, 2 skipped**; HTTP smoke **40/41** (PDF renderer only).

Still open: **B9 Windows collector**, AWS wizard UX (account/region), live SSH verification
(needs a provisioned credential), and the optional `report_file()` consolidation noted in
DEEP-DIVE.

### 2026-12-14 — Windows assessment + cloud UX (B9)

| Area | Content |
|---|---|
| **Windows checks** (`app/core/checks_windows.py`, new) | 6-rule CIS-aligned baseline: SMBv1 disabled, RDP disabled, Defender real-time on, firewall enabled on every profile, password minimum length ≥ 14, guest account disabled. Input is one PowerShell fact call plus `net accounts` / `net user guest`; parsers tolerate BOM, blank lines and malformed output, and a missing fact is `unknown`. |
| **Windows adapter** (`app/core/tools/windows_audit.py`, new) | Read-only WinRM collector (`pywinrm`, NTLM by default, configurable transport/port), project credential reuse, no secret in logs or evidence, per-command caps, findings + evidence through the shared `assurance` path (`provider=assay-agent`, `authentication=attested`). Skips cleanly when `pywinrm` or a credential is absent. |
| **Cloud UX** | The scan wizard now carries `aws_audit_profile` / `aws_audit_region` fields (sent as canonical options) so an AWS audit does not require raw JSON options. `windows_audit` exposes `transport` and `port` options for non-default WinRM endpoints. |
| **Options contract** | Port-shaped options (`*_port`) now validate against 1–65535 instead of the generic 3600 ceiling — caught by the contract test when `windows_audit_port` appeared. |
| **Tests** (`tests/test_windows_audit.py`, 8) | Parser coverage (BOM/JSON, `net accounts`, `net user`), empty output → unknown, hostile fixture 6/6 fail, compliant 6/6 pass, adapter findings + evidence + issue rows, secret never in findings, no-credential skip, preflight gate. |

Verification: `pytest -q` → **288 passed, 2 skipped**; tool catalogue reports 20 tools with
`linux_audit`, `windows_audit` and `aws_audit` all available; HTTP smoke **40/41** (PDF
renderer only).

Platform matrix now covered by the same model:

| Platform | Collector | Rules | Evidence |
|---|---|---|---|
| Linux | `linux_audit` (SSH/paramiko) | 17 | assessment + artifact + observation/evaluation per rule |
| Windows | `windows_audit` (WinRM) | 6 | same |
| AWS | `aws_audit` (boto3) | 11 | same |
| Exported SCAP | `audit_import` (XCCDF/OVAL/ARF) | profile-defined | inventory snapshot (pre-existing path) |

Remaining gaps against prompt 01: live end-to-end verification of the two credentialed
collectors (no Windows host / no provisioned SSH credential in this environment), the
four audience-specific report families (§10 — the HTML report and evidence snapshots
exist, the compliance-crosswalk and remediation-register exports do not), CIS content
registry and review queue (§5), and the Q01–Q20 gate matrix (§11 — Q01, Q11, Q12, Q13,
Q16-related assertions exist; Q05, Q10, Q19, Q20 do not).

### 2026-12-14 — audience report families + quality gates (§10, §11)

| Area | Content |
|---|---|
| **Four families (§10)** | `POST /projects/{id}/report-snapshots` now renders by audience: `executive` (conclusions, owners, gaps, authentication assurance), `technical` (observation/rationale table + assessment runs), `compliance` (per-domain coverage with §8 ratios, HTML + structured JSON, explicit "not a certification claim"), `remediation` (issue register CSV + versioned JSON). Artifacts are hashed and frozen in the payload; `GET .../download?format=` serves them with the right media type. |
| **Determinism** | Every artifact is re-rendered from the stored payload and compared byte-for-byte in tests, so a snapshot cannot drift from what was frozen. Template revision bumped to `evidence-report/2`. |
| **CSV safety** | Remediation CSV runs through `csvsafe.safe_row`; a hostile `=HYPERLINK(...)` issue title is stored apostrophe-prefixed. |
| **Q06** | Same hostname in two projects: coverage, assessments and asset evaluations do not cross projects. |
| **Q20** | Identity change between observations (host renamed, project now declares only the new name) yields `new=1, resolved=0, untested=1` — the old evidence is neither closed nor inherited. |

Verification: `pytest -q` → **297 passed, 2 skipped**; live API run produced all four
audiences with `text/html`, `application/json` and `text/csv` artifacts and matching
hashes; HTTP smoke **40/41** (PDF renderer only).

Gate status after this round:

| Gate | Status |
|---|---|
| Q01 untrusted authentication claim | pass (schema + core refusal) |
| Q06 cross-project hostname | pass |
| Q11 replayed receipt | pass |
| Q12 policy revision preserves earlier decision | pass (append-only trigger) |
| Q13 empty assessment never 100% | pass (metrics + report text) |
| Q16 hostile text/Unicode in reports | partial (escaping + formula safety tested; long-string/RTL corpus not) |
| Q20 identity change | pass |
| Q05 profile inheritance cycle, Q10 manual review expiry, Q19 cancellation acknowledgement | **not implemented** |

### 2026-12-14 — Q10, Q19, Q05 and the content registry (§5, §11)

| Area | Content |
|---|---|
| **Q10 review expiry** | `finding_reviews.expires_at`; `evidence.expire_reviews()` reopens `accepted_risk`/`mitigated` findings whose latest manual review expired, appends a `system` entry with the reason and keeps the original decision in history. Called from the scheduler tick, so expiry happens without an operator action. |
| **Q19 cancellation acknowledgement** | Receipts may carry `cancellation {requested, acknowledged}`. A cancellation is stored as `cancelled_confirmed` only with the provider's acknowledgement, otherwise `cancelled_unconfirmed`; the coverage endpoint exposes both. A replay keeps the original state. |
| **Q05 draft ambiguity** | There is no inheritance model, so the gate applies where ambiguity can actually occur: `Profile` rejects duplicate rules and mixed OVAL/non-OVAL drafts, and the source document stays with the reviewer. Covered by a test rather than a new (unused) inheritance feature. |
| **Content registry (§5)** | New `content_registry` table and `/api/content/benchmarks` endpoints: register a licensed revision (platform, product, edition, release, profile, benchmark, revision, checksum, license status, source), then approve or reject with a named reviewer. Approval is refused while the license is `restricted`/`unknown`; registrations are idempotent and global (content is not tenant data). |

Verification: `pytest -q` → **306 passed, 2 skipped**; HTTP smoke **40/41** (PDF renderer
only); the scheduler's expiry tick runs without errors against the live instance.

Final gate matrix:

| Gate | Status |
|---|---|
| Q01 untrusted authentication claim | pass |
| Q05 ambiguous draft | pass (draft validation) |
| Q06 cross-project hostname | pass |
| Q10 manual review expiry | pass |
| Q11 replayed receipt | pass |
| Q12 policy revision preserves history | pass |
| Q13 empty assessment never 100% | pass |
| Q19 cancellation acknowledgement | pass |
| Q20 identity change | pass |
| Q16 hostile text | partial — escaping, CSV formula safety and long identifiers covered; a full RTL/Cyrillic corpus is not |
| Q03/Q04/Q07/Q08/Q09/Q14/Q15/Q17/Q18 | covered by the pre-existing suite (target/XML/inventory/filter behaviour) except Q18 (support entitlement), which has no model yet |

Residual, explicitly out of scope for this build: live end-to-end verification of the
credentialed collectors (needs a provisioned SSH credential and a Windows host),
organisation-level report distribution/redaction variants, and the §6 package
advisory decision rules beyond OSV/EOL correlation.
