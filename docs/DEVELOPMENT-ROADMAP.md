# Assay Development Roadmap

## Current milestone: safety, lifecycle, and coverage hardening

Implemented in this milestone:

1. **Execution and lifecycle safety**
   - Atomic queued-to-running scan claiming.
   - Queued cancellation cannot resurrect a scan as running.
   - Explicit tool outcome states, including partial and cancelled execution.
   - Docker mode fails closed instead of silently falling back to host execution.
   - Active scan/project deletion is rejected until workers terminate.
   - Optional `ASSAY_API_KEY` authentication protects API, report, and credential routes.
   - Scheduled scan options use the same strict sanitization as interactive scans.

2. **Asset and discovery flow**
   - CIDR/range expansion validates every expanded address.
   - `/31` networks retain both usable addresses.
   - Passive subdomains are propagated only when inside an in-scope DNS suffix.
   - DNS-resolved addresses are revalidated against blocked-address policy.
   - Naabu-discovered ports seed subsequent Nmap validation.
   - SearchSploit findings retain the originating service host and port.

3. **Network scanning foundation**
   - Nmap, Naabu, DNSx, and executor failures now propagate into scan status.
   - Non-zero exits, cancellation, timeout, and missing output are no longer silently treated as successful zero-result scans.
   - Port coverage and discovered-service handoff are represented in pipeline summaries.

4. **Web scanning foundation**
   - ZAP baseline/active two-pass execution reports partial coverage when one pass or URL fails.
   - Active mode remains explicit and requires the active ZAP script.
   - ZAP evidence is normalized with host, port, URL, confidence, CWE, references, and remediation.

5. **Finding evaluation foundation**
   - Findings retain confidence, lifecycle, evidence, CVE/CWE, remediation, and exploit-reference context.
   - SearchSploit remains correlation-only and never executes an exploit.
   - Regression tests cover cancellation-related behavior, target validation, option secrecy, discovery propagation, port seeding, and service attribution.

Validation: `125 passed, 1 skipped` in the current test suite.

## Five-area completion gate

The first five product areas are considered complete for the current bounded,
authorized assessment scope when the following acceptance criteria are met:

| Area | Completion criteria | Current state |
|---|---|---|
| Scan lifecycle, cancellation, recovery | Atomic claim, duplicate-submit protection, cancellation race protection, process restart requeue, durable step/findings state, explicit partial/failed/cancelled outcomes | **Complete for the in-process worker architecture** |
| Scope and target safety | Immutable target snapshots, strict CIDR/range caps, blocked-address checks for every expanded address, same-origin propagation, no silent target truncation | **Complete for supported target types** |
| Network discovery | TCP profiles, bounded UDP/both-transport scans, host discovery fallback, port/service/OS/CPE/banner parsing, durable service handoff | **Complete for the implemented Nmap/Naabu/DNSx discovery scope** |
| Service identification | Canonical aliases, raw service retention, product keys, CPEs, protocol-aware service identity, confidence and provenance | **Complete for supported Nmap service evidence** |
| Network vulnerability detection | Safe protocol-specific NSE checks, CVE/CVSS correlation, EOL checks, exposure/configuration distinction, bounded output and explicit tool outcomes | **Complete for the curated safe-check scope; not universal plugin parity** |

“Complete” here means the engine is reliable and explicit within its declared
scope. It does not mean that an open-world scanner can identify every possible
proprietary protocol, unknown vulnerability, or vendor-specific misconfiguration.

## Remaining work before production release

The milestone is not a claim of Nessus or Acunetix parity. The following work remains required for a production release.

### Phase A — Multi-user security and authorization

- Replace deployment-wide API-key authentication with users, roles, tenants, and project ACLs.
- Enforce project ownership on every object access, including findings, assets, reports, credentials, schedules, and logs.
- Add CSRF protection if cookie sessions are introduced.
- Store authorization evidence as an engagement record with operator, scope, validity window, and approval history.
- Prevent scheduled scans from self-authorizing outside an approved engagement.
- Add secret rotation, API-key hashing, key expiration, and audit-safe authentication events.

### Phase B — Immutable asset graph

- Create scan-time immutable target snapshots. **Implemented.**
- Model root targets, aliases, resolved IPs, services, URLs, API endpoints, and provenance as graph nodes/edges.
- Persist discovery lineage and scope decisions for every propagated asset. **Discovery/service context is now rehydrated from durable step summaries after restart.**
- Add graph versioning so retries and reports use the exact same scope.
- Make findings reference asset and evidence IDs rather than only free-form host strings.

### Phase C — Network assessment depth

- Add explicit TCP coverage profiles: top 100, top 1,000, configured ranges, and full TCP.
- Add bounded UDP discovery and protocol-specific enumeration.
- Normalize CPE/product/version evidence from Nmap, banners, and safe probes. **Canonical service aliases, product keys, raw evidence, and identity confidence are now persisted.**
- Add curated checks for TLS, SMB, RDP, SSH, DNS, SNMP, FTP, databases, Redis, MongoDB, Elasticsearch, Docker, and Kubernetes. **The first safe NSE set now covers TLS ciphers, SSH algorithms, SMB signing/protocols, DNS recursion, anonymous FTP, HTTP methods, and SNMP inventory.**
- Distinguish exposed service, configuration weakness, vulnerability indication, and verified vulnerability. **Findings persist `validation_status` (`observed`, `correlated`, `validated`, or `not_applicable`) and `validation_method`; explicit safe NSE configuration evidence is marked validated while banner/CVE correlation remains correlated.**
- Add safe verification probes with per-check rate limits and rollback-free behavior. **Nmap safe NSE checks, read-only HTTP probing, and tool-specific validation metadata are implemented; protocol-specific active validators remain a priority.**
- Build a local vulnerable-lab corpus and expected-result fixtures.

### Phase D — Web and API DAST

- Add ZAP Automation Framework plans. **The adapter supports baseline/active/two-pass modes; a first-class persisted Automation Framework plan is still pending.**
- Add traditional spider, AJAX/browser crawling, JavaScript endpoint extraction, and form discovery. **The initial same-origin HTTP probe now inventories bounded links, scripts, and form actions for downstream tools.**
- Add OpenAPI import, GraphQL schema discovery, and endpoint inventory. **Bounded GET-only discovery now checks common OpenAPI/Swagger/API-docs and GraphQL locations, parses OpenAPI `paths`, and persists API candidates/endpoints in step summaries. GraphQL introspection and schema-aware operation testing remain pending.**
- Add authenticated-session support as an explicit, separately authorized capability. **Operator-supplied `extra_headers` are bounded, accepted for the initial probe, ffuf, and Nuclei, and redacted from command logs; cookie lifecycle/login-flow capture and per-origin session isolation remain pending.**
- Add WebSocket discovery, redirect policy, same-origin enforcement, and per-origin budgets.
- Separate passive, active, and intrusive findings in both UI and reports.
- Add DAST coverage metrics: URLs crawled, parameters tested, API operations tested, and failures. **Current summaries expose bounded web/API endpoint inventories; complete per-operation and parameter coverage accounting is still pending.**

### Phase E — Finding verification and risk

- Build cross-tool deduplication and evidence-merging rules.
- Add safe validators for high-value findings. **The current safe Nmap set now includes TLS, SSH, SMB, DNS, FTP, SNMP, RDP, MongoDB, Redis and HTTP security checks; protocol-specific active validators remain the next depth item.**
- Add confidence calibration using evidence source and validation result. **Evidence-v1 now calculates a bounded explainable risk score and exposes validation coverage in reports; it is a prioritization aid, not CVSS or proof of exploitability.**
- Add false-positive workflows and analyst suppression reasons.
- Add asset criticality, exposure, KEV, EPSS, CVSS, exploit-reference, and business-impact scoring.
- Prevent partial scans from resolving untested findings.
- Add remediation verification and regression scans.

### Phase F — Operational scale

- Replace the in-process thread pool with durable workers and a persistent queue. **Current interim behavior: interrupted scans are durably requeued and resubmitted on restart; the in-process pool remains a scale limitation.**
- Support pause/resume/retry and crash-safe step checkpoints.
- Add resource budgets, concurrency controls, rate governance, and worker health.
- Add tool-version locking and feed/template update management.
- Add signed reports, SARIF/JSON exports, tickets, notifications, and retention policies.
- Add metrics, tracing, audit search, and incident-safe logging.

## Product positioning

Assay can become a strong open modular platform for authorized unauthenticated perimeter and web assessment. Nessus/Acunetix comparison should be measured by benchmark coverage, validation accuracy, false-positive rate, scan reproducibility, and operational controls—not by the number of integrated binaries alone.
