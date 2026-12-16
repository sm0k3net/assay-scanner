# Operator changes since cfbf7be

## Upgrade checklist

1. Stop the previous instance. Back up the database and SSH encryption key separately. Install the current requirements. The first run migrates schedules and disables old approvals.
2. Keep the default loopback binding. Use one application process. Set a strong private instance key or read the generated owner-only file in the data directory. Restart to expire sessions after rotating the key. Never place keys in URLs.
3. For a reverse proxy, restrict direct access, preserve Host and scheme, configure ASSAY_ALLOWED_HOSTS with the exact hostname, and dedicate an HTTPS origin to Assay. Cookies are shared across ports on a hostname. Do not share that hostname with untrusted services.
4. Review existing targets, credentials and schedules. Loopback is disabled by default. Reapprove recurring scope explicitly. An empty target selection in a schedule API request snapshots all current project targets. New project targets need fresh approval. Changing a target value invalidates the approved scope.
5. Provision verified SSH host keys for the service account. If relocating the Fernet key, copy the existing key securely before changing ASSAY_CREDENTIAL_KEY_PATH. Generating a replacement will make existing secrets unreadable.
6. Rebuild the dedicated tool image for GNU timeout and Python 3. The setup script applies init, PID, CPU and memory limits when creating a container. Existing containers are unchanged. Validate cancellation in staging before relying on it.
7. Treat old reports, logs, scan options and backups as sensitive. This change does not scrub historical data. Rotate any previously stored web credentials and regenerate CSV exports before opening them in spreadsheets.

## API and UI

Session creation uses POST /api/session with the key in X-API-Key or Bearer authorization. GET checks the session. DELETE signs out. These return 204 on success. The session cookie is HttpOnly and SameSite Strict, with Secure on HTTPS. Browser writes using the cookie require an exact matching Origin. The UI keeps the key out of browser storage.

The API rejects free-form tool arguments, paths, custom scripts and extra headers. Named profiles reject tools outside their configured set. Schedules use the same authorization object as scans. Creating a schedule or changing targets, tools, profile or options requires fresh confirmation. A typical confirmation field is `"authorization": {"confirmed": true, "note": "Approved change record"}`.

The dashboard counts available adapters separately from registered adapters. Select an outcome to inspect those runs with the current date and project filters. Partial and skipped work warrants review before drawing conclusions from a zero finding count.

## Audit follow-up

| Backlog | Changes and limits |
|---|---|
| ASY-001–007 | Key authentication, exact host/origin checks, security headers and restricted host environment. Swagger UI still uses CDN assets and inline bootstrap code on its own route. |
| ASY-010–020 | Strict parsing, IDNA, metadata and loopback checks, full DNS validation at execution, pinned initial HTTP request, no redirects or body extraction. External processes still have independent network behavior. No global egress policy or hard total DNS/HTTP deadline. |
| ASY-030–037 | Separate process streams, bounded output with truncation marker, duplicate port token removal, failed and partial Nikto outcomes, Docker timeout and cancellation cleanup. No guarantee for detached descendants. Other adapters still require individual failure-path testing. |
| ASY-040–046 | The broken extraction path is disabled. Endpoint and parameter discovery and authenticated web scanning are unavailable. |
| ASY-060–074 | SSH trust and scope restrictions, configurable key path, explicit recurring approvals. No individual user identities, expiry of recurring grants, role separation or tamper-evident audit. |
| ASY-080–100 | CSV neutralization, PDF page verification, renderer-independent report tests, offline safety tests, pinned direct dependencies, separate dev requirements and CI syntax checks. No transitive lock or full supply-chain audit. |

The release has no measured comparison with Nessus or OpenVAS. Treat it as a single-operator assessment console. Validate external tool containment and report quality independently before shared deployment.

## 2026-12-16 · Review and approval release

| Item | Delivered | Operational limits |
| --- | --- | --- |
| ASY-200 | Dedicated MCP read and proposal keys, pending queue, session approval, scope and options digest, audit actor, pending cap | Only existing targets and Quick proposals. No MCP target changes or other write tools. Session and channel attribution only. |
| ASY-201 | Evidence detail separated from summaries, free text marked untrusted, bounded and filtered | Redaction is best effort. Keep agents isolated from privileged credentials. |
| ASY-202 | Server policy blocks credential attacks, inline lists and elevated sqlmap settings. Quick and Standard require baseline ZAP. | No project override. Check existing schedules for denied settings. |
| ASY-203 | Failed authentication windows across login, REST and MCP, Retry-After and login feedback | Process-local. Valid credentials still work. Use upstream limits to bound total requests. |
| ZAP report handling | Missing baseline fails closed. Instance fingerprints include URI, method and parameter. Partial results retain errors. | First post-upgrade comparisons may show changed identities. No retrospective data conversion. |
| Console | Review queue, activity states, step diagnostics, responsive reference and keyboard controls | See [MCP migration and usage](MCP.md) before upgrading clients. |

The database initializes the approval table on startup. Back up the database and configuration before upgrade. Review pending requests before rolling back because older versions lack this lifecycle and expose the previous MCP write surface.

Release verification used the automated suite with WeasyPrint for PDF output and local browser fixtures at 390 and 1440 CSS pixels. The external scanner end-to-end test was excluded. These checks do not establish live scanner coverage or benchmark parity.
