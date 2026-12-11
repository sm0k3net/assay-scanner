"""Build the internal backlog and public 2027 roadmap (DOCX)."""
from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "sales" / "assets"
LOGO = ASSETS / "assay-logo.png"

NAVY = "0B1F3A"; BLUE = "2563EB"; TEAL = "0D9488"; INK = "0F172A"
MUTED = "64748B"; LIGHT = "F5F7FB"; PALE_BLUE = "EFF6FF"; PALE_TEAL = "F0FDFA"
AMBER = "FFFBEB"; BORDER = "E5E9F0"; WHITE = "FFFFFF"


def shade(cell, color):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd"); shd.set(qn("w:fill"), color); shd.set(qn("w:val"), "clear")
    tcPr.append(shd)


def margins(cell, top=90, bottom=90, left=110, right=110):
    tcPr = cell._tc.get_or_add_tcPr(); mar = OxmlElement("w:tcMar")
    for tag, value in (("top", top), ("bottom", bottom), ("start", left), ("end", right)):
        el = OxmlElement(f"w:{tag}"); el.set(qn("w:w"), str(value)); el.set(qn("w:type"), "dxa"); mar.append(el)
    tcPr.append(mar)


def border(cell, color=BORDER, size=6):
    tcPr = cell._tc.get_or_add_tcPr(); borders = OxmlElement("w:tcBorders")
    for edge in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{edge}"); el.set(qn("w:val"), "single"); el.set(qn("w:sz"), str(size))
        el.set(qn("w:space"), "0"); el.set(qn("w:color"), color); borders.append(el)
    tcPr.append(borders)


def run(p, value, *, size=10, color=INK, bold=False, font="Calibri"):
    r = p.add_run(value); r.font.name = font; r.font.size = Pt(size); r.font.bold = bold
    r.font.color.rgb = RGBColor.from_string(color); return r


def table(doc, headers, rows, widths, *, font=8.5, header_fill=NAVY, bold_first=False):
    t = doc.add_table(rows=1, cols=len(headers)); t.style = "Table Grid"; t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, (cell, h) in enumerate(zip(t.rows[0].cells, headers)):
        shade(cell, header_fill); margins(cell); cell.width = widths[i]
        p = cell.paragraphs[0]; p.paragraph_format.space_after = Pt(0)
        run(p, h, size=font, color=WHITE, bold=True)
    trPr = t.rows[0]._tr.get_or_add_trPr()
    tblHeader = OxmlElement("w:tblHeader"); trPr.append(tblHeader)
    for ridx, row in enumerate(rows):
        new_row = t.add_row()
        trPr = new_row._tr.get_or_add_trPr()
        cant = OxmlElement("w:cantSplit"); trPr.append(cant)
        cells = new_row.cells
        for i, (cell, value) in enumerate(zip(cells, row)):
            cell.width = widths[i]; cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP; margins(cell)
            if ridx % 2:
                shade(cell, "F8FAFC")
            p = cell.paragraphs[0]; p.paragraph_format.space_after = Pt(0); p.paragraph_format.line_spacing = 1.0
            run(p, str(value), size=font, bold=bold_first and i == 0)
    return t


def callout(doc, title, text_value, fill=PALE_BLUE, accent=BLUE):
    t = doc.add_table(rows=1, cols=1); t.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = t.rows[0].cells[0]; shade(cell, fill); border(cell, accent, 10); margins(cell, 140, 140, 170, 170)
    p = cell.paragraphs[0]; p.paragraph_format.space_after = Pt(2)
    run(p, title, size=10, color=NAVY, bold=True)
    p2 = cell.add_paragraph(); p2.paragraph_format.space_after = Pt(0); p2.paragraph_format.line_spacing = 1.05
    run(p2, text_value, size=9, color=INK)


def bullet(doc, value):
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.space_after = Pt(2); p.paragraph_format.left_indent = Cm(0.5)
    run(p, value, size=10, color=INK)


def body(doc, value, size=10):
    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(4); p.paragraph_format.line_spacing = 1.1
    run(p, value, size=size, color=INK)


def setup(doc, title, subtitle, header_text, confidential="Internal"):
    section = doc.sections[0]
    section.page_width = Cm(21.0); section.page_height = Cm(29.7)
    section.top_margin = Cm(2.0); section.bottom_margin = Cm(1.8)
    section.left_margin = Cm(2.2); section.right_margin = Cm(2.2)
    section.different_first_page_header_footer = True
    normal = doc.styles["Normal"]; normal.font.name = "Calibri"; normal.font.size = Pt(10)
    normal.font.color.rgb = RGBColor.from_string(INK)
    normal.paragraph_format.space_after = Pt(4); normal.paragraph_format.line_spacing = 1.1
    for name, size, color, before, after in (("Heading 1", 20, NAVY, 0, 8), ("Heading 2", 13, BLUE, 12, 4)):
        st = doc.styles[name]; st.font.name = "Calibri"; st.font.size = Pt(size); st.font.bold = True
        st.font.color.rgb = RGBColor.from_string(color)
        st.paragraph_format.space_before = Pt(before); st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True
    hdr = section.header.paragraphs[0]
    run(hdr, "ASSAY", size=8.5, color=NAVY, bold=True)
    run(hdr, f"   {header_text}", size=8, color=MUTED)
    pPr = hdr._p.get_or_add_pPr(); pBdr = OxmlElement("w:pBdr"); bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single"); bottom.set(qn("w:sz"), "4"); bottom.set(qn("w:space"), "4")
    bottom.set(qn("w:color"), BORDER); pBdr.append(bottom); pPr.append(pBdr)
    ftr = section.footer.paragraphs[0]
    run(ftr, f"Assay  ·  {confidential}  ·  December 2026", size=8, color=MUTED)
    # cover
    band = doc.add_table(rows=1, cols=1); cell = band.rows[0].cells[0]
    shade(cell, NAVY); margins(cell, 210, 210, 250, 250)
    p = cell.paragraphs[0]; p.paragraph_format.space_after = Pt(0)
    run(p, "A S S A Y", size=21, color=WHITE, bold=True)
    sp = doc.add_paragraph(); sp.paragraph_format.space_after = Pt(34)
    doc.add_picture(str(LOGO), width=Cm(2.8))
    p = doc.add_paragraph(); p.paragraph_format.space_before = Pt(16); p.paragraph_format.space_after = Pt(2)
    run(p, title, size=26, color=NAVY, bold=True, font="Calibri Light")
    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(20)
    run(p, subtitle, size=14, color=BLUE)
    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(28)
    run(p, "Version 1.0  ·  December 2026  ·  " + ("Internal planning document" if confidential == "Internal" else "Public roadmap"), size=9.5, color=MUTED)
    return section


def heading(doc, value):
    p = doc.add_heading(value, level=1); p.paragraph_format.page_break_before = False; return p


def public_heading(doc, value):
    p = doc.add_heading(value, level=1); p.paragraph_format.page_break_before = False; return p


# ============================================================ INTERNAL BACKLOG
doc = Document()
setup(doc, "2027 Product & Engineering Backlog", "Prioritised delivery plan for Assay 1.4–2.x", "2027 internal backlog", "Internal")
doc.core_properties.title = "Assay 2027 Internal Product Backlog"
doc.core_properties.author = "Assay Product Team"

doc.add_page_break()
heading(doc, "1. Purpose and planning assumptions")
body(doc, "This document is the internal delivery plan for the 2027 Assay product year. It translates customer commitments and known capability gaps into epics, sequencing, effort and acceptance criteria. It is deliberately more candid than the public roadmap.")
body(doc, "Planning assumptions: a six-person product group (2 backend, 1 frontend, 1 security content, 1 QA, 0.5 DevOps, 0.5 product); quarterly release train with monthly maintenance releases; one shared staging/lab environment; commercial target of the USD 1,100/month unlimited-host subscription with optional managed hosting and OEM as upside.")
callout(doc, "Planning rule", "Enterprise access (RBAC/SSO/tenant isolation) and Windows credentialed coverage are the two gating capabilities for larger customers. They are sequenced ahead of cloud breadth for that reason.", AMBER, "D97706")

heading(doc, "2. Baseline at the end of 2026")
table(doc, ["Area", "Current state (1.3)", "Gap to close"], [
    ("Detection", "Network, service, OS, web surface, Linux/Unix credentialed inventory, CVEs, missing patches, EOL, KEV/EPSS.", "Windows credentialed, tuned noise, cloud/container posture."),
    ("Access", "Single-tenant; customer SSO/VPN at the edge; encrypted credentials.", "Native SSO/RBAC, tenant isolation, audit export."),
    ("Workflow", "Assets, lifecycle, owner/due, schedules, delta, reports, topology, API.", "Ticketing connectors, notifications, remediation SLAs, report branding."),
    ("Scale", "Validated on lab and small estates; SQLite/WAL backend.", "10k-host validation, worker separation, retention/purge."),
    ("Commercial", "Unlimited-host subscription at USD 1,100/month with SLA support.", "Billing/licence enforcement, managed hosting, OEM packaging."),
], [Cm(3.0), Cm(8.2), Cm(5.2)], font=8.4, bold_first=True)

heading(doc, "3. Themes and quarterly plan")
themes = [
    ("Q1 2027", "Enterprise access & Windows", ["Native RBAC/SSO (OIDC/SAML)", "Authenticated Windows (WinRM)", "Scan exclusions", "Report branding", "Audit export", "Retention/backup automation"], "A regulated customer can deploy with SSO, scan Windows, exclude sensitive paths and issue a branded report."),
    ("Q2 2027", "Workflow and evidence", ["Jira/ServiceNow connectors", "Webhooks/event stream", "Remediation SLA + notifications", "Compliance evidence packs (v1)", "API v2 cleanup", "Observability metrics"], "A security team can route findings to ITSM, track SLA and produce audit evidence without spreadsheets."),
    ("Q3 2027", "Cloud and reach", ["AWS/Azure inventory", "Container/Kubernetes posture", "Arabic UI/RTL", "Air-gapped feed mirror", "Managed hosting packaging"], "The platform covers cloud workloads and can be operated in Arabic-speaking and air-gapped environments."),
    ("Q4 2027", "Scale and service-provider mode", ["10k-host performance", "Multi-tenant workspaces + MSSP portal", "Licence/billing enforcement", "SOC 2 readiness", "Support portal/knowledge base"], "A service provider can operate Assay for multiple clients with clear isolation and commercial controls."),
]
for q, theme, items, exit_criteria in themes:
    p = doc.add_paragraph(); p.paragraph_format.space_before = Pt(10); p.paragraph_format.space_after = Pt(2)
    run(p, q, size=11.5, color=BLUE, bold=True)
    run(p, f"   {theme}", size=11.5, color=NAVY, bold=True)
    for item in items:
        bullet(doc, item)
    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(4)
    run(p, "Exit criteria: ", size=9, color=TEAL, bold=True)
    run(p, exit_criteria, size=9, color=MUTED)

heading(doc, "4. Prioritised backlog")
backlog = [
    ("B01", "P0", "Native RBAC + SSO (OIDC/SAML), role model and session policy", "Q1", 8, "B03", "Admin/analyst/viewer roles; SSO login; per-role API scope; tests."),
    ("B02", "P0", "Authenticated Windows assessment (WinRM/PowerShell inventory)", "Q1", 8, "B01", "OS/patch/package inventory on Windows; read-only; no credential leakage."),
    ("B03", "P0", "Tenant isolation + tenant-scoped data access", "Q1-Q2", 10, "B01", "Every query scoped by tenant; cross-tenant tests; audit."),
    ("B04", "P0", "Scope exclusions (hosts, CIDRs, paths, parameters)", "Q1", 2, "—", "Excluded targets never scanned; exclusion recorded in scope."),
    ("B05", "P1", "10k-host scale and performance validation", "Q4", 8, "B03", "10k assets, 1M findings; scan duration and UI budgets documented."),
    ("B06", "P0", "Report branding / white-label templates", "Q1", 3, "—", "Logo, colours, client name, cover text; no code changes per report."),
    ("B07", "P0", "Retention, purge and backup/restore automation", "Q1", 4, "—", "Policy-based retention; encrypted backup; restore rehearsal."),
    ("B08", "P1", "Webhooks and event stream for scans/findings", "Q2", 3, "—", "Signed events; retry; docs; no secret leakage."),
    ("B09", "P0", "Detection quality programme (FP suppression, validators, regression lab)", "Ongoing", 6, "—", "FP rate trend, golden lab, confidence calibration."),
    ("B10", "P1", "Windows/network coverage profiles and SMB/NSE checks", "Q1", 4, "B02", "Curated profiles, safe defaults, documented limits."),
    ("B11", "P1", "Compliance evidence packs (ISO 27001, PCI DSS, NCA ECC)", "Q2-Q3", 8, "B06", "Control mapping, evidence index, coverage statement."),
    ("B12", "P2", "Cloud inventory connectors: AWS and Azure", "Q3", 10, "B03", "Read-only inventory, asset sync, de-dup, connector tests."),
    ("B13", "P2", "Container/Kubernetes posture assessment", "Q3", 8, "B12", "Cluster inventory, image/config findings, safe read-only mode."),
    ("B14", "P1", "Jira / ServiceNow / DefectDojo connectors", "Q2", 6, "B08", "Bi-directional status, owner/due sync, idempotency."),
    ("B15", "P1", "Arabic UI and RTL support", "Q3", 5, "—", "Full UI translation, RTL layout, report locale."),
    ("B16", "P1", "Email/Slack/Teams notifications", "Q2", 2, "B08", "Per-severity routing, digest, unsubscribe."),
    ("B17", "P1", "Remediation SLA and escalation rules", "Q2", 4, "B01", "Owner/due enforcement, breach alerts, report section."),
    ("B18", "P2", "MSSP multi-tenant portal and client branding", "Q4", 12, "B03/B06", "Tenant switcher, isolated reports, operator audit."),
    ("B19", "P2", "Managed hosting packaging and runbooks", "Q3-Q4", 5, "B07", "Sizing, RTO/RPO, monitoring, pricing model."),
    ("B20", "P2", "Licence/billing enforcement (offline-friendly)", "Q4", 6, "—", "Term/seat/host checks, grace period, no telemetry requirement."),
    ("B21", "P1", "Observability: metrics, tracing, audit dashboards", "Q2", 3, "—", "Scan throughput, queue depth, error rate, SLO dashboards."),
    ("B22", "P2", "Air-gapped feed mirror (KEV/OSV/templates)", "Q3", 3, "—", "Signed offline update bundle, version pinning."),
    ("B23", "P1", "Report query/filter presets and saved views", "Q2", 2, "—", "Filtered exports, saved views, shareable links."),
    ("B24", "P1", "Credential key rotation and secret audit", "Q1", 2, "B07", "Rotate without downtime; audit; recovery procedure."),
    ("B25", "P1", "API v2 consistency and OpenAPI examples", "Q2", 3, "—", "Versioned contract, examples, deprecation policy."),
    ("B26", "P0", "Automated regression + vulnerable lab in CI", "Ongoing", 4, "—", "Every release runs detection/report/UI smoke."),
    ("B27", "P1", "UX/mobile polish and accessibility", "Ongoing", 4, "—", "WCAG AA review, mobile route coverage."),
    ("B28", "P0", "External security review and penetration test", "Q2", 6, "B01/B03", "Remediate critical/high; retest letter."),
    ("B29", "P2", "SOC 2 Type I readiness", "Q4", 12, "B28", "Control inventory, evidence, policy set."),
    ("B30", "P2", "Support portal and knowledge base", "Q4", 4, "—", "Ticket intake, KB, release notes, SLA reporting."),
]
table(doc, ["ID", "Pri", "Epic / deliverable", "Qtr", "PW", "Dep", "Acceptance"], backlog,
      [Cm(1.1), Cm(1.0), Cm(6.0), Cm(1.2), Cm(1.0), Cm(1.4), Cm(5.0)], font=7.1)

heading(doc, "5. Capacity, staffing and cadence")
table(doc, ["Role", "FTE", "Focus"], [
    ("Backend/platform", "2.0", "API, data model, scheduler, tenancy, integrations, scale."),
    ("Frontend/product design", "1.0", "Workflow UX, reports, mobile, accessibility."),
    ("Security content", "1.0", "Detection quality, compliance mappings, EOL/CVE content, lab."),
    ("QA/automation", "1.0", "Regression lab, release gates, performance, security testing."),
    ("DevOps", "0.5", "Deployment, backups, observability, managed hosting."),
    ("Product/engineering management", "0.5", "Prioritisation, customer input, release communication."),
], [Cm(4.4), Cm(1.4), Cm(10.5)], font=8.6, bold_first=True)
body(doc, "Capacity assumption: ~60 person-weeks per quarter at 6 FTE, with 70% committed to the quarterly plan and 30% reserved for support, defects, security and customer-driven work. The backlog above intentionally exceeds one year of capacity; P2 items are candidates, not commitments.")
p = doc.add_paragraph(); p.paragraph_format.space_before = Pt(8)
run(p, "Release cadence: ", size=9, color=TEAL, bold=True)
run(p, "quarterly feature release, monthly maintenance release, critical security fixes as required. Quality gate: unit/integration suite green, real-scan smoke, UI route check, report generation, no open P0/P1 security defect.", size=9, color=MUTED)

heading(doc, "6. Metrics and quality gates")
table(doc, ["Metric", "Target", "Cadence"], [
    ("False-positive rate on curated lab", "≤ 3% of non-informational findings", "Every release"),
    ("Scan completion rate (non-cancelled)", "≥ 98%", "Weekly"),
    ("Time to first finding (Quick profile, 100 hosts)", "≤ 10 minutes", "Quarterly benchmark"),
    ("Report generation (55 findings)", "≤ 10 seconds HTML/CSV; ≤ 60 seconds PDF", "Every release"),
    ("P1 initial response", "≥ 95% within SLA", "Monthly"),
    ("UI error-free route coverage", "100% of routes, desktop + mobile", "Every release"),
    ("Host scale validation", "10,000 assets / 1M findings", "Q4 gate"),
], [Cm(6.4), Cm(7.0), Cm(3.0)], font=8.6, bold_first=True)

heading(doc, "7. Risks and mitigations")
table(doc, ["Risk", "Impact", "Mitigation"], [
    ("RBAC/tenant refactor destabilises data access", "High", "Introduce tenant_id early; migrate with dual-read tests; feature flag."),
    ("Windows credentialed scope expands", "High", "Start with WinRM inventory; reuse read-only policy; document limits."),
    ("Scale assumptions fail at 10k hosts", "High", "Benchmark early; move to PostgreSQL/worker separation if needed."),
    ("Compliance claims outrun evidence", "Medium", "Publish only tested mappings; legal review; evidence appendix."),
    ("Feed/licence dependency changes", "Medium", "Cache locally; air-gapped mirror; fallback to CVSS/confidence."),
    ("Support load exceeds 1,100/month economics", "Medium", "Fair-use policy, KB/portal, tiered escalation, monitor cost-to-serve."),
    ("Key-person dependency in security content", "Medium", "Pair content work; codify tests; document sources."),
], [Cm(5.6), Cm(2.2), Cm(8.4)], font=8.6, bold_first=True)

heading(doc, "8. First 90 days")
table(doc, ["Window", "Actions", "Owner"], [
    ("Days 0–30", "Freeze 1.3 baseline; instrument metrics; start B01 design and B04 exclusions; stand up Windows lab.", "Product + backend"),
    ("Days 31–60", "Deliver B04, B24, B06 prototype; RBAC schema and SSO proof of concept; pilot with one design partner.", "Backend + frontend"),
    ("Days 61–90", "Ship Q1 beta (B01/B02/B06/B07); external security review scoping; publish Q2 roadmap update.", "Whole team"),
], [Cm(2.4), Cm(10.8), Cm(3.0)], font=8.6, bold_first=True)

heading(doc, "9. Decision log and dependencies")
bullet(doc, "Billing/licence enforcement (B20) depends on the commercial packaging decision for managed hosting and OEM; do not build enforcement before the model is approved.")
bullet(doc, "Native RBAC and tenant isolation are prerequisites for MSSP mode (B18) and cloud connectors (B12); sequence accordingly.")
bullet(doc, "Arabic/RTL (B15) requires product copy freeze and a translation vendor; start content extraction in Q2.")
bullet(doc, "SOC 2 (B29) cannot start in earnest before the access-control and change-management controls are stable.")
bullet(doc, "The USD 1,100 unlimited-host price assumes support remains business-hours with 24×7 P1 intake; monitor cost-to-serve before adding 24×7 human coverage.")

p = doc.add_paragraph(); p.paragraph_format.space_before = Pt(18)
run(p, "Assay 2027 internal backlog  ·  v1.0  ·  Internal — not for customer distribution", size=8, color=MUTED)
doc.save(ROOT / "sales" / "Assay_Internal_Backlog_2027.docx")

# ============================================================= PUBLIC ROADMAP
doc = Document()
setup(doc, "Assay Product Roadmap 2027", "What we are building, why it matters and when to expect it", "2027 public roadmap", "Public")
doc.core_properties.title = "Assay 2027 Product Roadmap"
doc.core_properties.author = "Assay Product Team"

public_heading(doc, "Our direction")
body(doc, "Assay is moving from a strong self-hosted assessment platform to an enterprise-ready vulnerability management product. The 2027 roadmap concentrates on four outcomes: enterprise access, authenticated coverage, connected remediation and service-provider scale.")
body(doc, "We publish direction early because customers plan around it. We also label what is available today: roadmap items are not current capabilities, and quarterly sequencing may change as security priorities and customer requirements evolve.")
callout(doc, "Our commitment", "A predictable quarterly release cadence, monthly maintenance releases, documented current-release boundaries and a clear separation between what is available, what is in beta and what is planned.", PALE_TEAL, TEAL)

doc.add_page_break()
heading(doc, "2027 at a glance")
table(doc, ["Quarter", "Theme", "What customers can expect"], [
    ("Q1 2027", "Enterprise access & Windows", "Native RBAC and SSO; authenticated Windows inventory; scan exclusions; report branding; audit export."),
    ("Q2 2027", "Connected remediation", "Jira/ServiceNow and DefectDojo connectors; webhooks; remediation SLAs; notifications; compliance evidence v1; API v2."),
    ("Q3 2027", "Cloud, containers and localisation", "AWS/Azure inventory; Kubernetes/container posture; Arabic UI/RTL; air-gapped feed mirror; managed-hosting packaging."),
    ("Q4 2027", "Scale and service-provider mode", "10k-host validation; multi-tenant workspaces and MSSP portal; licence/billing enforcement; SOC 2 readiness; support portal."),
], [Cm(2.8), Cm(5.2), Cm(8.4)], font=8.8, bold_first=True)

public_heading(doc, "Q1 2027 — Enterprise access and Windows coverage")
body(doc, "The first quarter removes the two most common blockers in enterprise procurement: access control and authenticated Windows coverage.")
for item in [
    "Native RBAC with administrator, analyst and viewer roles, plus OIDC/SAML single sign-on.",
    "Authenticated Windows assessment over WinRM: OS, patch and package inventory, read-only by design.",
    "Scan exclusions for hosts, CIDRs, paths and parameters, with exclusions recorded in the assessment scope.",
    "Client-ready report branding (logo, colours, cover text) without editing templates.",
    "Audit export and credential key rotation for regulated environments.",
]:
    bullet(doc, item)
p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(4)
run(p, "Why it matters: ", size=9, color=TEAL, bold=True)
run(p, "a security team can deploy Assay behind its identity provider, cover Windows estates and produce branded evidence without a professional-services project.", size=9, color=MUTED)

public_heading(doc, "Q2 2027 — Connected remediation")
body(doc, "Findings only create value when they reach the team that fixes them. Q2 connects Assay to the tools security teams already use.")
for item in [
    "Bi-directional Jira, ServiceNow and DefectDojo connectors with owner, status and due-date synchronisation.",
    "Signed webhooks and an event stream for scan, finding and remediation events.",
    "Remediation SLA policies with breach notifications and escalation.",
    "Email, Slack and Microsoft Teams notifications with per-severity routing.",
    "Compliance evidence pack v1 (ISO 27001, PCI DSS, NCA ECC mappings) and saved report views.",
    "API v2 consistency, examples and a documented deprecation policy.",
]:
    bullet(doc, item)
p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(4)
run(p, "Why it matters: ", size=9, color=TEAL, bold=True)
run(p, "remediation stops being a separate spreadsheet exercise and becomes an auditable workflow with owners and deadlines.", size=9, color=MUTED)

public_heading(doc, "Q3 2027 — Cloud, containers and localisation")
body(doc, "Coverage expands beyond the traditional network perimeter while the product becomes usable in more regulated and Arabic-speaking environments.")
for item in [
    "Read-only AWS and Azure inventory connectors that feed the existing asset and assessment model.",
    "Container and Kubernetes posture assessment for images, workloads and cluster configuration.",
    "Arabic user interface and full RTL layout, with locale-aware reports.",
    "Air-gapped feed mirror for KEV, OSV and detection content, with signed offline bundles.",
    "Managed-hosting packaging, sizing guidance and operational runbooks.",
]:
    bullet(doc, item)
p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(4)
run(p, "Why it matters: ", size=9, color=TEAL, bold=True)
run(p, "customers can extend the same risk and remediation model to cloud workloads and operate the product in environments with strict data-sovereignty constraints.", size=9, color=MUTED)

public_heading(doc, "Q4 2027 — Scale and service-provider mode")
body(doc, "The final quarter focuses on the operational and commercial model required by managed security service providers and large estates.")
for item in [
    "Validation at 10,000 assets and 1 million findings, with published sizing and performance guidance.",
    "Multi-tenant workspaces with enforced data isolation and an MSSP operator portal.",
    "Offline-friendly licence and billing enforcement, so self-hosted deployments remain practical.",
    "SOC 2 Type I readiness programme and an external security review.",
    "Support portal, knowledge base and SLA reporting.",
]:
    bullet(doc, item)
p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(4)
run(p, "Why it matters: ", size=9, color=TEAL, bold=True)
run(p, "a service provider can operate Assay for multiple clients with clear isolation, predictable commercials and auditable service levels.", size=9, color=MUTED)

public_heading(doc, "How we prioritise")
body(doc, "We weight every candidate against five questions: does it remove a current adoption blocker; does it improve evidence quality; does it reduce operator effort; does it scale the commercial model; and can we support it to the SLA we publish?")
table(doc, ["Principle", "What it means in practice"], [
    ("Evidence before breadth", "A smaller number of validated capabilities is more valuable than a long, noisy feature list."),
    ("Security by default", "New coverage ships detection-first, with intrusive verification explicitly opt-in."),
    ("Customer-controlled data", "Self-hosted remains first-class; cloud hosting is optional, not required."),
    ("Transparent boundaries", "Roadmap, beta and current-release capabilities are clearly labelled."),
    ("Supportable growth", "We do not ship a capability we cannot support at the published SLA."),
], [Cm(4.2), Cm(12.0)], font=8.8, bold_first=True)

public_heading(doc, "Release cadence and customer influence")
body(doc, "Assay ships a feature release each quarter and maintenance releases monthly. Critical security fixes are released as required. Release notes and upgrade guidance accompany every supported release.")
body(doc, "Customers influence the roadmap through quarterly business reviews, design-partner sessions and support-ticket trends. Requests that unblock a regulated deployment, improve evidence quality or reduce operational effort are prioritised. We publish a roadmap update each quarter and mark items as planned, in beta or delivered.")
callout(doc, "What this roadmap is not", "It is not a contractual commitment or a guarantee of delivery dates. Scope, sequencing and timing may change. Any binding commitment must be agreed in writing in the subscription agreement or an order form.", AMBER, "D97706")

public_heading(doc, "Stay involved")
body(doc, "To discuss a requirement, nominate a design-partner use case or request a roadmap briefing, contact the Assay product team through your account manager or the support portal. We review roadmap input quarterly and publish the next update at the start of each quarter.")

p = doc.add_paragraph(); p.paragraph_format.space_before = Pt(18)
run(p, "Assay 2027 public roadmap  ·  v1.0  ·  December 2026  ·  Directional, not contractual", size=8, color=MUTED)
doc.save(ROOT / "sales" / "Assay_Public_Roadmap_2027.docx")
print("saved roadmaps")
