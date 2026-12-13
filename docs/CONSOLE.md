# Console guide

## Dashboard and scan activity

Use the project picker and date range to scope the dashboard. The active count reflects currently running and queued work for that project. The patch backlog covers all dates. Open findings are records with open status. Severity, KEV and EOL totals include all reported findings except false positives. Select a linked metric to open the corresponding list.

Daily bars use UTC creation dates and current scan outcomes. They do not reconstruct the state of a scan at midnight. Hover or focus a bar for a breakdown. Choose a day to inspect its runs, then use **Clear day** to restore the list. Earlier and Later move through longer date ranges in windows of up to 30 days. With **Any time** selected the chart shows the last 30 days and the table includes all dates.

On Scans, counts and averages use all matching runs. The average uses completed scans with valid start and finish times. Completion is the share of finished runs that completed, including cancellations in the denominator. Status buttons show counts before applying the selected status. The table shows 50 rows at a time. Refresh pauses while the tab is hidden or an operator is interacting with filters, chart or table controls.

## Findings

Press **/** to focus the findings search. Use **Ctrl+K** or **Cmd+K** for global search. Search combines up to 16 terms within 512 characters. Every term must match. Quotes keep a phrase together. Percent and underscore are literal characters. Ports match exactly.

| Search | Results |
| --- | --- |
| `host:finance.example.test port:443` | Host fragment and exact port |
| `owner:"Web Team" "support ended"` | Owner and phrase |
| `service:https cve:2025` | Service and CVE fragments |

Additional fields include name, target, description, template_id, tool, cwe, fixed_version and id. Unqualified terms may match different fields. SQLite's built-in lower function folds ASCII case.

Presets keep the project and date range while replacing other filters. Use **More filters** for validation, scoring thresholds, patch status, ownership, dates, KEV and EOL. The mobile filter sheet exposes the same controls. CSV export uses the applied filters across all matching pages.

**Save view** stores one filter set in browser local storage. **Restore view** reapplies it. **Forget view** removes it. Search text and filter values can appear in URLs and browser history. Avoid saving sensitive queries on shared devices.

## System status and settings

The status header summarizes notices, disk usage and tool readiness. Search the tool table or show only unavailable entries. **Refresh** requests a fresh tool catalog. **Refresh intel** is a separate action.

Under **Settings → Console**, choose table density, motion, initial dashboard window and scan list refresh interval. These preferences persist locally in this browser. Reduced motion respects the operating system setting even in System mode. Choose **Restore defaults** and **Save preferences** to reset. Executor settings apply to the instance and have their own save and discard controls.
