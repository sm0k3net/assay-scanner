"""Curated end-of-life (EOL) table for operating systems and server software.

Every entry is a *curated* fact with an explicit date; nothing is inferred. When
a product/version pair is not in the table :func:`lookup` returns ``None`` — the
scanner must not invent an EOL date for unknown software.

Sources (checked when the table was written):

* https://endoflife.date/          (Ubuntu, Debian, RHEL, CentOS, Windows,
                                    PHP, MySQL, PostgreSQL, Redis, Tomcat,
                                    nginx, IIS, OpenSSL)
* https://www.apache.org/          (httpd 2.2 end of life: 2017-12-31)
* https://www.openssh.com/releasenotes.html
                                    (7.9p1 was the last 7.x release, 2019-10-09)
* https://tomcat.apache.org/tomcat-85-eol.html
* https://nginx.org/en/security_advisories.html
  (stable branches get ~1 year of fixes; 1.14 ended 2020-04-30, 1.16 2021-04-30)

Dates are the *end of vendor support* (security fixes), not the last release
date. Extended/paid support windows (Ubuntu ESM, RHEL ELS, Windows ESU) are
deliberately ignored: a finding says "vendor support ended", which is the
conservative, defensible statement.
"""
from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any

# --------------------------------------------------------------------------
# Table: product, version prefix, end of vendor support, latest supported
# release in that branch and how sure we are that the mapping is exact.
# --------------------------------------------------------------------------

EOL_TABLE: list[dict[str, str]] = [
    # ---------------------------------------------------------------- Ubuntu
    {"product": "ubuntu", "version": "14.04", "eol": "2019-04-30",
     "latest": "14.04.6 LTS", "confidence": "confirmed"},
    {"product": "ubuntu", "version": "16.04", "eol": "2021-04-30",
     "latest": "16.04.7 LTS", "confidence": "confirmed"},
    {"product": "ubuntu", "version": "18.04", "eol": "2023-05-31",
     "latest": "18.04.6 LTS", "confidence": "confirmed"},
    {"product": "ubuntu", "version": "20.04", "eol": "2025-05-31",
     "latest": "20.04.6 LTS", "confidence": "confirmed"},
    {"product": "ubuntu", "version": "22.04", "eol": "2027-04-30",
     "latest": "22.04 LTS", "confidence": "confirmed"},
    # ---------------------------------------------------------------- Debian
    {"product": "debian", "version": "9", "eol": "2022-06-30",
     "latest": "9.13", "confidence": "confirmed"},
    {"product": "debian", "version": "10", "eol": "2024-06-30",
     "latest": "10.13", "confidence": "confirmed"},
    {"product": "debian", "version": "11", "eol": "2026-08-31",
     "latest": "11.11", "confidence": "confirmed"},
    {"product": "debian", "version": "12", "eol": "2028-06-30",
     "latest": "12.x", "confidence": "confirmed"},
    # ---------------------------------------------------------------- Alpine
    {"product": "alpine", "version": "3.16", "eol": "2024-05-23",
     "latest": "3.16.9", "confidence": "confirmed"},
    {"product": "alpine", "version": "3.17", "eol": "2024-11-22",
     "latest": "3.17.10", "confidence": "confirmed"},
    {"product": "alpine", "version": "3.18", "eol": "2025-05-09",
     "latest": "3.18.9", "confidence": "confirmed"},
    {"product": "alpine", "version": "3.19", "eol": "2025-11-01",
     "latest": "3.19.9", "confidence": "likely"},
    # ------------------------------------------------------------ RHEL / CentOS
    {"product": "rhel", "version": "7", "eol": "2024-06-30",
     "latest": "7.9", "confidence": "confirmed"},
    {"product": "rhel", "version": "8", "eol": "2029-05-31",
     "latest": "8.10", "confidence": "confirmed"},
    {"product": "rhel", "version": "6", "eol": "2020-11-30",
     "latest": "6.10", "confidence": "confirmed"},
    {"product": "centos", "version": "7", "eol": "2024-06-30",
     "latest": "7.9", "confidence": "confirmed"},
    {"product": "centos", "version": "8", "eol": "2021-12-31",
     "latest": "8.5", "confidence": "confirmed"},
    # ------------------------------------------------------- Windows (desktop)
    {"product": "windows 7", "version": "", "eol": "2020-01-14",
     "latest": "SP1", "confidence": "confirmed"},
    {"product": "windows 8.1", "version": "", "eol": "2023-01-10",
     "latest": "8.1", "confidence": "confirmed"},
    {"product": "windows 10", "version": "", "eol": "2025-10-14",
     "latest": "22H2", "confidence": "confirmed"},
    # ------------------------------------------------ Windows Server releases
    {"product": "windows server", "version": "2008", "eol": "2020-01-14",
     "latest": "2008 SP2", "confidence": "confirmed"},
    {"product": "windows server", "version": "2008 r2", "eol": "2020-01-14",
     "latest": "2008 R2 SP1", "confidence": "confirmed"},
    {"product": "windows server", "version": "2012", "eol": "2023-10-10",
     "latest": "2012", "confidence": "confirmed"},
    {"product": "windows server", "version": "2012 r2", "eol": "2023-10-10",
     "latest": "2012 R2", "confidence": "confirmed"},
    {"product": "windows server", "version": "2016", "eol": "2027-01-12",
     "latest": "2016", "confidence": "confirmed"},
    {"product": "windows server", "version": "2019", "eol": "2029-01-09",
     "latest": "2019", "confidence": "confirmed"},
    # ------------------------------------------------------------ web servers
    {"product": "apache httpd", "version": "2.2", "eol": "2017-12-31",
     "latest": "2.2.34", "confidence": "confirmed"},
    {"product": "nginx", "version": "1.14", "eol": "2020-04-30",
     "latest": "1.14.2", "confidence": "confirmed"},
    {"product": "nginx", "version": "1.16", "eol": "2021-04-30",
     "latest": "1.16.1", "confidence": "confirmed"},
    {"product": "iis", "version": "7", "eol": "2020-01-14",
     "latest": "7.5", "confidence": "confirmed"},
    {"product": "iis", "version": "8", "eol": "2023-10-10",
     "latest": "8.5", "confidence": "confirmed"},
    {"product": "tomcat", "version": "7", "eol": "2021-03-31",
     "latest": "7.0.109", "confidence": "confirmed"},
    {"product": "tomcat", "version": "8.0", "eol": "2018-06-30",
     "latest": "8.0.53", "confidence": "confirmed"},
    {"product": "tomcat", "version": "8.5", "eol": "2024-03-31",
     "latest": "8.5.100", "confidence": "confirmed"},
    {"product": "tomcat", "version": "9.0", "eol": "2027-03-31",
     "latest": "9.0.98", "confidence": "confirmed"},
    # ---------------------------------------------------------------- OpenSSH
    # Upstream only supports the current release; 7.9p1 (2019-10-09) was the
    # final 7.x. Treat the whole 7.x branch as unsupported.
    {"product": "openssh", "version": "7", "eol": "2019-10-09",
     "latest": "7.9p1", "confidence": "confirmed"},
    {"product": "openssh", "version": "8.0", "eol": "2019-10-09",
     "latest": "8.0p1", "confidence": "confirmed"},
    # ------------------------------------------------------------------- PHP
    {"product": "php", "version": "5.6", "eol": "2018-12-31",
     "latest": "5.6.40", "confidence": "confirmed"},
    {"product": "php", "version": "7.0", "eol": "2019-01-10",
     "latest": "7.0.33", "confidence": "confirmed"},
    {"product": "php", "version": "7.1", "eol": "2019-12-01",
     "latest": "7.1.33", "confidence": "confirmed"},
    {"product": "php", "version": "7.2", "eol": "2020-11-30",
     "latest": "7.2.34", "confidence": "confirmed"},
    {"product": "php", "version": "7.3", "eol": "2021-12-06",
     "latest": "7.3.33", "confidence": "confirmed"},
    {"product": "php", "version": "7.4", "eol": "2022-11-28",
     "latest": "7.4.33", "confidence": "confirmed"},
    {"product": "php", "version": "8.0", "eol": "2023-11-26",
     "latest": "8.0.30", "confidence": "confirmed"},
    {"product": "php", "version": "8.1", "eol": "2025-12-31",
     "latest": "8.1.31", "confidence": "confirmed"},
    # ----------------------------------------------------------------- MySQL
    {"product": "mysql", "version": "5.6", "eol": "2021-02-05",
     "latest": "5.6.51", "confidence": "confirmed"},
    {"product": "mysql", "version": "5.7", "eol": "2023-10-21",
     "latest": "5.7.44", "confidence": "confirmed"},
    {"product": "mysql", "version": "8.0", "eol": "2026-04-30",
     "latest": "8.0.42", "confidence": "confirmed"},
    # ------------------------------------------------------------ PostgreSQL
    {"product": "postgresql", "version": "9.6", "eol": "2021-11-11",
     "latest": "9.6.24", "confidence": "confirmed"},
    {"product": "postgresql", "version": "10", "eol": "2022-11-10",
     "latest": "10.23", "confidence": "confirmed"},
    {"product": "postgresql", "version": "11", "eol": "2023-11-09",
     "latest": "11.22", "confidence": "confirmed"},
    {"product": "postgresql", "version": "12", "eol": "2024-11-21",
     "latest": "12.22", "confidence": "confirmed"},
    {"product": "postgresql", "version": "13", "eol": "2025-11-13",
     "latest": "13.21", "confidence": "confirmed"},
    # ----------------------------------------------------------------- Redis
    {"product": "redis", "version": "5", "eol": "2020-04-30",
     "latest": "5.0.14", "confidence": "confirmed"},
    {"product": "redis", "version": "6.0", "eol": "2022-08-31",
     "latest": "6.0.20", "confidence": "confirmed"},
    {"product": "redis", "version": "6.2", "eol": "2023-08-31",
     "latest": "6.2.16", "confidence": "confirmed"},
    # --------------------------------------------------------------- OpenSSL
    {"product": "openssl", "version": "1.0.2", "eol": "2019-12-31",
     "latest": "1.0.2u", "confidence": "confirmed"},
    {"product": "openssl", "version": "1.1.1", "eol": "2023-09-11",
     "latest": "1.1.1w", "confidence": "confirmed"},
    {"product": "openssl", "version": "3.0", "eol": "2026-09-07",
     "latest": "3.0.x", "confidence": "confirmed"},
]

SOURCE_URLS = {
    "ubuntu": "https://endoflife.date/ubuntu",
    "debian": "https://endoflife.date/debian",
    "alpine": "https://endoflife.date/alpine",
    "rhel": "https://endoflife.date/rhel",
    "centos": "https://endoflife.date/centos",
    "windows server": "https://endoflife.date/windows-server",
    "windows 7": "https://endoflife.date/windows",
    "windows 8.1": "https://endoflife.date/windows",
    "windows 10": "https://endoflife.date/windows",
    "apache httpd": "https://endoflife.date/apache-http-server",
    "nginx": "https://endoflife.date/nginx",
    "iis": "https://endoflife.date/windows-server",
    "tomcat": "https://endoflife.date/apache-tomcat",
    "openssh": "https://www.openssh.com/releasenotes.html",
    "php": "https://endoflife.date/php",
    "mysql": "https://endoflife.date/mysql",
    "postgresql": "https://endoflife.date/postgresql",
    "redis": "https://endoflife.date/redis",
    "openssl": "https://endoflife.date/openssl",
}

# Spelling variants seen in nmap output, /etc/os-release and HTTP banners.
_PRODUCT_ALIASES = {
    "apache": "apache httpd",
    "apache2": "apache httpd",
    "apache http server": "apache httpd",
    "apache httpd server": "apache httpd",
    "httpd": "apache httpd",
    "nginx web server": "nginx",
    "microsoft iis": "iis",
    "microsoft-iis": "iis",
    "internet information services": "iis",
    "open ssh": "openssh",
    "ssh": "openssh",
    "opensshd": "openssh",
    "alpine linux": "alpine",
    "microsoft windows server": "windows server",
    "windows server 2008": "windows server",
    "windows server 2008 r2": "windows server",
    "windows server 2012": "windows server",
    "windows server 2012 r2": "windows server",
    "windows server 2016": "windows server",
    "windows server 2019": "windows server",
    "microsoft windows 7": "windows 7",
    "microsoft windows 8.1": "windows 8.1",
    "microsoft windows 10": "windows 10",
    "red hat enterprise linux": "rhel",
    "red hat": "rhel",
    "redhat": "rhel",
    "rhel server": "rhel",
    "ubuntu linux": "ubuntu",
    "ubuntu server": "ubuntu",
    "debian gnu/linux": "debian",
    "debian linux": "debian",
    "centos linux": "centos",
    "centos stream": "centos",
    "postgres": "postgresql",
    "postgresql server": "postgresql",
    "mysql server": "mysql",
    "mariadb server": "mysql",  # only when the banner product is MySQL-compatible
    "apache tomcat": "tomcat",
    "tomcat catalina": "tomcat",
    "php-fpm": "php",
    "redis server": "redis",
    "openssl library": "openssl",
}

_TOKENS_RE = re.compile(r"[a-z]+|\d+")


def _version_tokens(value: Any) -> list[str]:
    """Split a version into comparable tokens: ``18.04.6`` -> ``['18','04','6']``.

    Trailing patch letters (``7.9p1``) and vendor suffixes are ignored so that a
    branch prefix such as ``7`` still matches ``7.9p1``.
    """
    text = str(value or "").strip().lower()
    if not text:
        return []
    match = re.match(r"^[v\s]*(\d+(?:[._-]\d+)*)\s*([a-z]*\d*)?", text)
    if not match:
        # Windows-style "2012 R2" / "2008 SP2".
        return [tok for tok in _TOKENS_RE.findall(text)[:2]]
    numbers = re.split(r"[._-]", match.group(1))
    tokens = [num.lstrip("0") or "0" for num in numbers]
    extra = (match.group(2) or "").strip()
    if extra and extra.startswith("r"):
        tokens.append(extra)
    return tokens


def _token_prefix(entry_version: list[str], actual: list[str]) -> bool:
    if not entry_version:
        return True
    if len(entry_version) > len(actual):
        return False
    return actual[:len(entry_version)] == entry_version


def normalize_key(value: Any) -> str:
    """Canonical lower-case product key (``Apache httpd`` -> ``apache httpd``)."""
    text = str(value or "").strip().lower()
    text = re.sub(r"\s+", " ", text)
    text = text.strip(" ,;:/\\")
    if not text:
        return ""
    if text in _PRODUCT_ALIASES:
        return _PRODUCT_ALIASES[text]
    # Drop trailing version tokens: "apache httpd 2.4.49", "nginx/1.18.0".
    text = re.split(r"\s+v?\d", text)[0].strip(" /-")
    if text in _PRODUCT_ALIASES:
        return _PRODUCT_ALIASES[text]
    return text


def _split_product_version(product: Any) -> tuple[str, str]:
    """Return ``(product, version_from_product)`` for combined strings."""
    text = str(product or "").strip()
    match = re.match(r"^(.*?)[\s/]+v?(\d+(?:\.\d+)*[a-z]?\d*)\s*$", text, re.I)
    if match and match.group(1).strip():
        return match.group(1), match.group(2)
    return text, ""


def _os_family_hint(os_family: Any) -> str:
    family = normalize_key(os_family)
    return {
        "linux": "", "unix": "", "windows": "", "microsoft": "",
    }.get(family, family)


def lookup(product: Any, version: Any = "", os_family: Any = None) -> dict | None:
    """Return the EOL record for a product/version, or ``None`` when unknown.

    ``None`` always means "not in the curated table" — callers must not treat
    that as "supported".
    """
    full = re.sub(r"\s+", " ", str(product or "").strip().lower())
    requested_version = str(version or "").strip()
    key = ""
    if full and any(entry["product"] == full for entry in EOL_TABLE):
        # "Windows 7", "Windows 8.1", "Windows Server 2016": the version is part
        # of the product name and must not be split off.
        key = full
    elif full in _PRODUCT_ALIASES:
        key = _PRODUCT_ALIASES[full]
    if not key:
        name, embedded = _split_product_version(product)
        key = normalize_key(name)
        requested_version = requested_version or embedded
    if not requested_version:
        # e.g. "Windows Server 2012 R2" reaches us through the alias map only.
        year = re.search(r"\b(20\d{2})(?:\s+(r2))?\b", full)
        if year:
            requested_version = f"{year.group(1)} {year.group(2)}".strip()
    hint = _os_family_hint(os_family)

    candidates: list[str] = []
    if key:
        candidates.append(key)
    if hint and hint not in candidates:
        candidates.append(hint)
    # nmap sometimes reports only "http"/"ssl" with a cpe, callers pass the
    # product separately, so nothing else is inferred here.

    for candidate in candidates:
        entries = [entry for entry in EOL_TABLE if entry["product"] == candidate]
        if not entries:
            continue
        actual = _version_tokens(requested_version)
        matches: list[dict[str, str]] = []
        for entry in entries:
            entry_tokens = _version_tokens(entry.get("version", ""))
            if not requested_version:
                if not entry_tokens:
                    matches.append(entry)
                continue
            if _token_prefix(entry_tokens, actual):
                matches.append(entry)
        if not matches:
            continue
        # Prefer the most specific branch (longest version prefix).
        best = max(matches, key=lambda e: len(_version_tokens(e.get("version", ""))))
        eol_date = _parse_date(best.get("eol"))
        if eol_date is None:  # pragma: no cover - table integrity
            continue
        return {
            "product": best["product"],
            "version": best.get("version") or requested_version,
            "requested_version": requested_version,
            "os_family": hint or None,
            "eol_date": eol_date.isoformat(),
            "latest": best.get("latest", ""),
            "confidence": best.get("confidence", "confirmed"),
            "source": SOURCE_URLS.get(best["product"], "https://endoflife.date/"),
            "days_past_eol": (date.today() - eol_date).days,
        }
    return None


def is_eol(product: Any, version: Any = "", os_family: Any = None,
           today: date | None = None) -> bool:
    """True only when the product is in the table and support has ended."""
    record = lookup(product, version, os_family)
    if not record:
        return False
    eol_date = _parse_date(record.get("eol_date"))
    if eol_date is None:  # pragma: no cover - defensive
        return False
    reference = today or date.today()
    return eol_date <= reference


def _parse_date(value: Any) -> date | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        return None
