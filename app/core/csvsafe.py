"""Escape spreadsheet formulas in untrusted text before CSV quoting."""


def safe_row(values):
    for value in values:
        if isinstance(value, str) and value.lstrip().lstrip("\ufeff").lstrip().startswith(
                ("=", "+", "-", "@", "＝", "＋", "－", "＠")):
            value = "'" + value
        yield value
