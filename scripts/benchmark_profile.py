"""Convert an authorized XCCDF checklist and independently approved scope to a draft policy."""

import argparse
import json
from pathlib import Path

from app.core.audit_import import NS, one, parse
from app.core.policies import Policies, Profile, Rule


def draft(xml, manifest):
    root = parse(xml)
    if root.tag != NS + "Benchmark":
        raise ValueError("Expected an XCCDF 1.2 Benchmark")
    config = dict(manifest)
    selected = config.pop("rules")
    if (
        config["benchmark"] != root.get("id")
        or config["revision"] != (one(root, "version").text or "").strip()
        or sum(p.get("id") == config["profile"] for p in root.findall(NS + "Profile"))
        != 1
    ):
        raise ValueError("Benchmark, revision or profile mismatch")
    titles = {}
    for node in root.iter(NS + "Rule"):
        key = node.get("id")
        if not key or key in titles:
            raise ValueError("Missing or duplicate checklist rule identifier")
        title = node.find(NS + "title")
        titles[key] = (
            " ".join("".join(title.itertext()).split()) if title is not None else key
        )
    rules = []
    for item in selected:
        key = item["rule"]
        if key not in titles or set(item) - {"rule", "controls", "remediation"}:
            raise ValueError("Invalid selection or absent rule " + key)
        rules.append(Rule(title=titles[key] or key, expected=True, **item))
    return Policies(
        revision="Draft for review", profiles=[Profile(**config, rules=rules)]
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        if (
            args.benchmark.stat().st_size > 32 * 1024 * 1024
            or args.manifest.stat().st_size > 4 * 1024 * 1024
        ):
            raise ValueError("Input exceeds size limit")
        result = draft(
            args.benchmark.read_text(encoding="utf-8"),
            json.loads(args.manifest.read_text(encoding="utf-8")),
        )
    except (ValueError, TypeError, KeyError, OSError) as exc:
        parser.error(str(exc))
    print(result.model_dump_json(indent=2, exclude_none=True))


if __name__ == "__main__":
    main()
