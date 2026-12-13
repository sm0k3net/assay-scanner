"""Convert an authorized XCCDF checklist and independently approved scope to a draft policy."""

import argparse
import json
from pathlib import Path

from app.core.audit_import import NS, one, parse
from app.core.policies import Policies, Profile, Rule


DS = "{http://scap.nist.gov/schema/scap/source/1.2}"


def select_checklist(root, key):
    if root.tag == DS + "data-stream-collection":
        candidates = [
            n
            for n in root.findall(DS + "component/" + NS + "Benchmark")
            if n.get("id") == key
        ]
        if len(candidates) != 1:
            raise ValueError("Select one embedded benchmark by exact ID")
        return candidates[0]
    if root.tag != NS + "Benchmark":
        raise ValueError("Expected an XCCDF 1.2 Benchmark or SCAP source collection")
    return root


def resolve(root, profile_id):
    """Draft only. Reject indirect selections whose membership we cannot establish."""
    profiles = {}
    for node in root.findall(NS + "Profile"):
        key = node.get("id")
        if not key or key in profiles:
            raise ValueError("Missing or duplicate profile")
        profiles[key] = node
    chain = []
    while profile_id:
        if profile_id not in profiles:
            raise ValueError("Unknown or circular profile inheritance")
        node = profiles.pop(profile_id)
        chain.append(node)
        profile_id = node.get("extends")

    def flag(value):
        if value not in {"true", "false", "0", "1"}:
            raise ValueError("Invalid selection flag")
        return value in {"true", "1"}

    overrides = {}
    for profile in reversed(chain):
        local = {}
        for entry in profile.findall(NS + "select"):
            ref = entry.get("idref")
            if not ref or ref in local:
                raise ValueError("Duplicate or missing selection")
            local[ref] = flag(entry.get("selected"))
        overrides.update(local)
    seen = set()
    selected = []
    stack = [(root, True)]
    while stack:
        node, active = stack.pop()
        for child in node:
            if child.tag not in (NS + "Group", NS + "Rule"):
                continue
            key = child.get("id")
            if (
                not key
                or key in seen
                or child.get("extends")
                or child.get("cluster-id")
            ):
                raise ValueError(
                    "Use a reviewed manifest for indirect or ambiguous selections"
                )
            seen.add(key)
            enabled = active and overrides.get(key, flag(child.get("selected", "true")))
            if child.tag == NS + "Group":
                stack.append((child, enabled))
            elif enabled and not flag(child.get("abstract", "false")):
                selected.append({"rule": key})
    if overrides.keys() - seen or not selected:
        raise ValueError("Unresolved or empty selection")
    return selected


def draft(xml, manifest):
    config = dict(manifest)
    root = select_checklist(parse(xml), config["benchmark"])
    selected = config.pop("rules")
    if selected == "profile":
        selected = resolve(root, config["profile"])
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
