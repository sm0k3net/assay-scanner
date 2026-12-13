"""Reconcile passive observations. This module never connects to a host or alters targets."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone, timedelta
from typing import Literal

import idna
from pydantic import Field, StrictBool, field_validator, model_validator

from .. import db
from .inventory import Label, Record, Snapshot, store_snapshot
from .targets import parse_target

Zone = Literal["internal", "external"]


def canonical(host):
    try:
        address = ipaddress.ip_address(host)
        if "%" in host:
            raise ValueError("Scoped addresses unsupported")
        return str(getattr(address, "ipv4_mapped", None) or address)
    except ValueError:
        try:
            name = (
                idna.encode(host, uts46=True, std3_rules=True)
                .decode()
                .lower()
                .removesuffix(".")
            )
        except idna.IDNAError as exc:
            raise ValueError("Expected a hostname or IP address") from exc
        if name.split(".")[-1].isdigit():
            raise ValueError("Ambiguous hostname")
        return name


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def fingerprint(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


def now():
    return datetime.now(timezone.utc)


class Service(Record):
    port: int = Field(ge=1, le=65535, strict=True)
    protocol: Literal["tcp", "udp"] = "tcp"
    product: Label
    release: Label | None = None


class Device(Record):
    host: Label
    product: Label | None = None
    release: Label | None = None
    services: list[Service] | None = Field(None, max_length=256)
    inventory: Snapshot | None = None

    @field_validator("host")
    @classmethod
    def normalize(cls, v):
        return canonical(v)

    @model_validator(mode="after")
    def consistent(self):
        if self.inventory:
            if canonical(self.inventory.host) != self.host:
                raise ValueError("Inventory belongs to a different host")
            if (self.product and self.product != self.inventory.product) or (
                self.release and self.release != self.inventory.release
            ):
                raise ValueError("Conflicting product identities")
            self.product, self.release = self.inventory.product, self.inventory.release
            self.inventory.host = self.host
        if self.release and not self.product:
            raise ValueError("Release requires a product")
        if self.services is not None:
            self.services.sort(key=lambda s: (s.protocol, s.port))
            if len({(s.protocol, s.port) for s in self.services}) != len(self.services):
                raise ValueError("Duplicate service")
        return self


class Feed(Record):
    zone: Zone
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    observed_at: datetime
    complete: StrictBool
    interval_minutes: int = Field(default=1440, ge=1, le=43200, strict=True)
    devices: list[Device] = Field(max_length=5000)

    @model_validator(mode="after")
    def validate_feed(self):
        if self.observed_at.tzinfo is None or self.observed_at > now():
            raise ValueError("Use an observation time with timezone no later than now")
        self.observed_at = self.observed_at.astimezone(timezone.utc)
        if len({d.host for d in self.devices}) != len(self.devices):
            raise ValueError("Duplicate host")
        if any(
            d.inventory and d.inventory.observed_at > self.observed_at
            for d in self.devices
        ):
            raise ValueError("Inventory timestamp exceeds observation time")
        self.devices.sort(key=lambda d: d.host)
        return self


def project(conn, pid):
    if not conn.execute("SELECT 1 FROM projects WHERE id=?", (pid,)).fetchone():
        raise LookupError("Project not found")


def scope(conn, pid):
    hosts = set()
    for row in conn.execute("SELECT value FROM targets WHERE project_id=?", (pid,)):
        parsed = parse_target(row["value"])
        if not parsed.error:
            hosts.update(canonical(h) for h in parsed.hosts or [parsed.host])
    return hosts


def apply(pid, feed):
    stamp = feed.observed_at.isoformat(timespec="microseconds")
    due = (feed.observed_at + timedelta(minutes=2 * feed.interval_minutes)).isoformat()
    key = (pid, feed.zone, feed.name)
    digest = fingerprint(feed.model_dump(mode="json"))
    changes = []
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        project(conn, pid)
        old = conn.execute(
            "SELECT * FROM inventory_feeds WHERE project_id=? AND zone=? AND name=?",
            key,
        ).fetchone()
        if old and old["digest"] == digest:
            return {"replay": True, "events": []}
        if old and stamp <= old["observed"]:
            raise ValueError("Feed timestamp must advance")
        allowed = scope(conn, pid)
        state = json.loads(old["state"]) if old else {}
        seen = set()

        def event(host, kind, detail):
            cursor = conn.execute(
                "INSERT INTO inventory_events(project_id,zone,name,host,kind,detail,observed) VALUES(?,?,?,?,?,?,?)",
                (*key, host, kind, detail, stamp),
            )
            changes.append({"id": cursor.lastrowid, "host": host, "kind": kind})

        for device in feed.devices:
            host = device.host
            seen.add(host)
            prior = state.get(host)
            inside = host in allowed
            if not prior or prior["in_scope"] != inside:
                event(
                    host,
                    "new" if inside else "outside_scope",
                    "Observed in project scope"
                    if inside
                    else "Review ownership. No target was added.",
                )
            elif prior["misses"] >= 2:
                event(host, "returned" if inside else "outside_scope", "Observed again")
            current = device.model_dump(
                exclude={"inventory", "host"}, exclude_none=True
            )
            if (
                not feed.complete
                and "services" in current
                and prior
                and "services" in prior
            ):
                # A partial list can attest to presence, never to removal.
                known = {(s["protocol"], s["port"]): s for s in prior["services"]}
                known.update(
                    {(s["protocol"], s["port"]): s for s in current["services"]}
                )
                if len(known) > 256:
                    raise ValueError(
                        "Service history exceeds 256 entries. Provide a complete observation."
                    )
                current["services"] = [known[k] for k in sorted(known)]
            # Missing fields are unknown. Do not carry old service lists as current evidence.
            if prior and prior["in_scope"] and inside:
                for field in ("product", "release", "services"):
                    if (
                        field in prior
                        and field in current
                        and current[field] != prior[field]
                    ):
                        before, after = prior[field], current[field]
                        if field == "services":

                            def names(rows):
                                return {
                                    f"{s['port']}/{s['protocol']} {s['product']} {s.get('release', '')}"
                                    for s in rows
                                }

                            a, b = names(before), names(after)
                            detail = f"Added {sorted(b - a)}. Removed {sorted(a - b)}"
                        else:
                            detail = f"{before} → {after}"
                        event(host, field + "_changed", detail[:1000])
            if inside:
                asset = conn.execute(
                    "SELECT * FROM assets WHERE project_id=? AND lower(host)=?",
                    (pid, host),
                ).fetchone()
                if not asset:
                    aid = db.uid("ast_")
                    conn.execute(
                        """INSERT INTO assets(id,project_id,host,os_name,os_version,exposure,source,first_seen,last_seen,created_at,updated_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            aid,
                            pid,
                            host,
                            device.product or "",
                            device.release or "",
                            feed.zone,
                            "feed:" + feed.name,
                            stamp,
                            stamp,
                            db.now(),
                            db.now(),
                        ),
                    )
                    asset = conn.execute(
                        "SELECT * FROM assets WHERE id=?", (aid,)
                    ).fetchone()
                elif (
                    not asset["last_seen"]
                    or datetime.fromisoformat(asset["last_seen"]).replace(
                        tzinfo=timezone.utc
                    )
                    < feed.observed_at
                ):
                    conn.execute(
                        "UPDATE assets SET last_seen=?,updated_at=? WHERE id=?",
                        (stamp, db.now(), asset["id"]),
                    )
                    if device.product and (asset["source"] or "").startswith("feed:"):
                        conn.execute(
                            "UPDATE assets SET os_name=?,os_version=? WHERE id=?",
                            (device.product, device.release or "", asset["id"]),
                        )
                current["asset_id"] = asset["id"]
                if device.inventory:
                    store_snapshot(conn, asset, device.inventory)
            else:
                current = {}
            state[host] = dict(current, in_scope=inside, misses=0, last_seen=stamp)
        for host in list(state.keys() - seen):
            item = state[host]
            if item["in_scope"] and host not in allowed:
                del state[host]
            elif feed.complete:
                item["misses"] += 1
                if item["misses"] == 2 and item["in_scope"]:
                    event(host, "missing", "Absent from two complete inventories")
                elif item["misses"] >= 2 and not item["in_scope"]:
                    del state[host]
        conn.execute(
            "INSERT OR REPLACE INTO inventory_feeds VALUES(?,?,?,?,?,?,?,?)",
            (*key, stamp, digest, feed.complete, due, encode(state)),
        )
        conn.execute(
            "INSERT INTO audit(id,ts,actor,action,detail,project_id) VALUES(?,?,?,?,?,?)",
            (
                db.uid("aud_"),
                db.now(),
                "inventory",
                "feed.received",
                f"{feed.zone}/{feed.name} {len(seen)} hosts sha256={digest}",
                pid,
            ),
        )
    return {"events": changes, "replay": False}


def dashboard(pid, review=None):
    from .policies import Review

    with db.get_conn() as conn:
        project(conn, pid)
        rows = conn.execute(
            "SELECT * FROM inventory_feeds WHERE project_id=? ORDER BY zone,name",
            (pid,),
        ).fetchall()
        count = conn.execute(
            "SELECT count(*) FROM inventory_events WHERE project_id=? AND acknowledged IS NULL",
            (pid,),
        ).fetchone()[0]
    review = review or Review(pid)
    feeds = []
    for raw in rows:
        row = dict(raw)
        state = json.loads(row.pop("state"))
        row["overdue"] = datetime.fromisoformat(row["due"]) <= now()
        row["devices"] = []
        for host, item in state.items():
            item["host"] = host
            item["status"] = (
                "outside_scope"
                if not item["in_scope"]
                else "missing"
                if item["misses"] >= 2
                else "unconfirmed"
                if item["misses"]
                else "observed"
            )
            item["support"] = review.lookup(
                "os", item.get("product"), item.get("release")
            )
            for service in item.get("services", []):
                service["support"] = review.lookup(
                    "service", service["product"], service.get("release")
                )
            row["devices"].append(item)
        feeds.append(row)
    return dict(
        feeds=feeds,
        unacknowledged=count,
        policy_revision=review.policy.revision if review.policy else None,
    )


def process_inbox():
    """Optional trusted, private, operator-managed spool. Only regular JSON files are accepted."""
    import os
    import stat
    from pathlib import Path
    from .. import config

    if not config.INVENTORY_INBOX:
        return
    root = Path(config.INVENTORY_INBOX)
    if not root.is_absolute() or not root.is_dir() or root.is_symlink():
        raise ValueError("Use an absolute inventory inbox directory")
    for entry in sorted(root.glob("*.json"))[:20]:
        if entry.is_symlink() or not entry.is_file():
            continue
        # Claim once even when several scheduler processes share the spool.
        claimed = entry.with_suffix("." + db.uid() + ".processing")
        try:
            entry.rename(claimed)
        except FileNotFoundError:
            continue
        pid = None
        try:
            with os.fdopen(
                os.open(
                    claimed,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0),
                ),
                "rb",
            ) as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise ValueError("Regular file required")
                body = f.read(8 * 1024 * 1024 + 1)
            if len(body) > 8 * 1024 * 1024:
                raise ValueError("File too large")
            envelope = Delivery.model_validate_json(body)
            pid = envelope.project_id
            apply(pid, envelope.feed)
        except Exception as exc:
            claimed.rename(claimed.with_suffix(".rejected"))
            db.audit(
                "feed.rejected", f"{claimed.stem} {type(exc).__name__}", project_id=pid
            )
        else:
            claimed.unlink()


class Delivery(Record):
    project_id: Label
    feed: Feed


class CsvImport(Record):
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    zone: Zone
    observed_at: datetime
    text: str = Field(max_length=4_194_304)
    commit: StrictBool = False


def import_csv(pid, batch):
    import csv
    import io

    groups = {}
    try:
        reader = csv.DictReader(
            io.StringIO(batch.text.lstrip("\ufeff"), newline=""), strict=True
        )
        fields = reader.fieldnames or []
        if (
            "host" not in fields
            or len(set(fields)) != len(fields)
            or set(fields)
            - set("host product release port protocol service version".split())
        ):
            raise ValueError(
                "Use unique columns host, product, release, port, protocol, service, version"
            )
        for row in reader:
            if None in row or None in row.values() or reader.line_num > 25001:
                raise ValueError("Check row width and the 25000 row limit")
            data = {k: v.strip() for k, v in row.items() if v.strip()}
            host = canonical(data.pop("host", ""))
            entry = groups.setdefault(host, {"host": host})
            for key in ("product", "release"):
                value = data.pop(key, None)
                if value:
                    if entry.setdefault(key, value) != value:
                        raise ValueError("Conflicting system data")
            if data:
                svc = Service(
                    port=int(data.get("port", "")),
                    protocol=data.get("protocol", "tcp").lower(),
                    product=data.get("service", ""),
                    release=data.get("version"),
                )
                services = entry.setdefault("services", {})
                if services.setdefault((svc.port, svc.protocol), svc) != svc:
                    raise ValueError("Conflicting service data")
    except (csv.Error, ValueError) as exc:
        raise ValueError(
            f"Invalid or conflicting inventory at line {reader.line_num}"
        ) from exc
    if not groups:
        raise ValueError("No host records")
    for item in groups.values():
        if "services" in item:
            item["services"] = list(item["services"].values())
    feed = Feed(
        name=batch.name,
        zone=batch.zone,
        observed_at=batch.observed_at,
        complete=False,
        devices=list(groups.values()),
    )
    if batch.commit:
        return apply(pid, feed)
    with db.get_conn() as conn:
        project(conn, pid)
        allowed = scope(conn, pid)
    return dict(
        hosts=len(groups),
        services=sum(len(d.services or []) for d in feed.devices),
        matched=len(set(groups) & allowed),
        outside=sorted(set(groups) - allowed),
    )


def feed_services(pid):
    """Latest present feed observation per endpoint, for current inventory views only."""
    result = {}
    for row in db.query(
        "SELECT zone,name,state FROM inventory_feeds WHERE project_id=? ORDER BY observed DESC,zone,name",
        (pid,),
    ):
        for d in json.loads(row["state"]).values():
            if not d["in_scope"] or d["misses"] or not d.get("asset_id"):
                continue
            aid = d["asset_id"]
            for svc in d.get("services", []):
                port, proto = svc["port"], svc["protocol"]
                items = result.setdefault(aid, {})
                if (port, proto) in items and items[port, proto]["last_seen"] >= d[
                    "last_seen"
                ]:
                    continue
                items[port, proto] = dict(
                    id=f"feed-{aid}-{port}-{proto}",
                    asset_id=aid,
                    port=port,
                    protocol=proto,
                    service=svc["product"],
                    product=svc["product"],
                    version=svc.get("release") or "",
                    state="reported",
                    last_seen=d["last_seen"],
                    source=row["zone"] + "/" + row["name"],
                )
    return result


def merge_services(rows, extra):
    known = {(s["port"], s["protocol"]) for s in rows}
    rows.extend(extra[k] for k in extra.keys() - known)
    rows.sort(key=lambda s: (s["port"] or 0, s["protocol"] or ""))
