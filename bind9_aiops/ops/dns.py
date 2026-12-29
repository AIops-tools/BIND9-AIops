"""Read-only BIND 9 diagnostics."""

from __future__ import annotations

import re

from bind9_aiops.connection import BindConnection, domain


def status(conn: BindConnection) -> dict:
    return conn.rndc("status")


def fetch_limits(conn: BindConnection) -> dict:
    return conn.rndc("fetchlimit")


def security_roots(conn: BindConnection) -> dict:
    # '-' returns the roots on rndc's response channel instead of writing a file.
    return conn.rndc("secroots", "-")


def tcp_timeouts(conn: BindConnection) -> dict:
    # No arguments makes this command read-only.
    return conn.rndc("tcp-timeouts")


def signing_status(conn: BindConnection, zone: str) -> dict:
    return conn.rndc("signing", "-list", domain(zone))


def config_check(conn: BindConnection) -> dict:
    return conn.check_config()


def zone_status(conn: BindConnection, zone: str) -> dict:
    return conn.rndc("zonestatus", domain(zone))


def dnssec_status(conn: BindConnection) -> dict:
    return conn.rndc("validation", "status")


def dnssec_zone_status(conn: BindConnection, zone: str) -> dict:
    return conn.rndc("dnssec", "-status", domain(zone))


def managed_keys_status(conn: BindConnection) -> dict:
    return conn.rndc("managed-keys", "status")


def serve_stale_status(conn: BindConnection) -> dict:
    return conn.rndc("serve-stale", "status")


def show_zone(conn: BindConnection, zone: str) -> dict:
    return conn.rndc("showzone", domain(zone))


def query_server(conn: BindConnection, name: str, rrtype: str, server: str) -> dict:
    return conn.query(name, rrtype, server)


def query(conn: BindConnection, name: str, rrtype: str = "A") -> dict:
    return conn.query(name, rrtype)


def _soa_serial(result: dict) -> int | None:
    if result.get("rcode") != "NOERROR" or result.get("truncated"):
        return None
    zone = result.get("name", "").rstrip(".").lower()
    for line in result["output"].splitlines():
        if not line or line.startswith(";"):
            continue
        tokens = line.split()
        if len(tokens) < 11 or tokens[2:4] != ["IN", "SOA"]:
            continue
        if tokens[0].rstrip(".").lower() != zone:
            continue
        if re.fullmatch(r"[0-9]{1,10}", tokens[6]) and int(tokens[6]) < 2**32:
            return int(tokens[6])
    return None


def compare_soa(conn: BindConnection, zone: str, secondary: str) -> dict:
    zone = domain(zone)
    if not secondary or secondary.startswith("-") or any(c.isspace() for c in secondary):
        raise ValueError("Invalid secondary DNS server address.")
    primary = conn.query(zone, "SOA")
    other = conn.query(zone, "SOA", secondary)
    p, s = _soa_serial(primary), _soa_serial(other)
    return {
        "zone": zone,
        "primary": primary,
        "secondary": other,
        "primarySerial": p,
        "secondarySerial": s,
        "serialsMatch": p == s if p is not None and s is not None else None,
        "note": (
            "Serials are unknown when a query failed, was truncated or returned no parseable SOA."
        ),
    }


def diagnose(conn: BindConnection, zone: str) -> dict:
    probes = {}
    for name, call in (
        ("service", lambda: status(conn)),
        ("config", lambda: config_check(conn)),
        ("zone", lambda: zone_status(conn, zone)),
        ("soa", lambda: conn.query(zone, "SOA")),
        ("dnssecValidation", lambda: dnssec_status(conn)),
    ):
        try:
            probes[name] = {"data": call(), "error": None}
        except Exception as exc:
            probes[name] = {"data": None, "error": f"{type(exc).__name__}: {exc}"}
    soa = probes["soa"]["data"]
    if soa is not None and _soa_serial(soa) is None:
        # dig can exit zero for SERVFAIL, REFUSED and responses with no SOA.
        probes["soa"]["error"] = "No complete SOA answer for this zone. Inspect rcode and flags."
    failed = [name for name, probe in probes.items() if probe["error"] is not None]
    return {"zone": zone, "probes": probes, "failedProbes": failed, "complete": not failed}
