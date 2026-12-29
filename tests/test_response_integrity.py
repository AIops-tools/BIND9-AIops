"""Exercise target selection, response validation, and partial diagnostics."""

import pytest

from bind9_aiops.config import TargetConfig, load_config

TARGET = {"name": "lab"}


@pytest.mark.parametrize(
    "bad",
    [{"server": "-opt"}, {"timeout": 0}, {"dns_port": 0}, {"dig_bin": "-opt"}, {"rndc_bin": ""}],
)
def test_invalid_configuration_is_rejected(bad):
    with pytest.raises(ValueError):
        TargetConfig(**{**TARGET, **bad})


def test_config_selection_and_missing_targets(tmp_path):
    import json

    path = tmp_path / "lab.yaml"
    with pytest.raises(FileNotFoundError):
        load_config(path)
    path.write_text("targets: invalid")
    with pytest.raises(ValueError):
        load_config(path)
    path.write_text("targets: []")
    with pytest.raises(ValueError):
        load_config(path).get_target()
    path.write_text(json.dumps({"targets": [TARGET, {**TARGET, "name": "other"}]}))
    cfg = load_config(path)
    assert cfg.get_target().name == "lab"
    assert cfg.get_target("other").name == "other"
    with pytest.raises(KeyError):
        cfg.get_target("unknown")


def _dns(output, seen=None):
    import subprocess

    from bind9_aiops.connection import BindConnection

    def run(argv, **kw):
        assert kw["check"] is False and kw["timeout"] == 10
        if seen is not None:
            seen.append(argv)
        if argv[0] == "dig":
            assert argv[4:6] == ["example.org", "SOA"] and "+comments" in argv
            return subprocess.CompletedProcess(argv, 0, output, "")
        allowed = [
            ["rndc", "status"],
            ["rndc", "validation", "status"],
            ["rndc", "zonestatus", "example.org"],
            ["named-checkconf", "-z"],
        ]
        assert argv in allowed
        return subprocess.CompletedProcess(argv, 0, "service active", "")

    return BindConnection(TargetConfig("lab"), runner=run)


HEADER = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
SOA = "example.org. 300 IN SOA ns.example.org. hostmaster.example.org. 42 3600 900 604800 300\n"


@pytest.mark.parametrize(
    "output",
    [
        "",
        HEADER,
        HEADER.replace("NOERROR", "SERVFAIL"),
        HEADER + "example.org. 60 IN CNAME other.org.\n",
        HEADER.replace("NOERROR", "NXDOMAIN"),
        HEADER + ";; flags: qr tc;\n" + SOA,
        HEADER + SOA.replace("42", "invalid"),
        HEADER + SOA.replace("42", "4294967296"),
        HEADER + SOA.replace("example.org.", "other.org."),
        HEADER + SOA + "x" * 12000,
        'example.org. 60 IN TXT "status: NOERROR"\n' + SOA,
    ],
)
def test_exit_zero_does_not_prove_a_usable_soa(output):
    from bind9_aiops.ops import dns

    conn = _dns(output)
    result = dns.diagnose(conn, "example.org")
    assert not result["complete"] and result["failedProbes"] == ["soa"]
    assert result["probes"]["soa"]["data"]["server"] == "127.0.0.1"
    assert dns.compare_soa(conn, "example.org", "192.0.2.1")["serialsMatch"] is None


@pytest.mark.parametrize("serial", [0, 42, 4294967295])
def test_soa_whitespace_and_serial_boundaries(serial):
    from bind9_aiops.ops import dns

    conn = _dns(HEADER + "; comment\n\n" + SOA.replace("42", str(serial)))
    assert dns.diagnose(conn, "example.org")["complete"]
    assert dns.compare_soa(conn, "example.org", "192.0.2.1")["primarySerial"] == serial


@pytest.mark.parametrize("server", ["-bad", "bad name", "a\nb"])
def test_invalid_server_is_never_run(server):
    from bind9_aiops.ops import dns

    seen = []
    conn = _dns("", seen)
    with pytest.raises(ValueError):
        dns.compare_soa(conn, "example.org", server)
    with pytest.raises(ValueError):
        dns.query_server(conn, "example.org", "SOA", server)
    with pytest.raises(ValueError):
        dns.query(conn, "example.org", "AXFR")
    assert not seen


def test_configured_paths_and_read_write_timeout_classification():
    import subprocess

    from bind9_aiops.connection import BindCommandError, BindConnection, BindWriteUncertainError
    from bind9_aiops.ops import dns

    seen = []

    def runner(argv, **kw):
        seen.append(argv)
        raise subprocess.TimeoutExpired(argv, 1)

    conn = BindConnection(
        TargetConfig("lab", rndc_config="/etc/rndc.conf", named_config="/etc/named.conf"),
        runner=runner,
    )
    with pytest.raises(BindCommandError) as failure:
        dns.config_check(conn)
    assert type(failure.value) is BindCommandError
    with pytest.raises(BindCommandError):
        dns.status(conn)
    with pytest.raises(BindWriteUncertainError):
        conn.rndc_write("reload", "example.org")
    assert seen == [
        ["named-checkconf", "-z", "/etc/named.conf"],
        ["rndc", "-c", "/etc/rndc.conf", "status"],
        ["rndc", "-c", "/etc/rndc.conf", "reload", "example.org"],
    ]


@pytest.mark.parametrize(
    "command", ["reload-zone", "notify-zone", "retransfer-zone", "refresh-zone", "flush-name"]
)
def test_governed_previews_and_declined_commands(monkeypatch, tmp_path, command):
    from typer.testing import CliRunner

    from bind9_aiops.cli import app
    from bind9_aiops.governance.audit import reset_engine
    from bind9_aiops.mcp_server.tools import dns

    monkeypatch.setenv("BIND9_AIOPS_HOME", str(tmp_path))
    seen = []
    monkeypatch.setattr(dns, "_get_connection", lambda target=None: _dns(HEADER + SOA, seen))
    reset_engine()
    try:
        args = [command, "example.org"]
        result = CliRunner().invoke(app, [*args, "--dry-run"])
        assert result.exit_code == 0 and "dryRun" in result.output, result.output
        count = len(seen)
        assert CliRunner().invoke(app, args, input="y\nn\n").exit_code != 0
        assert len(seen) == count
        assert not any(
            argv[0] == "rndc" and argv[1] not in ("zonestatus", "status") for argv in seen
        )
    finally:
        reset_engine()
