import gzip
import io
import json
import subprocess
import sys

import pytest

from loghound import __version__
from loghound.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main
from tests.conftest import SAMPLES

AUTH = str(SAMPLES / "auth.log")
ACCESS = str(SAMPLES / "access.log")
APP = str(SAMPLES / "app.jsonl")

BRUTE = "\n".join(
    f"Dec 21 10:00:{i:02d} host sshd[1]: Failed password for root from 203.0.113.5 port {i} ssh2" for i in range(10)
)


def test_no_command_prints_help(capsys):
    assert main([]) == EXIT_ERROR
    assert "usage: loghound" in capsys.readouterr().out


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_rules_prints_default_file(capsys):
    assert main(["rules"]) == EXIT_OK
    assert "[rules.brute_force]" in capsys.readouterr().out


def test_analyze_samples_terminal(capsys):
    assert main(["analyze", AUTH, ACCESS, APP, "--year", "2026", "--no-color"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "loghound report" in out
    assert "Successful login from brute-forcing IP 203.0.113.45" in out
    assert "Port scan from 203.0.113.200" in out


def test_fail_on(capsys):
    assert main(["analyze", AUTH, "--year", "2026", "-q", "--fail-on", "critical"]) == EXIT_FINDINGS
    assert capsys.readouterr().out == ""
    # Hiding everything below critical leaves nothing that can trip --fail-on.
    assert main(["analyze", ACCESS, "-q", "--min-severity", "critical", "--fail-on", "high"]) == EXIT_FINDINGS
    quiet = ["analyze", ACCESS, "-q", "--min-severity", "critical", "--fail-on", "critical"]
    assert main(quiet) == EXIT_FINDINGS


def test_fail_on_without_findings(tmp_path):
    log = tmp_path / "clean.log"
    log.write_text("Dec 21 10:00:00 host sshd[1]: Accepted publickey for a from 10.0.0.1 port 1 ssh2\n")
    assert main(["analyze", str(log), "-q", "--fail-on", "low"]) == EXIT_OK


def test_json_to_stdout(capsys):
    assert main(["analyze", APP, "--json", "-"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in data["findings"]}
    assert {"port_scan", "brute_force", "success_after_bruteforce", "error_spike"} <= rules


def test_json_and_html_files(tmp_path, capsys):
    json_path = tmp_path / "out" / "report.json"
    html_path = tmp_path / "out" / "report.html"
    code = main(
        ["analyze", ACCESS, "--json", str(json_path), "--html", str(html_path), "--min-severity", "high", "--no-color"]
    )
    assert code == EXIT_OK
    assert f"HTML report written to {html_path}" in capsys.readouterr().out
    data = json.loads(json_path.read_text())
    assert all(f["severity"] in ("high", "critical") for f in data["findings"])
    assert "<!DOCTYPE html>" in html_path.read_text()


def test_verbose_shows_evidence(capsys):
    assert main(["analyze", AUTH, "--year", "2026", "-v", "--min-severity", "critical", "--no-color"]) == EXIT_OK
    assert "auth.log:" in capsys.readouterr().out


def test_gzip_input(tmp_path, capsys):
    path = tmp_path / "auth.log.gz"
    with gzip.open(path, "wt") as handle:
        handle.write(BRUTE + "\n")
    assert main(["analyze", str(path), "--no-color"]) == EXIT_OK
    assert "Brute-force login attempts from 203.0.113.5" in capsys.readouterr().out


def test_stdin(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(BRUTE.encode())))
    assert main(["analyze", "-", "--format", "ssh", "--json", "-"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["files"][0]["path"] == "<stdin>"
    assert data["findings"][0]["rule"] == "brute_force"


def test_custom_config(tmp_path, capsys):
    rules = tmp_path / "rules.toml"
    rules.write_text('[rules.brute_force]\nthreshold = 100\n[allowlist]\nips = ["203.0.113.0/24"]\n')
    log = tmp_path / "auth.log"
    log.write_text(BRUTE + "\n")
    assert main(["analyze", str(log), "-c", str(rules), "--json", "-"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["findings"] == []


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["analyze", "does-not-exist.log"], "cannot read does-not-exist.log"),
        (["analyze", ACCESS, "-c", "missing.toml"], "cannot read config file"),
    ],
)
def test_errors(args, message, capsys):
    assert main(args) == EXIT_ERROR
    assert message in capsys.readouterr().err


def test_undetectable_format(tmp_path, capsys):
    path = tmp_path / "notes.txt"
    path.write_text("just some text\nnothing to see\n")
    assert main(["analyze", str(path)]) == EXIT_ERROR
    assert "could not detect the log format" in capsys.readouterr().err


def test_corrupt_gzip(tmp_path, capsys):
    path = tmp_path / "broken.log.gz"
    path.write_bytes(b"definitely not gzip")
    assert main(["analyze", str(path), "--format", "ssh"]) == EXIT_ERROR
    assert "cannot read" in capsys.readouterr().err


def test_unwritable_output(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert main(["analyze", ACCESS, "-q", "--html", str(blocker / "report.html")]) == EXIT_ERROR
    assert "cannot write" in capsys.readouterr().err


def test_bad_severity_argument(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["analyze", ACCESS, "--fail-on", "urgent"])
    assert exc.value.code == 2
    assert "unknown severity" in capsys.readouterr().err


def test_python_dash_m():
    result = subprocess.run(
        [sys.executable, "-m", "loghound", "--version"], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0
    assert __version__ in result.stdout
