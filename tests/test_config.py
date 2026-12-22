import tomllib

import pytest

from loghound.config import ConfigError, config_from_dict, default_rules_text, load_config
from loghound.models import Severity


def test_defaults_load(config):
    assert config.brute_force.enabled
    assert config.brute_force.threshold == 5
    assert config.brute_force.severity is Severity.HIGH
    assert config.success_after_bruteforce.severity is Severity.CRITICAL
    assert config.path_scan.statuses == [404]
    assert any(p.name == "sqlmap" for p in config.suspicious_user_agent.patterns)
    assert config.allowlist == []
    assert "fields" in tomllib.loads(default_rules_text())["json"]


def test_user_file_overrides_defaults(tmp_path):
    path = tmp_path / "rules.toml"
    path.write_text(
        """
[allowlist]
ips = ["10.0.0.0/8", "2001:db8::/32", "192.0.2.7"]

[rules.brute_force]
threshold = 10
severity = "critical"

[rules.error_spike]
enabled = false
multiplier = 5

[json]
fields = { ip = "peer.addr", status = ["resp.code"] }
""",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.brute_force.threshold == 10
    assert config.brute_force.window_seconds == 300  # untouched default
    assert config.brute_force.severity is Severity.CRITICAL
    assert config.error_spike.enabled is False
    assert config.error_spike.multiplier == 5.0
    assert config.json.fields == {"ip": ["peer.addr"], "status": ["resp.code"]}
    assert config.is_allowlisted("10.20.30.40")
    assert config.is_allowlisted("2001:db8::5")
    assert config.is_allowlisted("192.0.2.7")
    assert not config.is_allowlisted("192.0.2.8")
    assert not config.is_allowlisted("not-an-ip")
    assert not config.is_allowlisted(None)


def test_patterns_extend_and_override_defaults():
    config = config_from_dict(
        {
            "rules": {
                "suspicious_user_agent": {
                    "patterns": [
                        {"name": "my bot", "pattern": "evilbot", "severity": "high"},
                        {"name": "sqlmap", "pattern": "sqlmap", "severity": "critical"},
                    ]
                }
            }
        }
    )
    patterns = {p.name: p for p in config.suspicious_user_agent.patterns}
    assert "nikto" in patterns  # default kept
    assert patterns["my bot"].regex.search("EvilBot/1.0")  # case-insensitive
    assert patterns["sqlmap"].severity is Severity.CRITICAL  # default replaced by name
    assert list(patterns).count("sqlmap") == 1


def test_patterns_replace_defaults():
    config = config_from_dict(
        {
            "rules": {
                "suspicious_request": {
                    "replace_defaults": True,
                    "patterns": [{"name": "only", "pattern": "x", "severity": "low"}],
                }
            }
        }
    )
    assert [p.name for p in config.suspicious_request.patterns] == ["only"]


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"rules": {"brute_force": {"treshold": 3}}}, "unknown setting 'rules.brute_force.treshold'"),
        ({"rules": {"nope": {}}}, "unknown setting 'rules.nope'"),
        ({"rules": {"brute_force": {"threshold": "5"}}}, "must be of type int"),
        ({"rules": {"brute_force": {"threshold": True}}}, "must be a number"),
        ({"rules": {"brute_force": {"threshold": 0}}}, "must be at least 1"),
        ({"rules": {"brute_force": {"severity": "urgent"}}}, "unknown severity"),
        ({"rules": {"brute_force": {"http_failure_statuses": ["401"]}}}, "list of integers"),
        ({"rules": {"brute_force": {"http_login_paths": [1]}}}, "list of strings"),
        ({"rules": {"brute_force": "off"}}, "must be a table"),
        ({"rules": {"error_spike": {"multiplier": 0}}}, "greater than 0"),
        ({"rules": {"error_spike": {"multiplier": "x"}}}, "must be of type number"),
        ({"rules": {"suspicious_request": {"patterns": ["x"]}}}, "must be a table"),
        (
            {"rules": {"suspicious_request": {"patterns": [{"name": "a", "pattern": "(", "severity": "low"}]}}},
            "not a valid regular expression",
        ),
        (
            {"rules": {"suspicious_request": {"patterns": [{"name": "a", "pattern": "b", "severity": "low", "x": 1}]}}},
            "unknown setting",
        ),
        ({"allowlist": {"ips": ["300.1.1.1"]}}, "invalid IP or CIDR"),
        ({"json": {"fields": {"ip": 5}}}, "string or a list of strings"),
    ],
)
def test_invalid_config(override, message):
    with pytest.raises(ConfigError, match=message):
        config_from_dict(override)


def test_load_config_file_errors(tmp_path):
    with pytest.raises(ConfigError, match="cannot read config file"):
        load_config(tmp_path / "missing.toml")
    bad = tmp_path / "bad.toml"
    bad.write_text("[rules\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(bad)
