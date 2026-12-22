"""Rule configuration: built-in defaults merged with an optional user TOML file."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from loghound.models import Severity


class ConfigError(ValueError):
    """Raised for invalid configuration files."""


IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(slots=True)
class Pattern:
    name: str
    regex: re.Pattern[str]
    severity: Severity


@dataclass(slots=True)
class BruteForceRule:
    enabled: bool
    severity: Severity
    threshold: int
    window_seconds: int
    http_failure_statuses: list[int]
    http_login_paths: list[str]


@dataclass(slots=True)
class SimpleRule:
    enabled: bool
    severity: Severity


@dataclass(slots=True)
class CountRule:
    enabled: bool
    severity: Severity
    threshold: int


@dataclass(slots=True)
class WindowRule:
    enabled: bool
    severity: Severity
    threshold: int
    window_seconds: int


@dataclass(slots=True)
class PathScanRule:
    enabled: bool
    severity: Severity
    threshold: int
    window_seconds: int
    statuses: list[int]


@dataclass(slots=True)
class UserAgentRule:
    enabled: bool
    flag_empty: bool
    empty_severity: Severity
    patterns: list[Pattern]


@dataclass(slots=True)
class RequestRule:
    enabled: bool
    patterns: list[Pattern]


@dataclass(slots=True)
class ErrorSpikeRule:
    enabled: bool
    severity: Severity
    bucket_seconds: int
    min_count: int
    multiplier: float


@dataclass(slots=True)
class JSONSettings:
    fields: dict[str, list[str]]
    failed_actions: list[str]
    accepted_actions: list[str]


@dataclass(slots=True)
class Config:
    brute_force: BruteForceRule
    success_after_bruteforce: SimpleRule
    user_enumeration: CountRule
    port_scan: WindowRule
    ssh_probe: CountRule
    path_scan: PathScanRule
    suspicious_user_agent: UserAgentRule
    suspicious_request: RequestRule
    error_spike: ErrorSpikeRule
    json: JSONSettings
    allowlist: list[IPNetwork] = field(default_factory=list)

    def is_allowlisted(self, ip: str | None) -> bool:
        if not ip or not self.allowlist:
            return False
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address.version == net.version and address in net for net in self.allowlist)


def default_rules_text() -> str:
    """The bundled default rule file, verbatim (used by ``loghound rules``)."""
    return resources.files("loghound.data").joinpath("default_rules.toml").read_text(encoding="utf-8")


def load_config(path: str | Path | None = None) -> Config:
    """Load the defaults, overlay ``path`` if given and validate the result."""
    data = tomllib.loads(default_rules_text())
    if path is not None:
        try:
            user = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise ConfigError(f"cannot read config file {path}: {exc.strerror or exc}") from exc
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML in {path}: {exc}") from exc
        data = _merge(data, user, "")
    return _build(data)


def config_from_dict(user: dict[str, Any]) -> Config:
    """Like :func:`load_config` but takes the user overrides as a dict."""
    return _build(_merge(tomllib.loads(default_rules_text()), user, ""))


# --- merging -----------------------------------------------------------------


def _merge(base: dict[str, Any], override: dict[str, Any], prefix: str) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        where = f"{prefix}{key}"
        if key not in base:
            if prefix == "json.fields.":
                result[key] = value
                continue
            raise ConfigError(f"unknown setting '{where}'")
        if key == "patterns" and isinstance(value, list):
            replace = override.get("replace_defaults", base.get("replace_defaults", False))
            result[key] = value if replace else _merge_patterns(base[key], value)
        elif isinstance(base[key], dict) and isinstance(value, dict):
            result[key] = _merge(base[key], value, where + ".")
        else:
            result[key] = value
    return result


def _merge_patterns(defaults: list[Any], extra: list[Any]) -> list[Any]:
    names = {p.get("name") for p in extra if isinstance(p, dict)}
    return [p for p in defaults if p.get("name") not in names] + list(extra)


# --- validation --------------------------------------------------------------


def _get(section: dict[str, Any], key: str, kind: type | tuple[type, ...], where: str) -> Any:
    value = section.get(key)
    if isinstance(value, bool) and kind in (int, float, (int, float)):
        raise ConfigError(f"'{where}.{key}' must be a number")
    if not isinstance(value, kind):
        name = kind.__name__ if isinstance(kind, type) else "number"
        raise ConfigError(f"'{where}.{key}' must be of type {name}")
    return value


def _positive(section: dict[str, Any], key: str, where: str) -> int:
    value = _get(section, key, int, where)
    if value < 1:
        raise ConfigError(f"'{where}.{key}' must be at least 1")
    return value


def _severity(section: dict[str, Any], key: str, where: str) -> Severity:
    try:
        return Severity.parse(_get(section, key, str, where))
    except ValueError as exc:
        raise ConfigError(f"'{where}.{key}': {exc}") from None


def _int_list(section: dict[str, Any], key: str, where: str) -> list[int]:
    value = _get(section, key, list, where)
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in value):
        raise ConfigError(f"'{where}.{key}' must be a list of integers")
    return list(value)


def _str_list(section: dict[str, Any], key: str, where: str) -> list[str]:
    value = _get(section, key, list, where)
    if not all(isinstance(v, str) for v in value):
        raise ConfigError(f"'{where}.{key}' must be a list of strings")
    return list(value)


def _patterns(section: dict[str, Any], where: str) -> list[Pattern]:
    raw = _get(section, "patterns", list, where)
    patterns = []
    for i, item in enumerate(raw):
        loc = f"{where}.patterns[{i}]"
        if not isinstance(item, dict):
            raise ConfigError(f"'{loc}' must be a table with name, pattern and severity")
        unknown = set(item) - {"name", "pattern", "severity"}
        if unknown:
            raise ConfigError(f"unknown setting '{loc}.{sorted(unknown)[0]}'")
        name = _get(item, "name", str, loc)
        source = _get(item, "pattern", str, loc)
        try:
            regex = re.compile(source, re.IGNORECASE)
        except re.error as exc:
            raise ConfigError(f"'{loc}.pattern' is not a valid regular expression: {exc}") from None
        patterns.append(Pattern(name=name, regex=regex, severity=_severity(item, "severity", loc)))
    return patterns


def _build(data: dict[str, Any]) -> Config:
    rules = data["rules"]

    def sec(name: str) -> tuple[dict[str, Any], str]:
        section = rules[name]
        if not isinstance(section, dict):
            raise ConfigError(f"'rules.{name}' must be a table")
        return section, f"rules.{name}"

    s, w = sec("brute_force")
    brute_force = BruteForceRule(
        enabled=_get(s, "enabled", bool, w),
        severity=_severity(s, "severity", w),
        threshold=_positive(s, "threshold", w),
        window_seconds=_positive(s, "window_seconds", w),
        http_failure_statuses=_int_list(s, "http_failure_statuses", w),
        http_login_paths=[p.lower() for p in _str_list(s, "http_login_paths", w)],
    )
    s, w = sec("success_after_bruteforce")
    success = SimpleRule(enabled=_get(s, "enabled", bool, w), severity=_severity(s, "severity", w))

    def count_rule(name: str) -> CountRule:
        s, w = sec(name)
        return CountRule(
            enabled=_get(s, "enabled", bool, w),
            severity=_severity(s, "severity", w),
            threshold=_positive(s, "threshold", w),
        )

    s, w = sec("port_scan")
    port_scan = WindowRule(
        enabled=_get(s, "enabled", bool, w),
        severity=_severity(s, "severity", w),
        threshold=_positive(s, "threshold", w),
        window_seconds=_positive(s, "window_seconds", w),
    )
    s, w = sec("path_scan")
    path_scan = PathScanRule(
        enabled=_get(s, "enabled", bool, w),
        severity=_severity(s, "severity", w),
        threshold=_positive(s, "threshold", w),
        window_seconds=_positive(s, "window_seconds", w),
        statuses=_int_list(s, "statuses", w),
    )
    s, w = sec("suspicious_user_agent")
    _get(s, "replace_defaults", bool, w)
    user_agent = UserAgentRule(
        enabled=_get(s, "enabled", bool, w),
        flag_empty=_get(s, "flag_empty", bool, w),
        empty_severity=_severity(s, "empty_severity", w),
        patterns=_patterns(s, w),
    )
    s, w = sec("suspicious_request")
    _get(s, "replace_defaults", bool, w)
    request = RequestRule(enabled=_get(s, "enabled", bool, w), patterns=_patterns(s, w))

    s, w = sec("error_spike")
    multiplier = float(_get(s, "multiplier", (int, float), w))
    if multiplier <= 0:
        raise ConfigError(f"'{w}.multiplier' must be greater than 0")
    error_spike = ErrorSpikeRule(
        enabled=_get(s, "enabled", bool, w),
        severity=_severity(s, "severity", w),
        bucket_seconds=_positive(s, "bucket_seconds", w),
        min_count=_positive(s, "min_count", w),
        multiplier=multiplier,
    )

    j = data["json"]
    fields_raw = _get(j, "fields", dict, "json")
    fields: dict[str, list[str]] = {}
    for key, value in fields_raw.items():
        aliases = [value] if isinstance(value, str) else value
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise ConfigError(f"'json.fields.{key}' must be a string or a list of strings")
        fields[key] = aliases
    json_settings = JSONSettings(
        fields=fields,
        failed_actions=_str_list(j, "failed_actions", "json"),
        accepted_actions=_str_list(j, "accepted_actions", "json"),
    )

    allowlist: list[IPNetwork] = []
    for entry in _str_list(data["allowlist"], "ips", "allowlist"):
        try:
            allowlist.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise ConfigError(f"'allowlist.ips' has an invalid IP or CIDR range: {entry!r}") from None

    return Config(
        brute_force=brute_force,
        success_after_bruteforce=success,
        user_enumeration=count_rule("user_enumeration"),
        port_scan=port_scan,
        ssh_probe=count_rule("ssh_probe"),
        path_scan=path_scan,
        suspicious_user_agent=user_agent,
        suspicious_request=request,
        error_spike=error_spike,
        json=json_settings,
        allowlist=allowlist,
    )
