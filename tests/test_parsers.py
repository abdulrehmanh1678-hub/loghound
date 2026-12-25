from datetime import UTC, datetime

import pytest

from loghound.parsers import AccessLogParser, JSONLogParser, SSHParser, detect_format

# --- SSH -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "action", "user", "ip"),
    [
        ("Failed password for root from 203.0.113.5 port 4242 ssh2", "failed", "root", "203.0.113.5"),
        ("Failed password for invalid user bob from 203.0.113.5 port 1 ssh2", "failed", "bob", "203.0.113.5"),
        ("Failed publickey for git from 2001:db8::1 port 22 ssh2", "failed", "git", "2001:db8::1"),
        ("Failed none for invalid user bob from 203.0.113.5 port 1 ssh2", "asked", "bob", "203.0.113.5"),
        ("Accepted publickey for alice from 10.0.0.2 port 5555 ssh2: ED25519 x", "accepted", "alice", "10.0.0.2"),
        ("Accepted password for admin from 203.0.113.5 port 5555 ssh2", "accepted", "admin", "203.0.113.5"),
        ("Invalid user oracle from 198.51.100.4 port 40000", "invalid_user", "oracle", "198.51.100.4"),
        ("Invalid user oracle from 198.51.100.4", "invalid_user", "oracle", "198.51.100.4"),
        (
            "error: maximum authentication attempts exceeded for invalid user x from 192.0.2.1 port 3 ssh2 [preauth]",
            "failed",
            "x",
            "192.0.2.1",
        ),
        ("Did not receive identification string from 192.0.2.9 port 61000", "probe", None, "192.0.2.9"),
        ("banner exchange: Connection from 192.0.2.9 port 61000: invalid format", "probe", None, "192.0.2.9"),
        ("Unable to negotiate with 192.0.2.9 port 6: no matching key", "probe", None, "192.0.2.9"),
        ("Connection closed by authenticating user root 192.0.2.3 port 1 [preauth]", "closed", "root", "192.0.2.3"),
        ("Connection reset by 192.0.2.3 port 1 [preauth]", "closed", None, "192.0.2.3"),
        ("Disconnected from invalid user test 192.0.2.3 port 1 [preauth]", "disconnected", "test", "192.0.2.3"),
    ],
)
def test_ssh_messages(message, action, user, ip):
    parser = SSHParser(year=2026)
    events = list(parser.parse([f"Dec 21 10:00:01 host sshd[123]: {message}"], file="auth.log"))
    assert len(events) == 1
    ev = events[0]
    assert (ev.action, ev.user, ev.ip) == (action, user, ip)
    assert ev.timestamp == datetime(2026, 12, 21, 10, 0, 1, tzinfo=UTC)
    assert ev.location == "auth.log:1"
    assert ev.source == "ssh"


def test_ssh_skips_other_programs_and_noise():
    parser = SSHParser(year=2026)
    lines = [
        "Dec 21 10:00:01 host sudo:    alice : TTY=pts/0 ; COMMAND=/bin/ls",
        "Dec 21 10:00:02 host CRON[1]: pam_unix(cron:session): session opened",
        "Dec 21 10:00:03 host sshd[9]: Server listening on 0.0.0.0 port 22.",
        "not a syslog line at all",
        "Feb 30 10:00:03 host sshd[9]: Failed password for root from 192.0.2.1 port 1 ssh2",
        "",
    ]
    assert list(parser.parse(lines)) == []
    assert parser.stats.lines == 5
    assert parser.stats.skipped == 3
    assert parser.stats.malformed == 2


def test_ssh_iso_timestamps_and_full_path_process():
    parser = SSHParser()
    line = "2026-12-21T10:00:01.5+05:00 host /usr/sbin/sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2"
    assert parser.matches(line)
    (ev,) = parser.parse([line])
    assert ev.timestamp == datetime(2026, 12, 21, 5, 0, 1, 500000, tzinfo=UTC)


@pytest.mark.parametrize("program", ["sshd-session", "sshd-auth", "/usr/lib/openssh/sshd-session"])
def test_ssh_reads_the_programs_that_newer_servers_use(program):
    line = f"Dec 21 10:00:01 host {program}[7]: Failed password for root from 192.0.2.1 port 1 ssh2"
    assert detect_format([line]) == "ssh"
    (ev,) = SSHParser(year=2026).parse([line])
    assert (ev.action, ev.user, ev.ip) == ("failed", "root", "192.0.2.1")


def test_a_folded_line_counts_as_often_as_it_says():
    parser = SSHParser(year=2026)
    start = "Dec 21 10:00:01 host sshd[7]: message repeated"
    events = list(parser.parse([f"{start} 5 times: [ Failed password for root from 192.0.2.1 port 1 ssh2]"]))
    assert [(e.action, e.user, e.ip) for e in events] == [("failed", "root", "192.0.2.1")] * 5
    assert (parser.stats.lines, parser.stats.events) == (1, 5)
    forged = f"{start} 999999999 times: [ Failed password for root from 192.0.2.1 port 1 ssh2]"
    assert sum(1 for _ in parser.parse([forged])) == 10_000


PAM = "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1"


@pytest.mark.parametrize(
    ("line", "ip", "user", "count"),
    [
        (f"sshd[7]: pam_unix(sshd:auth): {PAM}  user=root", "192.0.2.1", "root", 1),
        (f"sshd(pam_unix)[7]: {PAM} ", "192.0.2.1", None, 1),
        (f"sshd-session[7]: PAM 4 more {PAM.replace('failure', 'failures')}  user=root", "192.0.2.1", "root", 4),
        (
            f"sshd[7]: pam_unix(sshd:auth): {PAM.replace('192.0.2.1', 'dsl-7.example.net')}",
            "dsl-7.example.net",
            None,
            1,
        ),
    ],
)
def test_pam_speaks_up_when_sshd_says_nothing(line, ip, user, count):
    parser = SSHParser(year=2026)
    assert parser.matches(f"Dec 21 10:00:01 host {line}")
    events = list(parser.parse([f"Dec 21 10:00:01 host {line}"]))
    assert [(e.action, e.ip, e.user) for e in events] == [("failed", ip, user)] * count
    assert parser.stats.events == count


def test_an_attempt_that_both_report_counts_once():
    parser = SSHParser(year=2026)
    head = "Dec 21 10:00:01 host sshd[7]:"
    (ev,) = parser.parse([
        f"{head} pam_unix(sshd:auth): {PAM}  user=root",
        f"{head} Failed password for root from 192.0.2.1 port 1 ssh2",
        f"{head} PAM 2 more {PAM.replace('failure', 'failures')}  user=root",
        f"{head} pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=",
    ])  # fmt: skip
    assert ev.message.startswith("Failed password")
    assert (parser.stats.events, parser.stats.skipped, parser.stats.malformed) == (1, 3, 0)


def years(parser: SSHParser, *days: str) -> list[tuple[int, int]]:
    lines = [f"{day} 10:00:03 host sshd[9]: Failed password for root from 192.0.2.1 port 1 ssh2" for day in days]
    return [(e.timestamp.year, e.timestamp.month) for e in parser.parse(lines)]


def test_without_a_year_no_line_lies_in_the_future():
    january = datetime(2027, 1, 5, 9, tzinfo=UTC)
    assert years(SSHParser(now=january), "Dec 30", "Jan  4") == [(2026, 12), (2027, 1)]
    # A clock that runs a few hours ahead is still today's.
    assert years(SSHParser(now=january), "Jan  5", "Jan  8") == [(2027, 1), (2026, 1)]
    assert years(SSHParser(now=january), "Feb 29") == [(2024, 2)]


def test_a_given_year_is_the_year_in_which_the_log_starts():
    assert years(SSHParser(year=2025), "Dec 31", "Jan  1", "Dec 31", "Jan  1") == [
        (2025, 12), (2026, 1), (2025, 12), (2026, 1),
    ]  # fmt: skip


# --- access logs -----------------------------------------------------------------------


COMBINED = (
    '203.0.113.9 - frank [21/Dec/2026:10:00:00 +0500] "GET /index.html?q=1 HTTP/1.1" 200 512 '
    '"https://example.com/" "Mozilla/5.0 (X11)"'
)


def test_access_combined():
    parser = AccessLogParser()
    assert parser.matches(COMBINED)
    (ev,) = parser.parse([COMBINED], file="access.log")
    assert ev.ip == "203.0.113.9"
    assert ev.user == "frank"
    assert ev.method == "GET"
    assert ev.path == "/index.html?q=1"
    assert ev.status == 200
    assert ev.user_agent == "Mozilla/5.0 (X11)"
    assert ev.timestamp == datetime(2026, 12, 21, 5, 0, 0, tzinfo=UTC)


def test_access_common_log_format_has_no_user_agent():
    line = '192.0.2.1 - - [21/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.0" 401 0'
    (ev,) = AccessLogParser().parse([line])
    assert ev.user is None
    assert ev.user_agent is None
    assert (ev.method, ev.path, ev.status) == ("POST", "/login", 401)


def test_access_unescapes_quotes():
    apache = r'192.0.2.1 - - [21/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "say \"hi\""'
    nginx = r'192.0.2.1 - - [21/Dec/2026:10:00:00 +0000] "GET /a\x22b HTTP/1.1" 200 1 "-" "x\x22y"'
    (a,) = AccessLogParser().parse([apache])
    (n,) = AccessLogParser().parse([nginx])
    assert a.user_agent == 'say "hi"'
    assert n.path == '/a"b'
    assert n.user_agent == 'x"y'


def test_access_junk_request_line():
    lines = [
        r'192.0.2.1 - - [21/Dec/2026:10:00:00 +0000] "\x16\x03\x01" 400 157 "-" "-"',
        '192.0.2.1 - - [21/Dec/2026:10:00:00 +0000] "-" 408 0 "-" "-"',
    ]
    junk, empty = AccessLogParser().parse(lines)
    assert junk.method is None
    assert junk.path == "\x16\x03\x01"
    assert empty.path is None
    assert empty.user_agent == "-"


def test_access_malformed_lines():
    parser = AccessLogParser()
    bad = ["garbage", '192.0.2.1 - - [99/Foo/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1']
    assert list(parser.parse(bad)) == []
    assert parser.stats.malformed == 2


# --- JSON ----------------------------------------------------------------------------


def test_json_aliases_and_nested_keys():
    line = (
        '{"@timestamp":"2026-12-21T10:00:00Z","source":{"ip":"203.0.113.1"},"user":{"name":"carol"},'
        '"http":{"request":{"method":"GET"},"response":{"status_code":"503"}},"url":{"path":"/x"},'
        '"user_agent":{"original":"curl/8"},"destination":{"port":22},"log":{"level":"ERROR"},'
        '"event":{"action":"login_failed"},"message":"boom"}'
    )
    (ev,) = JSONLogParser().parse([line])
    assert ev.timestamp == datetime(2026, 12, 21, 10, 0, tzinfo=UTC)
    assert ev.ip == "203.0.113.1"
    assert ev.user == "carol"
    assert ev.method == "GET"
    assert ev.status == 503
    assert ev.path == "/x"
    assert ev.user_agent == "curl/8"
    assert ev.dst_port == 22
    assert ev.level == "ERROR"
    assert ev.action == "failed"
    assert ev.message == "boom"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1797847200, datetime(2026, 12, 21, 10, 0, tzinfo=UTC)),
        (1797847200000, datetime(2026, 12, 21, 10, 0, tzinfo=UTC)),
        ('"2026-12-21 15:00:00+05:00"', datetime(2026, 12, 21, 10, 0, tzinfo=UTC)),
        ('"2026-12-21T10:00:00"', datetime(2026, 12, 21, 10, 0, tzinfo=UTC)),
        ('"yesterday"', None),
        ("true", None),
        ("null", None),
        ("[1]", None),
        ("1e30", None),
    ],
)
def test_json_timestamps(value, expected):
    (ev,) = JSONLogParser().parse([f'{{"ts": {value}}}'])
    assert ev.timestamp == expected


def test_json_value_coercion():
    (ev,) = JSONLogParser().parse(['{"status": true, "dst_port": "x", "ip": {"nested": 1}, "user": "", "event": "x"}'])
    assert ev.status is None
    assert ev.dst_port is None
    assert ev.ip is None
    assert ev.user is None
    assert ev.action == "x"


def test_json_action_mapping_and_custom_fields():
    parser = JSONLogParser(
        fields={"ip": ["peer"], "action": ["what"]},
        failed_actions=["nope"],
        accepted_actions=["yep"],
    )
    a, b, c = parser.parse(
        [
            '{"peer": "192.0.2.1", "ip": "10.0.0.1", "what": "NOPE"}',
            '{"what": "yep"}',
            '{"what": "login_failed"}',
        ]
    )
    assert a.ip == "192.0.2.1"
    assert a.action == "failed"
    assert b.action == "accepted"
    assert c.action == "login_failed"


def test_json_invalid_lines():
    parser = JSONLogParser()
    assert list(parser.parse(["{not json", "[1, 2]", '"string"'])) == []
    assert parser.stats.malformed == 3
    assert not parser.matches("[1]")
    assert not parser.matches("{broken")
    assert not parser.matches("plain text")


# --- detection -----------------------------------------------------------------------


def test_detect_format():
    assert detect_format(["Dec 21 10:00:01 host sshd[1]: Accepted publickey for a from 10.0.0.1 port 1"]) == "ssh"
    assert detect_format(["", COMBINED]) == "access"
    assert detect_format(['{"a": 1}', '{"b": 2}']) == "json"
    assert detect_format(["hello", "world"]) is None
    assert detect_format([]) is None


def test_detect_format_stops_after_max_lines():
    lines = ["noise"] * 5 + [COMBINED]
    assert detect_format(lines, max_lines=5) is None
    assert detect_format(lines, max_lines=6) == "access"
