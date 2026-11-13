from logsift.analysis import analyze_lines, analyze_text
from logsift.parsing import parse, parse_line
from logsift.templates import mask


def test_formats_detected():
    lines = [
        '{"time":"2026-01-01T10:00:00Z","level":"error","msg":"db down","service":"api"}',
        '10.0.0.1 - - [01/Jan/2026:10:00:01 +0000] "GET /api/x HTTP/1.1" 503 12 "-" "curl"',
        "2026-01-01 10:00:02,123 WARN [main] c.x.Foo - slow thing",
        "Jan  1 10:00:03 host sshd[42]: Failed password for root from 1.2.3.4 port 22",
        'ts=2026-01-01T10:00:04Z level=info msg="started" port=8080',
        "01-01 10:00:05.123  1234  1250 E ActivityManager: ANR in com.example",
    ]
    evs = list(parse(lines))
    assert [e.fmt for e in evs] == ["json", "access", "text", "syslog", "logfmt", "logcat"]
    assert [e.level for e in evs] == ["ERROR", "ERROR", "WARN", "ERROR", "INFO", "ERROR"]  # "Failed password" infers ERROR
    assert evs[0].source == "api" and evs[0].message == "db down"
    assert evs[1].fields["status"] == 503
    assert all(e.ts is not None for e in evs)


def test_stack_trace_folds_into_event():
    lines = [
        "2026-01-01 10:00:00 ERROR Failed to save",
        "java.lang.IllegalStateException: nope",
        "\tat a.B.c(B.java:1)",
        "\tat a.B.d(B.java:2)",
        "2026-01-01 10:00:01 INFO next",
    ]
    evs = list(parse(lines))
    assert len(evs) == 2
    assert evs[0].extra_lines and evs[0].extra_lines[0].startswith("java.lang")
    assert evs[1].line_no == 5


def test_python_traceback_folds():
    lines = ["2026-01-01 10:00:00 ERROR boom", "Traceback (most recent call last):", '  File "x.py", line 1, in <module>', "ZeroDivisionError: division by zero"]
    assert len(list(parse(lines))) == 1


def test_mask_groups_variable_parts():
    a = mask("Timeout after 3012ms for user 8812 at 10.0.0.4:5432")
    b = mask("Timeout after 45ms for user 7 at 192.168.1.9:6379")
    assert a == b == "Timeout after <DUR> for user <NUM> at <IP>"
    assert mask("failed job-1: JavaScript heap out of memory") == "failed job-<NUM>: JavaScript heap out of memory"


def test_clusters_merge_and_rank():
    text = "\n".join(
        [f"2026-01-01 10:00:{i:02d} INFO user {i} logged in from web" for i in range(20)]
        + [f"2026-01-01 10:01:{i:02d} ERROR payment {i} declined by bank-{i % 3}" for i in range(5)]
    )
    d = analyze_text(text)["digest"]
    assert d["clusters"][0]["level"] == "ERROR" and d["clusters"][0]["count"] == 5
    assert d["clusters"][1]["count"] == 20
    assert len(d["clusters"]) == 2


def test_levels_never_merge_into_one_cluster():
    d = analyze_text("\n".join(['1.1.1.1 - - [01/Jan/2026:10:00:00 +0000] "GET /a/b HTTP/1.1" 200 1 "-" "x"'] * 5
                               + ['1.1.1.1 - - [01/Jan/2026:10:00:01 +0000] "GET /a/b HTTP/1.1" 502 1 "-" "x"'] * 2
                               + ['1.1.1.1 - - [01/Jan/2026:10:00:02 +0000] "GET /a/b HTTP/1.1" 401 1 "-" "x"',
                                  '1.1.1.1 - - [01/Jan/2026:10:00:02 +0000] "GET /a/b HTTP/1.1" 404 1 "-" "x"']))["digest"]
    templates = sorted(c["template"] for c in d["clusters"])
    assert templates == ["GET <PATH> -> 200", "GET <PATH> -> 401", "GET <PATH> -> 404", "GET <PATH> -> 502"]


def test_checkout_sample_digest(sample):
    d = analyze_text(sample("checkout-incident.log"), filename="checkout-incident.log")["digest"]
    assert d["health"] == "critical"
    keys = [s["key"] for s in d["signals"]]
    assert keys[:2] == ["disk", "timeouts"] and "database" in keys
    assert "auth" not in keys  # order numbers like 401234 must not look like HTTP 401
    assert d["firstError"]["line"] > 1000
    assert [s["t"] for s in d["spikes"]] == ["2026-11-12T09:17"], "the step change at 09:17 is the onset"
    assert d["stackTraces"] == d["clusters"][0]["count"]
    top = d["clusters"][0]
    assert "Failed to persist order" in top["template"] and "No space left on device" in top["trace"][0]


def test_nginx_sample_http_section(sample):
    d = analyze_text(sample("nginx-502.log"))["digest"]
    assert d["http"]["status"]["5xx"] == 146
    assert any(r["route"].startswith("GET /api") for r in d["http"]["top5xx"])
    assert {s["key"] for s in d["signals"]} >= {"connectivity", "auth"}


def test_json_sample_memory(sample):
    d = analyze_text(sample("worker-oom.jsonl"))["digest"]
    assert d["file"]["formats"] == {"json": d["file"]["events"]}
    assert d["levels"]["FATAL"] == 3
    assert d["signals"][0]["key"] == "memory"


def test_digest_is_deterministic(sample):
    t = sample("checkout-incident.log")
    assert analyze_text(t)["digest"] == analyze_text(t)["digest"]


def test_empty_and_blank():
    assert analyze_lines([])["digest"]["file"]["events"] == 0
    assert analyze_lines(["", "   "])["digest"]["file"]["events"] == 0


def test_untimestamped_lines():
    d = analyze_text("ERROR something broke\nINFO fine\nplain line")["digest"]
    assert d["levels"]["ERROR"] == 1 and d["window"]["start"] is None and d["timeline"]["points"] == []


def test_parse_line_level_words():
    assert parse_line("[2026-01-01 10:00:00] CRITICAL: disk gone", 1).level == "FATAL"
    assert parse_line("2026-01-01T10:00:00Z [warning] hmm", 1).level == "WARN"


def test_naive_timestamps_inherit_file_offset():
    evs = list(parse([
        '1.1.1.1 - - [12/Nov/2026:18:38:00 +0530] "GET /a HTTP/1.1" 502 1 "-" "x"',
        "2026/11/12 18:38:01 [error] 31#31: *9 connect() failed (111: Connection refused) while connecting to upstream",
    ]))
    assert evs[1].ts.isoformat() == "2026-11-12T18:38:01+05:30"
    assert (evs[1].ts - evs[0].ts).total_seconds() == 1
    assert list(parse(["2026-01-01 10:00:00 INFO x"]))[0].ts.utcoffset().total_seconds() == 0


def test_health_needs_more_than_a_couple_of_errors():
    small = analyze_text("2026-01-01 10:00:00 ERROR boom\n2026-01-01 10:00:01 WARN slow\n2026-01-01 10:00:02 INFO ok", filename="s.log")["digest"]
    assert small["health"] == "degraded"
    many = analyze_text("\n".join(f"2026-01-01 10:00:{i:02d} ERROR boom {i}" for i in range(6)), filename="m.log")["digest"]
    assert many["health"] == "critical"
