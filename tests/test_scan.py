from app.main import extract_json, level_of, scan, trim_logs

LOGS = """2026-12-06T08:04:02Z ERROR [api-7f9c] dial tcp 10.96.14.7:6379: connection refused
2026-12-06T08:04:09Z ERROR [api-7f9c] dial tcp 10.96.14.9:6379: connection refused
2026-12-06T08:05:03Z INFO  [kubelet] Back-off restarting failed container
2026-12-06T08:07:01Z FATAL [api-7f9c] max connections reached"""


def test_level_detection():
    assert level_of("x FATAL y") == "FATAL"
    assert level_of("just text") is None


def test_scan_groups_similar_errors():
    s = scan(LOGS)
    assert s["total"] == 4
    assert s["counts"]["ERROR"] >= 2 and s["counts"]["FATAL"] == 1
    assert s["top_patterns"][0]["count"] == 2  # same error, different IPs
    assert s["components"][0]["name"] == "api"


def test_trim_keeps_errors():
    big = "\n".join(["INFO ok"] * 5000 + ["ERROR boom"] + ["INFO ok"] * 5000)
    assert "ERROR boom" in trim_logs(big, 2000)


def test_extract_json_strips_noise():
    assert extract_json('Sure! {"a": 1} done')["a"] == 1
