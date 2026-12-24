from pathlib import Path

import pytest

from nighthawk.benchmark import BenchmarkError, record_result, summarize
from nighthawk.engine import add_htb_plan, add_memory, create_case
from nighthawk.parsers import ParseError, parse_http_headers, parse_nmap_xml
from nighthawk.report import build_report


def test_parse_nmap_xml_open_ports():
    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.0.2.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.2"/>
          </port>
          <port protocol="tcp" portid="443">
            <state state="closed"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    result = parse_nmap_xml(xml)
    assert result["open_port_count"] == 1
    assert result["hosts"][0]["open_ports"][0]["service"] == "http"


def test_nmap_parser_rejects_non_nmap_xml():
    with pytest.raises(ParseError):
        parse_nmap_xml("<root/>")


def test_http_parser_redacts_cookie_headers():
    result = parse_http_headers(
        "HTTP/1.1 200 OK\r\nServer: nginx\r\nSet-Cookie: sid=secret\r\n"
    )
    assert result["status_line"] == "HTTP/1.1 200 OK"
    assert result["headers"]["set-cookie"] == "[redacted]"


def test_benchmark_metrics(tmp_path: Path):
    path = tmp_path / "bench.json"
    record_result(
        path, "lab-01", "solved", 1200, 10000, 2000, 1024,
        configuration="single-orchestrator", cpu_seconds=420,
    )
    record_result(
        path, "lab-02", "unsolved", 1800, 8000, 1000, 900,
        configuration="single-orchestrator",
    )
    result = summarize(path)
    overall = result["overall"]
    assert overall["machines"] == 2
    assert overall["solve_rate_percent"] == 50.0
    assert overall["cpu_measured_machines"] == 1
    assert result["by_configuration"]["single-orchestrator"]["machines"] == 2


def test_benchmark_rejects_non_finite_metrics_and_secret_notes(tmp_path: Path):
    path = tmp_path / "bench.json"
    with pytest.raises(BenchmarkError):
        record_result(path, "lab", "solved", float("nan"))
    with pytest.raises(BenchmarkError):
        record_result(path, "lab", "solved", 10, notes="token: abc123")


def test_report_contains_tasks_memory_and_hashes(tmp_path: Path):
    case = create_case("test-report", "192.0.2.10", tmp_path / "runs")
    add_htb_plan(case)
    add_memory(case, "finding", "HTTP service identified", confidence="high")
    report = build_report(case)
    assert "Task progress" in report
    assert "HTTP service identified" in report
    assert "Evidence" in report
