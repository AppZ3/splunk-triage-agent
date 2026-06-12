import json
import pytest
from unittest.mock import AsyncMock, MagicMock, patch


# ---------------------------------------------------------------------------
# SplunkClient tests
# ---------------------------------------------------------------------------

@pytest.fixture
def mock_session():
    s = AsyncMock()
    s.initialize = AsyncMock()
    s.call_tool = AsyncMock()
    return s


def _wire_sse_mocks(mock_sse, mock_cs, mock_session):
    """Patch sse_client and ClientSession to inject mock_session."""
    rw = (AsyncMock(), AsyncMock())
    mock_sse.return_value.__aenter__ = AsyncMock(return_value=rw)
    mock_sse.return_value.__aexit__ = AsyncMock(return_value=False)
    mock_cs.return_value.__aenter__ = AsyncMock(return_value=mock_session)
    mock_cs.return_value.__aexit__ = AsyncMock(return_value=False)


async def test_run_query_calls_correct_tool(mock_session):
    mock_session.call_tool.return_value = MagicMock(
        content=[MagicMock(text='[{"count": "42"}]')]
    )
    with patch("splunk_client.sse_client") as mock_sse, \
         patch("splunk_client.ClientSession") as mock_cs:
        _wire_sse_mocks(mock_sse, mock_cs, mock_session)

        from splunk_client import SplunkClient
        client = SplunkClient("test.splunkcloud.com", "tok")
        result = await client.run_query("index=main | stats count", "-1h", "now")

    mock_session.call_tool.assert_called_once_with(
        "splunk_run_query",
        {"spl": "index=main | stats count", "earliest": "-1h", "latest": "now"}
    )
    assert result == [{"count": "42"}]


async def test_get_metadata_calls_correct_tool(mock_session):
    mock_session.call_tool.return_value = MagicMock(
        content=[MagicMock(text='{"os": "Windows", "sourcetypes": ["WinEventLog"]}')]
    )
    with patch("splunk_client.sse_client") as mock_sse, \
         patch("splunk_client.ClientSession") as mock_cs:
        _wire_sse_mocks(mock_sse, mock_cs, mock_session)

        from splunk_client import SplunkClient
        client = SplunkClient("test.splunkcloud.com", "tok")
        result = await client.get_metadata("web-prod-01")

    mock_session.call_tool.assert_called_once_with(
        "splunk_get_metadata", {"host": "web-prod-01"}
    )
    assert result == {"os": "Windows", "sourcetypes": ["WinEventLog"]}


async def test_generate_spl_returns_string(mock_session):
    mock_session.call_tool.return_value = MagicMock(
        content=[MagicMock(text='"index=wineventlog EventCode=4625 | stats count by src_ip"')]
    )
    with patch("splunk_client.sse_client") as mock_sse, \
         patch("splunk_client.ClientSession") as mock_cs:
        _wire_sse_mocks(mock_sse, mock_cs, mock_session)

        from splunk_client import SplunkClient
        client = SplunkClient("test.splunkcloud.com", "tok")
        result = await client.generate_spl("count failed logins by source IP")

    assert "EventCode" in result or isinstance(result, str)


# ---------------------------------------------------------------------------
# foundation_sec tests
# ---------------------------------------------------------------------------

async def test_classify_parses_foundation_sec_response():
    mock_splunk = AsyncMock()
    mock_splunk.run_query = AsyncMock(return_value=[{
        "genaigenerate_response": (
            '{"severity": "High", "attack_category": "Brute Force",'
            ' "confidence": 87, "summary": "Multiple failed logins detected."}'
        )
    }])

    from foundation_sec import classify
    result = await classify(mock_splunk, {"events": [{"EventCode": 4625}], "host": "web-prod-01"})

    assert result["severity"] == "High"
    assert result["attack_category"] == "Brute Force"
    assert result["confidence"] == 87
    assert result["model_used"] == "foundation-sec-1.1"


async def test_classify_falls_back_to_claude_on_empty_response():
    mock_splunk = AsyncMock()
    mock_splunk.run_query = AsyncMock(return_value=[{"genaigenerate_response": ""}])

    with patch("foundation_sec.anthropic.Anthropic") as mock_ant:
        mock_resp = MagicMock()
        mock_resp.content = [MagicMock(
            text='{"severity": "Medium", "attack_category": "Unknown",'
                 ' "confidence": 60, "summary": "Fallback classification."}'
        )]
        mock_ant.return_value.messages.create.return_value = mock_resp

        from foundation_sec import classify
        result = await classify(mock_splunk, {"events": [], "host": "web-prod-01"})

    assert result["model_used"] == "claude-sonnet-4-6 (fallback)"
    assert result["severity"] == "Medium"


async def test_classify_falls_back_on_query_exception():
    mock_splunk = AsyncMock()
    mock_splunk.run_query = AsyncMock(side_effect=Exception("MCP timeout"))

    with patch("foundation_sec.anthropic.Anthropic") as mock_ant:
        mock_resp = MagicMock()
        mock_resp.content = [MagicMock(
            text='{"severity": "Low", "attack_category": "Unknown",'
                 ' "confidence": 50, "summary": "Could not reach Foundation-sec."}'
        )]
        mock_ant.return_value.messages.create.return_value = mock_resp

        from foundation_sec import classify
        result = await classify(mock_splunk, {"events": [], "host": "x"})

    assert result["model_used"] == "claude-sonnet-4-6 (fallback)"


# ---------------------------------------------------------------------------
# report.py tests
# ---------------------------------------------------------------------------

SAMPLE_FINDINGS = {
    "alert": "53 failed logins from 185.220.101.45 on host web-prod-01 in 4 minutes",
    "timestamp": "2026-06-12T09:00:00Z",
    "host_profile": {
        "host": "web-prod-01",
        "os": "Windows Server 2019",
        "sourcetypes": ["WinEventLog:Security"]
    },
    "events": [
        {"EventCode": 4625, "Source_Network_Address": "185.220.101.45", "_time": "2026-06-12T08:58:00Z"}
    ],
    "timeline": [
        "2026-06-12T08:58:00Z -- EventCode 4625 from 185.220.101.45",
        "2026-06-12T09:01:59Z -- EventCode 4625 from 185.220.101.45 (53rd)"
    ],
    "classification": {
        "severity": "High",
        "attack_category": "Brute Force",
        "confidence": 87,
        "summary": "Multiple failed logins from a single external IP detected in a short window.",
        "model_used": "foundation-sec-1.1"
    },
    "recommendations": [
        "Block IP 185.220.101.45 at the perimeter firewall",
        "Check for any successful logins from the same IP",
        "Review and tighten account lockout policy",
        "Rotate credentials for accounts targeted"
    ],
    "queries_run": [
        "index=wineventlog host=web-prod-01 | head 100",
        "index=wineventlog EventCode=4625 | stats count by Source_Network_Address"
    ],
    "summary": "Investigation complete. High severity brute force detected."
}


def test_report_contains_key_fields(tmp_path):
    from report import render
    out = str(tmp_path / "report.html")
    html = render(SAMPLE_FINDINGS, out)
    assert "High" in html
    assert "Brute Force" in html
    assert "185.220.101.45" in html
    assert "foundation-sec-1.1" in html
    assert "87%" in html


def test_report_writes_valid_html(tmp_path):
    from report import render
    out = str(tmp_path / "report.html")
    render(SAMPLE_FINDINGS, out)
    content = open(out).read()
    assert content.startswith("<!DOCTYPE html>")
    assert content.count("<html") == 1
    assert "</html>" in content


def test_report_creates_parent_dir(tmp_path):
    from report import render
    out = str(tmp_path / "nested" / "dir" / "report.html")
    render(SAMPLE_FINDINGS, out)
    assert open(out).read().startswith("<!DOCTYPE html>")


# ---------------------------------------------------------------------------
# triage.py tests
# ---------------------------------------------------------------------------

async def test_agent_loop_dispatches_tool_and_returns_findings():
    alert = "5 failed logins from 1.2.3.4 on host test-host in 1 minute"
    classification = {
        "severity": "Low", "attack_category": "Brute Force",
        "confidence": 65, "summary": "Low-volume failed logins.",
        "model_used": "foundation-sec-1.1"
    }

    mock_splunk = AsyncMock()
    mock_splunk.get_metadata = AsyncMock(
        return_value={"host": "test-host", "os": "Linux", "sourcetypes": ["syslog"]}
    )
    mock_splunk.run_query = AsyncMock(return_value=[])

    tool_block = MagicMock()
    tool_block.type = "tool_use"
    tool_block.name = "splunk_get_metadata"
    tool_block.id = "tu_001"
    tool_block.input = {"host": "test-host"}

    end_block = MagicMock()
    end_block.type = "text"
    end_block.text = "Investigation complete. Low severity brute force detected."

    resp1 = MagicMock()
    resp1.stop_reason = "tool_use"
    resp1.content = [tool_block]

    resp2 = MagicMock()
    resp2.stop_reason = "end_turn"
    resp2.content = [end_block]

    with patch("triage.SplunkClient", return_value=mock_splunk), \
         patch("triage.classify", return_value=classification), \
         patch("triage.anthropic.Anthropic") as mock_ant:
        mock_ant.return_value.messages.create.side_effect = [resp1, resp2]

        from triage import run_triage
        findings = await run_triage(alert)

    assert findings["alert"] == alert
    assert findings["classification"]["severity"] == "Low"
    assert findings["host_profile"]["host"] == "test-host"
    assert "timestamp" in findings
    assert isinstance(findings["recommendations"], list)
