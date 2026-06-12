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
