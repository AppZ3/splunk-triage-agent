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
