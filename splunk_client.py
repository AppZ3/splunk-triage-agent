import asyncio
import json

from mcp.client.sse import sse_client
from mcp import ClientSession

_MAX_RETRIES = 3
_RETRY_BASE = 1.0  # seconds


class SplunkClient:
    def __init__(self, host: str, token: str):
        self.url = f"https://{host}/services/mcp/v1/sse"
        self.headers = {"Authorization": f"Bearer {token}"}

    async def _call(self, tool_name: str, args: dict):
        last_exc = None
        for attempt in range(_MAX_RETRIES):
            try:
                async with sse_client(url=self.url, headers=self.headers) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        result = await session.call_tool(tool_name, args)
                        raw = result.content[0].text
                        return json.loads(raw)
            except Exception as exc:
                last_exc = exc
                if attempt < _MAX_RETRIES - 1:
                    await asyncio.sleep(_RETRY_BASE * (2 ** attempt))
        raise last_exc

    async def run_query(self, spl: str, earliest: str, latest: str) -> list:
        return await self._call(
            "splunk_run_query",
            {"spl": spl, "earliest": earliest, "latest": latest}
        )

    async def get_metadata(self, host: str) -> dict:
        return await self._call("splunk_get_metadata", {"host": host})

    async def get_indexes(self) -> list:
        return await self._call("splunk_get_indexes", {})

    async def generate_spl(self, question: str) -> str:
        result = await self._call("saia_generate_spl", {"question": question})
        return result if isinstance(result, str) else result.get("spl", str(result))
