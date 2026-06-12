import os
from dotenv import load_dotenv

load_dotenv()

SPLUNK_HOST = os.environ["SPLUNK_HOST"]
SPLUNK_MCP_TOKEN = os.environ["SPLUNK_MCP_TOKEN"]
SPLUNK_HEC_TOKEN = os.environ.get("SPLUNK_HEC_TOKEN", "")
ANTHROPIC_API_KEY = os.environ["ANTHROPIC_API_KEY"]

SPLUNK_MCP_URL = f"https://{SPLUNK_HOST}/services/mcp/v1/sse"
SPLUNK_HEC_URL = f"https://{SPLUNK_HOST}/services/collector/event"
