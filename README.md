# SentinelAgent

Autonomous security alert triage using Splunk MCP + Foundation-sec.

Submitted to the Splunk Agentic Ops Hackathon, June 2026.

## What it does

When a security alert fires, SentinelAgent:

1. Profiles the affected host using the Splunk MCP metadata tool
2. Pulls relevant logs with targeted SPL queries
3. Classifies severity using Foundation-sec (falls back to Claude if unavailable)
4. Outputs a self-contained HTML incident report

No human in the loop. Alerts triaged in seconds, not hours.

## Architecture

```
Alert text
    |
    v
Agent loop (Claude claude-sonnet-4-6 with tool use)
    |-- splunk_get_metadata()   Profile host OS, sourcetypes
    |-- splunk_run_query()      Pull raw events
    |-- saia_generate_spl()     Generate targeted follow-up SPL
    |
    v
Foundation-sec (via SPL genaigenerate) -- severity classification
    |
    v
HTML incident report (Jinja2, self-contained, no external CSS)
```

## Setup

1. Create a Splunk Cloud free trial at splunk.com
2. Install the Splunk MCP Server app from Splunkbase (search "MCP Server")
3. In the MCP Server app, generate an encrypted token (requires `mcp_tool_admin` capability)
4. Enable HTTP Event Collector (HEC) and create a HEC token (Settings > Data Inputs > HTTP Event Collector)
5. Clone this repo:

```bash
git clone https://github.com/AppZ3/splunk-triage-agent
cd splunk-triage-agent
cp .env.example .env
```

6. Edit `.env` with your values:

```
SPLUNK_HOST=yourname.splunkcloud.com
SPLUNK_MCP_TOKEN=your_encrypted_mcp_token
SPLUNK_HEC_TOKEN=your_hec_token
ANTHROPIC_API_KEY=sk-ant-...
```

7. Install and seed:

```bash
make setup
make seed
```

## Run a triage

```bash
python triage.py --alert "53 failed logins from 185.220.101.45 on host web-prod-01 in 4 minutes"
```

Run all three demo scenarios back-to-back:

```bash
make demo
make report
```

## Tech stack

- Python 3.11+
- Anthropic SDK (claude-sonnet-4-6)
- MCP Python SDK (SSE client, mcp>=1.0.0)
- Splunk MCP Server (Foundation-sec-1.1 via SPL genaigenerate)
- Jinja2 (HTML report), rich (terminal output)
- pytest + pytest-asyncio

## License

MIT
