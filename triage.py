import argparse
import asyncio
import json
from datetime import datetime, timezone

import anthropic
from rich.console import Console

import config
from splunk_client import SplunkClient
from foundation_sec import classify
from report import render

console = Console()

TOOLS = [
    {
        "name": "splunk_run_query",
        "description": "Execute a SPL search against the Splunk index and return results. Use for pulling events, counts, and raw log data.",
        "input_schema": {
            "type": "object",
            "properties": {
                "spl": {"type": "string", "description": "The SPL search string"},
                "earliest": {"type": "string", "description": "Earliest time e.g. -30m, -1h, -24h"},
                "latest": {"type": "string", "description": "Latest time, use 'now' for current"}
            },
            "required": ["spl", "earliest", "latest"]
        }
    },
    {
        "name": "splunk_get_metadata",
        "description": "Get metadata about a host: OS, sourcetypes, first/last seen. Use this first to profile any host mentioned in the alert.",
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Hostname to profile"}
            },
            "required": ["host"]
        }
    },
    {
        "name": "saia_generate_spl",
        "description": "Convert a natural language question into SPL. Use when you need a targeted follow-up query.",
        "input_schema": {
            "type": "object",
            "properties": {
                "question": {"type": "string", "description": "Plain English description of what to search for"}
            },
            "required": ["question"]
        }
    }
]

SYSTEM_PROMPT = (
    "You are a security analyst investigating a Splunk alert. "
    "Use the available tools to profile affected hosts, pull relevant logs, and understand the scope of the incident. "
    "Start with splunk_get_metadata on any host mentioned, then pull raw events. "
    "Use saia_generate_spl to generate targeted follow-up queries. "
    "Stop when you have enough evidence to assess severity and recommend specific actions. "
    "Do not exceed 10 tool calls total."
)


async def _dispatch(splunk: SplunkClient, tool_name: str, tool_input: dict) -> str:
    if tool_name == "splunk_run_query":
        result = await splunk.run_query(
            tool_input["spl"], tool_input["earliest"], tool_input["latest"]
        )
    elif tool_name == "splunk_get_metadata":
        result = await splunk.get_metadata(tool_input["host"])
    elif tool_name == "saia_generate_spl":
        result = await splunk.generate_spl(tool_input["question"])
    else:
        result = {"error": f"Unknown tool: {tool_name}"}
    return json.dumps(result, default=str)


async def run_triage(alert: str) -> dict:
    splunk = SplunkClient(config.SPLUNK_HOST, config.SPLUNK_MCP_TOKEN)
    ant = anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY)

    messages = [{"role": "user", "content": f"Investigate this security alert: {alert}"}]
    queries_run: list[str] = []
    host_profile: dict = {}
    events: list[dict] = []
    query_count = 0
    response = None

    console.print(f"\n[bold cyan]SentinelAgent[/bold cyan] -- {alert}\n")

    while query_count < 10:
        response = ant.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=4096,
            system=SYSTEM_PROMPT,
            tools=TOOLS,
            messages=messages
        )

        if response.stop_reason == "end_turn":
            break

        tool_results = []
        for block in response.content:
            if block.type != "tool_use":
                continue

            query_count += 1
            console.print(
                f"  [dim][{query_count:02d}][/dim] [yellow]{block.name}[/yellow] "
                f"{json.dumps(block.input)[:80]}"
            )

            result_str = await _dispatch(splunk, block.name, block.input)
            result_data = json.loads(result_str)

            if block.name == "splunk_get_metadata" and isinstance(result_data, dict):
                host_profile = result_data
            elif block.name == "splunk_run_query":
                queries_run.append(block.input.get("spl", ""))
                if isinstance(result_data, list):
                    events.extend(result_data[:5])

            tool_results.append({
                "type": "tool_result",
                "tool_use_id": block.id,
                "content": result_str
            })

        messages.append({"role": "assistant", "content": response.content})
        messages.append({"role": "user", "content": tool_results})

    classification = await classify(splunk, {
        "host_profile": host_profile, "events": events, "alert": alert
    })

    final_text = "Investigation complete."
    if response is not None:
        final_text = next(
            (b.text for b in response.content if hasattr(b, "text")),
            final_text
        )

    return {
        "alert": alert,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "host_profile": host_profile,
        "events": events,
        "timeline": _build_timeline(events),
        "classification": classification,
        "recommendations": _recommendations(classification),
        "queries_run": queries_run,
        "summary": final_text
    }


def _build_timeline(events: list) -> list:
    timeline = []
    for ev in sorted(events, key=lambda e: e.get("_time", "")):
        t = ev.get("_time", "unknown time")
        code = ev.get("EventCode") or ev.get("event_type") or "event"
        src = ev.get("Source_Network_Address") or ev.get("src_ip") or ""
        line = f"{t} -- EventCode {code}" + (f" from {src}" if src else "")
        timeline.append(line)
    return timeline or ["No timestamped events found in queried window"]


def _recommendations(classification: dict) -> list:
    cat = classification.get("attack_category", "").lower()
    sev = classification.get("severity", "Low")
    if "brute" in cat or "login" in cat:
        return [
            "Block the source IP at the perimeter firewall",
            "Check for successful logins from the same IP in the same window",
            "Review and tighten account lockout policy",
            "Rotate credentials for any accounts targeted"
        ]
    if "process" in cat or "execution" in cat or "shell" in cat:
        return [
            "Isolate the affected host from the network immediately",
            "Capture a memory dump before any further changes",
            "Review the full parent-child process tree in Sysmon logs",
            "Check for lateral movement originating from that host"
        ]
    if "exfil" in cat or "transfer" in cat or "data" in cat:
        return [
            "Block outbound traffic to the destination IP at the firewall",
            "Identify what data was transferred using DLP tools",
            "Check for other hosts communicating with the same destination",
            "Notify data protection officer if PII may be involved"
        ]
    return [
        f"Escalate to Tier 2 analyst -- severity assessed as {sev}",
        "Preserve all relevant Splunk indexes for forensic review",
        "Check for related alerts in the same 24-hour window",
        "Run a broader host sweep for similar indicators"
    ]


async def main():
    parser = argparse.ArgumentParser(description="SentinelAgent -- autonomous alert triage")
    parser.add_argument("--alert", required=True, help="Alert description to investigate")
    parser.add_argument("--output", default="output/incident_report.html", help="HTML output path")
    args = parser.parse_args()

    findings = await run_triage(args.alert)
    render(findings, args.output)

    sev = findings["classification"]["severity"]
    model = findings["classification"]["model_used"]
    console.print(f"\n[bold green]Report saved:[/bold green] {args.output}")
    console.print(f"Severity: [bold]{sev}[/bold]  |  Model: {model}")


if __name__ == "__main__":
    asyncio.run(main())
