import json
import anthropic


_PROMPT = (
    "Classify this security alert evidence. "
    "Return ONLY valid JSON with keys: "
    "severity (Critical or High or Medium or Low), "
    "attack_category (string), "
    "confidence (integer 0-100), "
    "summary (2-3 sentences). "
    "Evidence: {evidence}"
)


async def classify(splunk_client, evidence: dict) -> dict:
    evidence_text = json.dumps(evidence, default=str)[:2000]
    # SPL single-quote escape: '' means literal '
    spl_evidence = evidence_text.replace("'", "''")
    spl_prompt = _PROMPT.format(evidence="$evidence$").replace("'", "''")

    spl = (
        "| makeresults "
        f"| eval evidence='{spl_evidence}' "
        f"| genaigenerate model=foundation-sec prompt='{spl_prompt}' "
        "| table genaigenerate_response"
    )

    try:
        rows = await splunk_client.run_query(spl, "-1m", "now")
        raw = rows[0].get("genaigenerate_response", "") if rows else ""
        if raw:
            result = json.loads(raw)
            result["model_used"] = "foundation-sec-1.1"
            return result
    except Exception:
        pass

    return await _claude_fallback(evidence_text)


async def _claude_fallback(evidence_text: str) -> dict:
    client = anthropic.Anthropic()
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=512,
        messages=[{"role": "user", "content": _PROMPT.format(evidence=evidence_text)}]
    )
    result = json.loads(response.content[0].text)
    result["model_used"] = "claude-sonnet-4-6 (fallback)"
    return result
