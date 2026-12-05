"""AI assistant: a short, prioritized action plan for one scan. Key: GROQ_API_KEY.

It is only called when the user presses the button in the dashboard.
What we send to Groq: the domain, the counts and the top findings (titles,
scores and reasons). No API keys and nothing else leaves the server.
The model is told to use only this data, so it cannot invent new findings.
"""
import requests

from app import config
from app.core.time_utils import now_utc, to_iso

URL = "https://api.groq.com/openai/v1/chat/completions"
MODEL = "openai/gpt-oss-120b"
TIMEOUT = 60
MAX_FINDINGS = 8
LANGUAGES = {"en": "English", "az": "Azerbaijani"}

SYSTEM_PROMPT = (
    "You are a security analyst assistant inside an external attack surface dashboard. "
    "Use ONLY the scan data you are given; never invent hosts, ports or CVEs. "
    "Write plain text only: no Markdown, no ** or #, no tables. Structure: "
    "1) Summary: two sentences about the overall risk. "
    "2) Top actions: at most 3 numbered actions, most urgent first, each naming the finding it fixes. "
    "3) Note: one sentence reminding that the data is passive and lookalike domains must be checked by a person."
)


class AssistantError(Exception):
    """The AI answer could not be made. `code` is shown to the user."""

    def __init__(self, code, message):
        """Keep the code and message."""
        super().__init__(message)
        self.code = code
        self.message = message


def describe_scan(results):
    """The scan as short text lines for the model."""
    lines = [
        f"Domain: {results['scan']['rootDomain']}",
        f"Assets: {len(results['assets'])}, services: {len(results['services'])}, "
        f"lookalike candidates: {len(results['lookalikes'])}, change alerts: {len(results['alerts'])}",
        "Findings, highest risk first:",
    ]
    for finding in results["findings"][:MAX_FINDINGS]:
        reasons = "; ".join(finding["reasons"][:3])
        lines.append(f"- [{finding['severity']} {finding['riskScore']}/100] {finding['title']}. {reasons}")
    if not results["findings"]:
        lines.append("- No findings.")
    return "\n".join(lines)


def ask_groq(messages, api_key):
    """Send the chat messages to Groq and return the answer text."""
    try:
        response = requests.post(
            URL,
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": MODEL, "messages": messages, "temperature": 0.2, "max_tokens": 900,
                  "reasoning_effort": "low"},
            timeout=TIMEOUT,
        )
    except requests.RequestException:
        raise AssistantError("AI_UNAVAILABLE", "The AI service could not be reached. Try again later.")
    if response.status_code == 429:
        raise AssistantError("AI_RATE_LIMITED", "The AI service is busy. Wait a minute and try again.")
    if response.status_code != 200:
        raise AssistantError("AI_FAILED", f"The AI service answered with HTTP {response.status_code}.")
    return response.json()["choices"][0]["message"]["content"].strip()


def summarize_scan(results, language="en"):
    """Build the messages from the scan and ask Groq. Returns the plan text."""
    api_key = config.get_api_key("GROQ_API_KEY")
    if api_key is None:
        raise AssistantError("AI_NOT_CONFIGURED", "Add GROQ_API_KEY to .env to use the AI assistant.")
    language_name = LANGUAGES.get(language, "English")
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT + f" Answer in {language_name}."},
        {"role": "user", "content": describe_scan(results)},
    ]
    return {"summary": ask_groq(messages, api_key), "model": MODEL, "generatedAt": to_iso(now_utc())}
