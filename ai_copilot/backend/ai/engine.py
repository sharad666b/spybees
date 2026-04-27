import json
import httpx
from config import settings
from ai.prompts import (
    SYSTEM_PROMPT,
    INTENT_DETECTION_PROMPT,
    COMMAND_PARSE_PROMPT,
    TRUE_POSITIVE_FILTER_PROMPT,
    SUMMARY_PROMPT,
)


class OllamaEngine:
    def __init__(self):
        self.base = settings.OLLAMA_URL
        self.model = settings.OLLAMA_MODEL
        self._client = httpx.AsyncClient(timeout=180.0)

    # ── internal helpers ────────────────────────────────────────────────────

    async def _chat(self, messages: list[dict], temperature: float = 0.3) -> str:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": temperature, "num_predict": 2048},
        }
        r = await self._client.post(f"{self.base}/api/chat", json=payload)
        r.raise_for_status()
        return r.json()["message"]["content"]

    async def _chat_stream(self, messages: list[dict]):
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": True,
            "options": {"temperature": 0.4, "num_predict": 2048},
        }
        async with self._client.stream("POST", f"{self.base}/api/chat", json=payload) as r:
            async for line in r.aiter_lines():
                if line.strip():
                    data = json.loads(line)
                    if not data.get("done"):
                        yield data["message"]["content"]

    def _extract_json(self, text: str, array: bool = False) -> dict | list | None:
        """Extract first JSON object or array from freeform text."""
        try:
            if array:
                start, end = text.index("["), text.rindex("]") + 1
            else:
                start, end = text.index("{"), text.rindex("}") + 1
            return json.loads(text[start:end])
        except (ValueError, json.JSONDecodeError):
            return [] if array else {}

    # ── public API ──────────────────────────────────────────────────────────

    async def detect_intent(self, message: str) -> str:
        prompt = INTENT_DETECTION_PROMPT.format(message=message)
        result = await self._chat([{"role": "user", "content": prompt}], temperature=0.0)
        result = result.strip().lower()
        valid = {"scan_command", "security_question", "analysis_request"}
        return result if result in valid else "security_question"

    async def parse_scan_command(self, command: str) -> dict:
        prompt = COMMAND_PARSE_PROMPT.format(command=command)
        result = await self._chat([{"role": "user", "content": prompt}], temperature=0.0)
        parsed = self._extract_json(result)
        if not parsed:
            return {"tools": ["nmap"], "targets": [], "scan_type": "port"}
        return parsed

    async def filter_true_positives(self, findings: list[dict]) -> list[dict]:
        if not findings:
            return []
        # Batch in chunks of 20 to stay within token limits
        results = []
        for i in range(0, len(findings), 20):
            chunk = findings[i : i + 20]
            prompt = TRUE_POSITIVE_FILTER_PROMPT.format(
                findings_json=json.dumps(chunk, indent=2)
            )
            raw = await self._chat([{"role": "user", "content": prompt}], temperature=0.1)
            parsed = self._extract_json(raw, array=True)
            if isinstance(parsed, list):
                results.extend(parsed)
        return results

    async def generate_summary(self, findings: list[dict]) -> str:
        top50 = findings[:50]
        from ai.prompts import SUMMARY_PROMPT
        prompt = SUMMARY_PROMPT.format(findings_json=json.dumps(top50, indent=2))
        return await self._chat([{"role": "user", "content": prompt}], temperature=0.3)

    async def chat_stream(self, user_message: str, history: list[dict]):
        messages = [{"role": "system", "content": SYSTEM_PROMPT}]
        for h in history[-10:]:
            messages.append({"role": h["role"], "content": h["content"]})
        messages.append({"role": "user", "content": user_message})
        async for chunk in self._chat_stream(messages):
            yield chunk

    async def available_models(self) -> list[str]:
        try:
            r = await self._client.get(f"{self.base}/api/tags", timeout=5)
            return [m["name"] for m in r.json().get("models", [])]
        except Exception:
            return []


ai_engine = OllamaEngine()
