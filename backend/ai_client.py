"""Free-tier AI API client for PARALLAX (Gemini 4 Hydrogen / 3.5 Flash-Lite + Groq/OpenRouter/Ollama hooks)."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

import httpx
from dotenv import dotenv_values, set_key

DEFAULT_MODELS = {
    "gemini": [
        "gemini-4-hydrogen",
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        "gemini-flash-lite-latest",
        "gemini-3-flash-preview",
        "gemini-3.5-flash",
    ],
    "groq": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"],
    "openrouter": ["meta-llama/llama-3.3-70b-instruct:free"],
    "ollama": ["llama3.2", "qwen2.5:7b"],
}


def mask_key(key: str) -> str:
    k = (key or "").strip()
    if not k:
        return ""
    if len(k) <= 10:
        return k[:2] + "..." + k[-2:]
    return f"{k[:7]}...{k[-4:]}"


def _extract_json_block(text: str) -> dict[str, Any]:
    raw = (text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        m = re.search(r"\{[\s\S]*\}", raw)
        if m:
            return json.loads(m.group(0))
        raise


class AIClient:
    def __init__(self, env_path: Path):
        self.env_path = env_path
        self.reload_config()

    def reload_config(self) -> None:
        vals = dotenv_values(self.env_path) if self.env_path.exists() else {}
        self.provider = (os.getenv("PARALLAX_AI_PROVIDER") or vals.get("PARALLAX_AI_PROVIDER") or "gemini").strip().lower()
        raw_model = (os.getenv("PARALLAX_AI_MODEL") or vals.get("PARALLAX_AI_MODEL") or "gemini-3.5-flash-lite").strip()
        # Automatically upgrade retired gemini-2.5-flash strings to live supported model
        if raw_model == "gemini-2.5-flash":
            raw_model = "gemini-3.5-flash-lite"
        self.model = raw_model
        raw_synth = (os.getenv("PARALLAX_AI_SYNTHESIS_MODEL") or vals.get("PARALLAX_AI_SYNTHESIS_MODEL") or "gemini-4-hydrogen").strip()
        if raw_synth == "gemini-2.5-flash":
            raw_synth = "gemini-4-hydrogen"
        self.synthesis_model = raw_synth
        self.api_key = (os.getenv("PARALLAX_AI_KEY") or vals.get("PARALLAX_AI_KEY") or "").strip()
        self.offline_only = False

    def update_config(
        self,
        provider: str | None = None,
        model: str | None = None,
        synthesis_model: str | None = None,
        api_key: str | None = None,
        offline_only: bool | None = None,
    ) -> dict[str, Any]:
        if provider:
            self.provider = provider.strip().lower()
            os.environ["PARALLAX_AI_PROVIDER"] = self.provider
            if self.env_path.exists():
                set_key(str(self.env_path), "PARALLAX_AI_PROVIDER", self.provider)
        if model:
            self.model = "gemini-3.5-flash-lite" if model.strip() == "gemini-2.5-flash" else model.strip()
            os.environ["PARALLAX_AI_MODEL"] = self.model
            if self.env_path.exists():
                set_key(str(self.env_path), "PARALLAX_AI_MODEL", self.model)
        if synthesis_model:
            self.synthesis_model = "gemini-4-hydrogen" if synthesis_model.strip() == "gemini-2.5-flash" else synthesis_model.strip()
            os.environ["PARALLAX_AI_SYNTHESIS_MODEL"] = self.synthesis_model
            if self.env_path.exists():
                set_key(str(self.env_path), "PARALLAX_AI_SYNTHESIS_MODEL", self.synthesis_model)
        if api_key is not None and api_key.strip() and "..." not in api_key:
            self.api_key = api_key.strip()
            os.environ["PARALLAX_AI_KEY"] = self.api_key
            if self.env_path.exists():
                set_key(str(self.env_path), "PARALLAX_AI_KEY", self.api_key)
        if offline_only is not None:
            self.offline_only = bool(offline_only)
        return self.status()

    def status(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "synthesis_model": self.synthesis_model,
            "has_key": bool(self.api_key),
            "masked_key": mask_key(self.api_key),
            "offline_only": self.offline_only,
            "available_models": DEFAULT_MODELS.get(self.provider, []),
        }

    def _effective_model(self, task_role: str = "classification", model_override: str | None = None) -> str:
        if model_override:
            return model_override.strip()
        if self.provider == "gemini" and task_role in ("synthesis", "chat"):
            return self.synthesis_model or "gemini-4-hydrogen"
        return self.model

    def _gemini_candidates(self, primary_model: str, task_role: str = "classification") -> list[str]:
        if task_role in ("synthesis", "chat"):
            base = [primary_model, self.model, "gemini-3.5-flash-lite", "gemini-3.1-flash-lite", "gemini-flash-lite-latest", "gemini-3-flash-preview", "gemini-4-hydrogen"]
        else:
            base = [primary_model, "gemini-3.5-flash-lite", "gemini-3.1-flash-lite", "gemini-flash-lite-latest", "gemini-3-flash-preview", "gemini-4-hydrogen"]
        seen: set[str] = set()
        out: list[str] = []
        for m in base:
            ms = (m or "").strip()
            if ms and ms not in seen and ms != "gemini-2.5-flash":
                seen.add(ms)
                out.append(ms)
        return out

    def _run_gemini_with_fallback(
        self,
        primary_model: str,
        task_role: str,
        call_fn: Callable[[Any, str], Any],
    ) -> tuple[Any, str]:
        from google import genai
        from google.genai import types

        candidates = self._gemini_candidates(primary_model, task_role=task_role)
        last_err: Exception | None = None

        for idx, model_name in enumerate(candidates):
            timeout_ms = 24000 if (idx == 0 and model_name == "gemini-4-hydrogen") else 45000
            client = genai.Client(
                api_key=self.api_key,
                http_options=types.HttpOptions(timeout=timeout_ms, api_version="v1beta"),
            )
            max_tries = 1 if (idx == 0 and model_name == "gemini-4-hydrogen") else 2
            for attempt in range(max_tries):
                try:
                    return call_fn(client, model_name), model_name
                except Exception as exc:
                    last_err = exc
                    msg = str(exc)
                    if any(code in msg for code in ("404", "NOT_FOUND")):
                        break
                    if attempt < max_tries - 1 and any(code in msg for code in ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED", "timed out", "Timeout")):
                        time.sleep(0.6)
                        continue
                    break
        raise RuntimeError(f"Gemini call failed across fallback chain ({', '.join(candidates[:3])}): {last_err}")

    def chat_json(
        self,
        system_prompt: str,
        user_prompt: str,
        task_role: str = "classification",
        model_override: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        if self.offline_only:
            raise RuntimeError("Offline-only mode enabled")
        if self.provider != "ollama" and not self.api_key:
            raise RuntimeError("No AI API key configured")

        t0 = time.perf_counter()
        target_model = self._effective_model(task_role=task_role, model_override=model_override)
        if self.provider == "gemini":
            from google.genai import types

            def _do(client: Any, model_name: str) -> dict[str, Any]:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=user_prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=system_prompt,
                        response_mime_type="application/json",
                        temperature=0.2,
                    ),
                )
                return _extract_json_block(resp.text or "{}")

            data, used_model = self._run_gemini_with_fallback(target_model, task_role, _do)
        elif self.provider == "groq":
            data, used_model = self._call_openai_compat(
                "https://api.groq.com/openai/v1/chat/completions", system_prompt, user_prompt, target_model
            )
        elif self.provider == "openrouter":
            data, used_model = self._call_openai_compat(
                "https://openrouter.ai/api/v1/chat/completions", system_prompt, user_prompt, target_model
            )
        elif self.provider == "ollama":
            data, used_model = self._call_ollama_json(system_prompt, user_prompt, target_model)
        else:
            raise RuntimeError(f"Unsupported provider: {self.provider}")

        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return data, {"provider": self.provider, "model": used_model, "latency_ms": latency_ms}

    def chat_text_turn(
        self,
        system_prompt: str,
        messages: list[dict[str, str]],
        temperature: float = 0.1,
        task_role: str = "chat",
        model_override: str | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Multi-turn conversational text inference at low temperature for grounded Q&A & decoding."""
        if self.offline_only:
            raise RuntimeError("Offline-only mode is enabled. Disable offline mode in 05 AI & Diagnostics to use Chat with Gemini.")
        if self.provider != "ollama" and not self.api_key:
            raise RuntimeError("No AI API key configured. Add a Gemini API key in 05 AI & Diagnostics first.")

        t0 = time.perf_counter()
        used_model = self._effective_model(task_role=task_role, model_override=model_override)
        text_out = ""

        if self.provider == "gemini":
            from google.genai import types

            contents = [
                types.Content(
                    role="model" if m.get("role") == "assistant" else "user",
                    parts=[types.Part.from_text(text=str(m.get("content") or ""))],
                )
                for m in messages
            ]

            def _do(client: Any, model_name: str) -> str:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=contents,
                    config=types.GenerateContentConfig(
                        system_instruction=system_prompt,
                        temperature=temperature,
                    ),
                )
                txt = (resp.text or "").strip()
                if not txt:
                    raise RuntimeError("Empty model response")
                return txt

            text_out, used_model = self._run_gemini_with_fallback(used_model, task_role, _do)
        elif self.provider in ("groq", "openrouter"):
            endpoint = (
                "https://api.groq.com/openai/v1/chat/completions"
                if self.provider == "groq"
                else "https://openrouter.ai/api/v1/chat/completions"
            )
            headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
            payload = {
                "model": used_model,
                "messages": [{"role": "system", "content": system_prompt}, *messages],
                "temperature": temperature,
            }
            r = httpx.post(endpoint, headers=headers, json=payload, timeout=35.0)
            r.raise_for_status()
            text_out = r.json()["choices"][0]["message"]["content"].strip()
        elif self.provider == "ollama":
            payload = {
                "model": used_model,
                "messages": [{"role": "system", "content": system_prompt}, *messages],
                "stream": False,
                "options": {"temperature": temperature},
            }
            r = httpx.post("http://127.0.0.1:11434/api/chat", json=payload, timeout=45.0)
            r.raise_for_status()
            text_out = r.json()["message"]["content"].strip()
        else:
            raise RuntimeError(f"Unsupported provider: {self.provider}")

        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return text_out, {"provider": self.provider, "model": used_model, "latency_ms": latency_ms}

    def analyze_image(
        self,
        image_path: Path,
        prompt: str,
        mime_type: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Run multimodal vision analysis on an image via Gemini (fallback chain preserved)."""
        if self.offline_only:
            raise RuntimeError("Offline-only mode enabled")
        if self.provider != "gemini":
            raise RuntimeError(f"Vision inspection requires provider='gemini' (current={self.provider})")
        if not self.api_key:
            raise RuntimeError("No AI API key configured")

        import mimetypes
        from google.genai import types

        raw_bytes = image_path.read_bytes()
        guessed_mime = mime_type or mimetypes.guess_type(str(image_path))[0] or "image/jpeg"
        t0 = time.perf_counter()

        def _do(client: Any, model_name: str) -> dict[str, Any]:
            resp = client.models.generate_content(
                model=model_name,
                contents=[
                    types.Part.from_bytes(data=raw_bytes, mime_type=guessed_mime),
                    prompt,
                ],
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.1,
                ),
            )
            return _extract_json_block(resp.text or "{}")

        data, used_model = self._run_gemini_with_fallback(self.model, "classification", _do)
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return data, {"provider": self.provider, "model": used_model, "latency_ms": latency_ms}

    def _call_openai_compat(self, endpoint: str, system_prompt: str, user_prompt: str, model_name: str) -> tuple[dict[str, Any], str]:
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        payload = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.2,
        }
        r = httpx.post(endpoint, headers=headers, json=payload, timeout=30.0)
        r.raise_for_status()
        content = r.json()["choices"][0]["message"]["content"]
        return _extract_json_block(content), model_name

    def _call_ollama_json(self, system_prompt: str, user_prompt: str, model_name: str) -> tuple[dict[str, Any], str]:
        payload = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "format": "json",
            "stream": False,
        }
        r = httpx.post("http://127.0.0.1:11434/api/chat", json=payload, timeout=45.0)
        r.raise_for_status()
        content = r.json()["message"]["content"]
        return _extract_json_block(content), model_name

    def test_connection(self) -> dict[str, Any]:
        try:
            data, meta = self.chat_json(
                "Return strict JSON only.",
                'Return {"status":"connected","service":"parallax"}',
                task_role="classification",
            )
            return {"ok": True, "response": data, **meta}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "provider": self.provider, "model": self.model}
