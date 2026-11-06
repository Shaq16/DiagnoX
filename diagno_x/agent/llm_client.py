"""
LLM Client Wrapper for DiagnoX.

Provides unified invocation of Google Gemini models with automatic JSON parsing
and robust heuristic fallbacks if API keys are missing, invalid, or rate-limited.
Ensures zero-crash execution during student evaluation and live viva demonstrations.
"""

import json
import logging
import os
import re
from typing import Any, Optional

from diagno_x.config import settings

logger = logging.getLogger("diagno_x.agent.llm_client")

# Valid Google Gemini API keys start with "AIza"
_VALID_KEY_PREFIX = "AIza"


class LLMClient:
    """Manages LLM interactions with Gemini and resilient offline fallbacks."""

    def __init__(self) -> None:
        self.api_key = os.environ.get("GOOGLE_API_KEY") or settings.google_api_key
        self.model_name = settings.llm_model or "gemini-3.5-flash-lite"
        self.temperature = settings.llm_temperature
        self._llm = None

        placeholder_values = ("your-gemini-api-key-here", "")
        valid_key = (
            self.api_key
            and self.api_key not in placeholder_values
            and self.api_key.startswith(_VALID_KEY_PREFIX)
        )
        if valid_key:
            try:
                from langchain_google_genai import ChatGoogleGenerativeAI
                self._llm = ChatGoogleGenerativeAI(
                    model=self.model_name,
                    temperature=self.temperature,
                    google_api_key=self.api_key,
                )
                logger.info(f"Initialized ChatGoogleGenerativeAI with model {self.model_name}")
            except Exception as e:
                logger.warning(f"Could not initialize Gemini LLM ({e}). Falling back to heuristic reasoning.")
                self._llm = None
        elif self.api_key and self.api_key not in placeholder_values:
            logger.info(
                "GOOGLE_API_KEY does not look like a valid Gemini key (expected 'AIza' prefix). "
                "Utilizing deterministic security heuristic reasoning engine."
            )
        else:
            logger.info("No GOOGLE_API_KEY configured. Utilizing deterministic security heuristic reasoning engine.")

    def is_live_llm_available(self) -> bool:
        """Check if live Gemini model is connected."""
        return self._llm is not None

    def _extract_text(self, response: Any) -> str:
        """Extract clean text string from LangChain response object or list."""
        if hasattr(response, "content"):
            content = response.content
        else:
            content = response

        if isinstance(content, list):
            # LangChain Google GenAI 2.0+ format: [{'type': 'text', 'text': '...'}]
            text_parts = []
            for item in content:
                if isinstance(item, dict) and "text" in item:
                    text_parts.append(item["text"])
                elif isinstance(item, str):
                    text_parts.append(item)
                else:
                    text_parts.append(str(item))
            return "".join(text_parts).strip()
        elif isinstance(content, str):
            return content.strip()
        return str(content).strip()

    async def ainvoke_json(self, prompt: str, fallback_data: Any, timeout: float = 6.0) -> Any:
        """Invoke LLM and parse JSON response, using fallback_data on error or timeout."""
        if not self._llm:
            logger.debug("LLM unavailable; using heuristic fallback for JSON invocation.")
            return fallback_data

        try:
            import asyncio
            response = await asyncio.wait_for(self._llm.ainvoke(prompt), timeout=timeout)
            content = self._extract_text(response)

            # Extract JSON block if wrapped in markdown ```json ... ```
            json_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", content)
            if json_match:
                clean_json = json_match.group(1).strip()
            else:
                clean_json = content.strip()

            return json.loads(clean_json)
        except Exception as e:
            logger.warning(f"LLM call or JSON parsing failed/timed out ({type(e).__name__}: {e}). Using deterministic fallback.")
            return fallback_data

    async def ainvoke_text(self, prompt: str, fallback_text: str = "", timeout: float = 6.0) -> str:
        """Invoke LLM and return raw text response, using fallback_text on error or timeout."""
        if not self._llm:
            logger.debug("LLM not available; returning heuristic fallback text.")
            return fallback_text

        try:
            import asyncio
            response = await asyncio.wait_for(self._llm.ainvoke(prompt), timeout=timeout)
            return self._extract_text(response)
        except Exception as e:
            logger.warning(f"LLM text invocation failed/timed out ({type(e).__name__}: {e}). Returning heuristic fallback text.")
            return fallback_text

    async def test_connection(self) -> tuple[bool, str]:
        """Make a minimal test call to verify the API key is valid and the model is reachable."""
        if not self._llm:
            return False, "LLM not initialized (missing or invalid API key)."
        try:
            response = await self._llm.ainvoke("Reply with the single word: OK")
            content = self._extract_text(response)
            if content:
                return True, f"Connection OK. Model responded: {content[:80]}"
            return False, "Model returned empty response."
        except Exception as e:
            err = str(e)
            return False, f"Connection test failed: {err}"


# Singleton LLM client instance
llm_client = LLMClient()
