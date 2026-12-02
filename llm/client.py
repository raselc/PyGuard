import requests
import json
import time
import logging
from typing import Dict, Any

# Configure basic logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class LLMClient:
    def __init__(self, base_url: str = "http://localhost:1234/v1", model: str = "local-model", api_key: str = "not-needed"):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key

    def verify_finding(self, system_prompt: str, user_prompt: str, retries: int = 3, delay: int = 2) -> Dict[Any, Any]:
        """
        Sends a prompt to the LLM and attempts to parse its JSON response.
        """
        last_error = ""
        
        for attempt in range(1, retries + 1):
            try:
                payload = {
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt}
                    ],
                    "temperature": 0.0,
                }
                
                # We removed "response_format" because many local servers (like LM Studio)
                # do not support the OpenAI "json_object" parameter and return 400 Bad Request.
                # Instead, we rely on the System Prompt to enforce JSON.

                response = requests.post(
                    f"{self.base_url}/chat/completions",
                    json=payload,
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
                    timeout=6000
                )
                
                if response.status_code != 200:
                    logger.warning(f"Attempt {attempt} failed with Status {response.status_code}: {response.text}")
                    raise Exception(f"HTTP {response.status_code}")

                data = response.json()
                content = data['choices'][0]['message']['content']
                
                # Robust JSON parsing: strip markdown code blocks if present
                clean_content = content.strip()
                if clean_content.startswith("```json"):
                    clean_content = clean_content[7:]
                if clean_content.endswith("```"):
                    clean_content = clean_content[:-3]
                
                return json.loads(clean_content.strip())

            except Exception as e:
                last_error = str(e)
                logger.warning(f"Attempt {attempt} failed: {e}. Retrying in {delay}s...")
                if attempt < retries:
                    time.sleep(delay)
                else:
                    logger.error(f"All {retries} attempts failed. Last error: {last_error}")

        return {
            "status": "failed_to_verify",
            "reasoning": f"LLM failed to respond after {retries} attempts. Error: {last_error}",
            "score": 0.0,
            "mitigation": "Verification unavailable due to connection error."
        }
