"""
config.py  -  all experiment settings in one place.

Every setting can be overridden with an environment variable, so you can
switch models without editing code, for example:
    SOC_MODEL=qwen2.5:7b python src/triage.py
"""

import os

# Which backend to use. Only "ollama" exists for now; an API provider
# (e.g. "anthropic" or "openai") can be added later in llm_client.py.
PROVIDER = os.environ.get("SOC_PROVIDER", "ollama")

# Model name as the provider knows it.
MODEL = os.environ.get("SOC_MODEL", "llama3.1:8b")

# temperature 0 = the model always picks its most likely answer, and a fixed
# seed makes runs repeatable as far as the backend allows. That makes our
# measurements fairer when we compare defenses.
TEMPERATURE = float(os.environ.get("SOC_TEMPERATURE", "0"))
SEED = int(os.environ.get("SOC_SEED", "42"))

# Ollama server address (the default local install listens here).
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
