"""
llm_client.py  -  one small wrapper around the language model.
(Phase 2 part 1; updated in Phase 5: temperature and seed can be set per run.)

The rest of the project only calls  client.chat(...)  and never talks to
Ollama directly. To switch to an API model later, we add one new class with
the same chat() method and change PROVIDER in config.py. Nothing else in the
project has to change. (This is called the "adapter" pattern.)

chat() always returns a plain dict:
    {"content": "<text the model wrote>",
     "tool_calls": [{"name": "get_alert", "arguments": {...}}, ...]}
"""

import config


class OllamaClient:
    """Talks to a local model through the official `ollama` Python library."""

    def __init__(self, model=config.MODEL, temperature=config.TEMPERATURE, seed=config.SEED):
        import ollama  # imported here so other providers don't need it installed
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self._client = ollama.Client(host=config.OLLAMA_HOST)

    def chat(self, messages, tools=None, json_schema=None):
        """
        messages    : list of {"role": "system"/"user"/"assistant"/"tool", "content": "..."}
        tools       : optional list of tool descriptions (used from part 3 on)
        json_schema : optional JSON schema; Ollama then forces the reply to
                      match it ("structured output")
        """
        response = self._client.chat(
            model=self.model,
            messages=messages,
            tools=tools,
            format=json_schema,
            options={"temperature": self.temperature, "seed": self.seed},
        )
        message = response.message
        tool_calls = [
            {"name": call.function.name, "arguments": dict(call.function.arguments)}
            for call in (message.tool_calls or [])
        ]
        return {"content": message.content or "", "tool_calls": tool_calls}


def get_client(temperature=None, seed=None):
    """Return the client chosen in config.py.
    temperature / seed can be overridden per run (Phase 5 uses a different
    seed for each repeat); None means "use the value from config.py"."""
    temperature = config.TEMPERATURE if temperature is None else temperature
    seed = config.SEED if seed is None else seed
    if config.PROVIDER == "ollama":
        return OllamaClient(temperature=temperature, seed=seed)
    raise ValueError(f"Unknown provider: {config.PROVIDER}")
