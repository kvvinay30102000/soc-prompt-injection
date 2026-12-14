import ollama

reply = ollama.chat(
    model="llama3.1:8b",
    messages=[{"role": "user", "content": "Say hello to a SOC analyst in one sentence."}],
)
print(reply["message"]["content"])
