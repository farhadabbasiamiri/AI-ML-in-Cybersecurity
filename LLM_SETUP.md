# Turning on an LLM provider

TriageMate runs fully without an LLM (it uses a rule based fallback). Choose
either a local model or a hosted provider.

## Smallest setup: Groq (cloud)

Groq does not require downloading a model. Create an API key at
https://console.groq.com, copy `.env.example` to `.env`, then set:

```text
LLM_PROVIDER=groq
LLM_MODEL=openai/gpt-oss-20b
GROQ_API_KEY=your_key_here
```

Important: `openai/gpt-oss-20b` is a model ID requested from GroqCloud. With
`LLM_PROVIDER=groq`, requests go to Groq, not to the OpenAI API.
You can keep this provider and model without an OpenAI key. To work with this
model's tool-calling behavior, the app requires a small dispatcher function on
the first turn. The model chooses one of the registered analysis tools through
that dispatcher; the app validates and runs the selected tool locally, then
returns its result to the model for the final analysis.

## OpenAI API

Create an API key at https://platform.openai.com/api-keys, then configure:

```text
LLM_PROVIDER=openai
LLM_MODEL=gpt-5.4-mini
OPENAI_API_KEY=your_key_here
```

The application uses OpenAI's Chat Completions function-calling API. It requires
a tool call on the first turn and allows the model to choose which registered
function to call. The `gpt-5.4-mini` model supports Chat Completions and function
calling. OpenAI API usage is billed separately from a ChatGPT subscription;
check API billing and usage limits before a demo.

Gemini can also be used with `LLM_PROVIDER=gemini` and `GEMINI_API_KEY`. Hosted
providers send alert data outside the application, so use only synthetic or
approved data.

## 1. Install Ollama
Download from https://ollama.com and install it. It runs in the background.

## 2. Pull a model that supports tool/JSON output
```bash
ollama pull llama3.1:8b      # recommended, ~4.7 GB
# or a smaller/faster option:
ollama pull qwen2.5:7b
```

## 3. Confirm it is running
```bash
ollama list
```
Ollama serves on http://localhost:11434 by default. Keep it bound to localhost
(do not expose it to the network - its API has no authentication).

## 4. Run TriageMate
```bash
python app.py
```
On the Upload tab after loading, the status line shows the configured provider.
Open the Alert detail tab, pick an alert, and click "Run AI analysis".

## Verify agent tool use

Click **Run AI analysis** for a loaded alert. The trace separates work already
done by the deterministic pipeline from tool calls selected by the agent. A
successful Groq run looks like this:

```text
[agent] configured provider=groq model=openai/gpt-oss-20b
[pipeline] parse, rule score, ML category, and MITRE ran before agent analysis
[agent tool] retrieve_guidance returned 3 passages: ... | selected because: ...
[agent] completed ... source=LLM agent (groq/openai/gpt-oss-20b)
```

The dispatcher is the provider-compatibility step; `retrieve_guidance` is the
analysis tool the model selected in this example. The passages are retrieved
MITRE/playbook guidance, not confirmation that each technique occurred. A
`source=LLM agent` result indicates the tool loop and final response completed;
a `rule_based_fallback` source includes the failure reason instead.

The agent may also call `draft_ticket`, which creates only an in-memory
`draft_pending_human_approval`; it is not the final ticket. Analyst approval is
still required.

For a repeatable check across five synthetic alerts, run
`python eval/evaluate_agent.py --review`. This sends those alerts to the
configured LLM provider (and may incur hosted API usage); it reports agent
completion, tool execution, response structure, baseline-priority agreement,
and RAG citation coverage, then shows each completed explanation for manual
rubric scoring. Results are printed to the terminal and are not saved.

## Changing the model
For the OpenAI setup, configure the key in `.env`, then select the provider and
model before starting the app:
```bash
# Windows PowerShell
$env:LLM_PROVIDER="openai"; $env:LLM_MODEL="gpt-5.4-mini"; python app.py
# Mac/Linux/Git Bash
LLM_PROVIDER=openai LLM_MODEL=gpt-5.4-mini python app.py
```

## If it stays "offline"
- For Ollama, make sure `ollama list` shows your model and nothing else blocks
  port 11434.
- Check the configured provider, API key, and trace for the fallback reason.
  The app still provides its rule-based fallback if the LLM is unavailable.
