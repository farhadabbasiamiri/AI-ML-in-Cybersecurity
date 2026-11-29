# TriageMate

**SOC Alert Triage Agent** - a local AI agent that helps a security analyst sort a flood of alerts in minutes.

Group 1A capstone project, AI/ML in Cybersecurity, Laurentian University, Fall 2026.
**For defensive cybersecurity use only.**

---

## What it does

Security analysts receive far more alerts than they can read, and most are harmless. TriageMate does the first pass for them. An analyst loads a batch of SIEM alerts. For each alert, the deterministic pipeline:

1. Parses and normalizes its fields.
2. Calculates a rule-based risk score and priority.
3. Predicts a category with the ML classifier.
4. Maps behavior to MITRE ATT&CK.

The configured LLM agent then selects registered tools when useful, uses their
results to explain the alert, and recommends safe investigation steps.

Nothing becomes a final ticket until the analyst approves it. The default is
local Ollama, but the project can also use hosted Groq, Gemini, or OpenAI models
when you do not want to download a multi-gigabyte local model.

---

## How it works

TriageMate uses a hybrid design. Plain Python parses, scores, classifies, and maps each alert first, so the app has a deterministic baseline. A configured LLM agent can then select registered analysis tools, interpret their results, and draft an explanation. The analyst approves before a ticket is finalized.

```
Upload alerts
      |
      v
Parser -> Rule-based scorer -> ML category -> MITRE lookup (deterministic)
      |
      v
Configured LLM agent (Ollama, Groq, Gemini, or OpenAI)
   - selects a registered analysis tool when useful (for example RAG guidance)
   - receives the tool result and returns a structured explanation
   - may create an in-memory ticket draft; this is not final approval
      |
      v
Analyst approval  ->  Approved ticket (JSON)            (human in the loop)
```

For Groq, a required dispatcher function lets the model choose an analysis tool
on its first turn; the application runs that registered tool locally and returns
the result to the model. In a successful run, the trace shows the selected tool
and its reason. A retrieved MITRE or playbook passage is supporting guidance,
not proof that the described behavior occurred. If the LLM is unavailable or
its tool loop fails, the rule-based fallback remains available.

---

## Project layout

```
triagemate/
  app.py                 Gradio web app (the interface)
  data/
    all_alerts.jsonl     188 alerts (synthetic + public OTRF + Splunk)
    all_labels.csv       answer key for evaluation
    generate_alerts.py   synthetic alert generator
    DATA_CARD.md         where the data came from and its limits
  triage/
    parser.py            flattens raw alerts into standard fields
    scorer.py            rule based baseline severity scorer
    mitre.py             MITRE ATT&CK lookup tool
    ml_classifier.py     TF-IDF + Logistic Regression category model
    llm.py               configured LLM agent with safe fallback
    tools.py             validated local analysis and ticket-draft tools
    pipeline.py          load -> parse -> score -> ML category -> MITRE
  eval/
    evaluate.py          precision and recall against the answer key
  tests/
    test_pipeline.py     unit tests (pytest)
  requirements.txt
  LLM_SETUP.md           how to turn on the local LLM
  .env.example           copy to .env to change providers
```

---

## Setup

You need Python 3.10 or newer.

```bash
# 1. create a virtual environment inside the project folder
python -m venv .venv

# 2. activate it
source .venv/Scripts/activate      # Windows (Git Bash)
# .venv\Scripts\activate           # Windows (Command Prompt)
# source .venv/bin/activate        # Mac or Linux

# 3. install the libraries
pip install -r requirements.txt
```

You will know the environment is active when `(.venv)` appears at the start of your terminal line. Activate it again each time you open a new terminal.

---

## Run

```bash
python app.py
```

The terminal prints a local address such as `http://127.0.0.1:7860`. Open it in a browser. The interface has tabs for:

1. **Upload** - load a JSON Lines file, or leave it empty to use the built in sample set, then click "Load and triage".
2. **Alert queue** - all alerts sorted by risk, most serious at the top.
3. **Alert detail** - pick an alert to see its score, MITRE mapping, and reasons. Click "Run AI analysis" for the LLM summary and next steps, with a tool trace of each step the agent took.
4. **Approval and ticket** - approve an alert to create its JSON ticket.
5. **Dashboard** - review summaries of the loaded alert batch.

To stop the app, press Ctrl and C in the terminal.

The app uses a rule-based fallback if no provider is available. To enable AI
analysis, see **LLM_SETUP.md**.

---

## Turning on an LLM provider

1. Keep the default Ollama setup, or copy `.env.example` to `.env`.
2. For a no-download setup, choose `LLM_PROVIDER=openai`, `LLM_PROVIDER=groq`,
   or `LLM_PROVIDER=gemini`, and add the corresponding API key.
3. Restart the app. The Upload tab status line will show the provider status.

Full details and troubleshooting are in **LLM_SETUP.md**. Keep Ollama bound to localhost, since its API has no authentication by default.

---

## Testing and evaluation

```bash
pytest                    # run the unit tests
python eval/evaluate.py   # measure accuracy against the answer key
python eval/evaluate_agent.py  # run synthetic agent evaluation (uses configured LLM)
python eval/evaluate_agent.py --review  # also score explanations with the rubric
```

The agent evaluation sends five synthetic cases to the configured provider and
reports tool/response success metrics; hosted providers may incur API usage.
Use `--review` to inspect each generated explanation and calculate its manual
acceptance rate using the rubric in **TECHNICAL_DOCUMENTATION.md**.

The pipeline includes a supervised category model trained from
`data/all_labels.csv`: TF-IDF features with Logistic Regression. The model is
evaluated on a held-out test split by `eval/evaluate.py`; the rule-based
category and priority scorer remains the safety baseline. Current results can
change when the dataset changes, so use the evaluation command for the latest
numbers.

---

## Data

The dataset contains 188 labelled alerts: 91 generated examples, 93 selected records from the public OTRF Security-Datasets, and 4 selected records from Splunk Attack Data. Each alert records its provenance in `data_source`. See **data/DATA_CARD.md** for the schema, label distribution, source details, and limitations. This curated dataset is for coursework and is not representative of production SOC traffic.

---

## Safety boundaries

1. Defensive only. The agent recommends investigation steps and never acts on systems.
2. Human approval is required before any ticket is finalized.
3. Synthetic and public research data only.
4. The local model stays bound to localhost.
5. No API keys or credentials are committed to the repository.
6. A single agent with a few tools, not a multi agent system.

---

## Technology

Python, Gradio, scikit-learn (TF-IDF and Logistic Regression), OpenAI/Groq/Ollama/Gemini
LLM providers, a rule-based scorer, MITRE lookup, pandas, and pytest.

---

## Roadmap

1. Done: data pipeline, rule-based scorer, supervised ML category model, MITRE
   lookup, configurable LLM agent with fallback, Gradio interface, human
   approval, tests, and evaluation.
2. Next: RAG playbook retrieval with Chroma to ground the explanations in written investigation guidance.
3. Then: logging and monitoring tab, failure handling tests, Docker packaging, and the final report and demo.

---

## Team

| Role | Owner |
| --- | --- |
| Project Lead and System Architect | |
| Data and ML Engineer | |
| AI Agent Developer | |
| Application Developer | |
| Testing and Security Engineer | |

Every member contributes code and can explain the full system.

---

## Acknowledgements

- MITRE ATT&CK, https://attack.mitre.org
- OTRF Security-Datasets, https://github.com/OTRF/Security-Datasets
- Splunk Attack Data, https://github.com/splunk/attack_data

Reference projects studied during design are credited in the final report.
