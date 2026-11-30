# TriageMate

**SOC Alert Triage Agent** - a hybrid AI-assisted application that helps security analysts review and prioritize alerts.

Group 1A capstone project, AI/ML in Cybersecurity, Laurentian University, Fall 2026.
**For defensive cybersecurity use only.**

---

## What it does

Security analysts receive far more alerts than they can read, and many are benign or false positives. TriageMate provides an initial analysis when an analyst loads a batch of SIEM-style alerts:

1. Normalizes alert fields and calculates a deterministic risk score and priority.
2. Predicts an alert category with a supervised ML model and maps recognizable behavior to MITRE ATT&CK.
3. On request, retrieves relevant playbook/ATT&CK knowledge and asks the configured LLM for a summary, priority rationale, and safe next steps.

AI analysis is on demand, not run for every alert automatically. The application orchestrates the processing steps in fixed code paths; the LLM does not dynamically select or call tools. Nothing becomes a final ticket until the analyst approves it. Ollama is the default provider; Groq and Gemini are optional hosted alternatives.

---

## How it works

TriageMate uses a hybrid design. Plain Python always parses, scores, classifies,
and maps each alert before any LLM call, so the queue works even if the provider
is offline. When analysis is requested, the app retrieves relevant knowledge
and sends the alert plus deterministic results to the configured LLM for an
analyst-facing explanation. The analyst approves before anything is finalized.

```
Upload alerts
      |
      v
Parser -> Rule scorer -> ML category model -> MITRE lookup
                         (always run locally; rule score remains the safety baseline)
      |
      v
Alert queue
      |
      v
Selected alert -> RAG retrieval -> Configured LLM
                 (Ollama, Groq, or Gemini; on demand)
      |
      v
Analyst review -> Approval gates -> Approved ticket (JSON)
                  (human in the loop)
```

If the LLM times out, is unavailable, or returns invalid data, the alert still
reaches the analyst with its deterministic results and a rule-based fallback
explanation, so the workflow does not stall.

---

## Project layout

```
triagemate/
  app.py                 Gradio web app (the interface)
  data/
    all_alerts.jsonl     188 alerts (93 OTRF + 4 Splunk + 91 synthetic)
    all_labels.csv       labels used for model training and evaluation
    generate_alerts.py   synthetic alert generator
    expand_dataset.py    dataset expansion helper
    DATA_CARD.md         where the data came from and its limits
  triage/
    parser.py            flattens raw alerts into standard fields
    scorer.py            rule based baseline severity scorer
    mitre.py             MITRE ATT&CK lookup tool
    ml_classifier.py     TF-IDF + Logistic Regression category model
    rag.py               playbook & MITRE RAG retriever (TF-IDF / optional Chroma)
    llm.py                 configured LLM agent with RAG grounding and safe fallback
    pipeline.py            load -> parse -> score -> ML category -> MITRE
    dashboard.py         dashboard metrics and charts
    knowledge/
      playbook.json      investigation playbook entries
      mitre_kb.json      MITRE ATT&CK knowledge base
  eval/
    evaluate.py          precision and recall against the answer key
  tests/
    test_pipeline.py         pipeline tests (pytest)
    test_dashboard_refresh.py dashboard auto-refresh test
  requirements.txt
  LLM_SETUP.md           how to turn on the local LLM
  TECHNICAL_DOCUMENTATION.md
  WORKFLOW_EXPLANATION.md
  TriageMate_Final_Report.docx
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
# .venv\Scripts\Activate.ps1       # Windows PowerShell
# .venv\Scripts\activate.bat       # Windows Command Prompt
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

The terminal prints a local address such as `http://127.0.0.1:7860`. Open it in a browser. The interface has five tabs:

1. **Upload** - load a JSON Lines file, or leave it empty to use the built-in sample set, then click "Load and triage".
2. **Alert queue** - review all alerts sorted by rule priority and score. Run AI analysis over the highest-risk alerts when needed; rule-versus-AI disagreements are highlighted for review.
3. **Alert detail** - pick an alert to see deterministic results, MITRE mapping, reasons, and raw data. Click "Run AI analysis" for the grounded summary and safe next steps, with a trace of the parser, scorer, MITRE, RAG, and LLM steps.
4. **Approval & ticket** - run AI analysis, confirm analyst review, and approve an alert to create its structured JSON ticket. Recommended containment actions require a separate approval.
5. **Dashboard** - summary metrics and charts for priorities, categories, MITRE techniques, rule-versus-AI results, and ticket approvals; it refreshes when opened and also has a manual refresh button.

To stop the app, press Ctrl and C in the terminal.

The app uses a rule-based fallback if no provider is available. AI analysis is
run only for selected alerts or the requested queue limit; loading the queue
does not call the LLM. To configure a provider, see **LLM_SETUP.md**.

---

## Turning on an LLM provider

1. Keep the default local Ollama setup, or copy `.env.example` to `.env`.
2. For a no-download setup, select `LLM_PROVIDER=groq` or `LLM_PROVIDER=gemini`
   and add the corresponding API key.
3. Restart the app. The Upload tab status line will show the provider and
   whether it is online; the built-in fallback remains available offline.

Full details and troubleshooting are in **LLM_SETUP.md**. Keep Ollama bound to localhost, since its API has no authentication by default.

---

## Testing and evaluation

```bash
pytest                    # run the unit tests
python eval/evaluate.py   # measure accuracy against the answer key
```

Run these commands after activating the project virtual environment. On Windows,
you can also call its interpreter directly:

```powershell
.\.venv\Scripts\python.exe eval\evaluate.py
```

In Git Bash, use forward slashes:

```bash
./.venv/Scripts/python.exe eval/evaluate.py
```

The pipeline includes a supervised category model trained from
`data/all_labels.csv`: TF-IDF features with Logistic Regression. The model is
evaluated on one stratified 75/25 held-out split (47 test alerts); the
rule-based category and priority scorer is evaluated against all 188 labels.
The latest run reported 97.9% ML category accuracy on that split, 67.0%
rule-based category accuracy, and 35.0% rule-based High/Critical recall. The ML
result is preliminary: the split is alert-level, not source- or scenario-grouped,
and similar examples may occur in both sets. Rule-based recall is not sufficient
for autonomous prioritization. The evaluation does not quantitatively score LLM
explanation quality. Re-run the command after changing the data or code.

---

## Data

The current dataset contains 188 labelled alerts: 93 from OTRF Security-Datasets,
4 from Splunk Attack Data, and 91 generated by the project's synthetic alert
generator. Every alert has a `data_source` reference; labels are stored separately.
Counts, schema, provenance, and limitations are documented in **data/DATA_CARD.md**.
The project uses synthetic and public research data, not live organizational logs.

---

## Safety boundaries

1. Defensive only. The agent recommends investigation steps and never acts on systems.
2. Human approval is required before any ticket is finalized; AI analysis must be run first.
3. Recommended containment actions require a separate analyst confirmation.
4. Synthetic and public research data only.
5. When using Ollama, keep its unauthenticated service bound to localhost.
6. No API keys or credentials are committed to the repository.
7. The application orchestrates deterministic components in a fixed sequence; the LLM does not dynamically select tools.

---

## Technology

Python, Gradio, scikit-learn (TF-IDF and Logistic Regression), Groq/Ollama/Gemini
LLM providers, a rule-based scorer, MITRE lookup, pandas, and pytest.

---

## Roadmap

1. Done: data pipeline, rule-based scorer, supervised ML category model, MITRE
   lookup, RAG retrieval, configurable LLM explanation with fallback, on-demand
   queue analysis, processing trace, Gradio dashboard, approval gates, tests,
   evaluation, and **TriageMate_Final_Report.docx**.
2. Next: source-grouped evaluation, systematic LLM output review,
   logging/monitoring, and Docker packaging.

---

## Team

| Member | GitHub username |
| --- | --- |
| Ijan Suwal | Aesthetic99 |
| Asmit Bhujel | asmit981 |
| Malina Shrestha | Malina-Shrestha |
| Adhishree Upadhayay | Adishree01 |
| Riju Bohaju | RijuBohaju |

---

## Acknowledgements

- MITRE ATT&CK, https://attack.mitre.org
- OTRF Security-Datasets, https://github.com/OTRF/Security-Datasets
- Splunk Attack Data, https://github.com/splunk/attack_data
- The final report and data card list the dataset and framework references.
