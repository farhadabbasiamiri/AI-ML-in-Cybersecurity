# TriageMate - Technical Documentation

Group 1A, AI/ML in Cybersecurity, Laurentian University, Fall 2026.
This document explains how the whole system works, so any team member can
understand, run, extend, and present it. Read it top to bottom once.

---

## 1. What the project is

TriageMate is a defensive, AI-assisted application for triaging security alerts.
The deterministic pipeline parses, scores, classifies, and maps each alert
before placing it in the queue. On demand, RAG retrieves MITRE ATT&CK and
playbook context for a configured LLM to write an explanation and safe next
steps. Application code orchestrates these components in a fixed sequence; the
LLM does not dynamically select or call tools. A human approves before a ticket
is finalized. Providers include local Ollama and optional hosted Groq/Gemini;
hosted providers require an API key and should receive only synthetic or
approved data.

---

## 2. The big picture (how one alert flows through the system)

```
                 data/all_alerts.jsonl  (public research + synthetic alerts)
                              |
                              v
   [1] parser.py      normalise the raw alert into flat fields
                              |
                              v
   [2] scorer.py      rule-based risk score + category baseline (always runs)
                              |
                              v
   [3] ml_classifier.py  TF-IDF + Logistic Regression category prediction
                              |
                              v
   [4] mitre.py       map recognizable behavior to a MITRE ATT&CK technique
                              |
                              v
                      prioritized alert queue
                              |
             on-demand analysis for a selected alert
                              |
                              v
   [5] rag.py         retrieve relevant ATT&CK + playbook passages
                              |
                              v
   [6] llm.py         configured LLM writes summary, priority reason, safe steps
                      and citations; provider errors use rule-based fallback
                              |
                              v
   [7] app.py         analyst reviews and approves; containment has an
                      additional confirmation gate
                              |
                              v
                      approved JSON ticket
```

Steps 1 to 4 run when the queue is loaded. RAG retrieval and the LLM run on
demand for a selected alert or requested batch. At application startup, the ML
category model is trained locally from the labelled data; the evaluation script
trains a separate model using only its training split. The rule-based scorer
remains visible and determines priority. The LLM is an explanation layer, not a
tool planner or response executor.

---

## 3. The files, one by one

### Data
- `data/all_alerts.jsonl` - 188 alerts: 93 OTRF, 4 Splunk Attack Data, and
  91 generated synthetic alerts. One JSON object per line; labels are separate.
- `data/all_labels.csv` - the answer key (`alert_id`, `label_category`,
  `label_priority`), used for model training and evaluation.
- `data/DATA_CARD.md` - source composition, schema, labels, and limitations;
  per-alert provenance is stored in `data_source`.

### The triage package (`triage/`)
- `parser.py` - `parse_alert()` flattens a raw alert (nested JSON) into standard
  fields, filling missing values safely so nothing crashes.
- `scorer.py` - `score_alert()` gives each alert a rule-based score, priority, and
  category guess, with the reasons. This is the baseline and the safety net.
- `ml_classifier.py` - trains a TF-IDF plus Logistic Regression category
  classifier from labelled alerts. It returns an ML category and confidence;
  it does not replace the rule-based priority scorer.
- `mitre.py` - `mitre_lookup()` maps an alert's text to a MITRE ATT&CK technique
  by keyword.
- `rag.py` - the retriever. Builds a knowledge base from the ATT&CK subset and the
  SOC playbook, then returns the most relevant passages for an alert. Two backends
  (see section 6).
- `llm.py` - `analyze_with_llm()` calls the configured Ollama, Groq, or Gemini
  model to write the analyst-facing summary, priority reason, and next steps,
  grounded in the retrieved knowledge. Falls back to rules if the provider is
  unavailable.
- `pipeline.py` - ties steps 1 to 4 together and produces the sorted alert queue.
- `knowledge/mitre_kb.json` - the ATT&CK technique descriptions (the RAG source).
- `knowledge/playbook.json` - the SOC investigation playbook (the other RAG source).

### Application and support
- `app.py` - the Gradio interface (five tabs: Upload, Alert queue, Alert detail,
  Approval & ticket, and Dashboard).
- `eval/evaluate.py` - measures accuracy against the answer key.
- `tests/test_pipeline.py` and `tests/test_dashboard_refresh.py` - automated
  tests (run with `pytest`).

---

## 4. Supervised ML category model

The project uses `data/all_labels.csv` as training ground truth. The model
combines `rule_name`, `raw_log`, `log_source`, and `data_source` into text,
converts that text into TF-IDF features, and trains multiclass Logistic
Regression with balanced class weights. For each alert it returns:

- `ml_category` - the predicted alert category
- `ml_confidence` - the predicted class probability

The rule-based `category_guess` remains visible as a transparent baseline, and
the rule-based score remains responsible for priority. This prevents the ML
model from silently changing the safety-critical prioritization logic.

`eval/evaluate.py` trains the classifier only on the training portion and
reports results on a stratified held-out test portion. The current evaluation
uses 141 training alerts and 47 test alerts (random_state=42). The most recent
run reported 97.9% accuracy on that split; this is preliminary because records
are split by alert rather than source or scenario, and similar examples may
appear in both sets. Re-run after changing the data.

## 5. Orchestration and tool boundary

The application invokes the parser, scorer, ML classifier, MITRE lookup, and RAG
through fixed Python code paths. The LLM receives prepared alert details and
retrieved context and generates an explanation; it does not dynamically choose
tools or issue native function calls. The UI trace displays application steps,
not LLM-selected tool calls. Describe this accurately in a presentation. If the
course requires dynamic model-selected tools, confirm that interpretation with
the instructor.

## 6. How RAG works

RAG means Retrieval Augmented Generation. Instead of letting the LLM answer from
memory, we store reference knowledge and retrieve the relevant pieces for each
alert, then hand them to the LLM. This can ground answers and provide source
citations, but it does not guarantee correctness.

Knowledge base = MITRE ATT&CK technique descriptions (`mitre_kb.json`) plus the
SOC playbook (`playbook.json`).

Two retriever backends are available in `rag.py`:
1. Chroma + sentence-transformers embeddings (semantic search). Used if those
   libraries are installed and a model is available.
2. A built-in TF-IDF cosine retriever. It is used when Chroma/embedding
   initialization is unavailable and can be forced with `RAG_BACKEND=tfidf`.

TF-IDF in one line: it scores how important each word is (rare words matter more),
represents the alert and each knowledge passage as weighted word vectors, and
returns the passages whose vectors are most similar to the alert.

To switch backends: set the environment variable `RAG_BACKEND=tfidf` to force the
built-in one, or install chromadb and sentence-transformers to enable semantic
search. The UI shows which backend is active.

---

## 7. How the LLM step works

`llm.py` calls the configured provider. Before calling, it retrieves knowledge
(RAG) and puts it in the prompt, asking the model to ground its answer and
respond in strict JSON. If the provider request fails or its response cannot be
parsed, the code returns a rule-based explanation with the retrieved citations.
The UI labels whether the answer came from the LLM or the fallback. This does
not guarantee that generated content is correct or safe to act on.

To enable the real LLM, configure `.env` as described in `LLM_SETUP.md`, then
start the app.

---

## 8. The data: sources and composition

The current files contain 188 labelled alerts:

| Source | Count |
| --- | ---: |
| OTRF Security-Datasets | 93 |
| Splunk Attack Data | 4 |
| Project-generated synthetic alerts | 91 |
| **Total** | **188** |

Every public-source alert carries a `data_source` reference. Synthetic examples
are generated by `data/generate_alerts.py` and span five categories. Labels are
stored separately in `all_labels.csv`. Full schema, source notes, category
counts, and limitations are in `data/DATA_CARD.md`.

---

## 9. How to run everything

```bash
# one-time setup (inside the project folder)
python -m venv .venv
source .venv/Scripts/activate      # Windows Git Bash; see README for other shells
pip install -r requirements.txt

# run the app
python app.py                      # open the local URL it prints

# run the evaluation
python eval/evaluate.py

# run the tests
pytest
```

For Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`. In Git Bash,
use `./.venv/Scripts/python.exe eval/evaluate.py` if `python` resolves to an
interpreter without the project dependencies.

Enabling the local LLM and semantic RAG is optional and covered in `LLM_SETUP.md`
and section 6. The app works without either, using the fallbacks.

---

## 10. Evaluation and what the numbers mean

`eval/evaluate.py` evaluates rule-based category and priority outputs against all
188 labelled records and evaluates the ML category model on one stratified
47-record hold-out set. The latest run reported 67.0% rule-based category
accuracy, 35.0% High/Critical recall, and 97.9% ML category accuracy on the
held-out split. The rule-based priority results are weak and should not be used
for autonomous decisions. The random split may place related examples in both
sets; source-grouped evaluation is future work. The script does not measure LLM
factuality, actionability, or citation quality, so these results do not establish
an improvement in LLM explanation quality.

---

## 11. Team

The README lists the current team members and GitHub usernames. Individual role
assignments are not specified in this document.

---

## 12. What is done and what is next

Done: data pipeline, rule-based scorer, supervised ML category model, MITRE
lookup, RAG retriever, configurable LLM explanation with fallback, Gradio
interface, fixed processing trace, analyst approval gates, dashboard auto-refresh,
tests, evaluation, and the final Word report.

Next: reconcile dataset documentation, run source-grouped evaluation, measure
LLM explanation quality, add logging/monitoring, and consider Docker packaging.
