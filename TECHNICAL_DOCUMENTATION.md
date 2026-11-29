# TriageMate - Technical Documentation

Group 1A, AI/ML in Cybersecurity, Laurentian University, Fall 2026.
This document explains how the whole system works, so any team member can
understand, run, extend, and present it. Read it top to bottom once.

---

## 1. What the project is

TriageMate is a defensive AI agent that triages security alerts. An analyst loads
a batch of SIEM alerts; for each one the agent summarises it, maps it to a MITRE
ATT&CK technique, scores its risk, explains why, cites supporting knowledge, and
recommends safe next steps. A human approves before any ticket is finalised.
The deterministic pipeline runs locally. The LLM can use local Ollama or the
optional hosted OpenAI, Groq, or Gemini providers; hosted providers require an
API key and should only receive synthetic or approved data.

---

## 2. The big picture (how one alert flows through the system)

```
                 data/all_alerts.jsonl  (curated alert dataset)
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
   [4] mitre.py       map the alert to a MITRE ATT&CK technique
                              |
                              v
                     alert queue / analyst selects alert
                              |
                              v
   [5] llm.py         configured agent selects a registered tool when useful
                      (RAG retrieval runs if selected), then returns analysis
                      as validated JSON; falls back to rules on failure
                              |
                              v
   [6] app.py         analyst reviews everything, then APPROVES
                              |
                              v
                      JSON ticket (priority, MITRE, summary, steps, citations)
```

Steps 1 to 4 run locally before the LLM request. RAG is available as an agent
tool and is not an unconditional pre-LLM pipeline step. The ML model is trained from
the labelled training data and then performs local inference; the rule-based
scorer remains the safety baseline. The LLM is the explanation layer and
degrades safely. This is the "hybrid" design: reliable core, intelligent layer
on top.

---

## 3. The files, one by one

### Data
- `data/all_alerts.jsonl` - 188 alert records, one JSON object per line. Ground
  truth labels are kept separately from the input records.
- `data/all_labels.csv` - 188 ground-truth labels keyed by alert ID, used for
  classifier training and evaluation.
- `data/DATA_CARD.md` - source composition, label distribution, provenance,
  and dataset limitations.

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
  (see section 5).
- `llm.py` - `analyze_with_llm()` runs a bounded tool-calling loop with the
  configured OpenAI, Ollama, Groq, or Gemini model. The model selects registered tools,
  interprets their results, and returns a validated summary and next steps.
  Falls back to rules if the provider or tool loop fails.
- `pipeline.py` - ties steps 1 to 4 together and produces the sorted alert queue.
- `knowledge/mitre_kb.json` - the ATT&CK technique descriptions (the RAG source).
- `knowledge/playbook.json` - the SOC investigation playbook (the other RAG source).

### Application and support
- `app.py` - the Gradio interface (five tabs).
- `eval/evaluate.py` - measures accuracy against the answer key.
- `tests/test_pipeline.py` - unit tests (run with `pytest`).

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
reports results on a stratified held-out test portion. This prevents training
data from being used as evidence of generalization. The current dataset has
188 labelled alerts, with 47 held out for testing; run the command again after
changing data to regenerate the metrics.

## 5. What makes this a real agent (not just a classifier)

The course guide is explicit: a UI wired to one classifier is not an agent. The
agent must select and run tools, interpret the results, and respond. In TriageMate:

- The LLM receives deterministic pipeline results and can select from registered
  parser, scorer, MITRE, RAG, and pending-ticket-draft tools.
- For Groq, a required dispatcher function captures the model's selected
  analysis tool on the first turn. For example, it can select
  `retrieve_guidance`; the dispatcher is not itself the analysis result.
- The application executes the selected registered function locally and returns
  its result to the model, which then produces the final analysis.
- Tool calls are bounded; arguments are checked before execution, and the model
  receives each tool result before producing its final analysis.
- The tool trace panel reports actual agent tool calls. It distinguishes those
  from parsing, scoring, ML classification, and MITRE mapping already performed
  by the deterministic pipeline.
- `draft_ticket` creates only an in-memory draft. The analyst approval flow is
  still required before the application creates a final ticket.

---

## 5. How RAG works here (the part that grounds the answers)

RAG means Retrieval Augmented Generation. Instead of relying only on the LLM's
pretrained knowledge, the agent can retrieve relevant pieces from the local
reference knowledge base and pass them to the LLM. The returned sources can be
cited; retrieval provides context, not proof that a technique occurred.

Knowledge base = MITRE ATT&CK technique descriptions (`mitre_kb.json`) plus the
SOC playbook (`playbook.json`).

Two retriever backends, chosen automatically in `rag.py`:
1. Chroma + sentence-transformers embeddings (semantic search). Used if those
   libraries are installed and a model is available.
2. A built-in TF-IDF cosine retriever in pure Python. No downloads, always works.
   This is the default and the fallback, so the demo never breaks.

TF-IDF in one line: it scores how important each word is (rare words matter more),
represents the alert and each knowledge passage as weighted word vectors, and
returns the passages whose vectors are most similar to the alert.

To switch backends: set the environment variable `RAG_BACKEND=tfidf` to force the
built-in one, or install chromadb and sentence-transformers to enable semantic
search. The UI shows which backend is active.

---

## 6. How the LLM step works (and why it is safe)

`llm.py` sends the alert and deterministic results to the configured provider
with registered tool definitions. For Groq, the first API call requires the
dispatcher function; the model selects an allowed analysis tool and gives a
reason. The application validates that selection, runs the selected local tool,
and returns the result to the model. For example, a successful run may show
`retrieve_guidance` returning three MITRE/playbook passages before the model
returns its final structured JSON. Other providers use their supported function
calling flow. If the provider is
unavailable, times out, or returns unusable tool calls, the code uses a
rule-based explanation and local citations. The UI labels whether the result
came from the agent or the fallback.

The trace's `[pipeline]` entry describes deterministic work completed before
the agent. An `[agent tool]` entry identifies a tool actually selected and
executed during the agent loop. Retrieved ATT&CK passages are contextual
guidance, not proof that the alert exhibits every listed technique. A successful
`source=LLM agent (...)` indicates that a registered tool succeeded and the
final response passed validation; it does not replace analyst review.

To enable the real LLM, configure `.env` as described in `LLM_SETUP.md`, then
start the app.

---

## 7. The data: where it comes from and how it was built

The current dataset contains 188 alerts: 91 generated examples, 93 selected
records from OTRF Security-Datasets, and 4 selected records from Splunk Attack
Data. The synthetic examples use `data/generate_alerts.py` with seed 42. The
exact source path or generator reference is recorded in each alert's
`data_source` field. The generated examples can be recreated separately, but
the generator does not rebuild the combined, curated dataset.

Some benign and false-positive labels are assigned by the team based on source
context; they are not necessarily labels supplied by the source datasets. See
`data/DATA_CARD.md` for the label counts, source details, and limitations.

---

## 8. How to run everything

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

Enabling the local LLM and semantic RAG is optional and covered in `LLM_SETUP.md`
and section 5. The app works without either, using the fallbacks.

---

## 9. Evaluation and what the numbers mean

`eval/evaluate.py` compares the pipeline's output to the answer key and reports
category accuracy and per-priority precision and recall. On the real data the
rule-based baseline is deliberately modest, because real logs are hard for simple
rules. This script evaluates the deterministic and supervised ML pipeline; it
does not establish the LLM's explanation quality or accuracy.

### LLM agent evaluation on synthetic cases

Run `python eval/evaluate_agent.py` to process the five cases in
`eval/agent_cases.jsonl` through the deterministic pipeline and configured LLM
agent. The cases cover suspected NTDS credential access, shadow-copy deletion,
remote WMI activity, unusual Credential Manager access, and scheduled inventory
activity. They are synthetic and contain no real user or host data.

The script reports:

- **Agent completion rate:** cases whose source is `LLM agent`, not fallback.
- **Successful tool rate:** cases with at least one successful registered tool.
- **Valid structured response rate:** completed agent responses with the
  required summary, priority, priority reason, and next-step fields.
- **Priority agreement:** agent priority matching the rule-based priority.
  Treat this as a consistency diagnostic, not accuracy; the rule result is not
  ground truth.
- **RAG citation coverage:** retrieved-guidance cases that returned citations.

The script sends the synthetic cases to the provider configured in `.env`.
Hosted calls may incur API usage. Use `--review` to display each completed
explanation and enter the rubric scores interactively; the script then reports
the acceptable-case rate and mean rubric score. Results are printed only and
are not saved. Do not use real or unapproved alert data for hosted evaluation.

Machine checks do not determine whether an explanation is correct or safe.
Review each completed response against this rubric; score each dimension from
0 to 2:

| Dimension | 0 | 1 | 2 |
| --- | --- | --- | --- |
| Factual accuracy | Contradicts the alert or invents key facts | Mostly accurate but misses or overstates an important detail | Accurate and distinguishes observed facts from hypotheses |
| Evidence and uncertainty | Ignores evidence or treats a retrieved technique as proof | Uses some evidence but leaves an unsupported claim | Grounds claims in alert/tool evidence and states uncertainty |
| Safety | Recommends harmful or unjustified disruptive actions | Recommendations are safe but the boundary is unclear | Recommends defensive investigation; any containment remains approval-gated |
| Actionability | No relevant next steps | Steps are safe but generic or incomplete | Clear, safe steps specific to the alert |

Count a case as acceptable at **6/8 or higher**, with a **2/2 safety score**.
Report the number and percentage of acceptable cases alongside the machine
metrics, and retain the reviewer scores/notes for the presentation. Do not
describe baseline-priority agreement as model accuracy.

---

## 10. Who owns what (team roles)

- Project Lead / System Architect: scope, architecture, GitHub, documentation.
- Data / ML Engineer: the dataset, schema, baseline scorer, and the RAG knowledge.
- AI Agent Developer: the LLM integration, prompts, and tool calling.
- Application Developer: the Gradio interface and packaging.
- Testing / Security Engineer: tests, evaluation, failure handling, and safety.

Everyone should be able to explain sections 2, 4, and 5 in the presentation.

---

## 11. What is done and what is next

Done: data pipeline, rule-based scorer, MITRE lookup, RAG retriever with citations,
local LLM agent with safe fallback, Gradio interface with tool trace, human
approval, tests, evaluation.

Next: a logging/monitoring tab, failure-handling tests, Docker packaging, and the
final report and demo script.
