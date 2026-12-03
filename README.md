# SOC Alert-Triage Agent

**CSE 598 Agentic AI, Fall 2026 · Capstone Group 17 · Stakeholder: Prem Pagare**

A tier-1 SOC triage agent for Windows endpoint alerts. It takes one alert (a host, up to 20 Sysmon or
Security events, and the detection rules that fired) and returns a triage record: `verdict`
(malicious or benign), MITRE ATT&CK `tactic` (plus a ranked second guess), `severity`, `action`,
claims that cite event indices and quote the log, and an `analyst_note`.

The agent gathers context first, makes a quick decision, and then has to defend it with quoted
evidence before anything is escalated or closed. Plain code, not the model, sets severity and action,
and the only state-changing step (a mocked `isolate_host`) needs a person's approval.

This repo started as Prem's Milestone 1 single-call baseline (kept as `run_baseline.py`, see the end of
this file). Our team built the agent and the evaluation on top of it.

- **Final branch:** `main`
- **Final code commit:** [`cdb60bf`](https://github.com/prempagare07/soc-triage-agent/commit/cdb60bf)
  (all five modules merged). Later commits on `main` only add documentation and evidence files.
- **Prem's baseline we started from:** [`f7e443c`](https://github.com/prempagare07/soc-triage-agent/commit/f7e443c)
  (also kept on the `baseline` branch)

## How it works

```
Alert -> 1 Enrich (code) -> 2 Decide (LLM) -> 3 Defend (LLM, tools) -> 4 Verify (code) -> 5 Policy + gate -> Record
                                                    ^                        |
                                                    +---- fails: revise once +
                                     fails twice: escalate to tier 2 as "uncertain"
```

1. **Enrich** runs four mocked tools before any model call: `get_more_logs` (other events from the
   host), `lookup_technique` (pinned MITRE ATT&CK v18.1 index), `check_ioc` (known-bad list) and
   `get_asset_context` (host role and criticality).
2. **Decide** makes one call in Prem's Milestone 1 format. This is the first assessment.
3. **Defend** keeps or changes that decision. Every claim cites event indices and quotes exact field
   values. The model can call up to 3 more tools (function calling).
4. **Verify** fills missing indices from exact quotes, then checks the schema, verdict and tactic
   consistency, every index and every quote. It refuses a benign verdict when hard signals exist
   (unexpected LSASS access, a known-bad IOC, strong Credential Access or Lateral Movement rule hits).
   A failed draft gets one revision; a second failure escalates.
5. **Policy table and gate** map tactic and asset criticality to severity and action.
   `isolate_host` is auto-denied in evaluation and asks a person with `--interactive`.

Every run writes one trace per alert, so each decision can be replayed step by step.

## Setup

```bash
git clone https://github.com/prempagare07/soc-triage-agent && cd soc-triage-agent
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q tests                                # 49 tests
```

Python 3.10+. Dependencies: `openai`, `pytest`, and (only to rebuild datasets) `python-evtx` and `pyyaml`.

**Model, pick one:**

- **Free and offline:** install [Ollama](https://ollama.com), then `ollama pull qwen2.5:7b` (about 4.7 GB).
- **gpt-4o-mini** (the model used for our reported results): copy `.env.example` to `.env` and add your
  own `OPENAI_API_KEY`. `.env` is git-ignored. Every paid call is logged in `outputs/openai_spend.json`,
  and the client stops before the total passes $3. Replies are cached, so reruns are free.

## Run

```bash
# four systems (rules, single call, fixed workflow, agent) on one dataset
python run_eval.py --dataset dev --limit 3                                     # quick check, free model
python run_eval.py --provider openai --dataset evtx_heldout --out outputs/m2_openai

# read one run step by step, and compare the four systems on one alert
python scripts/show_trace.py outputs/m2_openai/evtx_heldout/traces/H053.json
python scripts/compare.py outputs/m2_openai/evtx_heldout H053

# live demo: a person approves or denies isolate_host
python run_eval.py --provider openai --dataset dev --systems agent --limit 3 --verbose --interactive --out outputs/demo

# agreement between the two human evidence raters
python scripts/agreement.py outputs/m2_openai/evidence_check
```

Datasets: `dev`, `evtx_val`, `evtx_heldout`, `otrf_pilot`, `benign`, `benign_fresh`. Each run writes, per
dataset, one JSONL per system, `results.md`, `run_meta.json` and `traces/`. The full guide, including the
reproduction check against Prem's code, is in [`docs/m2_setup.md`](docs/m2_setup.md).

## Evaluation

| Dataset | Alerts | Source | Role |
|---|---|---|---|
| `evtx_heldout` | 81 | EVTX-ATTACK-SAMPLES, frozen before any agent run | main test |
| `otrf_pilot` | 55 | OTRF Security-Datasets (different lab) | transfer test |
| `benign` + `benign_fresh` | 44 + 20 | synthetic, ours | false positives |
| `dev` + `evtx_val` | 28 + 23 | EVTX-ATTACK-SAMPLES | tuning only |

Baselines: **rules** (Prem's keyword matcher), **single call** (Prem's gpt-4o-mini baseline) and
**fixed workflow** (the agent's enrichment pasted into one call, no loop). All model-based systems use
gpt-4o-mini, temperature 0, JSON mode, one run per set on the final code.

Held-out, 81 real attacks ([`results.md`](outputs/m2_openai/evtx_heldout/results.md)):

| Metric | Rules | Single call | Fixed workflow | Agent |
|---|---|---|---|---|
| Tactic exact | 25 | 37 | 38 | 38 |
| Tactic top-2 | 25 | 37 | 38 | 50 |
| Missed attacks | 32 | 5 | 5 | 5 |
| Under-escalations (incl. misses) | 44 | 17 | 14 | 14 |
| Claim validity | – | – | – | 118/120 |
| Tokens vs single call | – | 1.0× | 1.4× | 3.6× |

OTRF, 55 attacks ([`results.md`](outputs/m2_openai/otrf_pilot/results.md)): tactic 11 / 12 / 13 / 13,
missed 12 / 5 / 3 / 3, claims 72/72. False positives on benign ([44](outputs/m2_openai/benign/results.md) and
[20](outputs/m2_openai/benign_fresh/results.md) alerts): 18 / 12 / 24 / 23 and 2 / 7 / 12 / 12.

**What this shows.** The agent matches the single call on tactic (38 vs 37, McNemar p = 1.0), escalates a
little better, and backs 98% of its claims with quotes found in the log. It raises more false positives
(23 vs 12, p = 0.003). It made the same decisions as the fixed workflow on every attack alert, so the gain
comes from gathering context first, not from the loop's own choices.

**Human evidence check.** Two of us rated the same 25 random agent claims against their cited events
([sheets and result](outputs/m2_openai/evidence_check/)): 17/25 agreement, Cohen's kappa 0.49. Both rated
19 of 25 at least partly supported.

**Other runs.** The free model, qwen2.5:7b ([`outputs/m2`](outputs/m2)), gpt-4.1-mini on the held-out set
([`outputs/varsha_gpt41mini_full`](outputs/varsha_gpt41mini_full)), and Prem's prompt through Codex CLI on
gpt-6.1-sol ([`outputs/codex_cli_dev`](outputs/codex_cli_dev)). Run provenance is explained in
[`PROVENANCE.md`](PROVENANCE.md).

**Known failures.** N017, a normal logon, was flagged as Persistence after an ATT&CK hint. H058, a remote
shell on a DMZ web server, was closed as benign. Synthetic benign sets, one tactic label per capture, and
thin C2 and Discovery coverage limit the results.

## External code, models and services

- **Models:** OpenAI gpt-4o-mini (main results) and gpt-4.1-mini through the OpenAI API; qwen2.5:7b
  through Ollama; gpt-6.1-sol through OpenAI's Codex CLI (one comparison run). Google Gemini's free tier
  was tried and dropped (daily quota too small).
- **Data:** [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (S. Bousseaden),
  [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), and
  [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) STIX bundle v18.1.
- **Libraries:** `openai`, `python-evtx`, `pyyaml`, `pytest`. No agent framework.
- **Starting code:** Prem Pagare's Milestone 1 baseline (`run_baseline.py`, `soc/rules.py`, `soc/llm.py`, `soc/schema.py`).

## Team contributions

Each member built one module on their own branch and merged it through their own pull request.

| Student | GitHub | Specific contributions | Evidence |
|---|---|---|---|
| Amatya Katyayan | [@Amatya27](https://github.com/Amatya27) | Agent loop: enrichment playbook, quick decision, verification loop with function calling and quoted claims, revision, decision rules, per-alert state ([`soc/agent.py`](soc/agent.py)); local Ollama client ([`soc/local_llm.py`](soc/local_llm.py)); agent tests ([`tests/test_m2_agent.py`](tests/test_m2_agent.py)); run provenance ([`PROVENANCE.md`](PROVENANCE.md)); repo cleanup | Commits [`4ba3f4a`](https://github.com/prempagare07/soc-triage-agent/commit/4ba3f4a), [`f19a2c8`](https://github.com/prempagare07/soc-triage-agent/commit/f19a2c8); PR [#2](https://github.com/prempagare07/soc-triage-agent/pull/2) |
| Disha Manoj Devalia | [@DishaDevalia123](https://github.com/DishaDevalia123) | Checking and control: blocking verifier and hard-signal guard ([`soc/verifier.py`](soc/verifier.py)), policy table ([`soc/schema.py`](soc/schema.py)), human approval gate ([`soc/human_gate.py`](soc/human_gate.py)), label sanitizer ([`soc/sanitize.py`](soc/sanitize.py)), evaluation runner ([`run_eval.py`](run_eval.py)), trace viewer ([`scripts/show_trace.py`](scripts/show_trace.py)), their tests | Commit [`c18c85e`](https://github.com/prempagare07/soc-triage-agent/commit/c18c85e); PR [#5](https://github.com/prempagare07/soc-triage-agent/pull/5) |
| Praveen Obli Venkatesh | [@pvenka52](https://github.com/pvenka52) | Baselines: single call and fixed workflow ([`soc/baselines.py`](soc/baselines.py)); all metrics, McNemar and Cohen's kappa ([`soc/eval_metrics.py`](soc/eval_metrics.py)); gpt-4o-mini client with the spending cap ([`soc/cloud_llm.py`](soc/cloud_llm.py)); [`scripts/compare.py`](scripts/compare.py), [`scripts/agreement.py`](scripts/agreement.py); ATT&CK index builder ([`data/build_attack_index.py`](data/build_attack_index.py)); Codex CLI runs ([`outputs/codex_cli_dev`](outputs/codex_cli_dev)) | Commit [`039f2e8`](https://github.com/prempagare07/soc-triage-agent/commit/039f2e8); PR [#4](https://github.com/prempagare07/soc-triage-agent/pull/4) |
| Shivani Walecha | [@shivaniwalecha07](https://github.com/shivaniwalecha07) | Tools and knowledge: the four mocked SOC tools and enrichment data ([`soc/tools.py`](soc/tools.py), [`soc/knowledge/`](soc/knowledge)): ATT&CK v18.1 index, IOC list, asset inventory; corpus audit ([`data/audit_corpus.py`](data/audit_corpus.py), [`outputs/corpus_audit.md`](outputs/corpus_audit.md)); setup guide ([`docs/m2_setup.md`](docs/m2_setup.md)) | Commit [`50f377f`](https://github.com/prempagare07/soc-triage-agent/commit/50f377f); PR [#1](https://github.com/prempagare07/soc-triage-agent/pull/1) |
| Varsha Giridharan | [@varshag425](https://github.com/varshag425) | Datasets: held-out sampling, validation split that never overlaps it, OTRF alert windows and noise filter ([`data/build_eval_sets.py`](data/build_eval_sets.py)), both benign sets ([`data/build_benign_set.py`](data/build_benign_set.py)), built sets and manifests ([`data/eval/`](data/eval)); gpt-4.1-mini held-out run ([`outputs/varsha_gpt41mini_full`](outputs/varsha_gpt41mini_full)) | Commit [`e6c025c`](https://github.com/prempagare07/soc-triage-agent/commit/e6c025c); PR [#3](https://github.com/prempagare07/soc-triage-agent/pull/3) |

**Work not fully shown in commits**

- **Amatya:** integrated the five modules, ran every evaluation in `outputs/m2_openai` and `outputs/m2`, and
  checked our baseline against Prem's code alert by alert (reproduction check in
  [`docs/m2_setup.md`](docs/m2_setup.md)). Also handled the stakeholder emails and review call with Prem
  and planned the branch and pull-request workflow.
- **Varsha and Disha:** each rated the 25 sampled claims by hand
  ([`evidence_check_varsha.csv`](outputs/m2_openai/evidence_check/evidence_check_varsha.csv),
  [`evidence_check_disha.csv`](outputs/m2_openai/evidence_check/evidence_check_disha.csv)). Agreement is in
  [`agreement.txt`](outputs/m2_openai/evidence_check/agreement.txt), computed with Praveen's
  `scripts/agreement.py`.
- **Praveen:** wrote the Codex CLI wrapper for the gpt-6.1-sol comparison
  ([`codex_cli_reference.py`](outputs/codex_cli_dev/codex_cli_reference.py)).
- **All five:** the Milestone 1 and 2 reports, the poster and the poster session.

## Repository layout

```
run_eval.py           M2 evaluation: four systems on one dataset
run_baseline.py       Prem's Milestone 1 baseline CLI
soc/agent.py          agent loop
soc/tools.py          mocked SOC tools
soc/verifier.py       blocking verifier
soc/human_gate.py     approval gate
soc/baselines.py      single call and fixed workflow
soc/eval_metrics.py   metrics and significance tests
soc/cloud_llm.py      OpenAI client
soc/local_llm.py      Ollama client
soc/knowledge/        ATT&CK index, IOC list, asset inventory
data/                 dataset builders; data/eval/ holds the built sets
scripts/              show_trace, compare, agreement
outputs/              runs, traces, results tables, evidence check
tests/                49 tests
```

## Prem's Milestone 1 baseline

The original single-call baseline still runs unchanged:

```bash
python run_baseline.py --input examples/alerts.jsonl --mode rules    # no key needed
python run_baseline.py --input examples/alerts.jsonl --mode llm      # needs OPENAI_API_KEY
```

It reads `examples/alerts.jsonl` (24 EVTX-ATTACK-SAMPLES captures, 3 per tactic, plus 4 synthetic
benign alerts) and writes `outputs/<input>_<mode>.jsonl`. To rebuild that set, clone
EVTX-ATTACK-SAMPLES and run `python data/build_dataset.py --repo EVTX-ATTACK-SAMPLES --per-tactic 3`.
