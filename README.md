# Lucid Triage

AI-assisted network intrusion triage. A fast detector flags suspicious network flows, then an LLM reviews
each one twice: an **analyst** pass gives a verdict with evidence, and a **skeptic** pass argues the
opposite case. Only verdicts that survive the skeptic reach the dashboard, each with its reasoning.

The goal is fewer false positives and false negatives than a traditional detector on its own, and every
change is measured against a labeled dataset to prove it.

## Roadmap

- [x] **Step 1: Foundation and scoring.** Load the labeled CIC-IDS2017 dataset and score any detector on
      false positives, false negatives, precision and recall, broken down by attack type.
- [ ] **Step 2: First-pass detector.** Rules plus a lightweight ML model, tuned to catch as much as
      possible.
- [ ] **Step 3: Self-critiquing AI reviewer.** Analyst and skeptic passes over each flagged flow, scored
      with the same tool as Step 2 to show the gain.
- [ ] **Step 4: Dashboard.** Suspicious events, severity, and the analyst's and skeptic's reasoning side
      by side.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

Try the scorer on the small sample that ships with the tests:

```bash
lucid-triage evaluate --data tests/fixtures/sample_flows.csv --detector threshold
```

Then download the real dataset (see [data/README.md](data/README.md)) and run:

```bash
lucid-triage evaluate --data data/cic-ids2017 --sample 200000 --detector threshold
```

## How scoring works

| Metric | Question it answers |
| --- | --- |
| False positive rate | Of the benign flows, how many did we wrongly flag? |
| False negative rate | Of the real attacks, how many did we miss? |
| Precision | Of the flows we flagged, how many were real attacks? |
| Recall | Of the real attacks, how many did we catch? |

Two baseline detectors set the floor: `always-benign` (misses every attack) and `always-attack` (flags
everything). The `threshold` detector is a single hand-written rule that shows the trade-off between the two.

## Project layout

```
src/lucid_triage/
  data.py          load and clean labeled flow CSVs
  scoring.py       confusion matrix, rates, per-attack recall
  detectors/       detector interface and baselines
  cli.py           `lucid-triage evaluate`
tests/             unit tests and a small fixture dataset
```

## License

MIT
