# VISHAL-FALL2026-SQA

Software Quality Assurance semester project for COMP 5710.

## Team

- Team name: VISHAL
- Team member: Vishal Karanam
- Project type: Individual project

## Project

This repository extends SliKube, a Python security-analysis tool for Kubernetes
manifests, with repeatable software quality assurance activities:

- Deterministic fuzzing of ten parser and scanner methods
- Privacy-conscious forensic tracing for the same ten methods
- Regression and project tests
- Continuous integration through GitHub Actions
- Uploaded JSON and JSONL evidence from every CI run

## Run locally

Create and activate a Python 3.11 virtual environment, then run:

```bash
python -m pip install -r requirements.txt
python -m unittest -v TEST_PARSING test_project
python fuzz.py --iterations 100 --seed 2026 --output artifacts/fuzz-results.json
python forensic_demo.py --output artifacts/forensics.jsonl --reset
```

Fuzz results and forensic evidence are written to `artifacts/`. Forensic logs
store input types, lengths, and SHA-256 hashes rather than manifest contents or
credential values.

## Continuous integration

`.github/workflows/sqa-ci.yml` compiles the source, runs the tests, fuzzes all
ten methods, verifies all ten forensic integrations, and uploads the generated
evidence as the `sqa-evidence` workflow artifact.

See [`SQA-REPO.md`](SQA-REPO.md) for activities, findings, evidence, and lessons
learned.
