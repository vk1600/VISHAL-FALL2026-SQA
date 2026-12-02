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

## File guide

Start with the [project report](SQA-REPO.md) to see which inputs caused failures, what changed in the scanner, and how the fixes were checked. For a specific example, follow `scanPasswords` from [the fuzzer](fuzz.py) to [the implementation](scanner.py) and [the regression test](test_project.py) that checks how it handles a missing list of values.

### Semester project work

| File or folder | What to look for |
|---|---|
| [fuzz.py](fuzz.py) | Lists the ten target functions and their edge cases. A fixed seed reproduces the same sequence of random inputs. |
| [forensics.py](forensics.py) | Defines the decorator that records which function ran, how long it took, and whether it returned or raised an exception. |
| [forensic_demo.py](forensic_demo.py) | Calls the instrumented functions and reads the resulting log to verify that all ten appear. |
| [test_project.py](test_project.py) | Checks the fixes for unexpected inputs, coverage of the ten targets, and whether a test secret stays out of the trace. |
| [sqa-ci.yml](.github/workflows/sqa-ci.yml) | Runs the portable tests, fuzzer, and forensic check on GitHub and uploads their output. |
| [artifacts/](artifacts/) | Contains the before-and-after fuzz results, test logs, and JSON records from individual calls. |
| [evidence/](evidence/) | Contains the terminal screenshots and the screenshot of the successful GitHub Actions job. |
| [SQA-REPO.md](SQA-REPO.md) | Reports the findings, test scope, reproduction steps, and lessons learned. |

### SliKube application and setup

| File | Role |
|---|---|
| [main.py](main.py) | Takes a directory of manifests, runs the scanner, and writes CSV and SARIF results. |
| [parser.py](parser.py) | Reads YAML and walks nested keys and values. Two path helpers here were updated to handle non-string input. |
| [scanner.py](scanner.py) | Applies configuration checks. The project traces eight functions here, including the username, password, and key checks. |
| [graphtaint.py](graphtaint.py) | Follows related values across manifests, Helm templates, and shell scripts. |
| [constants.py](constants.py) | Holds shared names, matching rules, and output column labels used by the scanner. |
| [requirements.txt](requirements.txt) | Lists the Python packages installed for the local and hosted checks. |
| [Dockerfile](Dockerfile) and [environment.yml](environment.yml) | The starter container recipe and its Conda environment. The verified project run uses the Python setup below. |
| [.gitignore](.gitignore) | Keeps Python caches, virtual environments, and build outputs out of version control. |
| [BAD.BOYS.md](BAD.BOYS.md) and [NOTES.md](NOTES.md) | Starter development notes on false positives and on tracing values across configuration files. |

### Starter tests

| File or folder | What it covers |
|---|---|
| [TEST_PARSING.py](TEST_PARSING.py) | The 23 portable parsing tests that run alongside the seven project tests in CI. |
| [TEST_SCANNING.py](TEST_SCANNING.py) | Tests individual scanner rules against example manifests. |
| [TEST_GRAPH.py](TEST_GRAPH.py) | Tests how the scanner traces secrets and HTTP values across files. |
| [TEST_INTEGRATION.py](TEST_INTEGRATION.py) | Checks scanner behavior and finding counts across components. |
| [TEST_CONSTANTS.py](TEST_CONSTANTS.py) | Defines fixture paths and shared values used by the starter tests. |
| [TEST_ARTIFACTS/](TEST_ARTIFACTS/) | Contains sample manifests and Helm values used as test inputs. |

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
