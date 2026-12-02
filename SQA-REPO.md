# Software Quality Assurance Project Report

## Project information

- Course: COMP 5710 Software Quality Assurance
- Team: VISHAL
- Member: Vishal Karanam
- Project: SliKube Kubernetes manifest security scanner

## Objective

The project integrates automated fuzzing, forensic tracing, regression testing,
and continuous integration into an existing Python application. The work was
designed to be deterministic, repeatable in GitHub Actions, and safe for source
code that processes credentials and Kubernetes manifests.

## Completion status

The public repository includes the ten fuzz targets, ten traced methods, automated
workflow, and execution evidence. The course spreadsheet and Canvas submission
are handled separately by the team member.

## Baseline assessment

The untouched starter was compiled and its four supplied test programs were
executed before changes were made.

| Test suite | Baseline result | Main cause |
|---|---:|---|
| `TEST_PARSING.py` | 23 passed | Portable fixtures were included |
| `TEST_SCANNING.py` | 115 run, 65 errors | Missing `yq` executable and missing external fixture paths |
| `TEST_GRAPH.py` | 27 run, 27 errors | Hardcoded `/Users/arahman/...` fixture paths |
| `TEST_INTEGRATION.py` | Import failed | `main.py` referenced `typer` and `Path` without importing them |

The original workflow used old action versions, installed dependencies one at a
time, and ran only `TEST_PARSING.py`. The original dependency file also included
many unrelated packages and the Windows-only `pywin32` package even though the
workflow used Ubuntu.

The project repairs the `main.py` imports and CLI entry point, replaces the
dependency set with the packages imported by the application, and adds focused
project tests. Legacy tests that depend on missing external programs or fixtures
are documented rather than presented as passing.

## Fuzzing activity

`fuzz.py` uses a fixed random seed, targeted edge cases, and generated strings,
numbers, bytes, collections, booleans, and null values. It automatically fuzzes
the following ten methods:

1. `parser.checkIfWeirdYAML`
2. `parser.checkIfValidHelm`
3. `scanner.isValidUserName`
4. `scanner.isValidPasswordName`
5. `scanner.isValidKey`
6. `scanner.checkIfValidSecret`
7. `scanner.checkIfValidKeyValue`
8. `scanner.scanUserName`
9. `scanner.scanPasswords`
10. `scanner.scanKeys`

Each run writes a machine-readable JSON report. The standard campaign performs
100 random trials per method in addition to targeted cases. The completed local
campaign made 1,022 calls.

### Bugs discovered

The baseline campaign found 13 unique failures across five methods:

| Method | Unique failures | Finding |
|---|---:|---|
| `parser.checkIfWeirdYAML` | 5 | Non-string values raised `TypeError` |
| `parser.checkIfValidHelm` | 5 | Non-string values raised `TypeError` |
| `scanner.scanUserName` | 1 | A null value collection raised `TypeError` |
| `scanner.scanPasswords` | 1 | A null value collection raised `TypeError` |
| `scanner.scanKeys` | 1 | A null value collection raised `TypeError` |

The parser helpers now reject non-string paths safely. The scanner helpers now
return an empty result for non-collection inputs. Regression tests cover these
cases. Repeating the identical 1,022-call campaign after the fixes produced zero
failures. The before-and-after JSON reports are retained under `artifacts/`.

## Forensic activity

The same ten methods were modified with `@forensic_trace`. Each method call
produces one JSON Lines event containing:

- UTC timestamp
- Fully qualified method name
- Return or exception event type
- Input types, collection lengths, and SHA-256 hashes
- Result type and size
- Execution time in milliseconds

String and byte values are recorded as lengths and SHA-256 digests. Short or
predictable values can still be guessed from a digest.
Exceptions are re-raised after recording their type, so tracing does not hide
application failures.

`forensic_demo.py` invokes and verifies all ten instrumented methods. Its run
recorded 16 events because three high-level scanner methods call other
instrumented validation methods internally. `test_project.py` also verifies that
a known secret value does not appear in the log.

## Continuous integration

`.github/workflows/sqa-ci.yml` runs on pushes, pull requests, and manual
dispatches. The job:

1. Checks out the repository with `actions/checkout@v4`.
2. Installs Python 3.11 with `actions/setup-python@v5` and pip caching.
3. Installs the minimal dependency set.
4. Compiles all Python files.
5. Runs the portable parsing and project regression suites.
6. Fuzzes all ten methods and fails if any target raises an exception.
7. Exercises and verifies all ten forensic integrations.
8. Uploads reports and logs as the `sqa-evidence` workflow artifact.

[GitHub Actions run 2](https://github.com/vk1600/VISHAL-FALL2026-SQA/actions/runs/46782847749) completed successfully on a hosted Ubuntu runner. All 30 portable tests passed. The fuzzer made 1,022 calls across ten methods with zero exceptions, and the forensic demonstration logged 16 events covering all ten methods. The first workflow run failed validation because of an empty environment mapping. Removing the mapping allowed the job to start.

![Successful GitHub Actions job and completed steps](evidence/actions-execution.png)

The [test log](artifacts/hosted-run-46782847749/test-results.txt), [fuzz results](artifacts/hosted-run-46782847749/fuzz-results.json), and [forensic events](artifacts/hosted-run-46782847749/forensics.jsonl) are copies from that run's uploaded artifact.

## Evidence

| Evidence | Description |
|---|---|
| `artifacts/test-results.txt` | Complete 30-test execution log |
| `artifacts/fuzz-results-before-fixes.json` | Original 13 fuzz failures |
| `artifacts/fuzz-results.json` | Post-fix campaign with zero failures |
| `artifacts/fuzz-forensics-before-fixes.jsonl` | Forensic events from the baseline fuzz run |
| `artifacts/fuzz-forensics-after-fixes.jsonl` | Forensic events from the fixed fuzz run |
| `artifacts/forensics.jsonl` | Verified ten-method forensic demonstration |

The following terminal screenshots were captured while the commands ran in a local Linux container.

![Portable tests passing](evidence/tests-execution.png)

![Fuzz run over ten methods](evidence/fuzz-execution.png)

![Forensic verification run](evidence/forensics-execution.png)

The published copies of two starter YAML fixtures keep the private-key delimiters
and use a test placeholder in place of the key material. A Grafana API key in
two other starter fixtures was also replaced with a test placeholder.

## Reproduction

```bash
python -m pip install -r requirements.txt
python -m unittest -v TEST_PARSING test_project
python fuzz.py --iterations 100 --seed 2026 \
  --output artifacts/fuzz-results.json --fail-on-failure
python forensic_demo.py --output artifacts/forensics.jsonl --reset
```

## Lessons learned

Testing unexpected types exposed five functions that the normal examples did not exercise well.
Using a fixed seed let the same inputs verify the fixes and made the fuzz run repeatable in CI.
Recording input summaries helped trace errors while keeping raw string values out of the logs.
