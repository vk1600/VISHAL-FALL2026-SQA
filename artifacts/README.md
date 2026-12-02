# Generated evidence

- `test-results.txt`: regression and project test output
- `fuzz-results-before-fixes.json`: initial fuzz findings
- `fuzz-results.json`: identical fuzz campaign after remediation
- `fuzz-forensics-before-fixes.jsonl`: baseline fuzz trace
- `fuzz-forensics-after-fixes.jsonl`: post-fix fuzz trace
- `forensics.jsonl`: focused demonstration of all ten instrumented methods
- `*-console*.txt`: console summaries used for screenshots

GitHub Actions regenerates the current fuzz and forensic files and publishes them
as the `sqa-evidence` workflow artifact.
