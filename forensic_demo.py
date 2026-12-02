"""Exercise all ten instrumented methods and verify their forensic records."""

import argparse
import json
import os
from pathlib import Path

import parser as slikube_parser
import scanner
from forensics import LOG_ENVIRONMENT_VARIABLE


EXPECTED_METHODS = {
    "parser.checkIfWeirdYAML",
    "parser.checkIfValidHelm",
    "scanner.isValidUserName",
    "scanner.isValidPasswordName",
    "scanner.isValidKey",
    "scanner.checkIfValidSecret",
    "scanner.checkIfValidKeyValue",
    "scanner.scanUserName",
    "scanner.scanPasswords",
    "scanner.scanKeys",
}


def exercise_methods(output=Path("artifacts/forensics.jsonl"), reset=False):
    output = Path(output)
    os.environ[LOG_ENVIRONMENT_VARIABLE] = str(output)
    if reset:
        output.unlink(missing_ok=True)

    slikube_parser.checkIfWeirdYAML(".github/workflows/build.yml")
    slikube_parser.checkIfValidHelm("charts/application/values.yaml")
    scanner.isValidUserName("username")
    scanner.isValidPasswordName("password")
    scanner.isValidKey("tls_key")
    scanner.checkIfValidSecret("example-secret")
    scanner.checkIfValidKeyValue("-----BEGIN CERTIFICATE-----")
    scanner.scanUserName("username", ["example-user"])
    scanner.scanPasswords("password", ["example-password"])
    scanner.scanKeys("tls_key", ["-----BEGIN CERTIFICATE-----example"])

    events = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    observed = {event["function"] for event in events}
    missing = EXPECTED_METHODS - observed
    if missing:
        raise RuntimeError(f"Missing forensic events for: {sorted(missing)}")
    return events


def main():
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument(
        "--output", type=Path, default=Path("artifacts/forensics.jsonl")
    )
    argument_parser.add_argument("--reset", action="store_true")
    args = argument_parser.parse_args()
    events = exercise_methods(args.output, args.reset)
    print(f"Instrumented methods verified: {len(EXPECTED_METHODS)}")
    print(f"Forensic events recorded: {len(events)}")
    print(f"Log: {args.output}")


if __name__ == "__main__":
    main()
