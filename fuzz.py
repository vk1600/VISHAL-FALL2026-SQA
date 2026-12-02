"""Deterministically fuzz ten selected SliKube methods and write a JSON report."""

import argparse
from datetime import datetime, timezone
import json
import random
import string
from pathlib import Path

from forensics import summarize_value
import parser as slikube_parser
import scanner


SPECIAL_VALUES = [
    None,
    True,
    False,
    0,
    1,
    -1,
    3.14,
    "",
    "admin",
    "password",
    "helm/charts/values.yaml",
    b"",
    b"\xff",
    [],
    {},
    (),
]


def random_text(rng):
    alphabet = string.ascii_letters + string.digits + "_-./%()[]"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))


def random_value(rng):
    choice = rng.randrange(7)
    if choice == 0:
        return rng.choice(SPECIAL_VALUES)
    if choice == 1:
        return random_text(rng)
    if choice == 2:
        return rng.randint(-(2**63), 2**63 - 1)
    if choice == 3:
        return [random_text(rng) for _ in range(rng.randint(0, 5))]
    if choice == 4:
        return {random_text(rng): random_text(rng) for _ in range(rng.randint(0, 4))}
    if choice == 5:
        return random_text(rng).encode("utf-8")
    return (random_text(rng), rng.randint(-10, 10))


TARGETS = [
    {
        "name": "parser.checkIfWeirdYAML",
        "function": slikube_parser.checkIfWeirdYAML,
        "arity": 1,
        "targeted": [(None,), (0,), (".github/workflows/build.yml",)],
    },
    {
        "name": "parser.checkIfValidHelm",
        "function": slikube_parser.checkIfValidHelm,
        "arity": 1,
        "targeted": [(None,), (0,), ("charts/app/values.yaml",)],
    },
    {
        "name": "scanner.isValidUserName",
        "function": scanner.isValidUserName,
        "arity": 1,
        "targeted": [(None,), ("username",)],
    },
    {
        "name": "scanner.isValidPasswordName",
        "function": scanner.isValidPasswordName,
        "arity": 1,
        "targeted": [(None,), ("password",)],
    },
    {
        "name": "scanner.isValidKey",
        "function": scanner.isValidKey,
        "arity": 1,
        "targeted": [(None,), ("tls_key",)],
    },
    {
        "name": "scanner.checkIfValidSecret",
        "function": scanner.checkIfValidSecret,
        "arity": 1,
        "targeted": [(None,), ("secret-value",)],
    },
    {
        "name": "scanner.checkIfValidKeyValue",
        "function": scanner.checkIfValidKeyValue,
        "arity": 1,
        "targeted": [(None,), ("-----BEGIN CERTIFICATE-----",)],
    },
    {
        "name": "scanner.scanUserName",
        "function": scanner.scanUserName,
        "arity": 2,
        "targeted": [("username", None), ("username", ["admin"])],
    },
    {
        "name": "scanner.scanPasswords",
        "function": scanner.scanPasswords,
        "arity": 2,
        "targeted": [("password", None), ("password", ["secret-value"])],
    },
    {
        "name": "scanner.scanKeys",
        "function": scanner.scanKeys,
        "arity": 2,
        "targeted": [("tls_key", None), ("tls_key", ["-----BEGIN CERTIFICATE-----"])],
    },
]


def run_fuzzing(iterations=100, seed=2026, output=Path("artifacts/fuzz-results.json")):
    rng = random.Random(seed)
    method_results = []

    for target in TARGETS:
        failures = {}
        calls = list(target["targeted"])
        for _ in range(iterations):
            calls.append(tuple(random_value(rng) for _ in range(target["arity"])))

        for arguments in calls:
            try:
                target["function"](*arguments)
            except Exception as error:
                signature = (type(error).__name__, str(error))
                if signature not in failures:
                    failures[signature] = {
                        "exception_type": type(error).__name__,
                        "message": str(error),
                        "input_summary": [summarize_value(value) for value in arguments],
                    }

        method_results.append(
            {
                "method": target["name"],
                "calls": len(calls),
                "unique_failures": list(failures.values()),
            }
        )

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "random_iterations_per_method": iterations,
        "methods_tested": len(TARGETS),
        "total_calls": sum(result["calls"] for result in method_results),
        "methods_with_failures": sum(bool(result["unique_failures"]) for result in method_results),
        "unique_failures": sum(len(result["unique_failures"]) for result in method_results),
        "results": method_results,
    }
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main():
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--iterations", type=int, default=100)
    argument_parser.add_argument("--seed", type=int, default=2026)
    argument_parser.add_argument(
        "--output", type=Path, default=Path("artifacts/fuzz-results.json")
    )
    argument_parser.add_argument(
        "--fail-on-failure",
        action="store_true",
        help="exit unsuccessfully when a fuzz target raises an exception",
    )
    args = argument_parser.parse_args()
    report = run_fuzzing(args.iterations, args.seed, args.output)
    print(f"Methods fuzzed: {report['methods_tested']}")
    print(f"Total calls: {report['total_calls']}")
    print(f"Methods with failures: {report['methods_with_failures']}")
    print(f"Unique failures: {report['unique_failures']}")
    print(f"Report: {args.output}")
    if args.fail_on_failure and report["methods_with_failures"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
