import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import forensic_demo
import fuzz
from forensics import LOG_ENVIRONMENT_VARIABLE
import main
import parser as slikube_parser
import scanner


class ProjectFeatureTests(unittest.TestCase):
    def setUp(self):
        self.previous_log = os.environ.get(LOG_ENVIRONMENT_VARIABLE)
        self.test_temp_root = Path("artifacts", "test-temp")
        self.test_temp_root.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        if self.previous_log is None:
            os.environ.pop(LOG_ENVIRONMENT_VARIABLE, None)
        else:
            os.environ[LOG_ENVIRONMENT_VARIABLE] = self.previous_log

    def test_fuzzer_targets_exactly_ten_methods(self):
        self.assertEqual(len(fuzz.TARGETS), 10)
        self.assertEqual(len({target["name"] for target in fuzz.TARGETS}), 10)

    def test_fuzzer_executes_every_target(self):
        with TemporaryDirectory(dir=self.test_temp_root) as directory:
            log = Path(directory, "fuzz-forensics.jsonl")
            output = Path(directory, "fuzz-results.json")
            os.environ[LOG_ENVIRONMENT_VARIABLE] = str(log)
            report = fuzz.run_fuzzing(iterations=2, seed=7, output=output)
            self.assertEqual(report["methods_tested"], 10)
            self.assertTrue(all(result["calls"] >= 2 for result in report["results"]))
            self.assertEqual(json.loads(output.read_text())["methods_tested"], 10)

    def test_forensic_demo_covers_all_ten_methods(self):
        with TemporaryDirectory(dir=self.test_temp_root) as directory:
            log = Path(directory, "forensics.jsonl")
            events = forensic_demo.exercise_methods(log, reset=True)
            observed = {event["function"] for event in events}
            self.assertTrue(forensic_demo.EXPECTED_METHODS.issubset(observed))

    def test_forensics_redacts_secret_values(self):
        secret = "DoNotWriteThisSecretValue"
        with TemporaryDirectory(dir=self.test_temp_root) as directory:
            log = Path(directory, "forensics.jsonl")
            os.environ[LOG_ENVIRONMENT_VARIABLE] = str(log)
            scanner.checkIfValidSecret(secret)
            content = log.read_text(encoding="utf-8")
            self.assertNotIn(secret, content)
            self.assertIn("sha256", content)

    def test_main_module_imports_successfully(self):
        self.assertTrue(callable(main.main))

    def test_parser_path_helpers_reject_non_strings(self):
        for value in (None, 0, True, 3.14, b"values.yaml"):
            self.assertFalse(slikube_parser.checkIfWeirdYAML(value))
            self.assertFalse(slikube_parser.checkIfValidHelm(value))

    def test_scanners_reject_non_iterable_value_collections(self):
        self.assertEqual(scanner.scanUserName("username", None), [])
        self.assertEqual(scanner.scanPasswords("password", None), [])
        self.assertEqual(scanner.scanKeys("tls_key", None), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
