"""Extraction of mailcow's verifier functions (no network; the lab test runs the real file)."""
import unittest

from lab.mailcow_verify import FUNCTIONS, MAILCOW_COMMIT, build_verifier, extract

SAMPLE = """<?php
function before() { return 1; }
function verify_salted_hash($hash, $password, $algo, $salt_length) {
  if (preg_match('/^{x}/', $hash)) { return true; }
  return false;
}
function verify_hash($hash, $password) {
  switch ($hash) { case "a": { return true; } default: return false; }
}
function after() { return 2; }
"""


class ExtractTests(unittest.TestCase):
    def test_extracts_only_the_named_functions(self):
        self.assertTrue(extract(SAMPLE, "verify_hash").endswith("default: return false; }\n}"))
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            text = build_verifier(d, SAMPLE).read_text()
        self.assertNotIn("before", text)
        self.assertNotIn("after", text)
        self.assertEqual(text.count("function "), len(FUNCTIONS))
        self.assertIn("stream_get_contents(STDIN)", text)  # secrets on stdin, not argv
        self.assertEqual(len(MAILCOW_COMMIT), 40)


if __name__ == "__main__":
    unittest.main()
