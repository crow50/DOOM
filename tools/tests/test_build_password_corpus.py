"""policy_bounds reads the real bounds with ast, and cannot be fooled by a comment (#116)."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_password_corpus as corpus


class PolicyBoundsTests(unittest.TestCase):
    def bounds(self, source: str):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "validation.py"
            path.write_text(source, encoding="utf-8")
            return corpus.policy_bounds(path)

    def test_the_real_file_agrees_with_the_module_itself(self):
        # validation.py imports re, unicodedata and the dependency-free egress.settings
        # (#92), so running it here is safe once app/ is on the path.
        import sys
        sys.path.insert(0, str(corpus.ROOT / "app"))
        namespace: dict = {}
        source = (corpus.ROOT / "app" / "doom" / "validation.py").read_text(encoding="utf-8")
        exec(compile(source, "validation.py", "exec"), namespace)  # noqa: S102

        self.assertEqual(
            corpus.policy_bounds(), (namespace["PASSWORD_MIN"], namespace["PASSWORD_MAX"])
        )

    def test_a_trailing_comment_does_not_change_the_number(self):
        # The line scanner this replaced concatenated every digit after "=", so
        # this parsed as 128.
        self.assertEqual(self.bounds("PASSWORD_MIN = 12  # was 8\nPASSWORD_MAX = 64\n"), (12, 64))

    def test_an_annotated_assignment_is_read(self):
        self.assertEqual(self.bounds("PASSWORD_MIN: int = 10\nPASSWORD_MAX: int = 99\n"), (10, 99))

    def test_a_mention_inside_a_string_or_function_is_not_an_assignment(self):
        source = (
            'DOC = "PASSWORD_MIN = 1"\n'
            "def f():\n    PASSWORD_MIN = 2\n"
            "PASSWORD_MIN = 12\nPASSWORD_MAX = 128\n"
        )
        self.assertEqual(self.bounds(source), (12, 128))

    def test_a_missing_bound_stops_the_build(self):
        with self.assertRaisesRegex(SystemExit, "PASSWORD_MAX"):
            self.bounds("PASSWORD_MIN = 12\n")

    def test_a_computed_bound_stops_the_build(self):
        with self.assertRaisesRegex(SystemExit, "PASSWORD_MIN is not an integer literal"):
            self.bounds("PASSWORD_MIN = 6 * 2\nPASSWORD_MAX = 128\n")


if __name__ == "__main__":
    unittest.main()
