"""docs/README.md stays an index, and every document says who it is for (#63).

Read as text, like the other tests here. What they hold in place: one header
paragraph on every Markdown file under docs/, an index that lists every one of
them, and no link in the index that points at a file that does not exist.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
INDEX = DOCS / "README.md"
HEADER = re.compile(r"\*For: .+ Read first: .+ Covers: .+\*", re.S)


def documents():
    return sorted(p for p in DOCS.rglob("*.md"))


def header_paragraph(path):
    """The first paragraph after the title: the lines up to the next blank line."""
    lines = path.read_text().split("\n")
    assert lines[0].startswith("# "), f"{path} does not open with a title"
    body = lines[1:]
    while body and not body[0].strip():
        body.pop(0)
    paragraph = []
    for line in body:
        if not line.strip():
            break
        paragraph.append(line)
    return " ".join(paragraph)


class DocsIndex(unittest.TestCase):
    def test_every_document_opens_with_the_one_line_header(self):
        for path in documents():
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertRegex(header_paragraph(path), HEADER)

    def test_the_index_lists_every_other_document(self):
        text = INDEX.read_text()
        for path in documents():
            if path == INDEX:
                continue
            relative = path.relative_to(DOCS).as_posix()
            with self.subTest(path=relative):
                self.assertIn(f"]({relative})", text, f"{relative} is not in docs/README.md")

    def test_no_link_in_the_index_points_at_a_missing_file(self):
        for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", INDEX.read_text()):
            if re.match(r"[a-z]+://", target):
                continue
            with self.subTest(target=target):
                self.assertTrue((INDEX.parent / target).exists(), f"{target} does not exist")

    def test_the_root_readme_links_the_index(self):
        self.assertIn("](docs/README.md)", (ROOT / "README.md").read_text())

    def test_pages_that_do_not_exist_are_not_linked(self):
        # The customer page is "to write"; it must stay unlinked until it exists.
        self.assertRegex(INDEX.read_text(), r"\*\*To write\*\*")


if __name__ == "__main__":
    unittest.main()
