import json
import re
import unittest
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parent


class Documentation(unittest.TestCase):
    def test_links(self):
        for doc in [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md")]:
            for link in re.findall(r"\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
                if not link.startswith(("http:", "https:", "#")):
                    self.assertTrue((doc.parent/link.split("#")[0]).is_file(), (doc,link))

    def test_deck(self):
        with zipfile.ZipFile(ROOT / "docs/Sentriq.pptx") as deck:
            self.assertIsNone(deck.testzip())
            slides = [n for n in deck.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)]
            self.assertGreaterEqual(len(slides), 28)
            for i in range(1, len(slides)+1):
                ET.fromstring(deck.read(f"ppt/slides/slide{i}.xml"))
                notes = deck.read(f"ppt/notesSlides/notesSlide{i}.xml")
                self.assertIn(b"Sources", notes)
                self.assertIn(b"Notes", notes)

    def test_sample(self):
        sample = json.loads((ROOT / "examples/signins.json").read_text())
        self.assertEqual([r["type"] for r in sample], ["failure"] * 3 + ["login"])
