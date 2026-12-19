"""The landing page: data a search engine can parse, and copy that does not
over-claim. Both were wrong once: a trailing comma made the whole structured
data block invalid, and the screenshot answer described a system that does not
exist (screenshots are saved with their case, not dropped after reading)."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

LANDING = Path(__file__).resolve().parents[2] / "frontend" / "public" / "landing.html"


def landing() -> str:
    return LANDING.read_text(encoding="utf-8")


def structured_data(page: str) -> list[dict]:
    blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', page, re.S)
    return [json.loads(block) for block in blocks]


def faq_entries(page: str) -> list[tuple[str, str]]:
    """Every question and answer the page gives to search engines."""
    entries: list[tuple[str, str]] = []
    for block in structured_data(page):
        for node in block.get("@graph", [block]):
            if node.get("@type") == "FAQPage":
                entries.extend((item["name"], item["acceptedAnswer"]["text"]) for item in node["mainEntity"])
    return entries


class StructuredDataTests(unittest.TestCase):
    def test_the_structured_data_is_strict_json(self) -> None:
        # A search engine that cannot parse the block discards all of it.
        page = landing()
        blocks = structured_data(page)
        self.assertTrue(blocks)
        types = {node["@type"] for node in blocks[0]["@graph"]}
        self.assertTrue({"Organization", "WebApplication", "FAQPage"} <= types, types)

    def test_search_engines_are_told_what_people_are_shown(self) -> None:
        # The structured data is a second copy of the FAQ. If the two drift
        # apart, the copy nobody reads by hand is the one that goes stale.
        page = landing()
        entries = faq_entries(page)
        self.assertGreaterEqual(len(entries), 4)
        for question, answer in entries:
            with self.subTest(question=question):
                self.assertIn(question, page)
                self.assertIn(answer, page)


class CopyTests(unittest.TestCase):
    def test_the_screenshot_answer_matches_what_the_system_does(self) -> None:
        # A screenshot is stored with its case and sent to the configured provider.
        answers = [answer for question, answer in faq_entries(landing()) if "screenshots" in question.lower()]
        self.assertEqual(len(answers), 1)
        answer = answers[0].lower()
        for phrase in ("in memory", "dropped", "not stored", "never stored", "deleted after"):
            self.assertNotIn(phrase, answer)
        for word in ("database", "provider"):
            self.assertIn(word, answer)

    def test_no_claim_of_complete_detection(self) -> None:
        page = landing().lower()
        for phrase in ("detects all", "100% accurate", "100% of", "foolproof", "infallible", "cannot be fooled"):
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase, page)

    def test_the_product_has_one_name(self) -> None:
        self.assertNotIn("threadline", landing().lower())
