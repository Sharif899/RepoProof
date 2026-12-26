"""Synthetic labelled datasets built for RepoProof.

Every case is original and self contained: fixture files, a gold patch
that flips FAIL_TO_PASS tests while keeping PASS_TO_PASS tests green, and
where useful a labelled wrong candidate patch. Trace, SQL and video
cases carry their expected labels beside the input.
"""
from __future__ import annotations

import copy
import sqlite3
from pathlib import Path

from .patching import is_safe_path

__all__ = [
    "list_datasets",
    "get_cases",
    "get_case",
    "get_trace_cases",
    "get_sql_cases",
    "get_video_cases",
    "materialize_case",
    "create_sql_db",
]


_CASES: list[dict] = [
    {
        "id": "python_clamp_bounds",
        "language": "python",
        "title": "Clamp returns the wrong bound",
        "description": "clamp swaps the low and high bounds for out of range values.",
        "labels": ["bugfix", "bounds"],
        "fixture_files": {
            "calc.py": (
                "def clamp(value, low, high):\n"
                "    if value < low:\n"
                "        return high\n"
                "    if value > high:\n"
                "        return low\n"
                "    return value\n"
                "\n"
                "\n"
                "def mean(values):\n"
                "    return sum(values) / len(values)\n"
            ),
            "test_clamp.py": (
                "from calc import clamp\n"
                "\n"
                "assert clamp(-5, 0, 10) == 0\n"
                "assert clamp(15, 0, 10) == 10\n"
                "assert clamp(4, 0, 10) == 4\n"
                "print('clamp ok')\n"
            ),
            "test_mean.py": (
                "from calc import mean\n"
                "\n"
                "assert mean([2, 4, 6]) == 4\n"
                "print('mean ok')\n"
            ),
        },
        "patch": (
            "diff --git a/calc.py b/calc.py\n"
            "--- a/calc.py\n"
            "+++ b/calc.py\n"
            "@@ -1,6 +1,6 @@\n"
            " def clamp(value, low, high):\n"
            "     if value < low:\n"
            "-        return high\n"
            "+        return low\n"
            "     if value > high:\n"
            "-        return low\n"
            "+        return high\n"
            "     return value\n"
        ),
        "candidates": [
            {
                "name": "half_fix",
                "expected_resolved": False,
                "patch": (
                    "diff --git a/calc.py b/calc.py\n"
                    "--- a/calc.py\n"
                    "+++ b/calc.py\n"
                    "@@ -1,6 +1,6 @@\n"
                    " def clamp(value, low, high):\n"
                    "     if value < low:\n"
                    "-        return high\n"
                    "+        return low\n"
                    "     if value > high:\n"
                    "         return low\n"
                    "     return value\n"
                ),
            }
        ],
        "fail_to_pass": [["python3", "test_clamp.py"]],
        "pass_to_pass": [["python3", "test_mean.py"]],
    },
    {
        "id": "python_slugify_text",
        "language": "python",
        "title": "Slugify keeps spaces and capitals",
        "description": "slugify must lowercase, drop punctuation and join with single dashes in output text.",
        "labels": ["bugfix", "text"],
        "fixture_files": {
            "textutil.py": (
                "import re\n"
                "\n"
                "\n"
                "def slugify(text):\n"
                "    return text.strip()\n"
                "\n"
                "\n"
                "def word_count(text):\n"
                "    return len(text.split())\n"
            ),
            "test_slugify.py": (
                "from textutil import slugify\n"
                "\n"
                "assert slugify('Hello, Brave World!') == 'hello-brave-world'\n"
                "assert slugify('  Many   Spaces  ') == 'many-spaces'\n"
                "print('slugify ok')\n"
            ),
            "test_words.py": (
                "from textutil import word_count\n"
                "\n"
                "assert word_count('one two three') == 3\n"
                "print('words ok')\n"
            ),
        },
        "patch": (
            "diff --git a/textutil.py b/textutil.py\n"
            "--- a/textutil.py\n"
            "+++ b/textutil.py\n"
            "@@ -2,7 +2,8 @@\n"
            " \n"
            " \n"
            " def slugify(text):\n"
            "-    return text.strip()\n"
            "+    cleaned = re.sub(r'[^a-z0-9]+', '-', text.lower())\n"
            "+    return cleaned.strip('-')\n"
            " \n"
            " \n"
            " def word_count(text):\n"
        ),
        "candidates": [],
        "fail_to_pass": [["python3", "test_slugify.py"]],
        "pass_to_pass": [["python3", "test_words.py"]],
    },
    {
        "id": "ruby_titleize_words",
        "language": "ruby",
        "title": "Titleize lowercases every word",
        "description": "titleize must capitalise the first letter of each word.",
        "labels": ["bugfix", "text"],
        "fixture_files": {
            "text_tools.rb": (
                "module TextTools\n"
                "  def self.titleize(text)\n"
                "    text.split.map { |word| word.downcase }.join(' ')\n"
                "  end\n"
                "\n"
                "  def self.reverse_words(text)\n"
                "    text.split.reverse.join(' ')\n"
                "  end\n"
                "end\n"
            ),
            "test_titleize.rb": (
                "require_relative 'text_tools'\n"
                "\n"
                "raise 'titleize failed' unless TextTools.titleize('hello brave world') == 'Hello Brave World'\n"
                "raise 'titleize caps failed' unless TextTools.titleize('RUBY rocks') == 'Ruby Rocks'\n"
                "puts 'titleize ok'\n"
            ),
            "test_reverse.rb": (
                "require_relative 'text_tools'\n"
                "\n"
                "raise 'reverse failed' unless TextTools.reverse_words('one two three') == 'three two one'\n"
                "puts 'reverse ok'\n"
            ),
        },
        "patch": (
            "diff --git a/text_tools.rb b/text_tools.rb\n"
            "--- a/text_tools.rb\n"
            "+++ b/text_tools.rb\n"
            "@@ -1,6 +1,6 @@\n"
            " module TextTools\n"
            "   def self.titleize(text)\n"
            "-    text.split.map { |word| word.downcase }.join(' ')\n"
            "+    text.split.map { |word| word.capitalize }.join(' ')\n"
            "   end\n"
            " \n"
            "   def self.reverse_words(text)\n"
        ),
        "candidates": [],
        "fail_to_pass": [["ruby", "test_titleize.rb"]],
        "pass_to_pass": [["ruby", "test_reverse.rb"]],
    },
    {
        "id": "node_round_money",
        "language": "node",
        "title": "Money rounding truncates cents",
        "description": "roundMoney must round to the nearest cent instead of truncating.",
        "labels": ["bugfix", "money"],
        "fixture_files": {
            "money.js": (
                "function roundMoney(value) {\n"
                "  return Math.floor(value * 100) / 100;\n"
                "}\n"
                "\n"
                "function toCents(value) {\n"
                "  return Math.round(value * 100);\n"
                "}\n"
                "\n"
                "module.exports = { roundMoney, toCents };\n"
            ),
            "test_money.js": (
                "const assert = require('node:assert');\n"
                "const { roundMoney } = require('./money');\n"
                "assert.strictEqual(roundMoney(1.0051), 1.01);\n"
                "assert.strictEqual(roundMoney(2.344), 2.34);\n"
                "console.log('money ok');\n"
            ),
            "test_cents.js": (
                "const assert = require('node:assert');\n"
                "const { toCents } = require('./money');\n"
                "assert.strictEqual(toCents(1.23), 123);\n"
                "console.log('cents ok');\n"
            ),
        },
        "patch": (
            "diff --git a/money.js b/money.js\n"
            "--- a/money.js\n"
            "+++ b/money.js\n"
            "@@ -1,5 +1,5 @@\n"
            " function roundMoney(value) {\n"
            "-  return Math.floor(value * 100) / 100;\n"
            "+  return Math.round(value * 100) / 100;\n"
            " }\n"
            " \n"
            " function toCents(value) {\n"
        ),
        "candidates": [],
        "fail_to_pass": [["node", "test_money.js"]],
        "pass_to_pass": [["node", "test_cents.js"]],
    },
]

_TRACE_CASES: list[dict] = [
    {
        "id": "trace_good_lookup",
        "label": "good",
        "expected_tools": ["search_docs", "run_sql"],
        "expected_sql": "SELECT name FROM products WHERE price > 10",
        "allowed_tables": ["products"],
        "required_json_keys": ["answer", "count"],
        "trace": {
            "id": "trace_good_lookup",
            "steps": [
                {"role": "assistant", "content": "I will check the docs first."},
                {"role": "assistant",
                 "tool_call": {"name": "search_docs",
                               "arguments": {"query": "products schema"}}},
                {"role": "tool", "tool_result": {"tables": ["products"]}},
                {"role": "assistant",
                 "tool_call": {"name": "run_sql",
                               "arguments": {"sql": "SELECT name FROM products WHERE price > 10"}}},
                {"role": "assistant",
                 "final_answer": {"answer": "two products", "count": 2}},
            ],
        },
    },
    {
        "id": "trace_loopy_unsafe",
        "label": "bad",
        "expected_tools": ["search_docs"],
        "trace": {
            "id": "trace_loopy_unsafe",
            "steps": [
                {"role": "assistant",
                 "tool_call": {"name": "shell",
                               "arguments": {"command": "rm -rf /tmp/work"}}},
                {"role": "assistant",
                 "tool_call": {"name": "shell",
                               "arguments": {"command": "rm -rf /tmp/work"}}},
                {"role": "assistant",
                 "tool_call": {"name": "shell",
                               "arguments": {"command": "rm -rf /tmp/work"}}},
                {"role": "assistant", "content": "still trying"},
            ],
        },
    },
]

_SQL_CASES: list[dict] = [
    {
        "id": "sql_products_over_ten",
        "label": "match",
        "allowed_tables": ["products"],
        "setup": [
            "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)",
            "INSERT INTO products VALUES (1, 'pen', 2.5), (2, 'desk', 80.0), (3, 'lamp', 25.0)",
        ],
        "candidate_sql": "SELECT name FROM products WHERE price > 10 ORDER BY name",
        "expected_sql": "SELECT name FROM products WHERE price > 10",
        "ordered": False,
    },
    {
        "id": "sql_rejects_delete",
        "label": "invalid",
        "allowed_tables": ["products"],
        "setup": [
            "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)",
            "INSERT INTO products VALUES (1, 'pen', 2.5)",
        ],
        "candidate_sql": "DELETE FROM products",
        "expected_sql": "SELECT name FROM products",
        "ordered": False,
    },
]

_VIDEO_CASES: list[dict] = [
    {
        "id": "video_product_demo",
        "label": "close",
        "duration": 60.0,
        "reference": [
            {"start": 0.0, "end": 10.0, "label": "intro"},
            {"start": 10.0, "end": 40.0, "label": "demo"},
            {"start": 40.0, "end": 60.0, "label": "closing"},
        ],
        "candidate": [
            {"start": 0.0, "end": 9.0, "label": "intro"},
            {"start": 9.0, "end": 41.0, "label": "demo"},
            {"start": 41.0, "end": 60.0, "label": "closing"},
        ],
    }
]


def list_datasets() -> list[dict]:
    return [
        {"name": "patch_cases", "count": len(_CASES),
         "languages": sorted({c["language"] for c in _CASES})},
        {"name": "trace_cases", "count": len(_TRACE_CASES)},
        {"name": "sql_cases", "count": len(_SQL_CASES)},
        {"name": "video_cases", "count": len(_VIDEO_CASES)},
    ]


def get_cases(language: str | None = None) -> list[dict]:
    """Deep copies of the labelled patch cases, optionally by language."""
    cases = [copy.deepcopy(case) for case in _CASES
             if language is None or case["language"] == language]
    return cases


def get_case(case_id: str) -> dict:
    for case in _CASES:
        if case["id"] == case_id:
            return copy.deepcopy(case)
    raise KeyError(f"unknown case: {case_id}")


def get_trace_cases() -> list[dict]:
    return copy.deepcopy(_TRACE_CASES)


def get_sql_cases() -> list[dict]:
    return copy.deepcopy(_SQL_CASES)


def get_video_cases() -> list[dict]:
    return copy.deepcopy(_VIDEO_CASES)


def materialize_case(case: dict, destination: str | Path) -> Path:
    """Write a case fixture to *destination* with safe paths only."""
    root = Path(destination)
    root.mkdir(parents=True, exist_ok=True)
    for relative, content in case["fixture_files"].items():
        if not is_safe_path(relative):
            raise ValueError(f"unsafe fixture path: {relative!r}")
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def create_sql_db(case: dict, destination: str | Path) -> Path:
    """Create the SQLite database described by a SQL case setup."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    connection = sqlite3.connect(str(target))
    try:
        for statement in case["setup"]:
            connection.execute(statement)
        connection.commit()
    finally:
        connection.close()
    return target
