"""RFC 8785 JSON Canonicalization Scheme (JCS) & cross-language parity tests."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import proofcard_jcs as jcs  # noqa: E402

FIXTURES_PATH = Path(__file__).resolve().parent / "fixtures" / "rfc8785_vectors.json"


class CanonicalizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))

    def test_rfc8785_appendix_b_vectors(self) -> None:
        nums = self.fixtures["appendix_b_numbers"]
        self.assertEqual(
            jcs.canonicalize_json(nums["input"]).decode("utf-8"),
            nums["expected"],
        )

        struct = self.fixtures["appendix_b_structures"]
        self.assertEqual(
            jcs.canonicalize_json_bytes(struct["input_raw"]).decode("utf-8"),
            struct["expected"],
        )

    def test_utf16_code_unit_property_ordering(self) -> None:
        vec = self.fixtures["utf16_sorting"]
        actual = jcs.canonicalize_json_bytes(vec["input_raw"]).decode("utf-8")
        self.assertEqual(actual, vec["expected"])
        # Supplementary plane emoji (U+1F600 -> D83D DE00) MUST precede U+E000 and U+FB33.
        self.assertLess(actual.index("😀"), actual.index("\ue000"))
        self.assertLess(actual.index("\ue000"), actual.index("דּ"))

    def test_number_edge_cases(self) -> None:
        for case in self.fixtures["number_edges"]:
            self.assertEqual(
                jcs.canonicalize_json_bytes(case["raw"]).decode("utf-8"),
                case["expected"],
                f"Mismatch for {case['raw']}",
            )

    def test_schema_v1_card_canonical_bytes(self) -> None:
        vec = self.fixtures["schema_v1_card"]
        self.assertEqual(
            jcs.canonicalize_json_bytes(vec["input_raw"]).decode("utf-8"),
            vec["expected"],
        )

    def test_strict_rejections(self) -> None:
        # Duplicate keys (top-level and nested)
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json_bytes('{"a":1,"a":2}')
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json_bytes('{"x":{"k":1,"k":2}}')
        # NaN / Infinity
        for bad in ("NaN", "Infinity", "-Infinity", '{"a":NaN}', "[Infinity]"):
            with self.assertRaises(jcs.CanonicalizationError):
                jcs.canonicalize_json_bytes(bad)
        # Non-finite Python floats
        for val in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(jcs.CanonicalizationError):
                jcs.canonicalize_json(val)
        # Malformed UTF-8
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json_bytes(b'{"a":"\xff"}')
        # UTF-8 BOM
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json_bytes(b'\xef\xbb\xbf{"a":1}')
        # Lone surrogate
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json("\ud800")
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json({"k\udc00": 1})
        # Unsupported Python types
        for bad_obj in ({1, 2}, (1, 2), b"bytes", object()):
            with self.assertRaises(jcs.CanonicalizationError):
                jcs.canonicalize_json(bad_obj)
        # Non-string dict key
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json({1: "a"})  # type: ignore[dict-item]
        # Lossy integer outside IEEE 754 binary64 safe range
        with self.assertRaises(jcs.CanonicalizationError):
            jcs.canonicalize_json(2**53 + 1)

    def test_cross_language_parity_with_node_ecmascript(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed for cross-language ECMAScript check")
        # Node.js JSON.stringify matches RFC 8785 for numbers & strings; sort UTF-16 code units explicitly.
        js_prog = (
            "const fs=require('fs');"
            "const raw=fs.readFileSync(0,'utf8');"
            "const jcs=(v)=>{"
            "  if(v===null||typeof v!=='object') return JSON.stringify(v);"
            "  if(Array.isArray(v)) return '['+v.map(jcs).join(',')+']';"
            "  const ks=Object.keys(v).sort();"
            "  return '{'+ks.map(k=>JSON.stringify(k)+':'+jcs(v[k])).join(',')+'}';"
            "};"
            "process.stdout.write(jcs(JSON.parse(raw)));"
        )
        samples = [
            self.fixtures["appendix_b_structures"]["input_raw"],
            self.fixtures["utf16_sorting"]["input_raw"],
            self.fixtures["schema_v1_card"]["input_raw"],
            '{"z":-0.0,"a":[1e21,1e20,1e-6,1e-7,0.1+0.2]}'.replace("0.1+0.2", "0.30000000000000004"),
        ]
        for raw in samples:
            py_bytes = jcs.canonicalize_json_bytes(raw)
            res = subprocess.run([node, "-e", js_prog], input=raw.encode("utf-8"), capture_output=True, check=True)
            self.assertEqual(py_bytes, res.stdout)


if __name__ == "__main__":
    unittest.main()
