import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from http.client import IncompleteRead
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from scripts.__main__ import main
from app.ingestion.nvd import NvdClient, SourceError
from app.ingestion.prepare import CHUNK_SIZE, prepare
from app.ingestion.storage import read_json

FIXTURE = Path(__file__).parent / "fixtures" / "demo.json"


def page(items, start, total):
    return {"startIndex": start, "resultsPerPage": len(items), "totalResults": total,
            "vulnerabilities": items}


class CollectorTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.raw = Path(temporary.name) / "raw.json"
        self.dataset = Path(temporary.name) / "dataset.json"
        self.entries = read_json(FIXTURE)["vulnerabilities"]

    def run_cli(self, *args):
        with redirect_stdout(io.StringIO()) as output:
            status = main(args)
        return status, json.loads(output.getvalue()) if status == 0 else None

    @patch("collector.nvd.time.sleep")
    @patch("collector.nvd.urlopen")
    def test_pagination_http_query_and_cli_raw_output(self, open_url, _sleep):
        open_url.side_effect = [
            io.BytesIO(json.dumps(page(self.entries[:2], 0, 5)).encode()),
            io.BytesIO(json.dumps(page(self.entries[2:4], 2, 5)).encode()),
            io.BytesIO(json.dumps(page(self.entries[4:], 4, 5)).encode()),
        ]
        status, result = self.run_cli("collect", "--published", "2025-01-01", "2025-01-02",
                                      "--page-size", "2", "--output", str(self.raw))
        self.assertEqual(status, 0)
        self.assertEqual((result["pages"], result["received"]), (3, 5))
        queries = [parse_qs(urlsplit(call.args[0].full_url).query) for call in open_url.call_args_list]
        self.assertEqual([query["startIndex"] for query in queries], [["0"], ["2"], ["4"]])
        self.assertTrue(all("pubStartDate" in query and "pubEndDate" in query for query in queries))
        self.assertEqual(read_json(self.raw)["vulnerabilities"], self.entries)

    @patch.object(NvdClient, "_request")
    def test_limit_sets_last_page_size(self, request):
        request.side_effect = [page(self.entries[:2], 0, 5), page(self.entries[2:3], 2, 5)]
        raw = NvdClient().collect({}, page_size=2, limit=3)
        self.assertEqual(request.call_args_list[1].args[0]["resultsPerPage"], 1)
        self.assertEqual(len(raw["vulnerabilities"]), 3)

    @patch.object(NvdClient, "_request")
    def test_empty_response_is_valid(self, request):
        request.return_value = page([], 0, 0)
        self.assertEqual(NvdClient().collect({}, 2)["vulnerabilities"], [])

    @patch("collector.nvd.time.sleep")
    @patch("collector.nvd.urlopen")
    def test_temporary_http_failure_is_retried(self, open_url, _sleep):
        open_url.side_effect = [HTTPError(None, 429, "rate limit", {}, None),
                                io.BytesIO(json.dumps(page([], 0, 0)).encode())]
        self.assertEqual(NvdClient().collect({}, 2)["pages"], 1)
        self.assertEqual(open_url.call_count, 2)

    @patch("collector.nvd.time.sleep")
    @patch("collector.nvd.urlopen")
    def test_interrupted_response_body_is_retried(self, open_url, _sleep):
        open_url.side_effect = [IncompleteRead(b"{"),
                                io.BytesIO(json.dumps(page([], 0, 0)).encode())]
        self.assertEqual(NvdClient().collect({}, 2)["pages"], 1)
        self.assertEqual(open_url.call_count, 2)

    @patch.object(NvdClient, "_request")
    def test_incomplete_page_preserves_previous_raw_file(self, request):
        self.raw.write_text("previous snapshot")
        request.side_effect = [page(self.entries[:1], 0, 5), page([], 1, 5)]
        status, _ = self.run_cli("collect", "--cve", "CVE-2099-0001", "--output", str(self.raw))
        self.assertEqual(status, 1)
        self.assertEqual(self.raw.read_text(), "previous snapshot")

    @patch.object(NvdClient, "_request", return_value={"startIndex": 0})
    def test_malformed_api_response_is_detected(self, _request):
        with self.assertRaises(SourceError):
            NvdClient().collect({}, 2)

    def test_prepare_cli_validates_deduplicates_and_preserves_metadata(self):
        status, stats = self.run_cli("prepare", "--input", str(FIXTURE), "--output", str(self.dataset))
        self.assertEqual(status, 0)
        self.assertEqual((stats["received"], stats["duplicates"], stats["rejected"]), (5, 1, 2))
        self.assertEqual((stats["records"], stats["documents"]), (2, 3))
        dataset = read_json(self.dataset)
        record = dataset["records"][0]
        self.assertTrue(record["description"].startswith("Latest synthetic advisory."))
        self.assertEqual(record["last_modified"], "2099-01-02T10:00:00.000000Z")
        self.assertEqual(record["cwe"], ["CWE-20"])
        self.assertEqual(record["cvss"][0]["severity"], "MEDIUM")
        self.assertEqual(len(record["affected_products"]), 1)
        self.assertEqual(record["affected_products"][0]["versionEndExcluding"], "2.0")
        self.assertEqual(record["references"], ["https://example.invalid/advisories/1"])
        chunks = [item for item in dataset["documents"] if item["cve_id"] == record["cve_id"]]
        self.assertEqual(len(chunks), 2)
        self.assertTrue(all(len(item["text"]) <= CHUNK_SIZE for item in chunks))
        self.assertTrue(all(item["source_url"] == record["source_url"] for item in chunks))
        self.assertEqual([item["raw_position"] for item in dataset["rejected"]], [3, 4])

    def test_repeat_and_older_batch_are_idempotent(self):
        snapshot, _ = prepare(self.entries, {"records": [], "documents": []})
        repeat, stats = prepare(self.entries, snapshot)
        self.assertEqual(repeat, snapshot)
        self.assertEqual((stats["inserted"], stats["updated"], stats["unchanged"]), (0, 0, 2))
        _, stats = prepare(self.entries[:1], snapshot)
        self.assertEqual((stats["updated"], stats["unchanged"]), (0, 1))

    def test_newer_revision_replaces_previous_fragments(self):
        snapshot, _ = prepare(self.entries, {"records": [], "documents": []})
        revision = {"cve": {**self.entries[0]["cve"], "lastModified": "2099-01-03T00:00:00Z"}}
        updated, stats = prepare([revision], snapshot)
        self.assertEqual((stats["updated"], stats["records"], stats["documents"]), (1, 2, 2))
        self.assertEqual(updated["records"][0]["description"], "Old synthetic description.")


if __name__ == "__main__":
    unittest.main()
