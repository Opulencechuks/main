"""Focused tests for verify-batch targeted proof lookup.

Issue #1721: when both videoHash and proofId are supplied, the previous
implementation fetched one page of events by videoHash and then filtered by
proofId in Python.  A proof beyond the first page was silently reported as
not_found.

These tests cover:
- the find_proof_events_by_video_and_proof_id DB helper (SQL filters on both
  columns, case-insensitive proof id, truncated flag at the page boundary)
- the endpoint: targeted lookup is used when both keys are present, the
  truncated flag is surfaced, and the single-key paths are unchanged
"""
from __future__ import annotations

import unittest
from contextlib import contextmanager
from unittest.mock import patch

import app as app_module
import db as db_module
from db import PROOF_EVENTS_DEFAULT_LIMIT, find_proof_events_by_video_and_proof_id


VIDEO_HASH_A = "aa" * 32  # 64 hex chars
PROOF_ID_1 = "11" * 32
PROOF_ID_UPPER = "AB" * 32


class _FakeCursor:
    def __init__(self, rows, calls):
        self._rows = rows
        self._calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params):
        self._calls.append((sql, params))

    def fetchall(self):
        # Honour the LIMIT parameter like the database would.
        limit = self._calls[-1][1][-1]
        return self._rows[:limit]


class _FakeConnection:
    def __init__(self, rows, calls):
        self._rows = rows
        self._calls = calls

    def cursor(self):
        return _FakeCursor(self._rows, self._calls)


def _rows(count, proof_id=PROOF_ID_1):
    return [
        {"id": i, "video_hash": VIDEO_HASH_A, "proof_id": proof_id, "tx_status": "confirmed"}
        for i in range(count)
    ]


class TestFindProofEventsByVideoAndProofId(unittest.TestCase):
    """Unit tests for the new DB helper against a fake connection."""

    def _query(self, rows, proof_id=PROOF_ID_1):
        calls: list = []

        @contextmanager
        def fake_get_connection():
            yield _FakeConnection(rows, calls)

        with patch.object(db_module, "database_url", return_value="postgres://test"), patch.object(
            db_module, "get_connection", fake_get_connection
        ):
            result = find_proof_events_by_video_and_proof_id(VIDEO_HASH_A, proof_id)
        return result, calls

    def test_filters_on_both_columns_in_sql(self) -> None:
        (rows, truncated), calls = self._query(_rows(1))

        sql, params = calls[0]
        self.assertIn("where video_hash = %s", sql)
        self.assertIn("lower(proof_id) = %s", sql)
        self.assertEqual(params, (VIDEO_HASH_A, PROOF_ID_1, PROOF_EVENTS_DEFAULT_LIMIT + 1))
        self.assertEqual(len(rows), 1)
        self.assertFalse(truncated)

    def test_truncated_flag_at_page_boundary(self) -> None:
        """page_size + 1 matching rows should set truncated=True."""
        (rows, truncated), _ = self._query(_rows(PROOF_EVENTS_DEFAULT_LIMIT + 1))

        self.assertEqual(len(rows), PROOF_EVENTS_DEFAULT_LIMIT)
        self.assertTrue(truncated)

    def test_not_truncated_when_at_limit(self) -> None:
        (rows, truncated), _ = self._query(_rows(PROOF_EVENTS_DEFAULT_LIMIT))

        self.assertEqual(len(rows), PROOF_EVENTS_DEFAULT_LIMIT)
        self.assertFalse(truncated)

    def test_no_database_returns_empty(self) -> None:
        with patch.object(db_module, "database_url", return_value=None):
            self.assertEqual(find_proof_events_by_video_and_proof_id(VIDEO_HASH_A, PROOF_ID_1), ([], False))


class TestVerifyBatchTargetedLookup(unittest.TestCase):
    """Endpoint tests for /api/proofs/verify-batch."""

    def setUp(self) -> None:
        self.client = app_module.app.test_client()

    def _post(self, item):
        response = self.client.post("/api/proofs/verify-batch", json={"proofs": [item]})
        self.assertEqual(response.status_code, 200)
        return response.json["results"][0]

    def test_both_keys_use_targeted_lookup_not_first_page_filter(self) -> None:
        """Regression: the page-limited video lookup must not be used when both
        keys are present, so a proof beyond the first page is still found."""
        with patch("app.find_proof_events_by_video_and_proof_id", return_value=(_rows(1), False)) as targeted, patch(
            "app.find_proof_events_by_video"
        ) as by_video:
            result = self._post({"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1})

        targeted.assert_called_once_with(VIDEO_HASH_A, PROOF_ID_1)
        by_video.assert_not_called()
        self.assertEqual(result["status"], "verified")
        self.assertNotIn("truncated", result)

    def test_proof_id_is_lowercased_before_lookup(self) -> None:
        with patch("app.find_proof_events_by_video_and_proof_id", return_value=(_rows(1), False)) as targeted:
            result = self._post({"videoHash": VIDEO_HASH_A.upper(), "proofId": PROOF_ID_UPPER})

        targeted.assert_called_once_with(VIDEO_HASH_A, PROOF_ID_UPPER.lower())
        self.assertEqual(result["status"], "verified")

    def test_not_found_when_no_matching_events(self) -> None:
        with patch("app.find_proof_events_by_video_and_proof_id", return_value=([], False)):
            result = self._post({"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1})

        self.assertEqual(result["status"], "not_found")

    def test_truncated_field_present_when_history_exceeds_page(self) -> None:
        rows = _rows(PROOF_EVENTS_DEFAULT_LIMIT)
        with patch("app.find_proof_events_by_video_and_proof_id", return_value=(rows, True)):
            result = self._post({"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1})

        self.assertTrue(result.get("truncated"))

    def test_video_hash_only_path_unchanged(self) -> None:
        with patch("app.find_proof_events_by_video", return_value=(_rows(1), None)) as by_video, patch(
            "app.find_proof_events_by_video_and_proof_id"
        ) as targeted:
            result = self._post({"videoHash": VIDEO_HASH_A})

        by_video.assert_called_once()
        targeted.assert_not_called()
        self.assertEqual(result["status"], "verified")

    def test_proof_id_only_path_unchanged(self) -> None:
        with patch("app.find_proof_events_by_proof_id", return_value=_rows(1)) as by_proof, patch(
            "app.find_proof_events_by_video_and_proof_id"
        ) as targeted:
            result = self._post({"proofId": PROOF_ID_1})

        by_proof.assert_called_once_with(PROOF_ID_1)
        targeted.assert_not_called()
        self.assertEqual(result["status"], "verified")

    def test_dependency_failure_still_caught(self) -> None:
        with patch("app.find_proof_events_by_video_and_proof_id", side_effect=RuntimeError("db down")):
            result = self._post({"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1})

        self.assertEqual(result["status"], "dependency_failure")


if __name__ == "__main__":
    unittest.main()
