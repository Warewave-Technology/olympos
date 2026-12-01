"""Unit tests of filter_plugins/olympos_lock.py:  python3 -I tests/test_filters.py"""

import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "filter_plugins"))
import olympos_lock as f  # noqa: E402


class Filters(unittest.TestCase):
    def test_epoch_formats(self):
        want = 1796025600  # 2026-11-30T08:00:00Z
        for s in ("2026-11-30T08:00:00Z", "2026-11-30T08:00:00+00:00", "2026-11-30T08:00:00.1234567Z",
                  "2026-11-30T09:00:00+01:00", "2026-11-30T08:00:00"):
            self.assertEqual(f.olympos_epoch(s), want, s)

    def test_round_trip(self):
        self.assertEqual(f.olympos_iso(1796025600), "2026-11-30T08:00:00Z")
        self.assertEqual(f.olympos_epoch(f.olympos_iso(1796025600 + 3600)), 1796025600 + 3600)
        self.assertEqual(f.olympos_rfc1123(1796025600), "Mon, 30 Nov 2026 08:00:00 GMT")
        self.assertEqual(f.olympos_minute(1796025600 + 59), "2026-11-30T08:00Z")

    def test_error_code(self):
        cases = {
            "ERROR: This request is not authorized.\nRequestId:x\nTime:y\nErrorCode:AuthorizationPermissionMismatch": "AuthorizationPermissionMismatch",
            'Forbidden(<?xml version="1.0"?><Error><Code>AuthorizationPermissionMismatch</Code></Error>)': "AuthorizationPermissionMismatch",
            "ERROR: (ImmutabilityPolicyCannotBeShortened) The policy cannot be shortened.": "ImmutabilityPolicyCannotBeShortened",
            'ERROR: {"error": {"code": "ContainerImmutabilityPolicyFailure", "message": "x"}}': "ContainerImmutabilityPolicyFailure",
            "ERROR: something odd": "",
            # Real az 2.71 output, which carries no code:
            "WARNING: Datetime with no tzinfo will be considered UTC.\nERROR: Operation returned an invalid status "
            "'This request is not authorized to perform this operation using this permission.'": "AuthorizationPermissionMismatch",
            "ERROR: \nYou do not have the required permissions needed to perform this operation.\n": "AuthorizationPermissionMismatch",
            "<Code>BlobImmutableDueToPolicy</Code>": "BlobImmutableDueToPolicy",
            "": "",
        }
        for text, want in cases.items():
            self.assertEqual(f.olympos_error_code(text), want, text)

    def test_error_codes(self):
        arm = ('ERROR: {"status":"Failed","error":{"code":"DeploymentFailed","message":"x",'
               '"details":[{"code":"InvalidManagementPolicyRule","message":"y"}]}}')
        self.assertEqual(f.olympos_error_codes(arm), ["DeploymentFailed", "InvalidManagementPolicyRule"])
        self.assertEqual(f.olympos_error_codes(""), [])

    def test_first_line(self):
        self.assertEqual(f.olympos_first_line("\nERROR: boom\nmore"), "boom")
        self.assertEqual(f.olympos_first_line("WARNING: Datetime with no tzinfo will be considered UTC.\nERROR: boom"), "boom")
        self.assertEqual(f.olympos_first_line("ERROR: \nYou do not have the required permissions needed"), "You do not have the required permissions needed")
        self.assertEqual(f.olympos_first_line("x" * 500, 10), "x" * 10)

    def test_event(self):
        ev = {"eventType": "Microsoft.Storage.LifecyclePolicyCompleted", "data": {"deleteSummary": {}}}
        self.assertEqual(f.olympos_event(json.dumps(ev)), ev)
        self.assertEqual(f.olympos_event(base64.b64encode(json.dumps([ev]).encode()).decode()), ev)
        self.assertIsNone(f.olympos_event("not an event"))

    def test_policy(self):
        blob = {"name": "x/a.bin", "versionId": "2026-11-30T08:00:00.0000000Z", "isCurrentVersion": True,
                "properties": {"creationTime": "2026-11-30T08:00:00+00:00",
                               "immutabilityPolicy": {"expiryTime": "2026-12-01T08:00:00+00:00", "policyMode": "Locked"}}}
        p = f.olympos_policy(blob)
        self.assertEqual((p["mode"], p["expiry_epoch"], p["current"]), ("locked", 1796025600 + 86400, True))
        none = f.olympos_policy({"name": "y", "properties": {"immutabilityPolicy": {"expiryTime": None, "policyMode": None}}})
        self.assertEqual((none["mode"], none["expiry_epoch"], none["current"]), ("", 0, None))

    def test_lifecycle_runs(self):
        # As a real account sends them: errorList an empty string, the first run read at two observations.
        first = {"id": "1", "eventTime": "2026-11-30T01:10:08.0398167",
                 "data": {"scheduleTime": "2026/11/30 00:23:35.5032433", "policyRunSummary": {"completionStatus": "CompletedWithError"},
                          "deleteSummary": {"errorList": "", "successCount": 0, "totalObjectsCount": 2}}}
        second = {"id": "2", "eventTime": "2026-12-01T01:14:02.7537142",
                  "data": {"scheduleTime": "2026/12/01 00:25:22.7456922", "policyRunSummary": {"completionStatus": "CompletedWithError"},
                           "deleteSummary": {"errorList": "", "successCount": 1, "totalObjectsCount": 2}}}
        runs = f.olympos_lifecycle_runs([second, first, first])
        self.assertEqual([r["text"] for r in runs], ["2026/11/30 00:23 CompletedWithError, 0 of 2 deleted",
                                                      "2026/12/01 00:25 CompletedWithError, 1 of 2 deleted"])
        self.assertEqual([r["errors"] for r in runs], [[], []])
        self.assertEqual(f.olympos_lifecycle_runs([{"id": "3", "data": {"deleteSummary": {"errorList": "x: refused"}}}])[0]["errors"],
                         ["x: refused"])


if __name__ == "__main__":
    unittest.main()
