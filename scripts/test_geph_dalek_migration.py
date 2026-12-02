"""Trust and wire compatibility boundaries for the Geph Dalek migration."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

import geph_vendor_source as vendor


ROOT = Path(__file__).resolve().parents[1]


class DalekMigrationTests(unittest.TestCase):
    def test_protocol_sources_require_both_adapters_and_the_sqlite_driver(self):
        legacy = set(vendor.EMBEDDED_PACKAGES)
        adapters = set(vendor.DALEK_PROTOCOL_PACKAGES)
        for extra in [adapters, *({path, vendor.SQLX_SQLITE_PATH} for path in adapters)]:
            packages = [{"path": path} for path in sorted(legacy | extra)]
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                vendor.embedded_package_specs({"packages": packages})
        complete = legacy | {vendor.SQLX_SQLITE_PATH} | adapters
        section = {"packages": [{"path": path} for path in sorted(complete)]}
        self.assertEqual(set(vendor.embedded_package_specs(section)), complete)
        for path, spec in vendor.DALEK_PROTOCOL_PACKAGES.items():
            self.assertEqual(vendor.embedded_root_edges(section)["patch", "crates-io", spec["name"]],
                             (spec["name"], path))

    def test_review_rebinding_cannot_renew_or_change_scanner_policy(self):
        previous = json.loads((ROOT / "scripts/fixtures/geph-sqlite-repair-policy-r5.json").read_bytes())
        current = copy.deepcopy(previous)
        reviewed_source = vendor.DALEK_MIGRATION_REVIEW_SOURCE_BINDING
        current["source_owned_review"].update(
            source_sha256=reviewed_source[2],
            review_sha256="d128c43273028872737c0d04c94b5508e1c1a91e8b8f13f38110263ce6c5e98a",
        )

        def verify(binding):
            return vendor._verify_policy_transition(
                previous_policy=previous, current_policy=current, previous_h2_present=False,
                current_h2_present=False, verified_source_binding=binding,
            )

        self.assertEqual(verify(reviewed_source), "updated-crypto-and-preserved-geph-wire-format")
        with self.assertRaises(ValueError):
            verify(None)
        with self.assertRaises(ValueError):
            verify((*reviewed_source[:3], "0" * 64))
        current["source_owned_review"]["expires"] = "2099-12-10"
        with self.assertRaises(ValueError):
            verify(reviewed_source)

    def test_retained_compatibility_fixture_matches_reviewed_adapters(self):
        wire = ROOT / "security/geph-source-owned-review/dalek-20261202/wire"
        receipt = json.loads((wire / "receipt.json").read_bytes())
        for name, expected in receipt["files_sha256"].items():
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256((wire / name).read_bytes()).hexdigest(), expected)
        # Future source changes must compare with these bytes or explicitly qualify
        # a new wire fixture. Upstream inputs and signed broker DTO are fixed here.
        source = json.loads((ROOT / "vendor/geph/SOURCE.json").read_bytes())
        packages = {p["name"]: p for p in source["embedded_packages"]["packages"]}
        current = {f["path"]: f["content"]
                   for f in packages["geph5-broker-protocol"]["files"]}
        self.assertEqual(current["src/signed.rs"], (wire / "src/new/signed.rs").read_text())
        rpc = next(f["content"] for f in packages["geph5-misc-rpc"]["files"] if f["path"] == "src/exit.rs")
        self.assertIn((wire / "src/new/rpc.rs").read_text(), rpc)
