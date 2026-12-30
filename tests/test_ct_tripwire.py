import importlib.util
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "ct_tripwire", Path(__file__).resolve().parents[1] / "src" / "ct_tripwire.py"
)
ct = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ct)

TARGETS = {
    "exact_domains": ["poste.dz", "djezzy.dz"],
    "brand_keywords": ["sonatrach", "baridi"],
}


def cert(**kw):
    base = {
        "issuer_ca_id": 1234,
        "common_name": "example.dz",
        "name_value": "example.dz\nwww.example.dz",
    }
    base.update(kw)
    return base


class TemplateTests(unittest.TestCase):
    def test_same_structure_same_hash(self):
        a = ct.template_hash(ct.extract_template(cert(common_name="a.dz")))
        b = ct.template_hash(ct.extract_template(cert(common_name="b.dz")))
        self.assertEqual(a, b)

    def test_different_issuer_different_hash(self):
        a = ct.template_hash(ct.extract_template(cert()))
        b = ct.template_hash(ct.extract_template(cert(issuer_ca_id=9999)))
        self.assertNotEqual(a, b)

    def test_cluster_groups_same_template(self):
        with tempfile.TemporaryDirectory() as td:
            old = ct.DB_PATH
            ct.DB_PATH = os.path.join(td, "ct.db")
            try:
                con = ct.init_db()
                now = datetime.now(timezone.utc).isoformat()
                th = ct.template_hash(ct.extract_template(cert()))
                for i in (1, 2):
                    con.execute(
                        "INSERT INTO certs (crt_sh_id, template_hash, first_seen) VALUES (?, ?, ?)",
                        (str(i), th, now),
                    )
                con.commit()
                self.assertEqual(ct.cluster_certs(con), 1)
                rows = con.execute(
                    "SELECT cluster_id FROM certs ORDER BY crt_sh_id"
                ).fetchall()
                self.assertTrue(all(r[0] and r[0].startswith("cluster_") for r in rows))
                con.close()
            finally:
                ct.DB_PATH = old


class MatchingTests(unittest.TestCase):
    def test_exact_and_keyword_match(self):
        ok, reason = ct.matches_targets(cert(common_name="login.poste.dz"), TARGETS)
        self.assertTrue(ok)
        self.assertEqual(reason, "exact:poste.dz")
        ok, reason = ct.matches_targets(
            cert(common_name="sonatrach-secure.example.com"), TARGETS
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "keyword:sonatrach")

    def test_no_match(self):
        ok, reason = ct.matches_targets(cert(common_name="unrelated.example.org"), TARGETS)
        self.assertFalse(ok)
        self.assertIsNone(reason)


class TimeFilterTests(unittest.TestCase):
    def test_parse_not_before(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        parsed = ct._parse_not_before(now.strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertEqual(parsed, now)
        self.assertIsNone(ct._parse_not_before("not-a-date"))
        # Window check used by fetch_recent: recent cert passes, old cert fails.
        cutoff = now - timedelta(hours=6)
        self.assertGreaterEqual(parsed, cutoff)
        old = ct._parse_not_before(
            (now - timedelta(hours=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        self.assertLess(old, cutoff)


if __name__ == "__main__":
    unittest.main()
