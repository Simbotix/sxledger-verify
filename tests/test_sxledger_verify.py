"""Tests for sxledger_verify.py. Standard library unittest; signature tests run only if 'cryptography' is installed.

  python3 -m unittest discover -s tests -v
"""
import base64, copy, json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ledger_fixture as F  # noqa: E402

VERIFIER = os.path.join(HERE, "..", "sxledger_verify.py")

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import hashlib
    _SK = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"synthetic test signing seed, not a secret").digest())
    SIGNER = _SK.sign
    PUB = _SK.public_key().public_bytes_raw().hex()
except ImportError:
    SIGNER = PUB = None


def run(bundle, cps, pub=None):
    cmd = [sys.executable, "-I", VERIFIER, bundle, "--checkpoints", cps, "--json"]
    if pub:
        cmd += ["--root-pubkey", pub, "--checkpoint-pubkey", pub]
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = json.loads(r.stdout)
    return r.returncode, out["problems"], out["notes"]


def has(items, s):
    return any(s in x for x in items)


class Verify(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.w = F.build(SIGNER)

    def tearDown(self):
        self.tmp.cleanup()

    def bundle(self, sub="b", **kw):
        return F.write_bundle(os.path.join(self.d, sub), self.w, **kw)

    def test_intact_ledger_verifies(self):
        code, ps, ns = run(*self.bundle(), PUB)
        self.assertEqual((code, ps), (0, []))

    def test_consistent_rewrite_is_caught_by_your_checkpoint(self):
        rw = F.build(SIGNER, rewrite_seq2=True)
        code, ps, _ = run(*self.bundle(entries=rw["entries"], rows_by_hour=rw["rows_by_hour"]), PUB)
        self.assertEqual(code, 1); self.assertTrue(has(ps, "REWRITTEN"))

    def test_rewrite_alone_is_internally_consistent(self):
        # control: without checkpoints the chain and stream of a full rewrite agree with each other
        rw = F.build(SIGNER, rewrite_seq2=True)
        self.assertTrue(all(F.entry_hash(e) == e["entry_hash"] for e in rw["entries"]))

    def test_forged_checkpoint_fails_on_the_earliest_locked_root(self):
        rw = F.build(SIGNER, rewrite_seq2=True)
        s10 = F.seal(F.H10, rw["rows_by_hour"][F.H10], F.GENESIS)
        s11 = F.seal(F.H11, rw["rows_by_hour"][F.H11], s10["seal_hash"])
        forged = F.checkpoint(rw["entries"][3], F.H11, s11, [], SIGNER)
        code, ps, _ = run(*self.bundle(entries=rw["entries"], rows_by_hour=rw["rows_by_hour"], checkpoints=[forged]), PUB)
        self.assertEqual(code, 1); self.assertTrue(has(ps, "EARLIEST locked root"))
        code, ps, _ = run(*self.bundle("b2", entries=rw["entries"], rows_by_hour=rw["rows_by_hour"],
                                       checkpoints=[self.w["checkpoints"][0], forged]), PUB)
        self.assertTrue(has(ps, "REWRITTEN"), "an older checkpoint you kept still catches it")

    def test_later_root_version_is_flagged_and_ignored(self):
        v = copy.deepcopy(self.w["versions"])
        v[F.H11] += F.root_versions(F.H11, "f" * 64, SIGNER, written_at="2026-01-15T13:00:00Z")
        code, ps, _ = run(*self.bundle(versions=v), PUB)
        self.assertEqual(code, 1); self.assertTrue(has(ps, "later version"))

    def test_delete_marker_mode_retention_and_timing(self):
        cases = [({"delete_marker": True, "written_at": "2026-01-16T00:00:00Z"}, None, "delete marker"),
                 (None, {"mode": "GOVERNANCE"}, "COMPLIANCE"),
                 (None, {"retain_until": "2026-03-01T00:00:00Z"}, "400 days"),
                 (None, {"written_at": "2026-01-15T11:30:00Z"}, "before its hour ended"),
                 (None, {"written_at": "2026-01-15T16:00:00Z"}, "seal time + 2 h")]
        for i, (extra, over, want) in enumerate(cases):
            v = copy.deepcopy(self.w["versions"])
            if extra:
                v[F.H11].append(extra)
            if over:
                v[F.H11] = F.root_versions(F.H11, self.w["roots"][F.H11], SIGNER, **over)
            code, ps, _ = run(*self.bundle(f"t{i}", versions=v), PUB)
            self.assertEqual(code, 1, want); self.assertTrue(has(ps, want), want)

    def test_missing_root_is_a_problem(self):
        v = {F.H10: self.w["versions"][F.H10]}
        code, ps, _ = run(*self.bundle(versions=v), PUB)
        self.assertEqual(code, 1); self.assertTrue(has(ps, "missing from the bundle"))

    def test_site_edit_deletion_and_undelivered_row(self):
        e = copy.deepcopy(self.w["entries"]); e[2]["fields_hmac"] = "0" * 64
        self.assertTrue(has(run(*self.bundle("e", entries=e), PUB)[1], "edited after append"))
        self.assertTrue(has(run(*self.bundle("d", entries=self.w["entries"][:3]), PUB)[1], "missing on the site"))
        r = {h: list(v) for h, v in self.w["rows_by_hour"].items()}; r[F.H11] = r[F.H11][:1]
        self.assertTrue(has(run(*self.bundle("u", rows_by_hour=r), PUB)[1], "undelivered"))

    def test_gap_and_plain_digest(self):
        e = copy.deepcopy(self.w["entries"]); del e[1]
        self.assertTrue(has(run(*self.bundle("g", entries=e), PUB)[1], "gap"))
        e = copy.deepcopy(self.w["entries"]); e[0]["digests"] = ["0" * 64]; e[0]["entry_hash"] = F.entry_hash(e[0])
        self.assertTrue(has(run(*self.bundle("p", entries=e), PUB)[1], "keyed"))

    def test_check_not_possible(self):
        self.assertEqual(run(*self.bundle("n", checkpoints=[]), PUB)[0], 2)
        self.assertEqual(run(*self.bundle("m", manifest={"v": "other"}), PUB)[0], 2)

    def test_standard_library_only(self):
        src = open(VERIFIER).read()
        self.assertNotIn("jsonschema", src)
        self.assertEqual(src.count("from cryptography"), 1)

    @unittest.skipIf(SIGNER is None, "cryptography not installed")
    def test_bad_signature_is_a_note_never_a_verdict(self):
        v = copy.deepcopy(self.w["versions"])
        for x in v.values():
            x[0]["sig_b64"] = base64.b64encode(b"\x00" * 64).decode()
        code, ps, ns = run(*self.bundle(versions=v), PUB)
        self.assertEqual(code, 0); self.assertTrue(has(ns, "does not verify"))

    def test_without_keys_signatures_are_not_checked(self):
        code, ps, ns = run(*self.bundle())
        self.assertEqual(code, 0); self.assertTrue(has(ns, "not checked") or SIGNER is None)


if __name__ == "__main__":
    unittest.main()
