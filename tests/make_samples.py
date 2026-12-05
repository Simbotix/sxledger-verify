"""Regenerate samples/ from the synthetic writer (unsigned, so no key is needed):  python3 tests/make_samples.py"""
import os, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ledger_fixture as F  # noqa: E402

out = os.path.join(HERE, "..", "samples")
shutil.rmtree(out, ignore_errors=True)
w = F.build()
F.write_bundle(os.path.join(out, "intact"), w)
rw = F.build(rewrite_seq2=True)
F.write_bundle(os.path.join(out, "rewritten"), w, entries=rw["entries"], rows_by_hour=rw["rows_by_hour"])
print("samples written")
