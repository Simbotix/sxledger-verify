# sxledger-verify

`sxledger_verify.py` checks a Simbotix Ledger on your own machine. You need no account and no network, only Python 3.9 or newer. It is one file and uses only the standard library.

A Simbotix Ledger is a tamper-evident record of business events (signed contracts, approvals, payments, agent actions). It holds **digests and opaque references only, never the documents**. This tool lets you check that nobody, Simbotix included, has edited, removed or rewritten entries since your checkpoints were issued.

## Use
```
python3 -I sxledger_verify.py path/to/bundle --checkpoints path/to/your/checkpoints
```

| Exit | Meaning |
|---|---|
| 0 | verified |
| 1 | problems found; each one is printed |
| 2 | the check is not possible (for example, no checkpoints were given: a chain on its own cannot catch a full rewrite) |

Add `--json` for machine-readable output. If you have the optional `cryptography` package, add `--root-pubkey` and `--checkpoint-pubkey` to check signatures. Signatures show who issued something. They are never what accepts or rejects it.

Try it on the synthetic samples:
```
python3 -I sxledger_verify.py samples/intact/bundle --checkpoints samples/intact/checkpoints       # VERIFIED
python3 -I sxledger_verify.py samples/rewritten/bundle --checkpoints samples/rewritten/checkpoints # PROBLEMS FOUND
```

## What it checks
1. **The chain:** every entry's hash, the links between entries, gaps, duplicates, and the field forms.
2. **Your copy against the stream copy:** edits after writing, deletions, and copies that were never delivered.
3. **The locked root for each hour:** only the earliest object version counts. COMPLIANCE mode, at least 400 days' retention, and a sensible write time are all required.
4. **Each of your checkpoints:**
   - the entry is still there as it was checkpointed;
   - the hour's rows reproduce its seal;
   - the seal is inside the earliest locked root.

   An older checkpoint still catches a later rewrite of the entries it covers.

The formats are in [FORMAT.md](FORMAT.md).

## What it does not prove
- It does not prove what a document says: it checks digests, not content.
- Entries written after your newest checkpoint are covered by the chain and the stream copy only, until the next checkpoint arrives.
- If the root version lists come from the same party that produced the bundle, read them from the bucket yourself where you have read access.

## Tests
```
python3 -m unittest discover -s tests -v
python3 tests/make_samples.py   # regenerates samples/ (synthetic data only)
```

## Licence
MIT. See [LICENSE](LICENSE).
