#!/usr/bin/env python3
"""sxledger_verify.py — standalone verifier for a Simbotix Ledger export.

One file, Python 3.9+ standard library only. You run it on your own machine, with no Simbotix account and no
network. It reads an export bundle (ledger-export.v1, see FORMAT.md) plus the checkpoints YOU kept, and reports
whether the ledger is intact.

  python3 -I sxledger_verify.py BUNDLE_DIR --checkpoints CP_DIR [--root-pubkey HEX] [--checkpoint-pubkey HEX] [--json]

Exit: 0 = verified; 1 = problems found (each line says what); 2 = check not possible (input missing).
Signatures (checkpoint and root manifest) are provenance only. A valid signature never accepts anything by itself;
the key-independent control is the EARLIEST locked root. If the optional 'cryptography' package is absent,
signatures are reported as "not checked" and every other check still runs.
"""
import base64, datetime as dt, glob, hashlib, json, os, re, sys

GENESIS = "0" * 64
EMPTY = hashlib.sha256(b"").hexdigest()
D_ENTRY = b"sxledger.v1\x00"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HOUR = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}Z$")
ENTRY_REQ = ("v", "seq", "type", "subject_ref", "digests", "created_at", "actor_ref", "prev_entry_hash", "entry_hash")
ENTRY_OPT = ("field_names", "fields_hmac", "key_id", "run_id")
CP_REQ = ("v", "stream", "seq", "entry_hash", "hour", "seal_hash", "seal_path", "prev_seal_hash")
PATTERNS = {
    "subject_ref": r"^[0-9a-f]{32}$", "fields_hmac": r"^[0-9a-f]{64}$",
    "key_id": r"^k_[a-z0-9][a-z0-9_-]{2,63}_v[1-9][0-9]{0,5}$",
    "created_at": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$",
    "actor_ref": r"^(u_[0-9a-f]{32}|h_[0-9a-f]{64}|svc:[a-z0-9][a-z0-9_.-]{0,63})$",
    "run_id": r"^run_[A-Za-z0-9_-]{8,64}$", "prev_entry_hash": r"^[0-9a-f]{64}$", "entry_hash": r"^[0-9a-f]{64}$",
}
TYPES = {"contract_signed", "approval", "payment", "site_record", "agent_action", "custom"}


# ---------- canonical forms (see FORMAT.md) ----------
def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(e):
    body = {k: v for k, v in e.items() if k != "entry_hash"}
    return hashlib.sha256(D_ENTRY + bytes.fromhex(e["prev_entry_hash"]) + _canon(body)).hexdigest()


def record_hash(row):
    c = {k: v for k, v in row.items() if k == "tenant_id" or v not in ("", [], None)}
    return hashlib.sha256(_canon(c)).hexdigest()


def _leaf(h):
    return hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()


def _node(l, r):
    return hashlib.sha256(b"\x01" + l + r).digest()


def merkle_root(leaf_hexes):
    if not leaf_hexes:
        return EMPTY
    lvl = [_leaf(h) for h in leaf_hexes]
    while len(lvl) > 1:
        nxt = [_node(lvl[i], lvl[i + 1]) for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) % 2:
            nxt.append(lvl[-1])
        lvl = nxt
    return lvl[0].hex()


def verify_proof(leaf_hex, proof, root_hex):
    try:
        h = _leaf(leaf_hex)
        for side, sib in proof:
            h = _node(bytes.fromhex(sib), h) if side == "L" else _node(h, bytes.fromhex(sib))
    except (ValueError, TypeError):
        return False
    return h.hex() == root_hex


def seal_hash(stream, hour, rows, prev):
    root = merkle_root([h for _, h in sorted((r["inserted_at"], record_hash(r)) for r in rows)])
    return hashlib.sha256(f"audit-seal.v1|{stream}|{hour}|{len(rows)}|{root}|{prev}".encode()).hexdigest()


def checkpoint_bytes(cp):
    return _canon({k: v for k, v in cp.items() if k != "sig_b64"})


def _t(iso):
    return dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))


# ---------- checks ----------
def entry_shape(e):
    if not isinstance(e, dict):
        return "not an object"
    miss = [k for k in ENTRY_REQ if k not in e]
    if miss:
        return f"missing {', '.join(miss)}"
    extra = [k for k in e if k not in ENTRY_REQ + ENTRY_OPT]
    if extra:
        return f"unknown field {', '.join(extra)}"
    if e["v"] != "ledger-entry.v1" or not isinstance(e["seq"], int) or e["seq"] < 1 or e["type"] not in TYPES:
        return "v, seq or type invalid"
    for k, pat in PATTERNS.items():
        if k in e and not (isinstance(e[k], str) and re.match(pat, e[k])):
            return f"{k} invalid"
    if not isinstance(e["digests"], list) or len(e["digests"]) > 64 or any(not re.match(r"^k:[0-9a-f]{64}$", str(d)) for d in e["digests"]):
        return "digests invalid (keyed k: digests only)"
    if "fields_hmac" in e and not ("field_names" in e and "key_id" in e):
        return "fields_hmac needs field_names and key_id"
    if e["digests"] and "key_id" not in e:
        return "digests need key_id"
    if e["type"] == "agent_action" and "run_id" not in e:
        return "agent_action needs run_id"
    return None


def verify_chain(entries):
    p = []
    seqs = [e.get("seq") for e in entries]
    if len(seqs) != len(set(seqs)):
        p.append("fork: duplicate seq ")
    prev = GENESIS
    for want, e in enumerate(sorted(entries, key=lambda x: x.get("seq", 0)), start=1):
        bad = entry_shape(e)
        if bad:
            p.append(f"seq {e.get('seq')}: shape: {bad}")
            if "prev_entry_hash" not in e or "entry_hash" not in e:
                break
        if e.get("seq") != want:
            p.append(f"gap: expected seq {want}, found {e.get('seq')}")
            break
        if e["prev_entry_hash"] != prev:
            p.append(f"seq {e['seq']}: broken link to previous entry")
        if entry_hash(e) != e["entry_hash"]:
            p.append(f"seq {e['seq']}: entry changed after it was written")
        prev = e["entry_hash"]
    return p


def compare_site_stream(site, stream_rows, stream):
    p = []
    s_by = {}
    for r in stream_rows:
        if r.get("stream") != stream:
            p.append(f"stream row seq {r.get('seq')}: belongs to another stream")
            continue
        s_by[r["seq"]] = {k: v for k, v in r.items() if k not in ("stream", "tenant_id", "inserted_at")}
    for e in site:
        if e.get("seq") not in s_by:
            p.append(f"seq {e.get('seq')}: on the site but not in the stream (undelivered outbox)")
        elif s_by[e["seq"]] != e:
            p.append(f"seq {e['seq']}: site differs from the stream copy (edited after append)")
    site_seqs = {e.get("seq") for e in site}
    for s in sorted(set(s_by) - site_seqs):
        p.append(f"seq {s}: in the stream but missing on the site (deleted on the site)")
    return p


def earliest_root(hour, versions, verify_sig):
    """-> (estate_root or None, problems, notes). Checks the EARLIEST version of the hour's
    locked root; the checkpoint's seal path ties your stream's seal into that root."""
    p, notes = [], []
    if any(v.get("delete_marker") for v in versions):
        p.append(f"root {hour}: delete marker on the locked root")
    vs = sorted((v for v in versions if not v.get("delete_marker")), key=lambda v: _t(v["written_at"]))
    if not vs:
        return None, p + [f"root {hour}: no locked root for this hour"], notes
    if len(vs) > 1:
        p.append(f"root {hour}: later version under the same key ({len(vs) - 1} extra); only the earliest counts")
    e = vs[0]
    end = _t(hour[:13] + ":00:00Z") + dt.timedelta(hours=1)
    if e.get("mode") != "COMPLIANCE":
        p.append(f"root {hour}: earliest version is not in COMPLIANCE mode")
    if _t(e["retain_until"]) < end + dt.timedelta(days=400):
        p.append(f"root {hour}: retention shorter than 400 days")
    w = _t(e["written_at"])
    if w < end:
        p.append(f"root {hour}: written before its hour ended")
    if w > end + dt.timedelta(hours=3):
        p.append(f"root {hour}: written later than seal time + 2 h")
    try:
        body = base64.b64decode(e["body_b64"])
        m = json.loads(body)
    except (ValueError, KeyError):
        return None, p + [f"root {hour}: earliest version is not a manifest"], notes
    if m.get("v") != "audit-root.v1" or m.get("hour") != hour or not HEX64.match(str(m.get("estate_root", ""))):
        p.append(f"root {hour}: manifest version, hour or root wrong")
        return None, p, notes
    s = verify_sig(body, e.get("sig_b64")) if e.get("sig_b64") else None
    if s is False:
        notes.append(f"root {hour}: signature does not verify with the given public key (provenance only)")
    elif s is None:
        notes.append(f"root {hour}: signature not checked")
    return m["estate_root"], p, notes


def verify_checkpoints(cps, entries, rows_by_hour, roots, verify_sig):
    p, notes = [], []
    by_seq = {e.get("seq"): e for e in entries}
    for cp in cps:
        tag = f"checkpoint seq {cp.get('seq')} @ {cp.get('hour')}"
        if not isinstance(cp, dict) or any(k not in cp for k in CP_REQ) or cp.get("v") != "ledger-checkpoint.v1" \
                or not HOUR.match(str(cp.get("hour"))) or not all(HEX64.match(str(cp.get(k))) for k in ("entry_hash", "seal_hash", "prev_seal_hash")):
            p.append(f"{tag}: not a ledger-checkpoint.v1"); continue
        e = by_seq.get(cp["seq"])
        if e is None or e.get("entry_hash") != cp["entry_hash"]:
            p.append(f"{tag}: the ledger no longer contains this entry as checkpointed: REWRITTEN or forged checkpoint")
        rows = rows_by_hour.get(cp["hour"], [])
        if seal_hash(cp["stream"], cp["hour"], rows, cp["prev_seal_hash"]) != cp["seal_hash"]:
            p.append(f"{tag}: the hour's stream rows do not reproduce the checkpoint's seal")
        if not any(r.get("seq") == cp["seq"] and r.get("entry_hash") == cp["entry_hash"] for r in rows):
            p.append(f"{tag}: checkpointed entry is not among the rows sealed in that hour (not bound to its seal)")
        root = roots.get(cp["hour"])
        if root is None:
            p.append(f"{tag}: no usable locked root for this hour")
        elif not verify_proof(cp["seal_hash"], cp["seal_path"], root):
            p.append(f"{tag}: seal is not in the EARLIEST locked root: forged or rewritten (key-independent check)")
        if "sig_b64" in cp:
            s = verify_sig(checkpoint_bytes(cp), cp["sig_b64"], which="checkpoint")
            if s is False:
                notes.append(f"{tag}: signature does not verify (provenance only)")
    return p, notes


def _sig_verifier(root_pub_hex, cp_pub_hex):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return lambda body, sig_b64, which="root": None
    keys = {w: (Ed25519PublicKey.from_public_bytes(bytes.fromhex(h)) if h else None) for w, h in (("root", root_pub_hex), ("checkpoint", cp_pub_hex))}
    def v(body, sig_b64, which="root"):
        k = keys[which]
        if k is None:
            return None
        try:
            k.verify(base64.b64decode(sig_b64), body); return True
        except Exception:
            return False
    return v


def _jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def run(bundle, cp_dir, root_pub=None, cp_pub=None):
    """-> (exit_code, problems, notes)"""
    try:
        man = json.load(open(os.path.join(bundle, "manifest.json"), encoding="utf-8"))
        entries = _jsonl(os.path.join(bundle, "entries.jsonl"))
    except (OSError, ValueError) as e:
        return 2, [f"check not possible: bundle unreadable ({type(e).__name__})"], []
    if man.get("v") != "ledger-export.v1" or not re.match(r"^ledger:[a-z0-9][a-z0-9_-]{2,63}$", str(man.get("stream"))):
        return 2, ["check not possible: manifest is not ledger-export.v1"], []
    stream = man["stream"]
    cps = []
    for f in sorted(glob.glob(os.path.join(cp_dir, "*.json"))):
        try:
            cps.append(json.load(open(f, encoding="utf-8")))
        except ValueError:
            return 1, [f"checkpoint file {os.path.basename(f)} is not JSON"], []
    if not cps:
        return 2, ["check not possible: no customer-held checkpoints given (the chain alone cannot catch a full rewrite)"], []
    rows_by_hour = {}
    for f in sorted(glob.glob(os.path.join(bundle, "stream", "*.jsonl"))):
        rows_by_hour[os.path.basename(f)[:-6]] = _jsonl(f)
    all_rows = [r for rs in rows_by_hour.values() for r in rs]
    vs = _sig_verifier(root_pub, cp_pub)
    problems, notes = [], []
    problems += verify_chain(entries)
    problems += compare_site_stream(entries, all_rows, stream)
    for h, rs in rows_by_hour.items():
        if any(r.get("inserted_at", "")[:13] + "Z" != h for r in rs):
            problems.append(f"stream {h}: a row is filed under the wrong hour")
    roots = {}
    for h in sorted({cp.get("hour") for cp in cps if isinstance(cp, dict)}):
        path = os.path.join(bundle, "roots", f"{h}.json")
        if not os.path.exists(path):
            problems.append(f"root {h}: missing from the bundle"); continue
        root, p, n = earliest_root(h, json.load(open(path, encoding="utf-8")).get("versions", []), vs)
        problems += p; notes += n
        if root:
            roots[h] = root
    p, n = verify_checkpoints(cps, entries, rows_by_hour, roots, vs)
    problems += p; notes += n
    if cps and not any(cp.get("seq") == max(e.get("seq", 0) for e in entries) for cp in cps if isinstance(cp, dict)):
        notes.append("entries after the latest checkpoint are covered by the chain and the stream only, not yet by a checkpoint")
    return (1 if problems else 0), problems, notes


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="Verify a Simbotix Ledger export against your own checkpoints.")
    ap.add_argument("bundle"); ap.add_argument("--checkpoints", required=True)
    ap.add_argument("--root-pubkey", help="hex ed25519 public key for root manifests (published in the Simbotix repo)")
    ap.add_argument("--checkpoint-pubkey", help="hex ed25519 public key for checkpoints")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    code, problems, notes = run(a.bundle, a.checkpoints, a.root_pubkey, a.checkpoint_pubkey)
    if a.json:
        print(json.dumps({"result": {0: "verified", 1: "problems", 2: "not_possible"}[code], "problems": problems, "notes": notes}, indent=1))
    else:
        print({0: "VERIFIED", 1: "PROBLEMS FOUND", 2: "CHECK NOT POSSIBLE"}[code])
        for x in problems:
            print("  problem:", x)
        for x in notes:
            print("  note:", x)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
