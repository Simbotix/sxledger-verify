"""Synthetic ledger writer for the tests and samples. Test data only: every key, id and value here is made up.

It writes a ledger the way FORMAT.md describes (entries, the stream copy, hourly seals, an estate root per hour,
checkpoints and locked-root version lists), so the verifier can be tested against an independent writer."""
import base64, datetime as dt, hashlib, hmac, json, os

GENESIS = "0" * 64
EMPTY = hashlib.sha256(b"").hexdigest()
TEST_KEY = b"synthetic tenant key for tests, not a secret"
TENANT = "demo-tenant"
STREAM = f"ledger:{TENANT}"


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def doc_digest(key, data):
    return "k:" + hmac.new(key, b"sxledger.v1/doc\x00" + hashlib.sha256(data).digest(), hashlib.sha256).hexdigest()


def fields_hmac(key, fields):
    return hmac.new(key, b"sxledger.v1/fields\x00" + canon(fields), hashlib.sha256).hexdigest()


def entry_hash(e):
    body = {k: v for k, v in e.items() if k != "entry_hash"}
    return hashlib.sha256(b"sxledger.v1\x00" + bytes.fromhex(e["prev_entry_hash"]) + canon(body)).hexdigest()


def append(chain, **kw):
    prev = chain[-1] if chain else None
    e = {"v": "ledger-entry.v1", "seq": prev["seq"] + 1 if prev else 1,
         "prev_entry_hash": prev["entry_hash"] if prev else GENESIS, **kw}
    e["entry_hash"] = entry_hash(e)
    chain.append(e)
    return e


def stream_row(e, inserted_at):
    return {**e, "stream": STREAM, "tenant_id": TENANT, "inserted_at": inserted_at}


def record_hash(row):
    return hashlib.sha256(canon({k: v for k, v in row.items() if k == "tenant_id" or v not in ("", [], None)})).hexdigest()


def _leaf(h):
    return hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()


def _node(l, r):
    return hashlib.sha256(b"\x01" + l + r).digest()


def _levels(leaves):
    lvl = [_leaf(h) for h in leaves]
    out = [lvl]
    while len(lvl) > 1:
        nxt = [_node(lvl[i], lvl[i + 1]) for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) % 2:
            nxt.append(lvl[-1])
        lvl = nxt
        out.append(lvl)
    return out


def merkle_root(leaves):
    return EMPTY if not leaves else _levels(leaves)[-1][0].hex()


def inclusion_proof(leaves, index):
    proof, i = [], index
    for lvl in _levels(leaves)[:-1]:
        sib = i ^ 1
        if sib < len(lvl):
            proof.append(["L" if sib < i else "R", lvl[sib].hex()])
        i //= 2
    return proof


def seal(hour, rows, prev):
    root = merkle_root([h for _, h in sorted((r["inserted_at"], record_hash(r)) for r in rows)])
    sh = hashlib.sha256(f"audit-seal.v1|{STREAM}|{hour}|{len(rows)}|{root}|{prev}".encode()).hexdigest()
    return {"seal_hash": sh, "prev_seal_hash": prev}


def checkpoint(entry, hour, the_seal, seal_path, signer=None):
    cp = {"v": "ledger-checkpoint.v1", "stream": STREAM, "seq": entry["seq"], "entry_hash": entry["entry_hash"],
          "hour": hour, "seal_hash": the_seal["seal_hash"], "prev_seal_hash": the_seal["prev_seal_hash"], "seal_path": seal_path}
    if signer:
        cp["sig_b64"] = base64.b64encode(signer(canon({k: v for k, v in cp.items() if k != "sig_b64"}))).decode()
    return cp


def root_versions(hour, root, signer=None, **over):
    end = dt.datetime.fromisoformat(hour[:13] + ":00:00+00:00") + dt.timedelta(hours=1)
    body = json.dumps({"v": "audit-root.v1", "hour": hour, "estate_root": root, "prev_estate_root": GENESIS},
                      sort_keys=True, separators=(",", ":")).encode()
    v = {"written_at": (end + dt.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"), "mode": "COMPLIANCE",
         "retain_until": (end + dt.timedelta(days=401)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "body_b64": base64.b64encode(body).decode()}
    if signer:
        v["sig_b64"] = base64.b64encode(signer(body)).decode()
    v.update(over)
    return [v]


H10, H11 = "2026-01-15T10Z", "2026-01-15T11Z"


def build(signer=None, rewrite_seq2=False):
    """-> dict(entries, rows_by_hour, roots, versions, checkpoints). Two hours, two entries each, one other
    stream's seal per hour so the estate root has a sibling. rewrite_seq2 re-writes entry 2 and everything after
    it consistently (what a dishonest operator could produce) but keeps the ORIGINAL roots and checkpoints."""
    k = TEST_KEY
    specs = [
        dict(type="contract_signed", subject_ref="a1" * 16, digests=[doc_digest(k, b"signed agreement"), doc_digest(k, b"certificate")],
             key_id="k_demo_v1", created_at="2026-01-15T10:05:00.000000Z", actor_ref="u_" + "1" * 32),
        dict(type="approval", subject_ref="b2" * 16, digests=[], field_names=["decision"], fields_hmac=fields_hmac(k, {"decision": "approve"}),
             key_id="k_demo_v1", created_at="2026-01-15T10:20:00.000000Z", actor_ref="u_" + "2" * 32),
        dict(type="payment", subject_ref="c3" * 16, digests=[doc_digest(k, b"payment record")], field_names=["amount", "currency"],
             fields_hmac=fields_hmac(k, {"amount": "100.00", "currency": "USD"}), key_id="k_demo_v1",
             created_at="2026-01-15T11:02:00.000000Z", actor_ref="svc:accounting"),
        dict(type="agent_action", subject_ref="d4" * 16, digests=[], created_at="2026-01-15T11:40:00.000000Z",
             actor_ref="svc:workflow-engine", run_id="run_DEMO0000001"),
    ]
    at = ["2026-01-15T10:05:00.100000Z", "2026-01-15T10:20:00.100000Z", "2026-01-15T11:02:00.100000Z", "2026-01-15T11:40:00.100000Z"]

    def world(specs):
        chain = []
        for s in specs:
            append(chain, **s)
        rows = [stream_row(e, a) for e, a in zip(chain, at)]
        rbh = {H10: rows[:2], H11: rows[2:]}
        s10 = seal(H10, rbh[H10], GENESIS)
        s11 = seal(H11, rbh[H11], s10["seal_hash"])
        return chain, rbh, s10, s11

    chain, rbh, s10, s11 = world(specs)
    est = {H10: [s10["seal_hash"], hashlib.sha256(b"other stream 10").hexdigest()],
           H11: [s11["seal_hash"], hashlib.sha256(b"other stream 11").hexdigest()]}
    roots = {h: merkle_root(v) for h, v in est.items()}
    cps = [checkpoint(chain[1], H10, s10, inclusion_proof(est[H10], 0), signer),
           checkpoint(chain[3], H11, s11, inclusion_proof(est[H11], 0), signer)]
    if rewrite_seq2:
        specs = [dict(s) for s in specs]
        specs[1]["fields_hmac"] = fields_hmac(k, {"decision": "reject"})
        chain, rbh, _, _ = world(specs)
    return dict(entries=chain, rows_by_hour=rbh, roots=roots,
                versions={h: root_versions(h, r, signer) for h, r in roots.items()}, checkpoints=cps)


def write_bundle(d, w, entries=None, rows_by_hour=None, versions=None, checkpoints=None, manifest=None):
    b, c = os.path.join(d, "bundle"), os.path.join(d, "checkpoints")
    for p in (os.path.join(b, "stream"), os.path.join(b, "roots"), c):
        os.makedirs(p, exist_ok=True)
    with open(os.path.join(b, "manifest.json"), "w") as f:
        json.dump(manifest or {"v": "ledger-export.v1", "stream": STREAM}, f, indent=1)
    with open(os.path.join(b, "entries.jsonl"), "w") as f:
        for e in (w["entries"] if entries is None else entries):
            f.write(json.dumps(e, sort_keys=True) + "\n")
    for h, rs in (w["rows_by_hour"] if rows_by_hour is None else rows_by_hour).items():
        with open(os.path.join(b, "stream", h + ".jsonl"), "w") as f:
            for r in rs:
                f.write(json.dumps(r, sort_keys=True) + "\n")
    for h, v in (w["versions"] if versions is None else versions).items():
        with open(os.path.join(b, "roots", h + ".json"), "w") as f:
            json.dump({"versions": v}, f, indent=1)
    for i, cp in enumerate(w["checkpoints"] if checkpoints is None else checkpoints):
        with open(os.path.join(c, f"checkpoint-{i + 1}.json"), "w") as f:
            json.dump(cp, f, indent=1)
    return b, c
