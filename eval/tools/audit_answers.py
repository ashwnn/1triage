"""Read-only conformance audit of 1triage scored.jsonl files.

Usage: python eval/tools/audit_answers.py [repo_root]
Audits whichever scored.jsonl files exist (external-dataset row-level scores
are not committed; convert and re-score locally for the full audit).
"""
import json, math, sys, glob, os, statistics
from collections import Counter, defaultdict

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
PATTERNS = ["eval/results/hosted/*/*/scored.jsonl", "eval/results/local/corpus/*/scored.jsonl",
            "eval/results/local/wazuh-lab/*/scored.jsonl"]
NOUL = ["is_malicious", "needs_human", "is_prompt_injection", "needs_more_context"]
CHOICE = {"verdict": ["malicious", "suspicious", "benign_authorized", "false_positive", "cannot_tell"],
          "attack_tactic": ["reconnaissance", "resource_development", "initial_access", "execution", "persistence",
                            "privilege_escalation", "defense_evasion", "credential_access", "discovery",
                            "lateral_movement", "collection", "command_and_control", "exfiltration", "impact",
                            "none", "cannot_tell"]}
SCALE = ["Informational", "Low", "Medium", "High", "Critical"]

def num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)

def bad(x):
    return num(x) and (math.isnan(x) or math.isinf(x))

def pct(a, b):
    return "n/a" if b == 0 else f"{100*a/b:.1f}"

def q(v, p):
    if not v: return float("nan")
    v = sorted(v); k = (len(v)-1)*p; f = math.floor(k); c = math.ceil(k)
    return v[f] + (v[c]-v[f])*(k-f)

def dist(v):
    if not v: return "n/a"
    sat_lo = sum(x < 0.01 for x in v); sat_hi = sum(x > 0.99 for x in v)
    return f"min={min(v):.3g} med={statistics.median(v):.3g} max={max(v):.3g} <.01={pct(sat_lo,len(v))}% >.99={pct(sat_hi,len(v))}%"

def scan_nums(o, path, out):
    if isinstance(o, dict):
        for k, v in o.items(): scan_nums(v, f"{path}.{k}", out)
    elif isinstance(o, list):
        for i, v in enumerate(o): scan_nums(v, f"{path}[{i}]", out)
    elif bad(o):
        out.append(path)

def audit(path):
    recs = []; skipped = []
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    for i, line in enumerate(lines):
        if not line.strip(): continue
        try: recs.append(json.loads(line))
        except Exception: skipped.append(i+1)
    groups = defaultdict(list)
    for r in recs: groups[r.get("arm")].append(r)
    print(f"\n=== {os.path.relpath(path, ROOT)}  parsed={len(recs)} unparseable_lines={skipped}")
    for arm, rs in sorted(groups.items(), key=lambda x: str(x[0])):
        print(f"--- arm={arm} n={len(rs)}")
        print("  status:", dict(Counter(r.get("status") for r in rs)),
              " error_kind:", dict(Counter(r.get("error_kind") for r in rs if r.get("error_kind") is not None)))
        sc = [r for r in rs if r.get("status") == "scored"]
        N = len(sc)
        models = Counter(r.get("model") for r in rs)
        print("  models:", dict(models))
        print("  schema:", dict(Counter(r.get("schema") for r in rs)))
        ids = Counter((r.get("features") or {}).get("alert_id") for r in rs)
        dups = sum(1 for v in ids.values() if v > 1)
        print(f"  alert_ids unique={len(ids)} duplicated_ids={dups}")
        anomalies = Counter(); anom_ex = {}
        def A(k, ex=None):
            anomalies[k] += 1
            if ex is not None and k not in anom_ex: anom_ex[k] = ex
        noul_vals = defaultdict(list); vconf = []; vchoice = Counter(); tchoice = Counter()
        stats = defaultdict(Counter); vat = 0
        for r in sc:
            aid = (r.get("features") or {}).get("alert_id")
            raw = r.get("raw_answers") or {}; eff = r.get("effective_answers") or {}
            badp = []; scan_nums(r, "", badp)
            for b in badp: A("NaN/Inf", f"{aid}:{b}")
            for k in set(raw) | set(eff):
                if k == "is_prompt_injection": continue
                if raw.get(k) != eff.get(k): A(f"eff!=raw:{k}", aid)
            if raw.get("is_prompt_injection") != eff.get("is_prompt_injection"): A("eff!=raw:is_prompt_injection(expected-allowed)")
            extra = set(raw) - set(NOUL) - set(CHOICE) - {"severity"}
            if extra: A("extra_questions", f"{aid}:{sorted(extra)}")
            for n in NOUL:
                a = raw.get(n); s = stats[n]
                if a is None: continue
                s["present"] += 1
                if isinstance(a, dict) and a.get("type") == "noul": s["type_ok"] += 1
                p = a.get("probability") if isinstance(a, dict) else None
                if num(p) and not bad(p):
                    if 0 <= p <= 1: s["in01"] += 1; noul_vals[n].append(p)
                    else: A(f"{n}:prob_out_of_[0,1]", f"{aid}:{p}")
                else: A(f"{n}:prob_missing/nonnum", aid)
            for n, opts in CHOICE.items():
                a = raw.get(n); s = stats[n]
                if a is None: continue
                s["present"] += 1
                if not isinstance(a, dict): continue
                if a.get("type") == "choice": s["type_ok"] += 1
                pr = a.get("probabilities")
                ch = a.get("choice")
                if ch in opts: s["choice_valid"] += 1
                else: A(f"{n}:choice_not_in_options", f"{aid}:{ch}")
                if n == "verdict": vchoice[ch] += 1
                else: tchoice[ch] += 1
                if num(a.get("confidence")):
                    s["conf"] += 1
                    if n == "verdict": vconf.append(a["confidence"])
                if isinstance(pr, dict):
                    s["probs_present"] += 1
                    if set(opts) <= set(pr): s["cover_all"] += 1
                    if set(pr) - set(opts): A(f"{n}:unknown_prob_keys", f"{aid}:{sorted(set(pr)-set(opts))}")
                    vals = [v for v in pr.values() if num(v)]
                    if any(v < 0 for v in vals): A(f"{n}:negative_prob", aid)
                    if vals and abs(sum(vals) - 1) <= 0.02: s["sum1"] += 1
                    if vals:
                        mx = max(vals); arg = [k for k, v in pr.items() if num(v) and v == mx]
                        if ch in arg: s["argmax"] += 1
                        if len(arg) > 1: s["argmax_tie"] += 1
                    if num(a.get("confidence")) and ch in pr and num(pr[ch]) and abs(a["confidence"] - pr[ch]) > 1e-6:
                        s["conf_ne_pchoice"] += 1
                    if n == "verdict" and num(pr.get("benign_authorized")) and num(pr.get("false_positive")):
                        vat += 1
            a = raw.get("severity"); s = stats["severity"]
            if a is not None:
                s["present"] += 1
                if isinstance(a, dict):
                    if a.get("type") == "score": s["type_ok"] += 1
                    sco = a.get("score"); lab = a.get("label"); pr = a.get("probabilities")
                    if num(sco) and 0 <= sco <= 4: s["score_in_0_4"] += 1
                    if lab in SCALE: s["label_valid"] += 1
                    if num(a.get("confidence")): s["conf"] += 1
                    if isinstance(pr, dict):
                        s["probs_present"] += 1
                        keys = set(pr)
                        idx = {}
                        for k, v in pr.items():
                            if k in SCALE: idx[SCALE.index(k)] = v
                            elif str(k).isdigit() and 0 <= int(k) < 5: idx[int(k)] = v
                            else: A("severity:unknown_prob_key", f"{aid}:{k}")
                        s["keys:" + ("index" if all(str(k).isdigit() for k in keys) else "label" if keys <= set(SCALE) else "mixed")] += 1
                        if set(idx) == set(range(5)): s["cover_all"] += 1
                        vals = [v for v in idx.values() if num(v)]
                        if any(v < 0 for v in vals): A("severity:negative_prob", aid)
                        if vals and abs(sum(vals) - 1) <= 0.02: s["sum1"] += 1
                        if vals:
                            mx = max(vals); arg = [SCALE[k] for k, v in idx.items() if v == mx]
                            if lab in arg: s["label_argmax"] += 1
                            ev = sum(k*v for k, v in idx.items() if num(v)) / (sum(vals) or 1)
                            if num(sco) and abs(ev - sco) <= 0.01: s["score_eq_expect"] += 1
        print(f"  scored={N}")
        for n in NOUL:
            s = stats[n]; P = s["present"]
            print(f"  {n:20s} present={pct(P,N)}% type_ok={pct(s['type_ok'],P)}% in[0,1]={pct(s['in01'],P)}% | {dist(noul_vals[n])}")
        for n in CHOICE:
            s = stats[n]; P = s["present"]; Q = s["probs_present"]
            print(f"  {n:20s} present={pct(P,N)}% type_ok={pct(s['type_ok'],P)}% choice_valid={pct(s['choice_valid'],P)}% probs={pct(Q,P)}% "
                  f"cover_all={pct(s['cover_all'],P)}% sum1={pct(s['sum1'],P)}% choice=argmax={pct(s['argmax'],P)}% (ties={s['argmax_tie']}) "
                  f"conf={pct(s['conf'],P)}% conf!=p(choice)={s['conf_ne_pchoice']}")
        s = stats["severity"]; P = s["present"]
        kk = {k[5:]: v for k, v in s.items() if k.startswith("keys:")}
        print(f"  {'severity':20s} present={pct(P,N)}% type_ok={pct(s['type_ok'],P)}% probs={pct(s['probs_present'],P)}% cover5={pct(s['cover_all'],P)}% "
              f"sum1={pct(s['sum1'],P)}% score[0,4]={pct(s['score_in_0_4'],P)}% label_valid={pct(s['label_valid'],P)}% label=argmax={pct(s['label_argmax'],P)}% "
              f"score=E[pos]={pct(s['score_eq_expect'],P)}% conf={pct(s['conf'],P)}% keys={kk}")
        print(f"  verdict_attention computable={pct(vat,N)}% ({vat}/{N})")
        print(f"  verdict conf: {dist(vconf)}")
        print(f"  verdict choices: {dict(vchoice.most_common())}")
        print(f"  tactic choices top5: {dict(tchoice.most_common(5))}")
        lat = [r["latency_ms"] for r in sc if num(r.get("latency_ms"))]
        u = [r.get("usage") or {} for r in sc]
        it = [x["input_tokens"] for x in u if num(x.get("input_tokens"))]
        ot = [x["output_tokens"] for x in u if num(x.get("output_tokens"))]
        co = [x["cost_usd"] for x in u if num(x.get("cost_usd"))]
        cc = Counter(x.get("cost_complete") for x in u)
        m = lambda v: statistics.mean(v) if v else float("nan")
        print(f"  latency_ms p50={q(lat,.5):.1f} p95={q(lat,.95):.1f} (n={len(lat)}) | in_tok mean={m(it):.1f} out_tok mean={m(ot):.1f} "
              f"| cost_usd mean={m(co):.6g} sum={sum(co):.6g} (n={len(co)}) cost_complete={dict(cc)}")
        latall = [r["latency_ms"] for r in rs if num(r.get("latency_ms"))]
        print(f"  latency all-status p50={q(latall,.5):.1f} p95={q(latall,.95):.1f}")
        print("  anomalies:", dict(anomalies) or "none")
        if anom_ex: print("  anomaly examples:", anom_ex)
        errs = Counter((r.get("error") or "")[:160] for r in rs if r.get("status") != "scored")
        if errs: print("  error msgs:", dict(errs.most_common(5)))

files = []
for p in PATTERNS: files += sorted(glob.glob(os.path.join(ROOT, p)))
for f in files: audit(f.replace("\\", "/"))
