"""Feature extraction + rule-based detection on normalised events. Labelled rule_based_heuristic."""
import re
from collections import defaultdict
from datetime import timedelta
from app.ml.registry import get_model

SRC = "rule_based_heuristic"
MALWARE_PATTERNS = [
    (r"powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand)\b", "Encoded PowerShell command"),
    (r"mimikatz|sekurlsa", "Credential-dumping tool reference (mimikatz)"),
    (r"certutil(?:\.exe)?\s+.*-urlcache", "certutil used to download a file"),
    (r"(?:wget|curl)\s+\S+\s*\|\s*(?:ba)?sh", "Download piped directly into a shell"),
    (r"/tmp/\.[\w.-]+|/dev/shm/\S+", "Execution from hidden/temporary path"),
    (r"nc(?:at)?\s+.*-e\s+/bin/(?:ba)?sh", "Possible reverse shell (netcat -e)"),
    (r"vssadmin(?:\.exe)?\s+delete\s+shadows", "Shadow copy deletion (ransomware behaviour)"),
]


def max_window(times, seconds):
    """Largest number of timestamps inside any sliding window. Returns (count, start, end)."""
    times = sorted(times)
    best, j = (0, None, None), 0
    for i, t in enumerate(times):
        while t - times[j] > timedelta(seconds=seconds):
            j += 1
        if i - j + 1 > best[0]:
            best = (i - j + 1, times[j], t)
    return best


def _iso(d):
    return d.isoformat() if d else None


def extract_ip_features(events):
    per = defaultdict(list)
    for e in events:
        if e["ip"]:
            per[e["ip"]].append(e)
    feats = {}
    for ip, evs in per.items():
        auth = [e for e in evs if e["success"] is not None]
        fails = [e for e in auth if e["success"] is False]
        ts = sorted(e["ts"] for e in evs if e["ts"])
        dur = (ts[-1] - ts[0]).total_seconds() if len(ts) > 1 else 0
        feats[ip] = {"events": len(evs), "failures": len(fails),
                     "failure_ratio": (len(fails) / len(auth)) if auth else 0.0,
                     "distinct_users": len({e["user"] for e in evs if e["user"]}),
                     "distinct_resources": len({e["resource"] for e in evs if e["resource"]}),
                     "duration_sec": dur, "events_per_min": (len(evs) / (dur / 60)) if dur >= 60 else float(len(evs))}
    return feats


IP_FEATURES = ["events", "failures", "failure_ratio", "distinct_users", "distinct_resources",
               "duration_sec", "events_per_min"]


def ml_anomaly(feats):
    m = get_model("log_anomaly")
    if not m or not feats:
        return {"available": False, "reason": "No trained log-anomaly model installed; no ML scoring applied."}
    model, meta = m
    ips = list(feats)
    X = [[feats[i][k] for k in IP_FEATURES] for i in ips]
    scores, preds = model.decision_function(X), model.predict(X)
    return {"available": True, "source": "trained_model", "model_info": {"trained_at": meta.get("trained_at"),
            "dataset": meta.get("dataset"), "metrics": meta.get("metrics")},
            "anomalous_ips": [{"ip": ip, "anomaly_score": float(s)} for ip, s, p in zip(ips, scores, preds) if p == -1],
            "shap": {"available": False, "reason": "SHAP is not computed for the anomaly model."}}


def analyze_events(events, raw_lines=()):
    F = []
    by_ip, by_user_ip = defaultdict(list), defaultdict(list)
    for e in events:
        if e["ip"]:
            by_ip[e["ip"]].append(e)
            if e["user"]:
                by_user_ip[(e["ip"], e["user"])].append(e)

    def add(rule, typ, sev, title, indicators, expl, subject, **details):
        F.append({"rule_id": rule, "type": typ, "severity": sev, "title": title, "indicators": indicators,
                  "explanation": expl, "subject": subject, "analysis_source": SRC, "details": details})

    flagged_bf = set()
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e["success"] is False]
        if len(fails) < 5:
            continue
        times = [e["ts"] for e in fails if e["ts"]]
        if len(times) == len(fails):
            cnt, a, b = max_window(times, 300)
            windowed = True
        else:
            cnt, a, b, windowed = len(fails), (min(times) if times else None), (max(times) if times else None), False
        if cnt >= 5:
            sev = "CRITICAL" if cnt >= 50 else "HIGH" if cnt >= 15 else "MEDIUM"
            users = sorted({e["user"] for e in fails if e["user"]})
            flagged_bf.add(ip)
            add("BRUTE_FORCE_IP", "BRUTE_FORCE", sev, f"Possible brute-force attack from {ip}",
                [f"{cnt} failed authentication attempts" + (" within 5 minutes" if windowed else " (no usable timestamps; time window not applied)"),
                 f"Targeted account(s): {', '.join(users[:8]) or 'unknown'}"],
                f"Rule: at least 5 failed logins from one IP in a 5-minute window. {ip} produced {cnt}.",
                ip, ip=ip, failed_attempts=cnt, first_seen=_iso(a), last_seen=_iso(b),
                line_numbers=[e["line"] for e in fails][:20])
        du = {e["user"] for e in fails if e["user"]}
        if len(du) >= 5:
            add("PASSWORD_SPRAYING", "BRUTE_FORCE", "HIGH", f"Password-spraying pattern from {ip}",
                [f"Failed logins against {len(du)} different accounts"],
                "Rule: one IP failing authentication against 5 or more distinct accounts suggests spraying rather than a typo.",
                ip, ip=ip, accounts=sorted(du)[:20], first_seen=_iso(min((e["ts"] for e in fails if e["ts"]), default=None)),
                last_seen=_iso(max((e["ts"] for e in fails if e["ts"]), default=None)))
    for (ip, user), evs in by_user_ip.items():
        evs = sorted(evs, key=lambda e: (e["ts"] is None, e["ts"], e["line"]))
        fails = 0
        for e in evs:
            if e["success"] is False:
                fails += 1
            elif e["success"] is True and fails >= 3:
                add("SUCCESS_AFTER_FAILURES", "SUSPICIOUS_LOGIN", "HIGH",
                    f"Successful login for '{user}' after {fails} failures from {ip}",
                    [f"{fails} failed attempts followed by a success", f"Success at line {e['line']}"],
                    "Rule: a success following 3 or more failures for the same account and IP may indicate a guessed or stolen credential.",
                    f"{ip}|{user}", ip=ip, user=user, failures_before=fails, first_seen=_iso(e["ts"]),
                    last_seen=_iso(e["ts"]), line_numbers=[e["line"]])
                break
    user_ips = defaultdict(set)
    for e in events:
        if e["user"] and e["ip"] and e["success"] is True:
            user_ips[e["user"]].add(e["ip"])
    for user, ips in user_ips.items():
        if len(ips) >= 3:
            add("USER_MULTI_IP", "SUSPICIOUS_LOGIN", "MEDIUM", f"Account '{user}' used from {len(ips)} different IPs",
                [f"IPs: {', '.join(sorted(ips)[:8])}"],
                "Rule: successful logins for one account from 3 or more IPs. Legitimate causes (VPN, mobile) are possible; verify with the account owner.",
                f"user:{user}", user=user, ips=sorted(ips))
    for ip, evs in by_ip.items():
        auth_t = [e["ts"] for e in evs if e["success"] is not None and e["ts"]]
        if ip not in flagged_bf and len(auth_t) >= 20:
            cnt, a, b = max_window(auth_t, 60)
            if cnt >= 20:
                add("ABNORMAL_LOGIN_FREQUENCY", "BRUTE_FORCE", "HIGH", f"Abnormal login frequency from {ip}",
                    [f"{cnt} login attempts in 60 seconds"], "Rule: 20 or more authentication attempts from one IP in a minute.",
                    ip, ip=ip, attempts=cnt, first_seen=_iso(a), last_seen=_iso(b))
    req = [e for e in events if e["resource"] and e["ts"] and e["ip"]]
    for ip in {e["ip"] for e in req}:
        t = [e["ts"] for e in req if e["ip"] == ip]
        cnt, a, b = max_window(t, 60)
        if cnt >= 100:
            add("HTTP_FLOOD_IP", "DDOS", "HIGH", f"High request rate from {ip}", [f"{cnt} requests in 60 seconds"],
                "Rule: 100 or more requests from one IP in a minute suggests flooding or abusive automation.",
                ip, ip=ip, requests=cnt, first_seen=_iso(a), last_seen=_iso(b))
    if req:
        times = sorted(e["ts"] for e in req)
        cnt, a, b = max_window(times, 60)
        if cnt >= 500:
            sources = {e["ip"] for e in req if a <= e["ts"] <= b}
            if len(sources) >= 10:
                add("DISTRIBUTED_FLOOD", "DDOS", "CRITICAL", "Possible distributed denial-of-service pattern",
                    [f"{cnt} requests in 60 seconds from {len(sources)} distinct IPs"],
                    "Rule: 500+ requests in a minute from 10+ distinct IPs.", "global",
                    requests=cnt, distinct_ips=len(sources), first_seen=_iso(a), last_seen=_iso(b))
    hits = defaultdict(list)
    for n, ln in enumerate(raw_lines, start=1):
        for rx, label in MALWARE_PATTERNS:
            if re.search(rx, ln, re.I):
                hits[label].append(n)
    for label, lns in hits.items():
        add("MALWARE_INDICATOR", "MALWARE", "HIGH" if len(lns) > 1 else "MEDIUM", f"Malware-related indicator: {label}",
            [f"Matched on {len(lns)} line(s): {lns[:10]}"],
            "Rule: log text matches a known suspicious command pattern. Pattern matching can produce false positives; inspect the lines.",
            label, pattern=label, line_numbers=lns[:20])
    return F
