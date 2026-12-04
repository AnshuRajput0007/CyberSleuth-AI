"""Log parsing + normalisation (separate from feature extraction and analysis)."""
import csv
import io
import json
import re
from datetime import datetime, timezone

UTC = timezone.utc
MAX_LINES = 200_000
IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
SSH_FAIL = re.compile(rf"Failed (?:password|publickey) for (?:invalid user )?(\S+) from {IP}")
SSH_OK = re.compile(rf"Accepted (?:password|publickey) for (\S+) from {IP}")
SSH_INVALID = re.compile(rf"Invalid user (\S+) from {IP}")
APACHE = re.compile(rf'^{IP} \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{{3}})')
SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2})")
ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
KV = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")

TS_KEYS = ["timestamp", "time", "@timestamp", "datetime", "date", "ts", "eventtime"]
IP_KEYS = ["ip", "src_ip", "source_ip", "source", "remote_addr", "client_ip", "ipaddress", "ip_address", "src", "client"]
USER_KEYS = ["user", "username", "user_name", "account", "usr", "login"]
OUTCOME_KEYS = ["outcome", "result", "status", "event", "action", "event_type", "message", "msg"]
RES_KEYS = ["path", "url", "uri", "request", "resource", "endpoint"]
_FAIL = re.compile(r"fail|denied|invalid|unauthori|reject|bad password|incorrect|locked|\b40[13]\b", re.I)
_OK = re.compile(r"success|accepted|granted|logged in|login ok|\bok\b|\b200\b", re.I)


def parse_ts(v):
    if v is None or str(v).strip() == "":
        return None
    s = str(v).strip()
    if re.fullmatch(r"\d{10,13}(\.\d+)?", s):
        x = float(s)
        return datetime.fromtimestamp(x / 1000 if x > 1e11 else x, tz=UTC)
    d = None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S", "%d/%m/%Y %H:%M:%S",
                    "%m/%d/%Y %H:%M:%S", "%b %d %H:%M:%S", "%b  %d %H:%M:%S"):
            try:
                d = datetime.strptime(s, fmt)
                if fmt.startswith("%b"):
                    d = d.replace(year=datetime.now(UTC).year)
                break
            except ValueError:
                continue
    if d is None:
        return None
    return (d.replace(tzinfo=UTC) if d.tzinfo is None else d).astimezone(UTC)


def infer_success(text: str):
    if not text:
        return None
    if _FAIL.search(text):
        return False
    if _OK.search(text):
        return True
    return None


def _event(line_no, ts, ip, user, success, resource=None, status_code=None, raw=""):
    return {"line": line_no, "ts": ts, "ip": ip, "user": user, "success": success,
            "resource": resource, "status_code": status_code, "raw": raw[:300]}


def _norm_record(rec: dict, line_no: int):
    r = {str(k).strip().lower(): v for k, v in rec.items()}
    first = lambda keys: next((str(r[k]).strip() for k in keys if r.get(k) not in (None, "")), None)
    ip, user, ts = first(IP_KEYS), first(USER_KEYS), parse_ts(first(TS_KEYS))
    outcome = " ".join(str(r[k]) for k in OUTCOME_KEYS if r.get(k) not in (None, ""))
    if not ip and not user and not outcome:
        return None
    code = first(["status_code", "http_status", "code", "status"])
    code = int(code) if code and code.isdigit() and len(code) == 3 else None
    res = first(RES_KEYS)
    return _event(line_no, ts, ip, user, infer_success(outcome), res, code, json.dumps(rec, default=str))


def _parse_text_line(line: str, n: int):
    ts = None
    m = ISO_TS.match(line)
    if m:
        ts = parse_ts(m.group(1))
    else:
        m = SYSLOG_TS.match(line)
        if m:
            ts = parse_ts(f"{m.group(1)} {m.group(2)} {m.group(3)}")
    for rx, ok in ((SSH_FAIL, False), (SSH_OK, True), (SSH_INVALID, False)):
        m = rx.search(line)
        if m:
            return _event(n, ts, m.group(2), m.group(1), ok, raw=line)
    m = APACHE.match(line)
    if m:
        code = int(m.group(5))
        path = m.group(4)
        is_auth_fail = code in (401, 403) and re.search(r"login|auth|admin|signin|wp-login", path, re.I)
        return _event(n, parse_ts(m.group(2)), m.group(1), None, False if is_auth_fail else None,
                      f"{m.group(3)} {path}", code, line)
    kv = {k.lower(): v.strip('"') for k, v in KV.findall(line)}
    if kv:
        ev = _norm_record(kv, n)
        if ev:
            ev["ts"] = ev["ts"] or ts
            ev["raw"] = line[:300]
            return ev
    return None


def parse_log(text: str, filename: str) -> dict:
    """Returns {"events": [...], "format": str, "lines_total": int, "lines_skipped": int}."""
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    events, skipped, fmt = [], 0, "text"
    stripped = text.lstrip()
    records = None
    if ext == "json" or stripped[:1] in "[{":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                data = next((data[k] for k in ("events", "records", "logs", "entries", "items") if isinstance(data.get(k), list)), [data])
            records, fmt = [x for x in data if isinstance(x, dict)], "json"
        except ValueError:
            recs = []
            for ln in text.splitlines()[:MAX_LINES]:
                try:
                    o = json.loads(ln)
                    recs.append(o if isinstance(o, dict) else {})
                except ValueError:
                    recs.append(None)
            if any(recs):
                records, fmt = [r or {} for r in recs], "jsonl"
    if records is None and ext == "csv":
        rows = csv.DictReader(io.StringIO(text))
        records, fmt = list(rows)[:MAX_LINES], "csv"
    if records is not None:
        for i, rec in enumerate(records[:MAX_LINES], start=1):
            ev = _norm_record(rec, i)
            if ev:
                events.append(ev)
            else:
                skipped += 1
        return {"events": events, "format": fmt, "lines_total": len(records), "lines_skipped": skipped}
    lines = text.splitlines()[:MAX_LINES]
    for i, ln in enumerate(lines, start=1):
        if not ln.strip():
            continue
        ev = _parse_text_line(ln, i)
        if ev:
            events.append(ev)
        else:
            skipped += 1
    return {"events": events, "format": fmt, "lines_total": len(lines), "lines_skipped": skipped}
