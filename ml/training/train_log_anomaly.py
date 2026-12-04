"""Train an unsupervised IsolationForest on per-IP behaviour from YOUR real log files.

Unsupervised: no accuracy is reported because there are no labels. Review flagged IPs manually.
Usage: python ..\\ml\\training\\train_log_anomaly.py --logs path\\a.log path\\b.csv --out ..\\ml\\models
"""
import argparse, hashlib, json, sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
import joblib
from sklearn.ensemble import IsolationForest
from app.services.log_analysis import IP_FEATURES, extract_ip_features
from app.services.logs import parse_log


def train(log_files: list[str], out_dir: str, contamination: float = 0.05, seed: int = 42) -> dict:
    rows, h = [], hashlib.sha256()
    for f in log_files:
        raw = Path(f).read_bytes(); h.update(raw)
        feats = extract_ip_features(parse_log(raw.decode("utf-8", "replace"), Path(f).name)["events"])
        rows += [[v[k] for k in IP_FEATURES] for v in feats.values()]
    if len(rows) < 30:
        raise SystemExit(f"Only {len(rows)} IP profiles found; need at least 30 for a meaningful model")
    model = IsolationForest(contamination=contamination, random_state=seed).fit(rows)
    meta = {"name": "log_anomaly", "trained_at": datetime.now(timezone.utc).isoformat(), "features": IP_FEATURES,
            "dataset": {"files": [Path(f).name for f in log_files], "ip_profiles": len(rows), "sha256": h.hexdigest()},
            "metrics": None, "caveat": "Unsupervised model; no labelled accuracy available."}
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "log_anomaly.joblib"); (out / "log_anomaly.meta.json").write_text(json.dumps(meta, indent=2))
    return meta


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--logs", nargs="+", required=True); ap.add_argument("--out", default="../ml/models")
    print(json.dumps(train(ap.parse_args().logs, ap.parse_args().out), indent=2))
