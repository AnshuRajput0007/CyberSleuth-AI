"""Train the URL phishing model from a REAL labelled dataset you supply.

CSV columns: url,label  (label: 1/0 or phishing/legitimate). Example public sources: PhishTank
(phishing URLs) combined with a benign list such as the Tranco top sites. Metrics are computed on a
held-out stratified test split and written to <out>/phishing_url.meta.json. Nothing is fabricated:
the numbers you get are the numbers for YOUR dataset only.

Usage (PowerShell, from backend/ with venv active):
  python ..\\ml\\training\\train_phishing.py --data path\\to\\urls.csv --out ..\\ml\\models
"""
import argparse, hashlib, json, sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
import joblib, pandas as pd, sklearn
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from app.ml.features import FEATURE_NAMES, feature_vector

POS = {"1", "phishing", "malicious", "bad", "true"}


def train(data_path: str, out_dir: str, seed: int = 42) -> dict:
    df = pd.read_csv(data_path)
    if not {"url", "label"} <= set(df.columns):
        raise SystemExit("CSV must contain columns: url,label")
    df = df.dropna(subset=["url", "label"]).drop_duplicates(subset="url")
    y = df["label"].astype(str).str.strip().str.lower().isin(POS).astype(int)
    if y.nunique() < 2 or y.value_counts().min() < 10:
        raise SystemExit("Need at least 10 examples of each class")
    X = pd.DataFrame([feature_vector(u) for u in df["url"].astype(str)], columns=FEATURE_NAMES)
    Xtr, Xte, ytr, yte = train_test_split(X.values, y.values, test_size=0.2, stratify=y, random_state=seed)
    model = GradientBoostingClassifier(random_state=seed).fit(Xtr, ytr)
    pred, proba = model.predict(Xte), model.predict_proba(Xte)[:, 1]
    metrics = {"accuracy": accuracy_score(yte, pred), "precision": precision_score(yte, pred, zero_division=0),
               "recall": recall_score(yte, pred, zero_division=0), "f1": f1_score(yte, pred, zero_division=0),
               "roc_auc": roc_auc_score(yte, proba), "confusion_matrix": confusion_matrix(yte, pred).tolist(),
               "test_rows": int(len(yte)), "split": "stratified 80/20 hold-out"}
    meta = {"name": "phishing_url", "trained_at": datetime.now(timezone.utc).isoformat(),
            "dataset": {"path": Path(data_path).name, "rows": int(len(df)), "positive": int(y.sum()),
                        "sha256": hashlib.sha256(Path(data_path).read_bytes()).hexdigest()},
            "features": FEATURE_NAMES, "metrics": {k: (round(v, 4) if isinstance(v, float) else v) for k, v in metrics.items()},
            "sklearn_version": sklearn.__version__,
            "caveat": "Metrics describe this dataset's hold-out split only, not real-world performance."}
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "phishing_url.joblib")
    (out / "phishing_url.meta.json").write_text(json.dumps(meta, indent=2))
    return meta


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--data", required=True); ap.add_argument("--out", default="../ml/models")
    print(json.dumps(train(**vars(ap.parse_args())), indent=2))
