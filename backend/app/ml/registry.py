"""Loads trained models if (and only if) they exist on disk. Never invents predictions.

Model files: <model_dir>/<name>.joblib + <name>.meta.json (written by ml/training/*.py).
Names: phishing_url, log_anomaly.  threat_classifier has no training pipeline yet.
"""
import json
from functools import lru_cache
import joblib
from app.config import get_settings
from app.ml.features import FEATURE_NAMES, feature_vector


@lru_cache(maxsize=8)
def _load(name: str, model_dir: str):
    from pathlib import Path
    d = Path(model_dir)
    mp, meta_p = d / f"{name}.joblib", d / f"{name}.meta.json"
    if not mp.exists() or not meta_p.exists():
        return None
    return joblib.load(mp), json.loads(meta_p.read_text())


def clear_cache() -> None:
    _load.cache_clear()


def get_model(name: str):
    return _load(name, str(get_settings().model_path))


def model_status() -> dict:
    out = {}
    for n in ("phishing_url", "log_anomaly"):
        m = get_model(n)
        out[n] = ({"available": True, "trained_at": m[1].get("trained_at"), "metrics": m[1].get("metrics"),
                   "dataset": m[1].get("dataset")} if m else
                  {"available": False, "reason": "No trained model file found. Run the training script with a real dataset."})
    out["threat_classifier"] = {"available": False,
                                "reason": "No labelled dataset/training pipeline; classification is rule-based."}
    return out


def _shap_for_row(model, x_row, feature_names):
    try:
        import shap
        import numpy as np
        explainer = shap.TreeExplainer(model)
        sv = explainer.shap_values(np.array([x_row]))
        if isinstance(sv, list):
            sv = sv[-1]
        sv = np.asarray(sv)
        if sv.ndim == 3:
            sv = sv[:, :, -1]
        vals = sv[0]
        ranked = sorted(zip(feature_names, x_row, vals), key=lambda t: abs(t[2]), reverse=True)[:6]
        return {"available": True, "method": "SHAP TreeExplainer",
                "top_features": [{"feature": n, "value": float(v), "shap_value": float(s),
                                  "pushes_toward": "phishing" if s > 0 else "legitimate"}
                                 for n, v, s in ranked]}
    except Exception as e:  # SHAP missing or incompatible model type
        return {"available": False, "reason": f"SHAP explanation unavailable: {type(e).__name__}"}


def predict_phishing_url(url: str) -> dict:
    m = get_model("phishing_url")
    if not m:
        return {"available": False,
                "reason": "No trained phishing model installed; only rule-based heuristics were applied.",
                "shap": {"available": False, "reason": "Requires a trained model."}}
    model, meta = m
    x = feature_vector(url)
    proba = float(model.predict_proba([x])[0][list(model.classes_).index(1)])
    return {"available": True, "source": "trained_model", "probability_phishing": proba,
            "label": "phishing" if proba >= 0.5 else "legitimate",
            "model_info": {"trained_at": meta.get("trained_at"), "metrics_on_holdout": meta.get("metrics"),
                           "dataset": meta.get("dataset")},
            "shap": _shap_for_row(model, x, FEATURE_NAMES)}
