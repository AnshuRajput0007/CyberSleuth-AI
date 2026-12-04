# ML (honest status)
No trained model ships with this project. The app uses clearly-labelled rule-based baselines until you train models on real data.
| Model | Script | Data you supply |
|---|---|---|
| Phishing URL classifier (GradientBoosting + SHAP) | `training/train_phishing.py` | CSV `url,label` from real sources, e.g. PhishTank (phishing) + Tranco top sites (legitimate) |
| Log anomaly (IsolationForest, unsupervised) | `training/train_log_anomaly.py` | Your real auth/web log files |
| Threat classifier | none yet | needs a labelled incident dataset; rules are used |
Trained files go to `ml/models/` (git-ignored) and are picked up automatically; `GET /analysis/models` shows what is installed.
Reported metrics come from a hold-out split of YOUR dataset only.
