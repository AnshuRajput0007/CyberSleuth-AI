# Project Status (verified by actually running the tests)
Backend: **41 pytest tests pass** (mongomock). Frontend: **4 vitest tests pass**, `tsc` clean, production build succeeds.
Live smoke test: API started, CORS preflight OK, `seed_demo.py` ran the full flow through HTTP (register, case, upload, hash, verify, log analysis, phishing, report).

| Phase | Status |
|---|---|
| 1 Architecture & setup | Done |
| 2 Backend foundation | Done |
| 3 Auth & investigations | Done |
| 4 Evidence management | Done |
| 5 Digital forensics (SHA-256, verify, custody chain, alerts) | Done |
| 6 Analysis & AI/ML | Done as rule-based baselines + model interfaces + training scripts. No trained model exists. |
| 7 Timeline & reports | Done |
| 8 Frontend (17 pages) | Done |
| 9 Integration | Every page calls real APIs. Not browser-tested end to end by me. |
| 10 Finalisation | Partly: tests, rate limiting, docs done. See gaps. |

## Not verified / known gaps
- Never run against a real MongoDB or on Windows (sandbox is Linux + mongomock). Please run `pytest` and the app on your machine and report problems.
- Frontend not exercised in a real browser (no automated E2E); only unit tests, type-check and build.
- No trained ML models; no real datasets downloaded/trained. SHAP path verified only on a toy model.
- Threat classification is rule-based; no ML classifier.
- Rate limiting in-process only; JWT in localStorage; custody chain limitations (see README).
- Frontend bundle >500 kB (no code-splitting yet).
