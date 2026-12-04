# CyberSleuth AI
AI-assisted cybercrime investigation and threat intelligence platform.
**DETECT → ANALYZE → INVESTIGATE → EXPLAIN → REPORT.** Everything here uses free, open-source tools.

Stack: React + TypeScript + Vite + Tailwind + Recharts | FastAPI + Pydantic + PyMongo | MongoDB | scikit-learn + SHAP | ReportLab.

## Quick start (Windows PowerShell)
### 1. Prerequisites (all free)
Python 3.11+, Node.js 20+, Git, and MongoDB (pick one): **MongoDB Atlas M0** free cluster (easiest), MongoDB Community Server, or `docker run -d -p 27017:27017 mongo:7`.

### 2. Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python -c "import secrets;print(secrets.token_urlsafe(48))"   # paste into JWT_SECRET in .env
# set MONGODB_URI in .env (Atlas: Connect > Drivers). Never share or commit .env.
uvicorn app.main:app --reload
```
API docs: http://localhost:8000/docs · health: http://localhost:8000/health

*No MongoDB yet?* `python ..\scripts\run_dev_nomongo.py` runs the API on an in-memory fake database (data lost on exit) so you can try the UI.

### 3. Frontend
```powershell
cd frontend
npm install
Copy-Item .env.example .env
npm run dev        # http://localhost:5173
```

### 4. Seed data (optional)
```powershell
cd backend
python ..\scripts\seed_admin.py --email you@example.com      # creates/promotes an admin (prompts for password)
python ..\scripts\seed_demo.py --email demo@example.com      # demo case via the real API (backend must be running); synthetic data
```

### 5. Tests
```powershell
cd backend ; pytest -v          # 41 tests
cd ..\frontend ; npm test       # 4 tests
```

## Features
Auth (Argon2 + JWT, roles) · investigations (history, soft-archive, ownership) · evidence upload (type/magic-byte/size validation, safe names, private storage) · SHA-256 fingerprinting and integrity verification (VERIFIED/TAMPERED/MISSING/PENDING, original hash never overwritten) · tamper-evident custody hash chain · tampering alerts · log analysis (brute force, spraying, success-after-failures, multi-IP, flooding, malware command patterns) · phishing analysis (URL + email) · threat records · SHAP explanations when a trained model exists · UTC timelines · PDF reports · dashboard from live data.

## Honest AI/ML status
No trained model ships with this project. Detection is **rule-based** and labelled `rule_based_heuristic` everywhere. Confidence values and SHAP appear only when a model trained on your real dataset is installed (see `ml/README.md`). The app never fabricates either. The only ML test uses a tiny synthetic set purely to prove the pipeline runs; its metrics mean nothing.

## Limitations
- The custody chain is application-level tamper evidence. Someone with direct database write access could recompute or truncate it; real immutability needs external anchoring/WORM storage.
- Rate limiting is in-process (single worker). Use Redis or a proxy for multi-worker deployments.
- JWT is kept in `localStorage` (simple, but exposed to XSS); an httpOnly-cookie design would be stronger.
- Backend tests use mongomock, not a live MongoDB. Concurrency control uses a unique (evidence_id, sequence) index with retry, which works on standalone MongoDB; verify against your real database.
- Rule thresholds are heuristics and can produce false positives/negatives.
- Evidence is stored on local disk; no antivirus scanning is performed (files are never executed).

## Future improvements
Trained phishing/anomaly models on real datasets; labelled threat classifier; httpOnly cookie auth + CSRF; Redis rate limiting; external custody anchoring; code-splitting the frontend bundle; end-to-end browser tests.

See `documentation/ARCHITECTURE.md` for endpoints and design, `PROJECT_STATUS.md` for verified status.
