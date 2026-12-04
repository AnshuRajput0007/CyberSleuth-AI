# CyberSleuth AI
AI-assisted cybercrime investigation and threat intelligence platform.
DETECT -> ANALYZE -> INVESTIGATE -> EXPLAIN -> REPORT

See PROJECT_STATUS.md for what is implemented. Nothing is claimed complete unless tested.

## Backend setup (Windows PowerShell)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env   # then set a real JWT_SECRET
uvicorn app.main:app --reload
```
API docs: http://localhost:8000/docs

## MongoDB
- Easiest: free MongoDB Atlas cluster; put its URI in `.env` as MONGODB_URI.
- Local: install MongoDB Community Server and run it as a service.
- Docker: `docker run -d -p 27017:27017 --name mongo mongo:7`
Custody-chain transactions (Phase 5) need a replica set; Atlas has one, local needs a single-node replica set.

## Tests
```powershell
cd backend
pytest -v
```
