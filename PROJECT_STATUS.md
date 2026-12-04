# Project Status
| Phase | Status |
|---|---|
| 1 Architecture & setup | Backend/ml/docs skeleton done. Frontend not yet scaffolded. |
| 2 Backend foundation | Done: FastAPI app, env config, lazy Mongo client, /health, error handler, CORS. |
| 3 Auth & investigations | Done: register/login/me, Argon2, JWT expiry, forced investigator role, admin role (DB-assigned only), investigation CRUD with ownership checks, soft-delete archive, history, indexes. 15 tests pass (against mongomock, not real MongoDB). |
| 4-10 | Not started |

## Known gaps
- No collections/indexes yet (Phase 3+).
- No ML datasets/models yet; labelled rule-based baselines will be used until real training data is used.

- Rate limiting not yet added (planned Phase 10).
- Tests use mongomock; real-MongoDB run and transactions to be verified in Phase 5.
- Evidence/threat association fields exist on investigations but are populated in later phases.
- Admin accounts must be created via a seed script (planned) - no API path creates admins.
