# Architecture
```
React SPA (Vite) --axios/JWT--> FastAPI routes --> services --> MongoDB (metadata) + private disk (evidence, reports)
                                                      \-> app/ml (features, registry) <- ml/training scripts -> ml/models/*.joblib
```
Layers: `routes` (HTTP/authz) -> `services` (business logic: storage, custody, logs, log_analysis, phishing, threats, risk, timeline, report, alerts) -> `database`.
Access control: every record hangs off an investigation; non-admins reach only investigations they own (404 otherwise, to avoid revealing existence). Admins exist only via `scripts/seed_admin.py`.

## Collections
users, investigations (embedded history, evidence_ids, threat_ids), evidence (storage_key private, sha256_original immutable), custody_events (unique evidence_id+sequence), threats, reports, alerts. Timestamps: ISO-8601 UTC strings.

## Custody chain
event hash = SHA-256(canonical JSON of event_id, evidence_id, investigation_id, user_id, action, timestamp, remarks, sequence, previous_hash). First event's previous_hash = 64 zeros. Appends read the tail and insert sequence+1; the unique index makes concurrent writers retry rather than fork the chain. `GET /evidence/{id}/custody` re-verifies the whole chain on each call.

## Endpoints (all except auth/health require Bearer token)
| Area | Endpoints |
|---|---|
| Health | GET /health |
| Auth | POST /auth/register, POST /auth/login, GET /auth/me |
| Investigations | POST/GET /investigations, GET/PATCH/DELETE(archive) /investigations/{id}, GET /investigations/{id}/timeline, GET /investigations/{id}/risk |
| Evidence | POST/GET /evidence, GET /evidence/{id}, GET /evidence/{id}/download, POST /evidence/{id}/verify, GET /evidence/{id}/custody, POST /evidence/{id}/transfer, POST /evidence/{id}/archive |
| Analysis | POST /analysis/logs, POST /analysis/phishing, GET /analysis/models |
| Threats | GET /threats, GET /threats/{id} |
| Alerts | GET /alerts, POST /alerts/{id}/acknowledge |
| Reports | POST/GET /reports, GET /reports/{id}/download |
| Dashboard | GET /dashboard/stats |

## Security controls
Argon2 hashing; JWT expiry; role read from DB; self-assigned roles rejected (extra=forbid); extension whitelist + magic bytes + size cap + NUL/JSON checks; random server filenames validated by regex and resolved inside the upload dir; nosniff + attachment downloads; CORS allow-list; generic 500s; login/register rate limits; generic login errors with timing equalisation.
