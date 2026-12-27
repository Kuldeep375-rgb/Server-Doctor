# Workstream B — Server Doctor client-side license activation (2026-11-18)

Owner: kuldeep. Hard gate replaces the free-tier first-run behaviour, by his order.
Working copy only: `~/workspace/goals/server-doctor-v2-build/code-final/`.
No archive, no GitHub push, no changes outside this copy. Tests use temp DBs only.

## Design decisions (recorded as made)

1. **Fingerprint** (`app/core/hardware.py`, new): Linux DMI product_uuid +
   /etc/machine-id + primary disk serial + primary MAC (default-route
   interface, never lo); SHA256 over available sources, formatted
   `SD-HW-XXXX-XXXX-XXXX-XXXX` (16 hex chars). Stored in `license_vault`
   on first computation and reused afterwards (stability rule). Never
   raises: unreadable sources are skipped; no source at all falls back
   to a stored value or a generated value, logged. Windows: best-effort
   wmic/powershell, guarded with timeouts. NOTE: the old
   `hardware_id.generate_hardware_key()` produced a 3-group key
   (`SD-HW-XXXX-XXXX-XXXX`); a stored 3-group value does NOT match the
   Manager's 4-group format, so it is recomputed once and replaced.
2. **Manager activation** (`POST /api/v1/license/activate`): body
   `{company, software_key, manager_url}`. Blank manager_url uses and
   stores the placeholder `http://192.168.56.20:9000`. 10s timeout.
   Distinct error codes: `INVALID_KEY_OR_HARDWARE` (403),
   `LICENSE_EXPIRED` (403), `LICENSE_REVOKED` (403),
   `MANAGER_UNREACHABLE` (503). On ACTIVE, stores company, expiry,
   max_nodes, plan_tier, token, last_verified_at, status ACTIVE,
   key_source `mothership`.
3. **Signed SD1 keys kept**: `app/core/license.py` verify code is
   untouched. A valid signed key stored as ACTIVE also satisfies the
   hard gate (it is a vendor-signed activation, and the old offline
   path must keep working). The Manager path is the primary Register
   flow; the signed-key path stays available on the Register page as
   a secondary option. This is NOT a conflict — if the owner wants
   signed keys to stop opening the gate, that is a follow-up decision.
4. **Hard gate** (middleware in `main.py`, explicit allowlist): every
   `/api/*` route except `/api/health`, `/api/v1/license/*`
   (status/activate/unlock/sync) and agent ingestion paths
   (`/api/v1/agent/heartbeat`, `/api/v1/agent/command_result`,
   `/api/v1/agent/*`, `/api/v1/enroll`, `/api/v1/watchdog/alert`,
   `/api/v1/heartbeat`) returns 403 `LICENSE_NOT_ACTIVATED` when
   there is no valid activation. Agent paths are exempt deliberately:
   agents are not panel users; blocking their heartbeats would kill
   monitoring of already-enrolled nodes. Login (`/api/v1/auth/login`)
   is gated, so sign-in is unreachable until activated. Frontend
   redirects to `/register` when the status call says unactivated.
   Non-API paths pass through (the frontend is served separately).
5. **Offline grace**: 30 days from `last_validated_at`. Background
   re-verify on boot (daemon thread, never blocks boot) and once
   daily. Within grace + Manager unreachable the tool keeps working
   and the UI shows a banner with grace days left. Grace exhausted,
   or expired/revoked per the last verify, re-applies the hard gate.
   Status response carries `activated`, `grace_days_left`,
   `manager_reachable` (true/false/null when never probed),
   `manager_url`, `plan_tier`, `software_key_masked`,
   `last_verified_at`.
6. **New `license_vault` columns** (guarded ALTERs, plain text except
   the token which is Fernet-encrypted like the licence key):
   `plan_tier`, `license_token`, `manager_url`,
   `manager_reachable`, `last_reverify_at`.
7. **Existing-test adaptation**: `tests/test_security_round.py`
   assumes login works on a fresh unactivated DB. Under the owner's
   hard-gate order that behaviour is superseded, so its setup seeds
   a valid Manager activation in the temp DB (fixture only — no
   assertion changed). `test_license_honesty.py` and
   `test_auth_hardening.py` use no HTTP client and are unaffected.
   `test_security_and_fixes.py` uses no TestClient either.
8. **Environment**: system Python has no fastapi; venv
   `.venv-licact` created in this copy with fastapi, uvicorn,
   pytest, httpx, requests, pyjwt, bcrypt, aiosqlite. Frontend
   `node_modules` already present.

## Progress log

- 2026-11-18 15:33: task received; read license.py, main.py, db.py,
  hardware_id.py, Register.tsx, LicenseManager.tsx,
  ComplianceReport.tsx, App.tsx, AuthContext, ProtectedRoute,
  Index.tsx, existing tests. Venv `.venv-licact` created, deps OK.
- Backend implemented: `app/core/hardware.py` (new), `app/core/activation.py`
  (new), `app/core/db.py` (5 new license_vault columns + sticky kwargs +
  `save_hardware_key`), `app/main.py` (gate middleware, status enrichment,
  POST /api/v1/license/activate, lifespan monitor start). Smoke check on a
  temp DB passed (fingerprint stable + persisted, gate registered).
- Frontend implemented: Register.tsx (Manager flow + signed-key fallback),
  App.tsx (LicenseGateRedirect), LicenseManager.tsx (new fields + admin-only
  masked-key copy), Index.tsx (grace banner), ComplianceReport.tsx (licence
  section + admin-only copy). Backups: `*.bak.licact.2026-11-18` next to each
  edited file (backend: main.py, db.py; frontend: 5 files; test file:
  test_security_round.py).
- Tests: new `tests/test_license_activation.py` — 10/10 pass, direct run
  (5.3s) and pytest (10 passed in 5.02s). Existing suites, all green:
  test_license_honesty 14/14, test_auth_hardening 11/11,
  test_security_and_fixes 5/5, test_security_round 20/20 (with the
  fixture-only activation seeding described in decision 7).
- Frontend build: `cd frontend && npm run build` — exit 0, built in
  11.51s (pre-existing chunk-size warning only). No `npm ci` needed
  (node_modules already present).
- Fresh-boot check (temp DB /tmp/sd-licact-bootcheck/test.db, uvicorn
  port 18099): boots clean, /api/health 200, license status 200
  (UNLICENSED, activated false, grace 0, manager_reachable null),
  login 403 LICENSE_NOT_ACTIVATED, dashboard 403
  LICENSE_NOT_ACTIVATED, activate 503 MANAGER_UNREACHABLE (endpoint
  open; no real Manager on this VM), agent heartbeat 200 (exempt).
  0 tracebacks in the uvicorn log. Server stopped afterwards.
- Environment notes: system Python has no fastapi; venv `.venv-licact`
  holds fastapi 0.163.2, uvicorn, pytest, httpx, requests, pyjwt,
  bcrypt, aiosqlite, cryptography 50.0.2, py-spy (diagnostic only).
- OBSERVED (pre-existing, not changed by this workstream): (1) the
  app leaks SQLite connections — a TestClient session with lifespan
  left ~40 open FDs to the temp DB, and later writes then failed with
  "database is locked"; the new test file avoids the lifespan and
  avoids the dashboard-summary handler for that reason (its
  background incident-purge task leaves an aiosqlite connection
  un-closed under TestClient). Worth a follow-up, not a licence bug.
  (2) This VM has no DMI product_uuid and no disk serials; the
  fingerprint here comes from machine-id + MAC. The MAC is a
  locally-administered virtual-NIC address that changed across the
  VM/service restart (fingerprint 2F97… before the restart, 84C1…
  after) — exactly why the fingerprint is persisted in license_vault
  on first computation: a stored value is reused even if a source
  changes later. On a real customer machine the sources are stable.
- No archive built, no GitHub push, no changes outside this copy.
  `~/workspace/license-manager-master/` untouched.

## Files changed

- NEW `app/core/hardware.py` — fingerprint collector (Task 1).
- NEW `app/core/activation.py` — Manager verify, activation state,
  grace, background re-verify (Tasks 2–4).
- EDIT `app/core/db.py` — license_vault columns plan_tier,
  license_token (encrypted), manager_url, manager_reachable,
  last_reverify_at; sticky kwargs; `save_hardware_key` (Tasks 1, 4, 5).
- EDIT `app/main.py` — `_LicenseGateMiddleware`, status enrichment,
  POST /api/v1/license/activate, monitor start in lifespan (Tasks 2–4).
- EDIT `frontend/src/pages/Register.tsx` — Manager activation flow
  (Task 2). EDIT `frontend/src/App.tsx` — redirect to /register when
  unactivated (Task 3). EDIT `frontend/src/pages/Index.tsx` — grace
  banner (Task 4). EDIT `frontend/src/pages/LicenseManager.tsx` and
  `frontend/src/pages/ComplianceReport.tsx` — licence display fields
  (Task 5).
- NEW `tests/test_license_activation.py` (Task 6).
- EDIT `tests/test_security_round.py` — fixture-only activation seeding
  (see decision 7); no assertion changed.
- NEW `.venv-licact/` (test/build venv) and this file.
- REBUILT `frontend/dist/` by `npm run build` (build output only).
