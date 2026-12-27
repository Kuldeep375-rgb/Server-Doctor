# Workstream: Server Doctor Offline Expiry (2026-11-21)

Owner order (21 Nov 2026): a Rental licence expires on its `valid_upto`
date even when the License Manager cannot be reached; a Full licence
never auto-expires; a Manager 403 LICENSE_REVOKED deactivates at once;
sign-in blocked by an expired/inactive licence says "License expired"
in plain words.

No tar was built. The License Manager was NOT modified (read-only
reference only, for the verify-response shape).

## What changed, per file

### `app/core/db.py`
- `license_vault` gains a `software_mode` TEXT column (idempotent ALTER
  in the existing migration loop, same pattern as the other licence
  columns). Fresh DBs get it from the same migration at boot.
- `get_license_data()` returns `software_mode` ("" on legacy rows).
- `save_license_data(..., software_mode=None)`: new sticky kwarg —
  a caller that does not pass a mode keeps the stored one, so a verify
  response that omits the mode never blanks it. Included in the
  DELETE+INSERT column list.

### `app/core/activation.py`
- `normalize_software_mode(value)` → `"Rental"` / `"Full"` / `""`
  (case-insensitive; anything else, including legacy empty, is unknown).
- `store_manager_activation(..., software_mode=None)`: reads the mode
  tolerantly from the verify response (`data["software_mode"]` or
  `data["mode"]`), same style as the existing `expiry` read, and passes
  it to `save_license_data` (sticky when absent).
- `activation_state()`:
  - A stored `EXPIRED` row now returns `reason="expired"` (was
    `"not_activated"`); stored REVOKED/SUSPENDED still return
    `reason="revoked"`.
  - The `today > expiry` check is mode-aware: mode `Full` skips it
    (Full never auto-expires on valid_upto); mode `Rental` or unknown
    keeps the existing transient enforcement. Signed keys keep their
    30-day grace exactly as before.
- Daily 12:00 job (backup-scheduler style): `check_daily_expiry(now=None)`
  + `_expiry_due(now)` + `_expiry_loop()` + `start_expiry_monitor()`
  (daemon thread, hourly `time.sleep(3600)`, started from `lifespan()`).
  The once-per-day guard is the `license_expiry_last_run` key in
  `setup_state`. `check_daily_expiry` flips an ACTIVE Manager
  (`key_source == "mothership"`) activation with stored mode Rental and
  `today > expiry` to `status="EXPIRED"` (persisted via
  `save_license_data`, sticky kwargs keep everything else). Full and
  unknown/empty mode never flip; signed keys never flip (not mothership).
  Never raises; returns `{"outcome": "active"|"expired"|"skipped"|"error"}`.
- `reverify_once()` / `start_activation_monitor()` untouched — the 403
  → REVOKED/EXPIRED path already existed and is reused as-is.

### `app/main.py`
- `lifespan()`: starts `activation_core.start_expiry_monitor()` next to
  the re-verify monitor (best effort, never blocks boot).
- `_LicenseGateMiddleware`: reads `activation_state()` (was
  `is_activated()`). When the gate blocks because the licence is
  expired or revoked/inactive (`reason` in `("expired","revoked")` or
  stored status `EXPIRED`), it returns 403 `code: "LICENSE_EXPIRED"`,
  message `"License expired. Renew the licence with your vendor and
  reactivate to sign in."` Revoked/inactive uses the same plain-words
  message per the owner's "expired/inactive → show License expired"
  rule. Never-activated keeps the existing generic 403
  `LICENSE_NOT_ACTIVATED`.
- `POST /api/v1/license/activate`: payload gains `software_mode`
  (default `"Rental"`); the handler normalises it and passes it as the
  operator-entered fallback to `store_manager_activation`; the response
  now includes the stored `software_mode`. Docstring updated.
- `GET /api/v1/license/status`: response now includes `software_mode`.

### `frontend/src/pages/Register.tsx`
- Software mode selector (Rental/Full, default Rental) after the
  Software Key input, with a one-line explanation; sent as
  `software_mode` in the activate payload; prefilled from the status
  endpoint when a mode is already stored. Signed-key (unlock) path
  unchanged — signed keys have no mode.

### `frontend/src/context/AuthContext.tsx`
- `login()` error path now reads `data.detail || data.message`: the
  licence gate answers with `{code, message}`, not FastAPI's `{detail}`,
  so without this the "License expired" reason was swallowed and the
  user only saw "Login failed".

### `frontend/src/pages/Login.tsx`
- Persistent red banner ("License expired" + the gate message + a
  renew/reactivate hint) when a login failure is licence-related; the
  toast still fires as before. No redesign.

### `frontend/src/pages/LicenseManager.tsx`
- No change needed: the `EXPIRED` label (`"Expired — access locked
  until renewed"`) already existed.

## Mode-resolution order
verify response (`software_mode` / `mode`) > Register-form value >
stored value. A response or form value that is absent/unknown never
blanks the stored mode (sticky kwargs in `save_license_data` +
`store_manager_activation`).

## 12:00-job semantics
Hourly daemon loop; due when local hour >= 12 AND the guard date in
`setup_state` is not today (backup-scheduler style: a backend that was
down at noon runs it at the next hourly check after startup; a backend
up all day runs it once, at the first hourly check at/after 12:00).
The flip is persisted, so the gate blocks sign-in and the status
endpoint reports EXPIRED even while the Manager is unreachable. The
job is idempotent: after a flip the row is no longer ACTIVE, so a
second run the same day is a no-op.

## Grace reconciliation
- Signed keys (SD1…): unchanged — 30-day grace past expiry, offline
  path intact, no mode involved.
- Manager Rental: expires on valid_upto — the transient check in
  `activation_state()` already did this; the 12:00 job now persists
  it. The 30-day *offline-reverify* grace (`last_validated_at`) still
  applies only while the expiry date has NOT passed.
- Manager Full: the `today > expiry` check is skipped, so valid_upto
  never expires it. The 30-day offline-reverify grace (`last_validated_at`,
  `grace_exhausted`) still applies to Full exactly as before — a Full
  licence whose Manager has been unreachable for 30+ days is still
  gated. That is the pre-existing offline rule, not a valid_upto expiry;
  if the owner wants Full to also ignore that window, it is a one-line
  follow-up in `activation_state()`.
- Legacy rows (unknown/empty mode): the 12:00 job never flips them;
  `activation_state()` keeps the old transient expiry enforcement.
- `app/core/license.py` `get_license_status()` (display status +
  enrolment limit) was deliberately NOT touched: it still computes
  EXPIRED/GRACE purely from the expiry date, so a Full licence past
  valid_upto still *displays* EXPIRED on the License page while the
  gate stays open, and its enrolment limit still drops to the free
  tier after the grace window. Display-only inconsistency; needs an
  owner decision before changing.

## Tests (all on temp DBs, never the live Master DB)
Run with `~/workspace/.sd-test-venv/bin/python` (system python3 lacks
the app deps, e.g. `jwt`).

- New `tests/test_license_offline_expiry.py`: **9/9 passed**
  (a) Rental past valid_upto flips to EXPIRED via `check_daily_expiry`
  invoked directly + login 403 LICENSE_EXPIRED "License expired";
  (b) Full past valid_upto: no flip, gate open, login works;
  (c) 403 LICENSE_REVOKED → row REVOKED at once + login 403 with the
  expired/inactive message; (d) stored + transient expired block login,
  never-activated keeps generic LICENSE_NOT_ACTIVATED; (e) unknown mode
  past expiry: job does not flip, legacy transient expiry still blocks;
  (f) mode from verify response wins over form; mode from form stored
  when response lacks it; omitted form mode defaults Rental; status
  endpoint reports mode; stored mode kept across a re-verify whose
  response lacks it; (g) 12:00 guard (not due before noon, due once
  a day).
- Existing `tests/test_license_activation.py`: **10/10 passed**.
- Existing `tests/test_license_honesty.py`: **14/14 passed**.
- Adjacent suites (gate/login surface): `tests/test_auth_hardening.py`
  **11/11 passed**, `tests/test_security_round.py` **20/20 passed**.
- Fresh-boot check: real uvicorn on a temp DB copy
  (`SERVER_DOCTOR_DB_PATH=/tmp/sd-bootcheck/boot.db`, port 8123):
  booted, `/api/health` 200, `/api/v1/license/status` 200 (UNLICENSED),
  login 403, 0 errors/tracebacks in the log; server stopped afterwards.
- Frontend: the three edited TSX files parse cleanly under esbuild
  (syntax only — no full `tsc` typecheck run).
- Full SD regression (1,198 tests): **NOT run** — this VM has ~500 MB
  free RAM and the suite is large; the change surface is confined to
  licence paths, which are covered by the five suites above (54 tests
  total, all passing) plus the fresh-boot check.

## What the License Manager would need for the fully-automatic path
The SD now accepts and stores `software_mode` from `/api/verify`
when present. Today the LM verify SELECT/response omit it, so the SD
falls back to the operator-entered Register-form value (default
Rental). For the fully-automatic path the LM must:
1. Include `software_mode` in the `/api/verify` SELECT (the LM DB
   already has `licenses.software_mode`, default `'Rental'`).
2. Return it in the verify response body (e.g. `"software_mode":
   "Rental"` / `"Full"`), alongside the existing `expiry`/`valid_upto`.
No SD change is needed for that — `store_manager_activation` already
prefers the response value over the form value. Until then, the form
fallback is the operative source of truth for mode, so the operator
must pick the right mode at activation time (a wrong Rental pick on a
Full licence would expire it offline on valid_upto).

## Backups
Every edited file was copied first to `*.bak.sdexpiry.2026-11-21`
(next to the original): `app/core/db.py`, `app/core/activation.py`,
`app/main.py`, `frontend/src/pages/Register.tsx`,
`frontend/src/pages/Login.tsx`, `frontend/src/context/AuthContext.tsx`.

## Intentionally left out / still unproven
- Full-SD regression not run (see above).
- `app/core/license.py` display status not made mode-aware (see Grace
  reconciliation — needs an owner decision).
- The 12:00 job has not been observed firing on a real clock (only
  invoked directly + the guard unit-tested); the loop itself is the
  proven backup-scheduler pattern.
- No live end-to-end run against a real License Manager (the LM in
  this job was faked; the real LM does not yet return `software_mode`).
- Frontend verified by esbuild parse only, not a full `tsc`/build or
  a browser render of the Register selector / Login banner.
