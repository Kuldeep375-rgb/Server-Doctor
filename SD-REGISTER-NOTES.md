# Server Doctor — Register page redesign, SanCCS-style (2026-11-25)

Ordered by kuldeep 25 Nov 2026 ~20:26 IST, from the SanCCS "Register Your
Copy" screenshot (reference: `~/workspace/user/media_library/image/image-ebf440b8.png`).
Code-final only, no tar. Every touched file was backed up as
`*.bak.sdreg.2026-11-25` next to itself.

## What changed

### WS1 — frontend layout (done before WS2)
- `frontend/src/pages/Register.tsx` — rebuilt to the brief's layout:
  title "Register Your Copy", two-column label/field form, fields in
  order Client Name* | Type (New / Re-registration, default New) |
  Hardware Key (auto-filled, greyed, read-only, FULL, never masked,
  click-to-copy) | Software Key* (full, never masked) | Registration
  Date | Valid Upto | Verified Date | Last Checked Date (read-only,
  fed from `GET /api/v1/license/status`) | Max Nodes | Version Mode*
  radios Rental / Full (default Rental, NO Demo option). Buttons
  bottom-right: "Update Offline" (grey) + "Update Online" (green).
  Standalone page at `/register`; the licence gate redirects there
  while unactivated. No SanCCS agent-count rows (they do not map to a
  monitoring tool). Round 4 re-registration notice kept
  ("Hardware changed — re-registration needed", current HW key in full).

### WS2 — both buttons' exact behaviour (this workstream)
- `app/main.py`
  - **New endpoint `POST /api/v1/license/save-offline`** — "Update
    Offline". Body: `{company, software_key, manager_url,
    software_mode, registration_type}` (all optional except company
    + software_key; `manager_url` defaults to the stored/configured
    Manager URL, `software_mode` defaults Rental, `registration_type`
    defaults New). Stores the entered key + details in the new
    `license_pending_registration` table as "stored, pending online
    verification" and returns 200
    `{status: "success", pending_verification: true, company,
    hardware_key, software_key (FULL), software_mode,
    registration_type, manager_url, saved_at, message: "Saved locally
    — will verify when online"}`. Makes NO call to the License
    Manager and performs NO key verification — DS- keys are not
    self-contained signed payloads; only the LM can verify them.
    Failures store nothing: missing company 400 `MISSING_COMPANY`,
    signed SD1 key 400 `SIGNED_KEY_USE_UNLOCK`, malformed DS- key 400
    `INVALID_KEY_FORMAT`, already activated 409 `ALREADY_ACTIVATED`,
    DB save failure 500 `SAVE_FAILED`.
  - `POST /api/v1/license/activate` — "Update Online", behaviour
    verified unchanged against the brief: match → stored licence →
    login page (frontend redirects after 1200 ms); mismatch → 403
    `INVALID_KEY_OR_HARDWARE`, message exactly
    "Software key not matching", stay on Register, nothing stored.
    Now also accepts `registration_type` in the body and stores it
    with the activation; the LM `/api/verify` call stays exactly
    `{hardware_key, short_key}`. A successful activation clears any
    pending offline record (it supersedes it). Response now also
    returns `registration_type`.
  - `GET /api/v1/license/status` — now also returns
    `registration_type` (from the activation) and the pending record
    when one exists: `pending_registration` (bool),
    `pending_company`, `pending_registration_type`,
    `pending_hardware_key`, `pending_software_key` (FULL, unmasked),
    `pending_software_mode`, `pending_manager_url`,
    `pending_saved_at`, `pending_last_checked_at`. Never calls the LM.
- `app/core/db.py`
  - New table `license_pending_registration` (single row, `id = 1`):
    company, registration_type, hardware_key, software_key
    (Fernet-encrypted at rest, exactly like the vault licence key),
    software_mode, manager_url, saved_at, last_checked_at. Helpers
    `get_pending_registration()`, `save_pending_registration()`
    (upsert, latest save wins), `clear_pending_registration()`.
    Deliberately a SEPARATE table from `license_vault`: a pending
    record can never overwrite or activate the stored licence, and
    `activation_state()` reads `license_vault` only — so login stays
    BLOCKED while only a pending record exists (hard gate still 403
    `LICENSE_NOT_ACTIVATED`).
  - Additive nullable column `license_vault.registration_type`
    (guarded ALTER, same migration pattern as `software_mode`);
    threaded through `get_license_data()` / `save_license_data()`
    (sticky: a caller that does not pass it keeps the stored value).
- `app/core/activation.py`
  - `store_manager_activation(..., registration_type=None)` — passes
    the Type through to `save_license_data()`.
  - `reverify_once()` — picks up a pending record at the start (this
    is the "next online check-in": boot + once daily). If the
    installation is already activated the pending row is stale and
    is cleared. Otherwise it attempts a real Manager verify with the
    pending key (current HW fingerprint, `{hardware_key, short_key}`,
    8 s timeout): success → normal activation stored (company,
    expiry, max nodes, mode, Type) + pending row cleared, outcome
    `active` / `via: pending_registration`; Manager unreachable →
    outcome `pending_unreachable`, pending kept; 403 invalid key/HW
    → outcome `pending_invalid`, pending KEPT (operator corrects the
    key on the Register page — online activate with the right key,
    or a fresh offline save); expired → `pending_expired`; revoked
    → `pending_revoked`. Only `last_checked_at` advances on failure.
    Login stays blocked throughout, because the pending row never
    touches `license_vault`.
  - Untouched: 30-day offline-reverify grace for Full, daily 12:00
    Rental expiry, Full never auto-expires, verify 403 → deactivate.
- `frontend/src/pages/Register.tsx` (WS2)
  - `handleUpdateOffline()` — real implementation (was a stub):
    validates company + software key, POSTs
    `/api/v1/license/save-offline`, on success toasts exactly
    "Saved locally — will verify when online" and re-fetches status
    so the read-only fields show the stored details; on failure a
    plain error toast and nothing stored.
  - `handleActivate()` — now also sends `registration_type`; success
    redirect (1200 ms → `/login`) and the exact mismatch toast are
    unchanged.
  - `fetchLicenseStatus()` — when a pending record exists, shows its
    stored details: client name, Type, mode, software key (in the
    input, full), saved date as Registration Date, last-checked date.
    Verified dates / Max Nodes stay "—" until a real verify happens.

## Type options
- "New" (default) / "Re-registration". Stored with the offline-saved
  record AND with the online activation (vault `registration_type`).
  Never sent to the License Manager. When the status endpoint reports
  `hardware_key_changed`, the form pre-selects "Re-registration"
  (Round 4 flow, unchanged).

## Exact behaviour of both buttons
- **Update Online** = verify HW key + SW key against the LM now.
  Match → registered → LOGIN page (1200 ms redirect). Mismatch →
  exact "Software key not matching", stay on Register, nothing
  stored. Manager unreachable → plain error, nothing stored.
- **Update Offline** = save the entered SW key + details locally as
  "stored, pending online verification"; UI says plainly
  "Saved locally — will verify when online" and shows the stored
  details in the read-only fields. Verifies on the next online
  check-in (background re-verify). Login stays BLOCKED until a
  successful online verify. No offline key validation is invented.

## Intentionally NOT built
- No offline key validation (impossible for DS- keys by design).
- No Demo version mode (SD licence model is Rental/Full only).
- No SanCCS agent-count rows (do not map to a monitoring tool).
- No change to licence logic: 30-day Full grace, 12:00 Rental
  expiry, Full never auto-expires, 403 → deactivate, "License
  expired" on login — all untouched.
- No formal test suite — built by WS3 (see Verification, WS3, below):
  `tests/test_license_register_redesign.py`, 17 tests.

## Verification (WS2, temp DBs only, fake LM — real LM never called)
- Smoke script (48 checks, all pass): offline save stores pending
  with zero LM calls; status shows the pending key in full + Type +
  mode; gate returns 403 `LICENSE_NOT_ACTIVATED` while pending;
  reverify unreachable keeps pending; reverify with LM active
  activates via the pending record and clears it (vault Type
  "Re-registration", mode Full); save-offline while activated → 409;
  HW change (patched fingerprint) + LM invalid → `hardware_mismatch`,
  key cleared, status `hardware_key_changed: true` with the CURRENT
  HW key in full; online activate wrong key → 403, exact
  "Software key not matching", nothing stored; online activate right
  key → 200, Type stored, LM body exactly `{hardware_key,
  short_key}`; pending with a wrong key → `pending_invalid`, pending
  kept, still not activated; save-offline validation 400s (missing
  company, bad format, signed key) leave the pending record intact.
- Existing licence suites, run individually (each file in its own
  pytest process): `test_license_activation.py` 10 passed,
  `test_license_round4.py` 11 passed,
  `test_license_offline_expiry.py` 9 passed,
  `test_license_honesty.py` 14 passed (44 total).
- Pre-existing quirk (verified identical on the untouched WS1 code
  by restoring the `.bak.sdreg.2026-11-25` files and re-running):
  running `test_license_activation.py` + `test_license_round4.py`
  together in ONE pytest process fails the same 3 activation tests;
  each file passes alone. Left for WS3 to note, not caused by WS2.
- Frontend build: `npm run build` succeeds (vite 5.4.21, 2287
  modules, built in 9.65 s; pre-existing chunk-size warning only).
- No venv existed on this VM, so a scratch venv was created at
  `~/workspace/sd-ws2-venv` (fastapi, pytest, httpx, requests, pyjwt,
  bcrypt, cryptography, aiosqlite, python-multipart) for the smoke
  test and suite runs. It is scratch tooling, not part of code-final.
- PROVEN BY WS3 (see Verification, WS3, below): the formal test
  suite (17/17), the headless render check of the page layout
  (18/18), and a fresh-boot check (health/status 200, login 403,
  0 errors/tracebacks). The full SD regression was NOT run — see
  WS3 note on why.

## Verification (WS3, 2026-11-25, temp DBs only, fake LM — real LM never called)

### New formal suite: `tests/test_license_register_redesign.py` — 17/17 PASS
(pytest, own process, 5.8 s. LM faked on `requests.post`; every
verify body recorded in `CALLS`.) Covers: online match → registered
+ login allowed, Type "Re-registration" stored, LM body exactly
`{hardware_key, short_key}`; online mismatch → 403, exact
"Software key not matching", stays on Register, nothing stored;
offline save → pending stored, ZERO LM calls, login + dashboard
still 403 `LICENSE_NOT_ACTIVATED`, vault untouched; status pending
fields incl. full unmasked software key, key Fernet-encrypted at
rest in the raw row; pending re-verify success → activated via
pending, pending cleared, LM mode Full wins over the form mode,
login works; pending re-verify invalid → `pending_invalid`, pending
KEPT, still blocked; unreachable → `pending_unreachable`, kept;
expired → `pending_expired` + revoked → `pending_revoked`, kept;
HW-change → Register flow with CURRENT HW key in full +
`hardware_key_changed: true`, re-register with NEW key stores Type
"Re-registration", login works; Type stored on BOTH paths and NEVER
sent to the LM (every recorded verify body across both flows is
exactly `{hardware_key, short_key}`); save-offline validation
(missing company 400 `MISSING_COMPANY`, bad format 400
`INVALID_KEY_FORMAT`, signed SD1 key 400 `SIGNED_KEY_USE_UNLOCK`,
already-activated 409 `ALREADY_ACTIVATED` — all store nothing, and
a failed save leaves an existing pending record intact); online
activate supersedes/clears a pending record; offline save latest
wins.

### Existing suites, each in its own pytest process — all green
- `test_license_activation.py` 10 passed
- `test_license_round4.py` 11 passed
- `test_license_offline_expiry.py` 9 passed
- `test_license_honesty.py` 14 passed
- `test_auth_hardening.py` 11 passed
- New Register suite 17 passed — **72/72 total.**
- The WS2 quirk stands (not re-fixed, not caused by WS1/WS2/WS3):
  activation + round4 together in ONE pytest process fail the same
  3 activation tests; each file passes alone. Run suites in
  separate processes.

### Fresh-boot check — PASS (real uvicorn, temp DB, port 18099)
`SERVER_DOCTOR_DB_PATH=<temp>/test.db`, `uvicorn app.main:app`:
health 200, licence status 200 (`UNLICENSED`, `activated: false`),
login 403 `LICENSE_NOT_ACTIVATED`; live `save-offline` 200 with
exact message "Saved locally — will verify when online", status
then shows `pending_registration: true` with the full key, login
still 403 after the pending save. Boot log: **0 tracebacks,
0 ERROR lines** (4× 200, 2× 403). Server stopped afterwards; port
closed.

### Headless render check — 18/18 PASS
Stock Chrome-for-Testing headless shell
(`~/workspace/ws3-render-tools/chrome-headless-shell-linux64/`,
pre-existing on this VM — the `/opt/meta-chromium/chrome` binary
refuses to start standalone: "Hatch WebGL domain policy is
required for browser startup"; a fresh `npx @puppeteer/browsers`
download was NOT attempted after a network-approval prompt timed
out). Temp-DB backend on the app's real port 8001 + freshly built
frontend (`npm run build` passes, 9.45 s, pre-existing chunk-size
warning only) served through a scratch proxy. Rendered DOM +
screenshot (`~/workspace/sd-ws3-scratch/render/register2.png`):
title "Register Your Copy"; all 10 fields present in brief order
(Client Name* | Type | Hardware Key | Software Key* |
Registration Date | Valid Upto | Verified Date | Last Checked
Date | Max Nodes | Version Mode*); HW key `SD-HW-BBBC-2487-A625-BA9D`
in FULL and read-only; Rental radio checked by default, Full
present, NO Demo anywhere; Type dropdown exactly New /
Re-registration; "Update Offline" grey (`bg-slate-500`) +
"Update Online" green (`bg-green-600`), bottom-right; 6 readonly
inputs; no masking characters (`…`, `...`, `***`, `•`) anywhere
in the rendered DOM. Bundle grep: `software_key_masked` occurs
3× in the built chunk, all from the pre-existing
`ComplianceReport.tsx` (which prefers the FULL key first:
`licData?.software_key || licData?.software_key_masked`);
`Register.tsx` never references it. Harness note: the app's API
base defaults to same-host port 8001 (`VITE_API_BASE` unset), so
the render backend MUST run on 8001 — the first render run used
port 18099 and the HW key field stayed empty because the status
fetch had nowhere to go (harness issue, not a product bug).
Screenshot shows the page in dark theme (headless default);
Software Key shows the placeholder `DS-XXXX-XXXX-XXXX` (format
hint, empty value — not a mask).

### Full SD regression — NOT run
The brief's "1,198 tests" does not match what pytest collects on
this checkout: `pytest tests/ --collect-only` yields **245 tests**
(and aborts entirely on a pre-existing module-level
`AssertionError` in the unrelated `tests/test_roadmap_phase2.py`,
which WS1/WS2/WS3 never touched — no `.bak.sdreg.2026-11-25`
exists for it). A single-process full run is therefore not even
collectable here, would additionally hit the documented
cross-suite interference quirk (spurious failures), and the VM
has ~500 MB free RAM. The targeted licence + auth suites above
(72 tests, separate processes) are the verification that ran.

### Files WS3 added / changed
- ADDED `tests/test_license_register_redesign.py` (17 tests, new file).
- EDITED `SD-REGISTER-NOTES.md` (this file): WS3 verification
  section appended; the two WS2 "not proven / WS3 owns it" lines
  corrected to point here. No product code was changed by WS3
  (no `.bak.sdreg.2026-11-25` needed).
- Scratch only (not in code-final): `~/workspace/sd-ws3-scratch/`
  (fresh-boot logs/DBs, render proxy + DOM + screenshots) and the
  reused scratch venv `~/workspace/sd-ws2-venv`.

### Still unproven / left out
- Full SD regression (see above — not run, for the stated reasons).
- A real-LM end-to-end (never called, by design of this
  workstream; the LM is faked throughout).
- The Register page against the real License Manager host/port
  from a fresh install (backend port 8001 default verified only
  with the temp-DB backend above).
- Light-theme screenshot (headless default rendered dark theme;
  layout/DOM checks are theme-independent).
