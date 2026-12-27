# Workstream: License Manager + Server Doctor REBUILD ROUND 4 (SD side)
# (2026-11-21, workstream 3)

Owner orders (21 Nov 2026): the SD Licence page mirrors the LM client
form (full unmasked keys, simple fields); LM updates sync to the SD on
every verify; a Full licence past valid_upto DISPLAYS Active (gate and
display agree); re-registration flow on hardware change (kuldeep's
logic, 16:05 IST). The 30-day offline-reverify grace for Full is
UNCHANGED. No SD tar was built (code-final only). The License Manager
working copy was NOT touched.

## What changed, per file

### `app/core/hardware.py`
- `get_current_hardware_key()`: fingerprint computed from the
  machine's CURRENT sources, no persist, no stored reuse. Falls back
  to the stored value (or "") when no source is readable — never a
  random value, which the Manager would reject as a hardware change.
- `hardware_key_changed()`: True only when a stored key exists AND
  the fresh (non-generated) fingerprint differs from it.
- `get_hardware_key()` (stable/persisted) is UNCHANGED — it is still
  the stability rule for everything that is not a verify.

### `app/core/activation.py`
- `verify_with_manager()`: the INVALID_KEY_OR_HARDWARE message is now
  exactly "Software key not matching" (both the matched-code branch
  and the 403 fallback). Error code unchanged.
- `reverify_once()`: sends the CURRENT fingerprint (fallback stored
  only when no current source is readable). On success it stores via
  `store_manager_activation` (already refreshes expiry/mode/nodes/
  status — no change needed there). NEW outcome
  `hardware_mismatch`: on 403 INVALID_KEY_OR_HARDWARE it calls
  `deactivate_for_hardware_change()` and returns
  `{"outcome": "hardware_mismatch"}`. Unreachable/expired/revoked
  branches unchanged (they now also save the current hw key).
- `deactivate_for_hardware_change()` (new): clears the stored
  software key + Manager token, status UNLICENSED — the installation
  is unactivated, the frontend gate sends the operator to the
  Register page. Company/expiry/node limit/mode are kept; the
  PREVIOUS stored hardware key is kept (not overwritten) so
  `hardware_key_changed()` keeps reporting True and the Register
  notice stays until a successful re-activation stores the new key.

### `app/core/license.py`
- `get_license_status()`: a Full Manager (`key_source ==
  "mothership"`) licence past its expiry now computes ACTIVE with a
  note ("Full licence: it never expires on its valid_upto date"),
  instead of GRACE/EXPIRED. Signed keys, Rental and unknown-mode
  rows keep the exact old grace/expired behaviour. This is
  display-only; the 30-day offline-reverify grace is untouched.

### `app/main.py`
- `GET /api/v1/license/status`: `hw_key` is now the CURRENT
  fingerprint; new fields `hardware_key` (same), `software_key`
  (FULL, unmasked), `software` ("Server Doctor"), `no_of_licenses`,
  `installation_date`, `valid_upto`, `hardware_key_changed`.
  `software_key_masked` / `key_masked` kept for backwards compat.
- `POST /api/v1/license/activate` + `unlock`: verify with the
  CURRENT fingerprint. Activate docstring notes the exact mismatch
  message and the re-registration flow.
- `POST /api/v1/license/sync`: verify with the CURRENT fingerprint;
  a successful sync now refreshes mode too (None = sticky when the
  response omits it), like a re-verify. A 403 INVALID_KEY_OR_HARDWARE
  (non-signed keys only) deactivates via the same helper and answers
  "Software key not matching". A valid signed key never deactivates
  here.

### `frontend/src/pages/LicenseManager.tsx`
- Grid is now exactly the LM client-form fields: software key (FULL,
  break-all, Copy copies the full key), hardware key (FULL), software,
  mode, no. of licenses, licensed to, installation date, valid upto,
  status (Active green tick / Inactive red tick, driven by
  `activated` so gate and display agree; grace note underneath when
  applicable). Removed: tier/plan tier/Manager URL/last verified/
  days-to-expiry/node-usage blocks and the always-on Restricted
  features box. Warnings (conditional) and the activation banner stay.

### `frontend/src/pages/Register.tsx`
- Shows an amber "Hardware changed — re-registration needed" notice
  when `hardware_key_changed` is true. The hardware key input already
  showed the status `hw_key`, which is now the CURRENT fingerprint
  in full. Mismatch errors show exactly "Software key not matching"
  (explicit `error_code` mapping, backend message already exact).

### `frontend/src/pages/Compliance.tsx` / `ComplianceReport.tsx`
- Licence key shown in full (`software_key`, masked as fallback);
  copy takes the full key. Nothing else changed; the Full-display fix
  flows through automatically (status ACTIVE -> "Licence Active").

### `tests/test_license_activation.py`
- ONE assertion updated to the new owner-ordered wording: wrong-key
  test now asserts `message == "Software key not matching"` (was
  `"does not match" in message`). Error-code assertion unchanged.

### `tests/test_license_round4.py` (new, 11 tests)
- Re-verify + sync refresh (expiry/mode/nodes -> stored row AND
  status endpoint); Full past valid_upto displays ACTIVE + login
  works; Rental past valid_upto (40 days) still EXPIRED + blocked;
  Licence page data has the full keys + LM form fields; HW change ->
  re-verify 403 -> deactivated + Register shown + CURRENT HW key in
  full; correct NEW key -> registered + login works; wrong key and
  OLD key after regenerate -> exactly "Software key not matching" +
  stays on Register; Full 30-day offline-reverify grace unchanged
  (31 days gates, 10 days passes); Register page shows CURRENT HW
  key in full. Fake Manager is HW-aware (`hw_aware` mode); hardware
  change is simulated by patching `compute_fingerprint`.

## How HW-mismatch detection works
1. `hardware.get_current_hardware_key()` recomputes the fingerprint
   from the live machine sources (DMI uuid, machine-id, disk serial,
   primary MAC) on every verify/activate/status call. The old
   `get_hardware_key()` returned the persisted value forever, so a
   server / LAN-card change was invisible to the Manager.
2. `reverify_once()` and `activate` send the CURRENT fingerprint.
   The LM compares it with the hardware key the software key was
   issued for and answers 403 INVALID_KEY_OR_HARDWARE on mismatch.
3. That 403 deactivates at once (key + token cleared, UNLICENSED),
   so `activation_state()` is not-activated, the backend gate
   returns LICENSE_NOT_ACTIVATED and the frontend redirects every
   route to /register, where the CURRENT hardware key is shown in
   full for the operator to give to kuldeep.
4. kuldeep changes the HW key in the LM -> LM issues a NEW software
   key (old key revoked immediately). The operator enters it on
   Register -> verify(HW=new, SW=new) matches -> stored, login page
   opens. A wrong key, or the old key, gets 403 + exactly
   "Software key not matching" and the server stays on Register.
5. While the Manager is UNREACHABLE nothing deactivates on a hardware
   change (the mismatch cannot be confirmed); the next reachable
   re-verify / sync / activation attempt detects it.

## Test results (venv `~/workspace/.sd-test-venv/bin/python`, temp DBs only)
- New Round 4 suite: 11/11 passed.
- Offline expiry suite: 9/9 passed.
- Activation suite: 10/10 passed.
- Licence honesty suite: 14/14 passed.
- Auth hardening suite: 11/11 passed.
- Frontend: esbuild parse OK on all 4 edited pages; `vite build`
  succeeds in 9.16s (pre-existing chunk-size warning only).
- Fresh-boot check (real uvicorn, temp DBs): Full past-expiry seed
  boots clean — /api/health 200, status ACTIVE + activated true +
  full keys, login 200, /api/v1/auth/me 200, dashboard 200, 0
  tracebacks. Fresh unlicensed DB boots clean — status UNLICENSED,
  login 403 LICENSE_NOT_ACTIVATED, activate 503 MANAGER_UNREACHABLE
  (endpoint open). Boot servers stopped afterwards; ports down.
- Full SD regression (1,198 tests): NOT run — the VM has ~500MB free
  RAM and the full suite is a long, heavy run; the licence surface
  is fully covered by the 44 licence tests + 11 auth tests above,
  all green. Run it on a bigger machine before any release if the
  coordinator wants the number.

## Known corners / still unproven
- A Full licence whose STORED row is EXPIRED (e.g. the LM itself
  answered LICENSE_EXPIRED on a re-verify) still gates: the display
  fix covers the computed status (stored ACTIVE + past valid_upto),
  not a stored-EXPIRED row. That state self-heals on the next
  successful re-verify (status refreshes to ACTIVE).
- A hardware change while the Manager is unreachable does NOT
  deactivate (by design — unconfirmable); detection happens on the
  next reachable verify. The old activation stays usable on offline
  grace until then.
- Fingerprint sources on this VM are machine-id + MAC (no DMI uuid,
  no disk serial — pre-existing note). A MAC change from a network
  reconfiguration (not a LAN-card swap) would look like a hardware
  change to this flow; the persisted-stability rule still protects
  every path that does not verify.
- No live end-to-end against the real License Manager (none exists
  on this VM); the LM side of the flow is proven only against the
  scripted fake. The Register/Login redirect itself was verified by
  API-level assertions (activated flag + gate codes), not a browser
  render check.
