import { useState, useEffect } from "react";
import { AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";
import { API_BASE as BACKEND_URL, authHeaders } from "@/lib/api";

// Register page — SanCCS-style redesign (2026-11-25, kuldeep order).
// Title "Register Your Copy", two-column label/field form, fields in
// order: Client Name* | Hardware Key
// (auto-filled, greyed, read-only, FULL, never masked) | Software Key*
// | Registration Date | Valid Upto
// | Max Nodes | Version Mode* (Rental / Full radios, default Rental).
// Buttons bottom-right: "Update Offline" (grey) + "Update"
// (green). No Demo mode, no SanCCS agent-count rows (they do not map
// to a monitoring tool), no extra sections, no extra text.
// Placement unchanged: standalone page at /register (see App.tsx —
// the licence gate redirects every other route here while
// unactivated; this is NOT a modal over login).
//
// Licence activation: activation is required before the product can
// be used — there is no free tier any more. The primary flow verifies
// a Manager software key (DS-XXXX-XXXX-XXXX) against the vendor
// License Manager. The signed offline key (SD1...) path still exists
// on the backend (POST /api/v1/license/unlock) but has no UI on this
// page any more (removed in this redesign — "keep the page simple").

// No Manager URL constant here (WS1, 2026-12-19): the backend is the
// single source of truth (app/core/activation.py DEFAULT_MANAGER_URL +
// get_manager_url()). This page receives manager_url from the licence
// status endpoint and sends it back with activation; a blank value
// lets the backend resolve its configured Manager. Do not hard-code
// the Manager address in the frontend.

export default function Register() {
  const [clientName, setClientName] = useState("");
  const [hwKeyInput, setHwKeyInput] = useState("");
  const [softKeyInput, setSoftKeyInput] = useState("");
  // Manager URL is no longer a visible field (brief: keep the page
  // simple) but the stored value is still sent with activation, as
  // before — it is kept in state from the status endpoint.
  const [managerUrlInput, setManagerUrlInput] = useState("");
  // Offline expiry (2026-11-21): operator-entered software mode.
  // Rental expires on its valid_upto; Full never auto-expires. The
  // Manager verify response wins over this when it carries a mode.
  const [softwareMode, setSoftwareMode] = useState("Rental");
  const [isUpdating, setIsUpdating] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  // Read-only licence details, fed from GET /api/v1/license/status
  // (filled on activation / re-registration; "—" when nothing stored).
  const [regDate, setRegDate] = useState("");
  const [validUpto, setValidUpto] = useState("");
  const [maxNodes, setMaxNodes] = useState("");
  // Round 4 (2026-11-21) re-registration flow: when the server or
  // the LAN card changed, the stored licence no longer matches this
  // hardware. The status endpoint reports it (hardware_key_changed)
  // and the hardware key shown below is the machine's CURRENT one,
  // in full — the operator reads it off and gives it to the vendor,
  // who issues a NEW software key for it.
  const [hardwareChanged, setHardwareChanged] = useState(false);

  const [loadError, setLoadError] = useState(false);

  const fetchLicenseStatus = async () => {
    // Retry with backoff (2026-12-20 live bug): one failed fetch used
    // to leave the form permanently blank with no way back. The
    // hardware key must load reliably whenever the backend is up.
    let data: any = null;
    for (let attempt = 0; attempt < 4 && !data; attempt++) {
      try {
        const res = await fetch(`${BACKEND_URL}/api/v1/license/status`, { headers: authHeaders() });
        if (!res.ok) throw new Error(`status ${res.status}`);
        data = await res.json();
      } catch {
        if (attempt < 3) await new Promise((r) => setTimeout(r, 600 * (attempt + 1)));
      }
    }
    if (!data) {
      setLoadError(true);
      setIsLoading(false);
      toast.error("Failed to connect to the server. Please check your internet connection and try again.");
      return;
    }
    setLoadError(false);
    try {
      setHwKeyInput(data.hw_key || "");
      const changed = data.hardware_key_changed === true;
      setHardwareChanged(changed);
      if (data.company) setClientName(data.company);
      if (data.manager_url) setManagerUrlInput(data.manager_url);
      if (data.software_mode) setSoftwareMode(data.software_mode);
      // Read-only display fields (status endpoint aliases included).
      setRegDate(data.installation_date || data.reg_date || "");
      setValidUpto(data.valid_upto || data.expiry || "");
      const nodes = data.no_of_licenses ?? data.node_limit ?? data.max_nodes;
      setMaxNodes(nodes === undefined || nodes === null || nodes === "" ? "" : String(nodes));
      // WS2 (2026-11-25): an offline-saved pending registration —
      // show the stored details in the read-only fields. The pending
      // record has no verified dates or node limit yet (nothing has
      // been verified), so those stay "—"; the saved date stands in
      // for Registration Date and the pending key/mode/type are
      // shown back exactly as entered (full, never masked).
      if (data.pending_registration) {
        if (data.pending_company && !data.company) setClientName(data.pending_company);
        if (data.pending_software_mode) setSoftwareMode(data.pending_software_mode);
        if (data.pending_software_key) setSoftKeyInput(data.pending_software_key);
        if (data.pending_saved_at && !regDate) setRegDate(data.pending_saved_at);
      }
      if (data.activated) {
        toast.info("Software is already activated. Redirecting...");
        setTimeout(() => { window.location.href = "/login"; }, 1000);
      }
    } catch (error) {
      toast.error("Failed to connect to local sentinel engine.");
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchLicenseStatus();
  }, []);

  // "Update" — the activation call path (WS2 verified
  // 2026-11-25 against the brief): POST /api/v1/license/activate
  // {company, software_key, manager_url, software_mode}. Match → stored licence → login page.
  // Mismatch → exact "Software key not matching", stay on Register,
  // nothing stored. On success the stored details are re-read from
  // the status endpoint so the read-only fields show them before the
  // redirect to sign-in.
  const handleActivate = async () => {
    if (!clientName.trim()) {
      return toast.error("Please enter the company name.");
    }
    if (!softKeyInput.trim()) {
      return toast.error("Please enter the software key (DS-XXXX-XXXX-XXXX).");
    }

    setIsUpdating(true);
    toast.loading("Verifying with the License Manager...");

    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/activate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          company: clientName.trim(),
          software_key: softKeyInput.trim(),
          manager_url: managerUrlInput.trim(),
          software_mode: softwareMode
        })
      });
      const data = await res.json();

      toast.dismiss();
      if (res.ok && data.status === "success") {
        toast.success(data.message || "Licence activated. Redirecting to sign in...");
        // Re-read the stored licence so the read-only display fields
        // below show the activated details, then go to sign-in.
        await fetchLicenseStatus();
        setTimeout(() => {
          window.location.href = "/login";
        }, 1200);
      } else {
        // The backend returns a distinct message per failure: wrong
        // key, expired, revoked, or Manager unreachable. A key /
        // hardware mismatch is always exactly these plain words —
        // show them verbatim and stay on this page (no login).
        if (data.error_code === "INVALID_KEY_OR_HARDWARE") {
          toast.error("Software key not matching");
        } else {
          toast.error(data.message || "Activation failed. Check the key and try again.");
        }
      }
    } catch (error) {
      toast.dismiss();
      toast.error("Could not reach the backend. Nothing was changed.");
    } finally {
      setIsUpdating(false);
    }
  };

  // "Update Offline" — WS2 (2026-11-25): saves the entered software
  // key + details LOCALLY as "stored, pending online verification"
  // via POST /api/v1/license/save-offline. No key validation is
  // invented here — DS- keys are verified only by the License
  // Manager, on the next online check-in (background re-verify).
  // Login stays BLOCKED until a successful online verify. On success
  // the stored details are re-read from the status endpoint so the
  // read-only fields show them. On failure nothing is stored.
  const handleUpdateOffline = async () => {
    if (!clientName.trim()) {
      return toast.error("Please enter the company name.");
    }
    if (!softKeyInput.trim()) {
      return toast.error("Please enter the software key (DS-XXXX-XXXX-XXXX).");
    }

    setIsUpdating(true);
    toast.loading("Saving registration locally...");

    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/save-offline`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          company: clientName.trim(),
          software_key: softKeyInput.trim(),
          manager_url: managerUrlInput.trim(),
          software_mode: softwareMode
        })
      });
      const data = await res.json();

      toast.dismiss();
      if (res.ok && data.status === "success") {
        toast.success("Saved locally — will verify when online");
        // Re-read the stored details so the read-only display fields
        // below show the saved registration (company, type, mode,
        // saved date). Login stays blocked until the online verify.
        await fetchLicenseStatus();
      } else {
        toast.error(data.message || "Could not save the registration locally. Nothing was stored.");
      }
    } catch (error) {
      toast.dismiss();
      toast.error("Could not reach the backend. Nothing was stored.");
    } finally {
      setIsUpdating(false);
    }
  };

  if (isLoading) return <div className="p-10 text-slate-600 dark:text-slate-400 font-mono text-sm uppercase">Loading Vault...</div>;

  // Two-column label/field row, SanCCS-style: label left, field right.
  // `narrow` is for the paired date rows (two pairs share one line).
  const Row = ({ label, required, narrow, children }: { label: string; required?: boolean; narrow?: boolean; children: React.ReactNode }) => (
    <div className={`grid ${narrow ? "grid-cols-[140px_1fr]" : "grid-cols-[180px_1fr]"} items-center gap-2`}>
      <label className="text-sm text-slate-700 dark:text-slate-300">
        {label}{required && <span className="text-red-600 dark:text-red-400">*</span>}
      </label>
      {children}
    </div>
  );

  const inputCls = "w-full bg-white dark:bg-black/60 border border-slate-300 dark:border-slate-700 rounded p-2 text-slate-900 dark:text-white text-sm outline-none focus:border-cyan-500 transition-colors";
  const readOnlyCls = "w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded p-2 text-slate-600 dark:text-slate-400 font-mono text-xs outline-none cursor-default";

  return (
    <div className="min-h-screen bg-white dark:bg-[#070C18] text-slate-900 dark:text-white flex items-center justify-center p-4">
      <div className="max-w-2xl w-full bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 rounded-lg p-6 shadow-2xl">

        {/* Header — title only, SanCCS-style */}
        <div className="flex justify-between items-center mb-6 border-b border-slate-200 dark:border-slate-800 pb-4">
          <h1 className="text-2xl font-normal text-slate-700 dark:text-slate-200">Register Your Copy</h1>
        </div>

        {loadError && (
          <div className="mb-6 p-4 bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-900/50 rounded-xl flex items-center justify-between gap-4">
            <p className="text-sm text-red-800 dark:text-red-400">
              Could not load the licence details from the server.
            </p>
            <Button onClick={() => { setIsLoading(true); fetchLicenseStatus(); }} className="shrink-0">
              Retry
            </Button>
          </div>
        )}

        {hardwareChanged && (
          <div className="mb-6 p-4 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/50 rounded-xl">
            <p className="text-sm font-bold text-amber-800 dark:text-amber-400 flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" /> Hardware changed — re-registration needed
            </p>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">
              This server&apos;s hardware key is different from the one on the stored licence (the server or the LAN card changed), so the old software key no longer matches. Give the hardware key below to your vendor, get the new software key issued for it, and enter that key here.
            </p>
          </div>
        )}

        {/* Form */}
        <div className="space-y-4">
          <Row label="Client Name" required>
            <input
              type="text"
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              className={inputCls}
            />
          </Row>


          <Row label="Hardware Key :">
            <input
              readOnly
              value={hwKeyInput}
              onClick={() => {
                if (!hwKeyInput) {
                  toast.error("Hardware key is not available yet. Check the backend connection and try again.");
                  return;
                }
                navigator.clipboard.writeText(hwKeyInput);
                toast.success("Hardware Key copied!");
              }}
              title="Click to copy — this is the machine's current hardware key, in full; give this key to your vendor when requesting a software key"
              className={`${readOnlyCls} cursor-pointer hover:border-cyan-500 transition-colors`}
            />
          </Row>

          <Row label="Software Key" required>
            <input
              type="text"
              value={softKeyInput}
              onChange={(e) => setSoftKeyInput(e.target.value)}
              placeholder="DS-XXXX-XXXX-XXXX"
              className={`${inputCls} font-mono`}
            />
          </Row>

          {/* Read-only licence details, two pairs per row like the reference */}
          <div className="grid grid-cols-2 gap-4">
            <Row label="Registration Date:" narrow>
              <input readOnly value={regDate || "—"} className={readOnlyCls} />
            </Row>
            <Row label="Valid Upto:" narrow>
              <input readOnly value={validUpto || "—"} className={readOnlyCls} />
            </Row>
          </div>


          <Row label="Max Nodes:">
            <input readOnly value={maxNodes || "—"} className={`${readOnlyCls} max-w-[220px]`} />
          </Row>

          {/* Version Mode (offline expiry, 2026-11-21): Rental expires
              on its valid_upto; Full never auto-expires. Stored at
              activation as the fallback until the License Manager's
              verify response carries a mode. NO Demo option — the SD
              licence model has only Rental/Full. */}
          <div className="grid grid-cols-[180px_1fr] items-center gap-4">
            <span className="text-sm text-slate-700 dark:text-slate-300">
              Version Mode<span className="text-red-600 dark:text-red-400">*</span>
            </span>
            <div className="flex items-center gap-8">
              <label className="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="radio"
                  name="software-mode"
                  value="Rental"
                  checked={softwareMode === "Rental"}
                  onChange={() => setSoftwareMode("Rental")}
                  className="accent-cyan-700"
                />
                Rental
              </label>
              <label className="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="radio"
                  name="software-mode"
                  value="Full"
                  checked={softwareMode === "Full"}
                  onChange={() => setSoftwareMode("Full")}
                  className="accent-cyan-700"
                />
                Full
              </label>
            </div>
          </div>
        </div>

        {/* Buttons bottom-right: Update Offline (grey) + Update Online (green) */}
        <div className="flex justify-end items-center gap-3 pt-6 mt-6 border-t border-slate-200 dark:border-slate-800">
          <Button
            onClick={handleUpdateOffline}
            disabled={isUpdating}
            className="bg-slate-500 hover:bg-slate-600 text-white font-extrabold text-base h-9 px-5 rounded transition-all"
          >
            Update Offline
          </Button>
          <Button
            onClick={handleActivate}
            disabled={isUpdating}
            className="bg-green-600 hover:bg-green-700 text-white font-extrabold text-base h-9 px-5 rounded transition-all shadow-lg"
          >
            {isUpdating ? "Verifying..." : "Update Online"}
          </Button>
        </div>

      </div>
    </div>
  );
}
