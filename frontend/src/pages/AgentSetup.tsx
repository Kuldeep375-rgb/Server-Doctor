import { useEffect, useRef, useState } from "react";
import axios from "axios";
import { Copy, CheckCircle2, Laptop, Monitor, Loader2, Signal, ShieldAlert, Terminal, ListChecks, KeyRound, Clock } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/context/AuthContext";
import { API_BASE } from "@/lib/api";

// Add Node is one-time-code only. There is no shared-token install
// path and nothing for the admin to migrate by hand: a legacy node
// still on the old shared token is moved to its own per-agent
// secret automatically by the backend on its next heartbeat.
export default function AgentSetup() {
  const { token: ctxToken } = useAuth();
  const [activeTab, setActiveTab] = useState("LINUX");
  const [isVerifying, setIsVerifying] = useState(false);
  const [connectionFound, setConnectionFound] = useState(false);
  const [copied, setCopied] = useState(false);
  const [licUsed, setLicUsed] = useState(0);
  const [licMax, setLicMax] = useState(1);
  const [licLoaded, setLicLoaded] = useState(false);
  const [enrollCode, setEnrollCode] = useState("");
  const [enrollExpiry, setEnrollExpiry] = useState("");
  const [generatingCode, setGeneratingCode] = useState(false);
  const [codeDenied, setCodeDenied] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const autoCodeTriedRef = useRef(false);

  const getToken = () => ctxToken || localStorage.getItem("server_doctor_token") || localStorage.getItem("token") || "";
  const authHeaders = () => ({ Authorization: `Bearer ${getToken()}` });

  const fetchCurrentNodeCount = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/fleet/license-usage`, { headers: authHeaders() });
      // Operative enrolment cap (licensed limit, or free tier when the
      // licence is not active) — same figure the Servers page meters.
      const mx = parseInt(res?.data?.enrollment_limit ?? res?.data?.max_nodes ?? "1", 10);
      setLicMax(isNaN(mx) || mx < 1 ? 1 : mx);
      const used = res?.data?.used ?? res?.data?.total_nodes ?? 0;
      setLicUsed(used);
      return used;
    } catch (e) {
      return 0;
    } finally {
      setLicLoaded(true);
    }
  };

  useEffect(() => {
    fetchCurrentNodeCount();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ctxToken]);

  const licFull = licLoaded && licUsed >= licMax;
  const licPct = Math.min(100, Math.round((licUsed / Math.max(1, licMax)) * 100));

  // Expiry countdown tick (1s) while a code is on screen.
  const expiryMs = (() => {
    if (!enrollExpiry) return 0;
    const n = Number(enrollExpiry);
    if (!isNaN(n) && n > 0) return n < 1e12 ? n * 1000 : n;
    const t = Date.parse(enrollExpiry);
    return isNaN(t) ? 0 : t;
  })();
  const codeRemainingSec = expiryMs ? Math.floor((expiryMs - nowMs) / 1000) : 0;
  const codeExpired = !!enrollCode && expiryMs > 0 && codeRemainingSec <= 0;
  const codeCountdown = `${Math.floor(Math.max(0, codeRemainingSec) / 60)}:${String(Math.max(0, codeRemainingSec) % 60).padStart(2, "0")}`;

  useEffect(() => {
    if (!enrollCode || codeExpired) return;
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, [enrollCode, codeExpired]);

  const commands: Record<string, string> = {
    LINUX: `(set -o pipefail; read -rsp 'Pairing code: ' pairing && printf 'X-Enrollment-Code: %s\\n' "$pairing" | curl -fsS -H @- "${API_BASE}/api/v1/installers/install.sh" | sudo bash)`,
    WINDOWS: `$pairing = Get-Credential -UserName pairing -Message 'Enter pairing code as password'; if ($pairing) { try { $script = Invoke-WebRequest -UseBasicParsing -ErrorAction Stop -Headers @{'X-Enrollment-Code'=$pairing.GetNetworkCredential().Password} -Uri "${API_BASE}/api/v1/installers/install.ps1"; & ([scriptblock]::Create($script.Content)) } finally { Remove-Variable pairing,script -ErrorAction SilentlyContinue } }`
  };
  const commandBlocked = licFull || !enrollCode || codeExpired || codeDenied;

  const steps: any = {
    LINUX: [
      "Copy the command above",
      "Paste it in the Linux terminal and press Enter",
      "Enter the pairing code at the prompt, then click Verify Connection",
    ],
    WINDOWS: [
      "Copy the command above",
      "Open PowerShell as Administrator, paste and press Enter",
      "Enter the pairing code at the prompt, then click Verify Connection",
    ],
  };

  const handleCopy = () => {
    if (licFull) { toast.error("Licence limit reached — new nodes are blocked. Free a node or upgrade the licence first."); return; }
    if (codeExpired) { toast.error("This enrollment code has expired — generate a new one."); return; }
    if (!enrollCode) { toast.error("Code is still loading, please wait."); return; }
    const textToCopy = commands[activeTab];
    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(textToCopy);
    } else {
        let textArea = document.createElement("textarea");
        textArea.value = textToCopy;
        textArea.style.position = "fixed";
        textArea.style.left = "-999999px";
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        try { document.execCommand('copy'); } catch (err) {}
        textArea.remove();
    }
    setCopied(true);
    toast.success(`${activeTab} install command copied!`);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleGenerateCode = async (silent = false) => {
    if (generatingCode || isVerifying) return;
    if (licFull) { if (!silent) toast.error("Licence limit reached — new nodes are blocked."); return; }
    setGeneratingCode(true);
    setCodeDenied(false);
    try {
      const res = await axios.post(`${API_BASE}/api/v1/enrollment/code`, {}, { headers: authHeaders() });
      if (!res.data.code) throw new Error("Missing pairing code");
      setEnrollCode(res.data.code);
      // Contract returns expires_at; fall back to +10 min only if absent.
      setEnrollExpiry(new Date(res.data.expires_at_epoch * 1000).toISOString());
      setNowMs(Date.now());
      setConnectionFound(false);
      if (!silent) toast.success("New one-time enrollment code generated — enter it when prompted.");
    } catch (e: any) {
      if (e?.response?.status === 403) { setCodeDenied(true); if (!silent) toast.error("Servers-control permission required."); }
      else toast.error(e?.response?.data?.detail || e?.response?.data?.message || "Code generation failed.");
    } finally {
      setGeneratingCode(false);
    }
  };

  // Auto-generate the one-time code on load, once licence state is
  // known and enrolment is not blocked.
  useEffect(() => {
    if (!licLoaded || autoCodeTriedRef.current) return;
    autoCodeTriedRef.current = true;
    if (!licFull) handleGenerateCode(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [licLoaded, licFull]);

  const verifyConnection = async () => {
    if (!enrollCode || generatingCode) return;
    setIsVerifying(true);
    setConnectionFound(false);
    try {
      // Verify by the one-time code itself (works even if it has
      // since expired — what matters is whether it was claimed).
      const res = await axios.post(`${API_BASE}/api/v1/enrollment/verify`, { code: enrollCode }, { headers: authHeaders() });
      const d = res.data || {};
      if (d.connected && d.online) {
        setConnectionFound(true);
        toast.success(`Node connected${d.hostname ? `: ${d.hostname}` : ""}.`);
        fetchCurrentNodeCount();
      } else if (d.claimed) {
        toast.info(d.install_id ? "Registered, but currently offline." : "Registered. Waiting for the first authenticated heartbeat.");
      } else {
        toast.error(codeExpired
          ? "This code expired without being claimed — generate a new code and run the new command."
          : "Code not claimed yet. Make sure the install command completed without errors, then verify again.");
      }
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Could not reach the Server Doctor backend.");
    } finally {
      setIsVerifying(false);
    }
  };

  return (
    <div className="max-w-6xl mx-auto space-y-4 pt-4 pb-12">
      {/* Slim header */}
      <div className="flex items-center justify-between px-1">
        <h1 className="text-lg font-bold text-slate-900 dark:text-white tracking-tight">Agent Deployment</h1>
        <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-400">Onboard a new node in under a minute</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Main install card */}
        <div className="lg:col-span-2 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5 shadow-sm dark:shadow-2xl">
          {/* OS tabs */}
          <div className="flex gap-2 mb-4 bg-slate-100 dark:bg-slate-950/50 p-1 rounded-xl w-fit border border-slate-200 dark:border-white/5">
            {[
              { id: "LINUX", icon: Laptop },
              { id: "WINDOWS", icon: Monitor }
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => { setActiveTab(tab.id); setCopied(false); setConnectionFound(false); }}
                className={`flex items-center gap-2 px-5 py-2 rounded-lg text-[11px] font-bold tracking-wider transition-all ${
                  activeTab === tab.id
                  ? 'bg-cyan-700 dark:bg-cyan-700 text-white shadow'
                  : 'text-slate-600 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <tab.icon className="h-3.5 w-3.5" /> {tab.id}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap justify-between items-center gap-2 mb-3 px-1">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-600">
              Install command (one-time code)
            </span>
          </div>

          {/* One-time enrollment code */}
          <div className={`mb-4 p-4 rounded-xl border ${codeExpired ? 'bg-amber-50 dark:bg-amber-500/10 border-amber-200 dark:border-amber-500/20' : 'bg-slate-50 dark:bg-white/5 border-slate-200 dark:border-white/10'}`}>
            <div className="flex flex-wrap justify-between items-center gap-2 mb-2">
              <span className="text-[11px] font-bold uppercase tracking-wider text-slate-600">One-time enrollment code</span>
              <button onClick={() => handleGenerateCode(false)} disabled={generatingCode || isVerifying || licFull}
                title={licFull ? "Licence limit reached — new nodes are blocked" : undefined}
                className="flex items-center gap-1.5 text-[11px] text-cyan-700 hover:text-cyan-700 dark:hover:text-cyan-500 font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed">
                <KeyRound className="h-3 w-3" />
                {generatingCode ? "Generating…" : enrollCode ? "Generate new code" : "Generate code"}
              </button>
            </div>
            {licFull ? (
              <div className="text-[11px] font-semibold text-red-700 dark:text-red-500">Licence limit reached ({licUsed} / {licMax}) — enrollment is blocked, so no code or install command is shown. Free a node or upgrade the licence first.</div>
            ) : codeDenied ? (
              <div className="text-[11px] font-semibold text-amber-700 dark:text-amber-400">Enrollment code is hidden — you need the <b>servers_control</b> permission. Ask your admin.</div>
            ) : enrollCode ? (
              <div>
                <div className={`font-mono text-lg font-bold tracking-wider select-all break-all ${codeExpired ? 'text-slate-400 line-through' : 'text-slate-800 dark:text-white'}`}>{enrollCode}</div>
                {codeExpired ? (
                  <div className="text-[11px] font-semibold text-amber-700 dark:text-amber-400 mt-1 flex items-center gap-1.5">
                    <Clock className="h-3.5 w-3.5 shrink-0" /> This code has expired and the install command is disabled. Generate a new code to continue.
                  </div>
                ) : (
                  <div className="text-[10px] text-slate-600 mt-1 flex flex-wrap items-center gap-x-2">
                    <span>Single use only. Enter this code at the installer prompt.</span>
                    <span className="inline-flex items-center gap-1 font-bold text-cyan-700 dark:text-cyan-400"><Clock className="h-3 w-3" /> Expires in {codeCountdown}</span>
                  </div>
                )}
              </div>
            ) : (
              <div className="text-[11px] text-slate-600 flex items-center gap-2">
                {generatingCode || !licLoaded ? <><Loader2 className="h-3.5 w-3.5 animate-spin" /> Generating your one-time enrollment code…</> : "Generate a single-use code for secure agent enrollment. Each agent gets a unique credential."}
              </div>
            )}
          </div>

          {/* Command box — hidden entirely when blocked (licence full,
              expired code, or missing permission) */}
          {commandBlocked ? (
            <div className="relative bg-slate-50 dark:bg-slate-950 rounded-xl p-5 border border-dashed border-slate-300 dark:border-white/10 flex items-start justify-between gap-4">
              <code className="text-slate-500 dark:text-slate-400 font-mono text-[13px] break-all leading-relaxed">
                {licFull ? "Install command hidden — licence limit reached."
                  : codeExpired ? "Install command disabled — enrollment code expired. Generate a new code above."
                  : codeDenied ? "Install command hidden — servers_control permission required."
                  : "Generating one-time enrollment code…"}
              </code>
              <Button onClick={handleCopy} disabled
                className="bg-slate-100/70 dark:bg-white/5 text-slate-900 dark:text-white border border-slate-200 dark:border-white/10 rounded-lg px-3 shrink-0 h-10 disabled:opacity-40 disabled:cursor-not-allowed">
                <Copy className="h-4 w-4" />
              </Button>
            </div>
          ) : (
            <div className="relative bg-white dark:bg-slate-950 rounded-xl p-5 border border-slate-200 dark:border-white/10 flex items-start justify-between gap-4">
              <code className="text-cyan-700 dark:text-cyan-400 font-mono text-[13px] break-all leading-relaxed min-w-0">
                <span className="text-slate-600 select-none">{activeTab === "WINDOWS" ? "PS> " : "$ "}</span>
                {commands[activeTab]}
              </code>
              <Button onClick={handleCopy}
                className="bg-slate-100/70 dark:bg-white/5 hover:bg-slate-100 text-slate-900 dark:text-white border border-slate-200 dark:border-white/10 rounded-lg px-3 shrink-0 h-10">
                {copied ? <CheckCircle2 className="h-4 w-4 text-green-700 dark:text-green-400" /> : <Copy className="h-4 w-4" />}
              </Button>
            </div>
          )}

          {/* Steps */}
          <div className="mt-4 px-1">
            <div className="flex items-center gap-2 mb-3">
              <ListChecks className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />
              <span className="text-[11px] font-bold uppercase tracking-wider text-slate-600">How to install</span>
            </div>
            <ol className="space-y-2.5">
              {steps[activeTab].map((s: string, i: number) => (
                <li key={i} className="flex items-start gap-3 text-[13px] text-slate-600 dark:text-slate-300">
                  <span className="flex items-center justify-center w-5 h-5 rounded-full bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 text-[11px] font-bold shrink-0 mt-0.5">{i + 1}</span>
                  {s}
                </li>
              ))}
            </ol>
          </div>

          {/* License meter */}
          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-white/5 px-1">
            <div className="flex justify-between items-center text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-2">
              <span>Licensed nodes</span>
              <span className={licFull ? "text-red-700 dark:text-red-500" : "text-cyan-700 dark:text-cyan-400"}>{licUsed} / {licMax} used</span>
            </div>
            <div className="h-2 rounded-full bg-slate-200 dark:bg-white/10 overflow-hidden">
              <div className={`h-2 rounded-full transition-all duration-500 ${licFull ? 'bg-red-500' : 'bg-cyan-500'}`} style={{ width: `${licPct}%` }} />
            </div>
            {licFull && (
              <p className="mt-2 text-[11px] font-semibold text-red-700 dark:text-red-500 flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5" /> License limit reached — new nodes will be rejected by the server.
              </p>
            )}
          </div>
        </div>

        {/* Verify card */}
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5 shadow-sm dark:shadow-2xl flex flex-col items-center justify-center text-center">
          <div className={`w-20 h-20 rounded-full border-4 flex items-center justify-center mb-5 transition-all ${
            connectionFound
            ? 'border-green-500 bg-green-500/10'
            : 'border-cyan-500/20 border-t-cyan-500 animate-spin'
          }`}>
            {connectionFound && <CheckCircle2 className="h-8 w-8 text-green-700 dark:text-green-500" />}
          </div>
          <h3 className="text-sm font-bold text-slate-900 dark:text-white uppercase tracking-wide">
            {connectionFound ? "Node connected" : "Waiting for agent…"}
          </h3>
          <p className="text-[11px] text-slate-600 mt-1.5 leading-relaxed">
            {connectionFound ? "Authenticated heartbeat received." : "Run the command, enter the pairing code when prompted, then verify."}
            <br/><span className="font-mono text-cyan-700 dark:text-cyan-400">{API_BASE.replace(/^https?:\/\//, "")}</span>
          </p>
          <Button onClick={verifyConnection} disabled={isVerifying || generatingCode || !enrollCode}
            className="mt-6 w-full bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-white/10 hover:bg-slate-200 dark:hover:bg-slate-800 text-[11px] font-bold uppercase tracking-widest h-12 rounded-xl">
            {isVerifying ? <Loader2 className="h-4 w-4 animate-spin mr-2 text-cyan-700 dark:text-cyan-500" /> : <Signal className="h-4 w-4 mr-2 text-slate-600" />}
            <span className="text-slate-700 dark:text-white">Verify connection</span>
          </Button>
          <p className="mt-4 flex items-center gap-1.5 text-[10px] text-slate-600 dark:text-slate-400">
            <Terminal className="h-3 w-3" /> One-time code enrollment
          </p>
        </div>
      </div>
    </div>
  );
}
