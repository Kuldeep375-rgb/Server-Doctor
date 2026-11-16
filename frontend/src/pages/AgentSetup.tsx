import { useEffect, useState } from "react";
import axios from "axios";
import { Copy, CheckCircle2, Laptop, Monitor, Loader2, Signal, RefreshCw, ShieldAlert, Terminal, ListChecks, KeyRound } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/context/AuthContext";

export default function AgentSetup() {
  const { token: ctxToken } = useAuth();
  const [activeTab, setActiveTab] = useState("LINUX");
  const [isVerifying, setIsVerifying] = useState(false);
  const [connectionFound, setConnectionFound] = useState(false);
  const [copied, setCopied] = useState(false);
  const [baselineNodes, setBaselineNodes] = useState(0);
  const [secureToken, setSecureToken] = useState("");
  const [tokenLoading, setTokenLoading] = useState(true);
  const [tokenDenied, setTokenDenied] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [licUsed, setLicUsed] = useState(0);
  const [licMax, setLicMax] = useState(1);

  const getDynamicHost = () => {
      if (typeof window !== "undefined") {
          return `${window.location.protocol}//${window.location.hostname}:8001`;
      }
      return "http://127.0.0.1:8001";
  };
  const API_BASE = getDynamicHost();

  const getToken = () => ctxToken || localStorage.getItem("server_doctor_token") || localStorage.getItem("token") || "";
  const authHeaders = () => ({ Authorization: `Bearer ${getToken()}` });

  const fetchCurrentNodeCount = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/fleet/license-usage`, { headers: authHeaders() });
      const mx = parseInt(res?.data?.max_nodes || "1", 10);
      setLicMax(isNaN(mx) || mx < 1 ? 1 : mx);
      const used = res?.data?.used ?? res?.data?.total_nodes ?? 0;
      setLicUsed(used);
      return used;
    } catch (e) {
      return 0;
    }
  };

  const fetchToken = async () => {
    if (!getToken()) return;
    setTokenLoading(true);
    setTokenDenied(false);
    try {
      const res = await axios.get(`${API_BASE}/api/v1/installers/token`, { headers: authHeaders() });
      setSecureToken(res.data.token || "");
    } catch (e: any) {
      if (e?.response?.status === 403) setTokenDenied(true);
      else toast.error("Could not load installer token.");
    } finally {
      setTokenLoading(false);
    }
  };

  const fetchLicenseUsage = async () => {
    await fetchCurrentNodeCount();
  };

  useEffect(() => {
    fetchCurrentNodeCount().then(count => setBaselineNodes(count));
    fetchToken();
  }, [ctxToken]);

  const [enrollCode, setEnrollCode] = useState("");
  const [enrollExpiry, setEnrollExpiry] = useState("");
  const [generatingCode, setGeneratingCode] = useState(false);

  const authQuery = enrollCode
    ? `code=${encodeURIComponent(enrollCode)}`
    : secureToken
      ? `token=${encodeURIComponent(secureToken)}`
      : "";

  const commands: any = {
    LINUX: authQuery ? `curl -ksSL "${API_BASE}/api/v1/installers/install.sh?${authQuery}" | sudo bash` : "Loading secure credential…",
    WINDOWS: authQuery ? `Invoke-WebRequest -Uri "${API_BASE}/api/v1/installers/install.ps1?${authQuery}" -OutFile "$env:TEMP\\sd_install.ps1"; & "$env:TEMP\\sd_install.ps1"` : "Loading secure credential…"
  };

  const steps: any = {
    LINUX: [
      "Copy the command above",
      "Paste it in the Linux terminal and press Enter",
      "Wait 10 seconds, then click Verify Connection below",
    ],
    WINDOWS: [
      "Copy the command above",
      "Open PowerShell as Administrator, paste and press Enter",
      "Wait 10 seconds, then click Verify Connection below",
    ],
  };

  const handleCopy = () => {
    if (!secureToken && !enrollCode) { toast.error("Credential is still loading, please wait."); return; }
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

  const handleGenerateCode = async () => {
    setGeneratingCode(true);
    try {
      const res = await axios.post(`${API_BASE}/api/v1/enrollment/code`, {}, { headers: authHeaders() });
      setEnrollCode(res.data.code || "");
      setEnrollExpiry(res.data.expires_at || "");
      toast.success("One-time enrollment code generated and wired into the install command below!");
    } catch (e: any) {
      toast.error(e?.response?.status === 403 ? "Servers-control permission required." : "Code generation failed.");
    } finally {
      setGeneratingCode(false);
    }
  };

  const handleRegenerate = async () => {
    if (!window.confirm("Regenerate the installer token? All existing agents will go offline immediately and must be reinstalled with the new command. Continue?")) return;
    setRegenerating(true);
    try {
      const res = await axios.post(`${API_BASE}/api/v1/installers/token/regenerate`, {}, { headers: authHeaders() });
      setSecureToken(res.data.token || "");
      toast.warning("Token regenerated. Reinstall all agents with the new command.");
    } catch (e: any) {
      toast.error(e?.response?.status === 403 ? "Servers-control permission required." : "Regenerate failed.");
    } finally {
      setRegenerating(false);
    }
  };

  const verifyConnection = async () => {
    setIsVerifying(true);
    setConnectionFound(false);
    try {
      await new Promise(resolve => setTimeout(resolve, 1500));
      const newCount = await fetchCurrentNodeCount();
      if (newCount > baselineNodes) {
        setConnectionFound(true);
        setBaselineNodes(newCount);
        toast.success("New agent connected successfully!");
      } else {
        toast.error("No new agent detected. Make sure the install command completed without errors.");
      }
      fetchLicenseUsage();
    } catch (e) {
      toast.error("Could not reach the Server Doctor backend.");
    } finally {
      setIsVerifying(false);
    }
  };

  const licFull = licUsed >= licMax;
  const licPct = Math.min(100, Math.round((licUsed / Math.max(1, licMax)) * 100));

  return (
    <div className="max-w-6xl mx-auto space-y-6 pt-4 pb-12">
      {/* Slim header */}
      <div className="flex items-center justify-between px-1">
        <h1 className="text-lg font-bold text-slate-900 dark:text-white tracking-tight">Agent Deployment</h1>
        <span className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">Onboard a new node in under a minute</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Main install card */}
        <div className="lg:col-span-2 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 shadow-sm dark:shadow-2xl">
          {/* OS tabs */}
          <div className="flex gap-2 mb-6 bg-slate-100 dark:bg-slate-950/50 p-1 rounded-xl w-fit border border-slate-200 dark:border-white/5">
            {[
              { id: "LINUX", icon: Laptop },
              { id: "WINDOWS", icon: Monitor }
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => { setActiveTab(tab.id); setCopied(false); setConnectionFound(false); }}
                className={`flex items-center gap-2 px-5 py-2 rounded-lg text-[11px] font-bold tracking-wider transition-all ${
                  activeTab === tab.id
                  ? 'bg-cyan-600 dark:bg-cyan-500 text-white shadow'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <tab.icon className="h-3.5 w-3.5" /> {tab.id}
              </button>
            ))}
          </div>

          {/* Command label + regenerate */}
          <div className="flex justify-between items-center mb-3 px-1">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Install command</span>
            {!tokenDenied && (
              <button onClick={handleRegenerate} disabled={regenerating || tokenLoading}
                className="flex items-center gap-1.5 text-[11px] text-slate-500 hover:text-amber-500 font-semibold transition-colors disabled:opacity-50">
                <RefreshCw className={`h-3 w-3 ${regenerating ? 'animate-spin' : ''}`} />
                {regenerating ? "Regenerating…" : "Regenerate token"}
              </button>
            )}
          </div>

          {/* One-time enrollment code */}
          {!tokenDenied && (
            <div className="mb-4 p-4 rounded-xl bg-slate-50 dark:bg-white/5 border border-slate-200 dark:border-white/10">
              <div className="flex justify-between items-center mb-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">One-time enrollment code</span>
                <button onClick={handleGenerateCode} disabled={generatingCode}
                  className="flex items-center gap-1.5 text-[11px] text-cyan-600 hover:text-cyan-500 font-semibold transition-colors disabled:opacity-50">
                  <KeyRound className="h-3 w-3" />
                  {generatingCode ? "Generating…" : "Generate code"}
                </button>
              </div>
              {enrollCode ? (
                <div>
                  <div className="font-mono text-lg font-bold text-slate-800 dark:text-white tracking-wider select-all">{enrollCode}</div>
                  <div className="text-[10px] text-slate-500 mt-1">Single use only. Expires in 10 minutes. Append <span className="font-mono">?code=CODE</span> to the install command.</div>
                </div>
              ) : (
                <div className="text-[11px] text-slate-500">Generate a single-use code for secure agent enrollment. Each agent gets a unique credential.</div>
              )}
            </div>
          )}

          {tokenDenied && (
            <div className="flex items-start gap-3 p-4 mb-4 rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/20 text-amber-700 dark:text-amber-400 text-xs font-semibold">
              <ShieldAlert className="h-4 w-4 mt-0.5 shrink-0" />
              <span>Installer token is hidden — you need the <b>servers_control</b> permission. Ask your admin.</span>
            </div>
          )}

          {/* Command box */}
          <div className="relative bg-slate-950 rounded-xl p-5 border border-white/10 flex items-start justify-between gap-4">
            <code className="text-cyan-400 font-mono text-[13px] break-all leading-relaxed">
              <span className="text-slate-500 select-none">{activeTab === "WINDOWS" ? "PS> " : "$ "}</span>
              {tokenLoading ? "Loading secure token…" : commands[activeTab]}
            </code>
            <Button onClick={handleCopy} disabled={!secureToken && !enrollCode}
              className="bg-white/5 hover:bg-white/10 text-white border border-white/10 rounded-lg px-3 shrink-0 h-10 disabled:opacity-40">
              {copied ? <CheckCircle2 className="h-4 w-4 text-green-400" /> : <Copy className="h-4 w-4" />}
            </Button>
          </div>

          {/* Steps */}
          <div className="mt-6 px-1">
            <div className="flex items-center gap-2 mb-3">
              <ListChecks className="h-4 w-4 text-cyan-500" />
              <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">How to install</span>
            </div>
            <ol className="space-y-2.5">
              {steps[activeTab].map((s: string, i: number) => (
                <li key={i} className="flex items-start gap-3 text-[13px] text-slate-600 dark:text-slate-300">
                  <span className="flex items-center justify-center w-5 h-5 rounded-full bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 text-[11px] font-bold shrink-0 mt-0.5">{i + 1}</span>
                  {s}
                </li>
              ))}
            </ol>
          </div>

          {/* License meter */}
          <div className="mt-6 pt-5 border-t border-slate-200 dark:border-white/5 px-1">
            <div className="flex justify-between items-center text-[11px] font-bold uppercase tracking-wider text-slate-500 mb-2">
              <span>Licensed nodes</span>
              <span className={licFull ? "text-red-500" : "text-cyan-600 dark:text-cyan-400"}>{licUsed} / {licMax} used</span>
            </div>
            <div className="h-2 rounded-full bg-slate-200 dark:bg-white/10 overflow-hidden">
              <div className={`h-2 rounded-full transition-all duration-500 ${licFull ? 'bg-red-500' : 'bg-cyan-500'}`} style={{ width: `${licPct}%` }} />
            </div>
            {licFull && (
              <p className="mt-2 text-[11px] font-semibold text-red-500 flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5" /> License limit reached — new nodes will be rejected by the server.
              </p>
            )}
          </div>
        </div>

        {/* Verify card */}
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 shadow-sm dark:shadow-2xl flex flex-col items-center justify-center text-center">
          <div className={`w-20 h-20 rounded-full border-4 flex items-center justify-center mb-5 transition-all ${
            connectionFound
            ? 'border-green-500 bg-green-500/10'
            : 'border-cyan-500/20 border-t-cyan-500 animate-spin'
          }`}>
            {connectionFound && <CheckCircle2 className="h-8 w-8 text-green-500" />}
          </div>
          <h3 className="text-sm font-bold text-slate-900 dark:text-white uppercase tracking-wide">
            {connectionFound ? "Node connected" : "Waiting for agent…"}
          </h3>
          <p className="text-[11px] text-slate-500 mt-1.5 leading-relaxed">
            {connectionFound ? "Handshake complete. Telemetry is streaming." : "Run the install command on the target node, then verify."}
            <br/><span className="font-mono text-cyan-600 dark:text-cyan-400">{typeof window !== "undefined" ? window.location.hostname : ""}:8001</span>
          </p>
          <Button onClick={verifyConnection} disabled={isVerifying}
            className="mt-6 w-full bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-white/10 hover:bg-slate-200 dark:hover:bg-slate-800 text-[11px] font-bold uppercase tracking-widest h-12 rounded-xl">
            {isVerifying ? <Loader2 className="h-4 w-4 animate-spin mr-2 text-cyan-500" /> : <Signal className="h-4 w-4 mr-2 text-slate-500" />}
            <span className="text-slate-700 dark:text-white">Verify connection</span>
          </Button>
          <p className="mt-4 flex items-center gap-1.5 text-[10px] text-slate-400">
            <Terminal className="h-3 w-3" /> Agent v1.0 · Secure token auth
          </p>
        </div>
      </div>
    </div>
  );
}
