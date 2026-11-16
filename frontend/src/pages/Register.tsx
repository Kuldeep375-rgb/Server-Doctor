import { useState, useEffect } from "react";
import { Building2, Server, Key, ShieldCheck, AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";

export default function Register() {
  const [clientName, setClientName] = useState("");
  const [hwKeyInput, setHwKeyInput] = useState("");
  const [softKeyInput, setSoftKeyInput] = useState("");
  const [isUpdating, setIsUpdating] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  const BACKEND_URL = `http://${window.location.hostname}:8001`;

  const fetchLicenseStatus = async () => {
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/status`);
      const data = await res.json();
      setHwKeyInput(data.hw_key || "");
      if (data.status === "ACTIVE") {
        toast.info("Software is already registered. Redirecting...");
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

  const handleUpdate = async () => {
    if (!clientName.trim()) {
      return toast.error("Please enter Organization Name.");
    }
    if (!softKeyInput.trim() || softKeyInput.length < 5) {
      return toast.error("Please enter a valid Software Key.");
    }

    setIsUpdating(true);
    toast.loading("Pinging License Manager...");

    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/unlock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: clientName.trim(),
          license_key: softKeyInput.trim()
        })
      });
      const data = await res.json();

      toast.dismiss();
      if (res.ok && data.status === "success") {
        toast.success("License Activated Successfully! Redirecting to Login...");
        setTimeout(() => {
          window.location.href = "/login";
        }, 1200);
      } else {
        toast.error(data.message || "Invalid Key or Mismatch!");
      }
    } catch (error) {
      toast.dismiss();
      toast.error("Connection Failed to License Manager Portal.");
    } finally {
      setIsUpdating(false);
    }
  };

  if (isLoading) return <div className="p-10 text-slate-400 font-mono text-sm uppercase">Loading Vault...</div>;

  return (
    <div className="min-h-screen bg-[#070C18] text-white flex items-center justify-center p-4">
      <div className="max-w-2xl w-full bg-[#0B1120] border border-red-500/30 rounded-3xl p-8 shadow-2xl relative overflow-hidden">

        {/* Header */}
        <div className="flex justify-between items-center mb-6 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-3">
            <ShieldCheck className="h-7 w-7 text-red-500" />
            <div>
              <h1 className="text-xl font-black uppercase tracking-wider text-white">Software Registration</h1>
              <p className="text-xs text-slate-400">Server Doctor Enterprise Activation</p>
            </div>
          </div>
          <span className="bg-red-500/10 text-red-400 border border-red-500/20 px-3 py-1 rounded-full text-[10px] font-black uppercase tracking-widest flex items-center gap-1.5">
            <AlertTriangle className="h-3.5 w-3.5" /> License Required
          </span>
        </div>

        <p className="text-xs text-slate-400 mb-6 leading-relaxed">
          Enter your <strong className="text-white">Organization Name</strong> and <strong className="text-white">Software Key</strong> generated from the License Manager portal to register this server.
        </p>

        {/* Inputs */}
        <div className="space-y-4 mb-6">

          {/* Organization Name Input */}
          <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
            <div className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-1.5 mb-2">
              <Building2 className="h-3.5 w-3.5 text-cyan-400" /> Organization Name
            </div>
            <input
              type="text"
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              placeholder="e.g. DeepSoftwares Inc."
              className="w-full bg-black/60 border border-slate-700 rounded-lg p-2.5 text-white font-mono text-xs font-bold outline-none focus:border-cyan-500 transition-colors"
            />
          </div>

          {/* Readonly Hardware Key */}
          <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
            <div className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-1.5 mb-2">
              <Server className="h-3.5 w-3.5 text-cyan-400" /> Hardware Key
            </div>
            <input
              readOnly
              value={hwKeyInput}
              onClick={() => {
                navigator.clipboard.writeText(hwKeyInput);
                toast.success("Hardware Key copied!");
              }}
              className="w-full bg-black/40 border border-slate-700 rounded-lg p-2.5 text-slate-400 font-mono text-xs uppercase outline-none cursor-pointer hover:border-cyan-500 transition-colors"
            />
            <p className="text-[9px] text-slate-500 mt-1 font-bold uppercase">Click to copy key</p>
          </div>

          {/* Software Key Input */}
          <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
            <div className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-1.5 mb-2">
              <Key className="h-3.5 w-3.5 text-cyan-400" /> Software Key
            </div>
            <input
              type="text"
              value={softKeyInput}
              onChange={(e) => setSoftKeyInput(e.target.value)}
              placeholder="Paste Software Key from License Manager portal..."
              className="w-full bg-black/60 border border-slate-700 rounded-lg p-2.5 text-cyan-400 font-mono text-xs font-bold uppercase outline-none focus:border-cyan-500 transition-colors"
            />
          </div>

        </div>

        {/* Action Button */}
        <div className="flex justify-end pt-2 border-t border-slate-800">
          <Button
            onClick={handleUpdate}
            disabled={isUpdating}
            className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-xs uppercase tracking-widest h-11 px-10 rounded-xl transition-all shadow-lg"
          >
            {isUpdating ? "Validating..." : "UPDATE"}
          </Button>
        </div>

      </div>
    </div>
  );
}
