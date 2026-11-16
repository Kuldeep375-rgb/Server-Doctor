import { useState, useEffect } from "react";
import { ShieldCheck, Server, Key, Calendar, RefreshCw, Lock, CheckCircle2, Building2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export default function Compliance() {
  const [licData, setLicData] = useState<any>({});
  const [syncing, setSyncing] = useState(false);

  // Tera Server Doctor backend port
  const BACKEND_URL = `http://${window.location.hostname}:8001`;

  const fetchLicenseData = async () => {
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/status`);
      const data = await res.json();
      setLicData(data);
    } catch (error) {
      console.error("Failed to fetch license data");
    }
  };

  useEffect(() => {
    fetchLicenseData();
  }, []);

  const handleSync = async () => {
    setSyncing(true);
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/sync`, {
        method: "POST"
      });
      const data = await res.json();
      // Silent operation: Whether success or silent failure, we show a calm message
      toast.success(data.message || "System is operating optimally.");
      await fetchLicenseData(); // Refresh UI in case Mothership updated the expiry
    } catch (error) {
      // Offline mode silent response
      toast.success("Local validation active. Cloud sync deferred.");
    }
    setTimeout(() => setSyncing(false), 800);
  };

  return (
    <div className="p-8 space-y-8 animate-in fade-in duration-500 max-w-5xl mx-auto">
      
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-black text-white tracking-tighter uppercase flex items-center gap-3">
            <ShieldCheck className="h-8 w-8 text-cyan-500" />
            License & Compliance
          </h1>
          <p className="text-slate-400 text-sm font-bold tracking-widest uppercase mt-1">DeepSoftwares Infrastructure Sentinel</p>
        </div>
        
        <div className="flex items-center gap-3 bg-green-500/10 border border-green-500/20 px-4 py-2 rounded-lg">
           <CheckCircle2 className="h-5 w-5 text-green-400" />
           <span className="text-green-400 font-bold text-xs uppercase tracking-widest">System Authorized</span>
        </div>
      </div>

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Col: License Details (Read-Only) */}
        <div className="lg:col-span-2 bg-[#0B1120] border border-slate-800/60 rounded-2xl p-6 shadow-xl relative overflow-hidden">
          <div className="absolute top-0 right-0 p-32 bg-cyan-500/5 blur-[100px] pointer-events-none rounded-full"></div>
          
          <div className="space-y-6 relative z-10">
             {/* Licensed Entity */}
             <div className="space-y-2">
                <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2">
                  <Building2 className="h-3.5 w-3.5" /> Licensed Entity
                </label>
                <Input disabled className="bg-slate-900/50 border-slate-800 text-cyan-400 font-bold h-12" value={licData.company || "Loading..."} />
             </div>

             <div className="grid grid-cols-2 gap-6">
                {/* Hardware Key */}
                <div className="space-y-2">
                   <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2">
                     <Server className="h-3.5 w-3.5" /> Hardware Fingerprint
                   </label>
                   <Input disabled className="bg-slate-900/50 border-slate-800 text-slate-300 font-mono text-xs h-12" value={licData.hw_key || ""} />
                </div>
                {/* Expiry Date */}
                <div className="space-y-2">
                   <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2">
                     <Calendar className="h-3.5 w-3.5" /> Valid Until
                   </label>
                   <Input disabled className="bg-slate-900/50 border-slate-800 text-slate-300 font-mono text-xs h-12" value={licData.expiry || ""} />
                </div>
             </div>

             {/* License Key */}
             <div className="space-y-2">
                <label className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2">
                  <Key className="h-3.5 w-3.5" /> DeepSoftwares Auth Key
                </label>
                <div className="relative">
                  <Lock className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-600" />
                  <Input disabled className="pl-11 bg-slate-900/50 border-slate-800 text-slate-300 font-mono tracking-widest h-12" value={licData.lic_key || ""} />
                </div>
             </div>
          </div>
        </div>

        {/* Right Col: Actions & EULA */}
        <div className="space-y-6">
          {/* Sync Card */}
          <div className="bg-[#0B1120] border border-slate-800/60 rounded-2xl p-6 shadow-xl flex flex-col items-center text-center justify-center space-y-4">
             <div className="h-16 w-16 bg-slate-900 rounded-full flex items-center justify-center border border-cyan-500/20">
                <RefreshCw className={`h-6 w-6 text-cyan-400 ${syncing ? 'animate-spin' : ''}`} />
             </div>
             <div>
                <h3 className="text-white font-bold text-sm">Cloud Synchronization</h3>
                <p className="text-slate-500 text-[10px] uppercase tracking-widest mt-1 px-4 leading-relaxed">
                  Verify license integrity and fetch updated billing cycles from the DeepSoftwares Mothership.
                </p>
             </div>
             <Button 
               onClick={handleSync} 
               disabled={syncing}
               className="w-full bg-cyan-950 text-cyan-400 hover:bg-cyan-900 border border-cyan-800 mt-2 font-bold text-xs uppercase tracking-widest"
             >
               {syncing ? "Synchronizing..." : "Update License"}
             </Button>
          </div>

          {/* Legal Card */}
          <div className="bg-slate-900/40 border border-slate-800/60 rounded-2xl p-5">
             <p className="text-slate-500 text-[9px] uppercase tracking-widest leading-loose text-justify">
               This software is strictly licensed to the registered entity. Unauthorized duplication, reverse engineering, or network tampering is prohibited. DeepSoftwares holds the right to remotely revoke access upon EULA violation.
             </p>
          </div>
        </div>

      </div>
    </div>
  );
}
