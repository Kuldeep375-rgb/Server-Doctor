import { useState } from "react";
import { ShieldCheck, Key, Calendar, Zap, Download, RefreshCcw, Lock, Award, UserCheck, History, Search, X, CheckCircle2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";

export default function LicenseManager() {
  const [licenseKey, setLicenseKey] = useState("SD-9921-XKB2-8812-LLPQ");
  const [newKey, setNewKey] = useState("");
  const [isSyncing, setIsSyncing] = useState(false);
  const [isUpdateOpen, setIsUpdateOpen] = useState(false);

  const handleSync = () => {
    setIsSyncing(true);
    toast.loading("Verifying license with Server Doctor Cloud...");
    setTimeout(() => {
      setIsSyncing(false);
      toast.dismiss();
      toast.success("License metadata synchronized successfully.");
    }, 2000);
  };

  const handleUpdateLicense = () => {
    if (newKey.length < 5) {
      toast.error("Invalid License Format.");
      return;
    }
    setLicenseKey(newKey);
    setIsUpdateOpen(false);
    toast.success("License updated to " + newKey);
    setNewKey("");
  };

  return (
    <div className="space-y-6 pb-10 relative transition-colors duration-500">
      {/* HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-6 rounded-3xl shadow-md dark:shadow-2xl relative overflow-hidden transition-colors duration-500">
        <div className="absolute top-0 left-0 w-1 h-full bg-cyan-500"></div>
        <div className="flex items-center gap-5">
          <div className="p-3.5 bg-cyan-50 dark:bg-cyan-500/10 rounded-2xl border border-cyan-200 dark:border-cyan-500/20 text-cyan-600 dark:text-cyan-400 transition-colors duration-500">
            <ShieldCheck className="h-8 w-8" />
          </div>
          <div>
            <h1 className="text-3xl font-black text-slate-900 dark:text-white italic uppercase tracking-tighter transition-colors duration-500">License & Compliance</h1>
            <p className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em] mt-1 italic transition-colors duration-500">Orchestrator Level • Full Enterprise Entitlements</p>
          </div>
        </div>
        <div className="flex gap-3">
           <Button variant="outline" className="bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-300 font-bold text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl hover:bg-slate-50 dark:hover:bg-white/5 transition-all duration-300">
              <Download className="h-3.5 w-3.5 mr-2" /> PDF License
           </Button>
           <Button
            disabled={isSyncing}
            onClick={handleSync}
            className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl shadow-md dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all duration-300"
           >
              <RefreshCcw className={`h-3.5 w-3.5 mr-2 ${isSyncing ? 'animate-spin' : ''}`} /> {isSyncing ? 'Syncing...' : 'Sync Cloud'}
           </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* LEFT COLUMN */}
        <div className="lg:col-span-2 space-y-6">

          {/* LICENSE KEY WINDOW */}
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 shadow-sm dark:shadow-none relative group transition-colors duration-500">
            <div className="flex justify-between items-start mb-10">
               <div>
                  <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-2 italic transition-colors duration-500">Active Authentication Key</h3>
                  <div className="text-2xl font-black text-slate-900 dark:text-white tracking-[0.15em] font-mono group-hover:text-cyan-600 dark:group-hover:text-cyan-400 transition-colors duration-300 italic uppercase">{licenseKey}</div>
               </div>
               <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20 px-4 py-1.5 font-black italic shadow-sm dark:shadow-[0_0_15px_rgba(34,197,94,0.1)] transition-colors duration-500">
                  VERIFIED & ACTIVE
               </Badge>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-8 p-6 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl transition-colors duration-500">
               <InfoItem label="Issued To" value="ROOT_ADMIN" sub="Server Doctor Alpha" icon={<UserCheck className="h-4 w-4 text-cyan-600 dark:text-cyan-500" />} />
               <InfoItem label="Valid From" value="Feb 12, 2026" sub="Activation Date" icon={<Calendar className="h-4 w-4 text-slate-500" />} />
               <InfoItem label="Expires On" value="Feb 12, 2027" sub="365 Days Remaining" icon={<Zap className="h-4 w-4 text-orange-500 dark:text-orange-400" />} />
            </div>

            <div className="flex gap-4 mt-8 pt-8 border-t border-slate-200 dark:border-white/5 transition-colors duration-500">
                <Button onClick={() => setIsUpdateOpen(true)} className="bg-slate-100 dark:bg-white/5 hover:bg-slate-200 dark:hover:bg-white/10 text-slate-700 dark:text-white border border-slate-200 dark:border-white/10 font-black text-[10px] uppercase tracking-widest px-8 rounded-xl h-11 transition-all duration-300 shadow-sm dark:shadow-none">
                    <Key className="h-4 w-4 mr-2" /> Update License
                </Button>
            </div>
          </div>

          {/* LICENSE HISTORY */}
          <div className="bg-slate-50 dark:bg-black/20 border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 transition-colors duration-500">
             <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] flex items-center gap-2 mb-6 italic transition-colors duration-500">
                <History className="h-3 w-3" /> Entitlement Audit Trail
             </h3>
             <div className="space-y-3">
                <HistoryRow date="Feb 12, 2026" user="ROOT_ADMIN" action="License Activated" keyStr="SD-9921...LLPQ" />
                <HistoryRow date="Feb 10, 2026" user="SYSTEM" action="Evaluation Key Expired" keyStr="EVAL-0012...X92" isGray />
             </div>
          </div>
        </div>

        {/* RIGHT COLUMN */}
        <div className="space-y-6">
          <div className="bg-gradient-to-br from-cyan-50 to-white dark:from-cyan-900/30 dark:to-slate-900 border border-cyan-200 dark:border-cyan-500/20 rounded-[2.5rem] p-8 shadow-md dark:shadow-2xl relative overflow-hidden group transition-colors duration-500">
             <div className="absolute top-0 right-0 p-6 opacity-10 rotate-12 group-hover:rotate-0 transition-transform duration-700">
                <Award className="h-24 w-24 text-slate-900 dark:text-white transition-colors duration-500" />
             </div>
             <h2 className="text-4xl font-black text-slate-900 dark:text-white italic uppercase tracking-tighter mb-1 leading-none transition-colors duration-500">Enterprise</h2>
             <p className="text-[10px] font-black text-cyan-600 dark:text-cyan-400 uppercase tracking-widest mb-6 border-b border-cyan-200 dark:border-cyan-500/20 pb-4 italic transition-colors duration-500">Full Orchestration Level</p>
             <div className="space-y-4">
                <FeatureItem text="Unlimited Nodes & Clusters" />
                <FeatureItem text="Neural Auto-Healing (Armed)" />
                <FeatureItem text="Advanced Compliance Auditing" />
                <FeatureItem text="SLA: 99.9% Uptime Verified" />
             </div>
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 shadow-sm dark:shadow-none transition-colors duration-500">
             <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-6 italic transition-colors duration-500">Live Infrastructure Quotas</h3>
             <div className="space-y-6">
                <QuotaProgress label="Active Fleet Nodes" used={12} total="∞" percent={35} color="bg-cyan-500" />
                <QuotaProgress label="Storage Log Retention" used="42GB" total="1TB" percent={5} color="bg-purple-500" />
                <QuotaProgress label="API Throughput" used="2.4M" total="50M" percent={12} color="bg-blue-500" />

                <div className="pt-6 border-t border-slate-200 dark:border-white/5 transition-colors duration-500">
                   <Button variant="ghost" className="w-full border border-slate-200 dark:border-white/5 bg-slate-50 dark:bg-white/[0.02] text-[10px] font-black uppercase text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white h-11 rounded-xl gap-2 transition-all duration-300">
                      <Search className="h-3 w-3" /> Detailed Usage Analytics
                   </Button>
                </div>
             </div>
          </div>
        </div>
      </div>

      {/* CUSTOM MODAL FOR UPDATE LICENSE */}
      {isUpdateOpen && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/60 dark:bg-black/80 backdrop-blur-sm transition-colors duration-500">
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/10 p-6 rounded-2xl w-full max-w-md shadow-2xl transition-colors duration-500">
                <div className="flex justify-between items-center mb-4">
                    <h3 className="text-slate-900 dark:text-white font-black uppercase italic text-xl transition-colors duration-500">Activate New Key</h3>
                    <button onClick={() => setIsUpdateOpen(false)} className="text-slate-400 hover:text-slate-600 dark:text-slate-500 dark:hover:text-white transition-colors duration-300"><X className="h-5 w-5" /></button>
                </div>
                <p className="text-slate-500 dark:text-slate-400 text-xs font-bold uppercase mb-6 transition-colors duration-500">Enter enterprise key to unlock features.</p>
                <input
                    type="text"
                    value={newKey}
                    onChange={(e) => setNewKey(e.target.value.toUpperCase())}
                    placeholder="XXXX-XXXX-XXXX-XXXX"
                    className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-lg p-3 text-cyan-600 dark:text-cyan-400 font-mono font-bold text-center tracking-widest outline-none focus:border-cyan-400 dark:focus:border-cyan-500 mb-6 transition-colors duration-300"
                />
                <Button onClick={handleUpdateLicense} className="w-full bg-cyan-600 hover:bg-cyan-500 text-white font-black uppercase tracking-widest h-12 shadow-sm dark:shadow-[0_0_15px_rgba(6,182,212,0.3)] transition-all duration-300">
                    Validate & Activate
                </Button>
            </div>
        </div>
      )}

    </div>
  );
}

// --- HELPERS ---

function InfoItem({ label, value, sub, icon }: any) {
   return (
      <div className="space-y-1">
         <div className="text-[9px] font-black text-slate-500 uppercase tracking-[0.2em] flex items-center gap-2 transition-colors duration-500">{icon} {label}</div>
         <div className="text-sm font-black text-slate-900 dark:text-white italic tracking-tight transition-colors duration-500">{value}</div>
         <div className="text-[8px] font-bold text-slate-400 dark:text-slate-600 uppercase tracking-widest transition-colors duration-500">{sub}</div>
      </div>
   )
}

function HistoryRow({ date, user, action, keyStr, isGray }: any) {
    return (
        <div className={`p-4 rounded-xl border flex items-center justify-between text-[9px] font-bold uppercase tracking-widest transition-all duration-500 ${isGray ? 'bg-transparent border-slate-100 dark:border-white/5 opacity-60 dark:opacity-40' : 'bg-white dark:bg-white/[0.02] border-slate-200 dark:border-white/5 shadow-sm dark:shadow-none'}`}>
            <div className="flex gap-2 md:gap-6 flex-col md:flex-row">
                <span className="text-slate-500">{date}</span>
                <span className="text-slate-700 dark:text-white transition-colors duration-500">USER: {user}</span>
                <span className="text-cyan-600 dark:text-cyan-400 transition-colors duration-500">{action}</span>
            </div>
            <code className="text-[8px] text-slate-400 dark:text-slate-600 font-mono transition-colors duration-500">{keyStr}</code>
        </div>
    )
}

function FeatureItem({ text }: any) {
   return (
      <div className="flex items-center gap-3">
         <div className="p-1 bg-cyan-100 dark:bg-cyan-500/20 rounded-full transition-colors duration-500">
            <CheckCircle2 className="h-3 w-3 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" />
         </div>
         <span className="text-[10px] font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest transition-colors duration-500">{text}</span>
      </div>
   )
}

function QuotaProgress({ label, used, total, percent, color }: any) {
   return (
      <div className="space-y-1.5">
         <div className="flex justify-between text-[9px] font-black uppercase tracking-widest italic transition-colors duration-500">
            <span className="text-slate-500">{label}</span>
            <span className="text-slate-900 dark:text-white transition-colors duration-500">{used} / <span className="text-cyan-600 dark:text-cyan-400 transition-colors duration-500">{total}</span></span>
         </div>
         <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden border border-slate-200 dark:border-white/[0.02] transition-colors duration-500">
            <div className={`h-full ${color} rounded-full transition-all duration-700`} style={{ width: `${percent}%` }}></div>
         </div>
      </div>
   )
}
