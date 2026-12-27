import { useState, useEffect } from "react";
import { Building2, Calendar, Server, Key, Users, CheckCircle2, XCircle, AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";
import { API_BASE as BACKEND_URL, authHeaders } from "@/lib/api";

// Phase 3 (licence honesty, blueprint section 10.8) as amended by
// Workstream B (2026-11-18) and Round 4 (2026-11-21): this page shows
// the licence exactly as the backend reports it, mirroring the
// License Manager client form — software key and hardware key in FULL,
// unmasked (owner order: no masking anywhere), software, mode, no. of
// licenses, installation date, valid upto, and status as Active (green
// tick) / Inactive (red tick). It never claims enforcement that does
// not exist. Activation is a hard gate by owner order: an unactivated,
// expired, revoked or grace-exhausted server cannot sign in or use
// the panel until it is activated again.

const STATUS_LABEL: Record<string, string> = {
  ACTIVE: "Active",
  GRACE: "In grace period",
  EXPIRED: "Expired — access locked until renewed",
  REVOKED: "Revoked — access locked until reactivated",
  UNLICENSED: "Not activated — access locked",
  LOCKED: "Inactive — access locked",
};

export default function LicenseManager() {
  const [licData, setLicData] = useState<any>({});
  const [isLoading, setIsLoading] = useState(true);
  const [isUpdating, setIsUpdating] = useState(false);

  const fetchLicenseData = async () => {
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/status`, { headers: authHeaders() });
      const data = await res.json();
      setLicData(data);
      setIsLoading(false);
    } catch (error) {
      toast.error("Failed to connect to local sentinel engine.");
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchLicenseData();
  }, []);

  const formatDate = (dateString: string) => {
    if (!dateString || dateString === "-") return "-";
    try {
      const d = new Date(dateString);
      if (isNaN(d.getTime())) return dateString;
      const day = String(d.getDate()).padStart(2, '0');
      const month = String(d.getMonth() + 1).padStart(2, '0');
      const year = d.getFullYear();
      return `${day}-${month}-${year}`;
    } catch (e) {
      return dateString;
    }
  };

  const handleSync = async () => {
    setIsUpdating(true);
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/sync`, { method: "POST" });
      const data = await res.json();
      toast.dismiss();
      // The sync is optional: when the licence server cannot be reached
      // the backend says so honestly and nothing changes. That is not an
      // error state — monitoring was never at risk.
      toast.info(data.message || "Sync finished.");
      await fetchLicenseData();
    } catch (error) {
      toast.dismiss();
      toast.error("Connection failed. Local licence data is unchanged.");
    } finally {
      setIsUpdating(false);
    }
  };

  if (isLoading) return <div className="p-10 text-slate-600 dark:text-slate-400 font-mono text-sm uppercase">Loading licence status...</div>;

  const status = licData.status || "UNLICENSED";
  const isHealthy = status === "ACTIVE";
  const warnings = licData.warnings || [];

  return (
    <div className="pb-10 transition-colors duration-500 w-full mt-4">
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm dark:shadow-xl relative transition-colors duration-500">

        {/* Header */}
        <div className="flex justify-between items-center mb-4 border-b border-slate-200 dark:border-slate-800/60 pb-3">
           <h2 className="text-lg font-black text-slate-900 dark:text-white uppercase tracking-widest flex items-center gap-3">
             <Key className="h-5 w-5 text-cyan-700 dark:text-cyan-500" />
             Licence
           </h2>
           <Badge className={`${isHealthy ? 'bg-green-50 text-green-700 border-green-200 dark:bg-green-500/10 dark:text-green-400 dark:border-green-500/20' : 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-500/10 dark:text-amber-400 dark:border-amber-500/20'} px-4 py-1.5 font-black text-[10px] uppercase tracking-widest transition-colors duration-500`}>
              {isHealthy ? <CheckCircle2 className="h-3.5 w-3.5 mr-2 inline" /> : <AlertTriangle className="h-3.5 w-3.5 mr-2 inline" />}
              {STATUS_LABEL[status] || status}
           </Badge>
        </div>

        {/* Usage warnings at 80% / 95% */}
        {warnings.map((w: any, i: number) => (
          <div key={i} className="mb-6 p-4 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/50 rounded-xl">
            <p className="text-sm font-bold text-amber-800 dark:text-amber-400 flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" /> {w.message}
            </p>
          </div>
        ))}

        {/* Licence details — the same simple fields as the License
            Manager client form (Round 4, 2026-11-21): full unmasked
            keys, software, mode, no. of licenses, installation date,
            valid upto, status. No extra sections. */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
           <div className="p-3.5 bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-xl flex flex-col justify-center">
             <div className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2 mb-2">
               <Key className="h-4 w-4 text-cyan-700 dark:text-cyan-500" /> Software Key
             </div>
             <div className="text-xs font-mono font-bold text-cyan-700 dark:text-cyan-400 break-all">{licData.software_key || "-"}</div>
           </div>

           <div className="p-3.5 bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-xl flex flex-col justify-center">
             <div className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2 mb-2">
               <Server className="h-4 w-4 text-cyan-700 dark:text-cyan-500" /> Hardware Key
             </div>
             <div className="text-xs font-mono font-bold text-slate-900 dark:text-slate-300 break-all">{licData.hardware_key || licData.hw_key || "-"}</div>
           </div>

           <DataBlock icon={<Server className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />} label="Software" value={licData.software || "Server Doctor"} />
           <DataBlock icon={<ShieldCheck className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />} label="Mode" value={licData.software_mode || "-"} />
           <DataBlock icon={<Users className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />} label="No. of licenses" value={licData.no_of_licenses ?? licData.node_limit ?? "-"} />
           <DataBlock icon={<Building2 className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />} label="Licensed to" value={licData.company || (status === "UNLICENSED" ? "Not activated" : "N/A")} />
           <DataBlock icon={<Calendar className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />} label="Installation date" value={formatDate(licData.installation_date || licData.reg_date)} />
           <DataBlock icon={<Calendar className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />} label="Valid upto" value={formatDate(licData.valid_upto || licData.expiry)} />
        </div>

        {status === "GRACE" && licData.grace_ends && (
          <div className="text-[11px] text-slate-600 mt-3">Grace period ends {formatDate(licData.grace_ends)} ({licData.grace_days_remaining ?? 0} days left)</div>
        )}

        {/* Actions */}
        <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800/60 flex justify-end items-center flex-wrap gap-3">
           <Button
            onClick={handleSync}
            disabled={isUpdating}
            className="bg-cyan-700 hover:bg-cyan-800 text-white font-extrabold text-sm uppercase tracking-wider h-9 px-5 rounded-lg transition-all shadow-md flex items-center"
           >
              <RefreshCw className={`h-4 w-4 mr-2 ${isUpdating ? 'animate-spin' : ''}`} />
              {isUpdating ? 'Updating...' : 'Update'}
           </Button>
        </div>

      </div>
    </div>
  );
}

function DataBlock({ icon, label, value }: any) {
   return (
      <div className="p-3.5 bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-xl flex flex-col justify-center">
         <div className="text-[10px] font-black text-slate-600 uppercase tracking-widest flex items-center gap-2 mb-2">
           {icon} {label}
         </div>
         <div className="text-sm font-black text-slate-900 dark:text-white font-mono truncate">{value}</div>
      </div>
   );
}
