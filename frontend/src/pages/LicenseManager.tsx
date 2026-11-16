import { useState, useEffect } from "react";
import { Building2, Calendar, Server, Key, Users, CheckCircle2, AlertTriangle, RefreshCw } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";

export default function LicenseManager() {
  const [licData, setLicData] = useState<any>({});
  const [isLoading, setIsLoading] = useState(true);
  const [isUpdating, setIsUpdating] = useState(false);

  const BACKEND_URL = `http://${window.location.hostname}:8001`;

  const fetchLicenseData = async () => {
    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/status`);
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

  // 🟢 FORMAT DATE TO DD-MM-YYYY
  const formatDate = (dateString: string) => {
    if (!dateString || dateString === "-") return "-";
    try {
      const d = new Date(dateString);
      if (isNaN(d.getTime())) return dateString; // Return original if parsing fails
      const day = String(d.getDate()).padStart(2, '0');
      const month = String(d.getMonth() + 1).padStart(2, '0');
      const year = d.getFullYear();
      return `${day}-${month}-${year}`;
    } catch (e) {
      return dateString;
    }
  };

  // 🟢 UPDATE BUTTON ACTION
  const handleUpdateVault = async () => {
    setIsUpdating(true);
    toast.loading("Updating license parameters from portal...");

    try {
      const res = await fetch(`${BACKEND_URL}/api/v1/license/sync`, { method: "POST" });
      const data = await res.json();
      toast.dismiss();

      if (res.ok && data.status !== "LOCKED") {
        toast.success("License Updated Successfully!");
        await fetchLicenseData(); // Immediate UI Refresh
      } else if (data.status === "LOCKED") {
        toast.error("Alert: License has been Suspended/Locked!");
        setTimeout(() => { window.location.href = "/register"; }, 1500);
      } else {
        toast.info(data.message || "Update skipped.");
      }
    } catch (error) {
      toast.dismiss();
      toast.error("Connection Failed. Retaining local data.");
    } finally {
      setIsUpdating(false);
    }
  };

  if (isLoading) return <div className="p-10 text-slate-400 font-mono text-sm uppercase">Loading Secure Vault...</div>;

  const isLocked = licData.status !== "ACTIVE";

  return (
    <div className="pb-10 transition-colors duration-500 w-full mt-4">
      <div className={`bg-white dark:bg-[#0B1120] border ${isLocked ? 'border-red-500/50 shadow-[0_0_15px_rgba(239,68,68,0.2)]' : 'border-slate-200 dark:border-slate-800'} rounded-2xl p-8 shadow-sm dark:shadow-xl relative transition-colors duration-500`}>

        {/* Header */}
        <div className="flex justify-between items-center mb-8 border-b border-slate-200 dark:border-slate-800/60 pb-4">
           <h2 className="text-lg font-black text-slate-900 dark:text-white uppercase tracking-widest flex items-center gap-3">
             <Key className={`h-5 w-5 ${isLocked ? 'text-red-500' : 'text-cyan-600 dark:text-cyan-500'}`} />
             {isLocked ? "Software Registration" : "License Vault"}
           </h2>
           <Badge className={`${isLocked ? 'bg-red-50 text-red-700 border-red-200 dark:bg-red-500/10 dark:text-red-400 dark:border-red-500/20' : 'bg-green-50 text-green-700 border-green-200 dark:bg-green-500/10 dark:text-green-400 dark:border-green-500/20'} px-4 py-1.5 font-black text-[10px] uppercase tracking-widest transition-colors duration-500`}>
              {isLocked ? <AlertTriangle className="h-3.5 w-3.5 mr-2 inline" /> : <CheckCircle2 className="h-3.5 w-3.5 mr-2 inline" />}
              {isLocked ? "Unregistered / Locked" : "Verified & Active"}
           </Badge>
        </div>

        {/* Warning Banner if Locked */}
        {isLocked && (
           <div className="mb-6 p-4 bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-900/50 rounded-xl">
             <p className="text-sm font-bold text-red-800 dark:text-red-400 flex items-center gap-2">
               ⚠️ Your Server Doctor instance is currently LOCKED. Go to the registration page to reactivate.
             </p>
           </div>
        )}

        {/* Grid for Data */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
           {!isLocked && (
             <>
               <DataBlock icon={<Building2 className="h-4 w-4 text-cyan-600 dark:text-cyan-500" />} label="Registered Company" value={licData.company || "N/A"} />
               <DataBlock icon={<Calendar className="h-4 w-4 text-cyan-600 dark:text-cyan-500" />} label="Registered Date" value={formatDate(licData.reg_date)} />
               <DataBlock icon={<Calendar className="h-4 w-4 text-cyan-600 dark:text-cyan-500" />} label="Valid Upto Date" value={formatDate(licData.expiry)} />
               <DataBlock icon={<Users className="h-4 w-4 text-cyan-600 dark:text-cyan-500" />} label="No. of Licenses" value={licData.max_nodes || "1"} />
             </>
           )}

           <div className={`p-5 bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-xl flex flex-col justify-center ${isLocked ? 'lg:col-span-1' : ''}`}>
             <div className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2 mb-2">
               <Server className="h-4 w-4 text-cyan-600 dark:text-cyan-500" /> Hardware Key
             </div>
             <div className="text-xs font-mono font-bold text-slate-900 dark:text-slate-300 truncate">{licData.hw_key || "-"}</div>
           </div>

           <div className={`p-5 bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-xl flex flex-col justify-center ${isLocked ? 'lg:col-span-2' : ''}`}>
             <div className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2 mb-2">
               <Key className="h-4 w-4 text-cyan-600 dark:text-cyan-500" /> Software Key
             </div>
             <div className="text-xs font-mono font-bold text-cyan-600 dark:text-cyan-400 truncate">{licData.lic_key || "-"}</div>
           </div>
        </div>

        {/* 🟢 CLEAN UPDATE BUTTON */}
        {!isLocked && (
          <div className="mt-8 pt-6 border-t border-slate-200 dark:border-slate-800/60 flex justify-end">
             <Button
              onClick={handleUpdateVault}
              disabled={isUpdating}
              className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase tracking-widest h-11 px-8 rounded-xl transition-all shadow-md flex items-center"
             >
                <RefreshCw className={`h-4 w-4 mr-2 ${isUpdating ? 'animate-spin' : ''}`} />
                {isUpdating ? 'Updating...' : 'Update'}
             </Button>
          </div>
        )}

      </div>
    </div>
  );
}

function DataBlock({ icon, label, value }: any) {
   return (
      <div className="p-5 bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-xl flex flex-col justify-center">
         <div className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2 mb-2">
           {icon} {label}
         </div>
         <div className="text-sm font-black text-slate-900 dark:text-white font-mono truncate">{value}</div>
      </div>
   );
}
