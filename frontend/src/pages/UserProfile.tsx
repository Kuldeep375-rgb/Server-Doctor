import { useState } from "react";
import { User, ShieldCheck, KeyRound, AlertTriangle } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { toast } from "sonner";
import { API_BASE } from "@/lib/api";

export default function UserProfile() {
  const { user, token } = useAuth();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [isUpdating, setIsUpdating] = useState(false);


  const handleUpdatePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      toast.error("New passwords do not match!");
      return;
    }

    setIsUpdating(true);
    toast.loading("Updating security credentials...");

    try {
      const res = await fetch(`${API_BASE}/api/v1/auth/change-password`, {
        method: "POST",
        headers: { 
          "Content-Type": "application/json",
          "Authorization": `Bearer ${token}`
        },
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword })
      });
      
      toast.dismiss();
      if (res.ok) {
        toast.success("Password updated successfully!");
        setCurrentPassword("");
        setNewPassword("");
        setConfirmPassword("");
      } else {
        const data = await res.json();
        toast.error(data.detail || "Failed to update password");
      }
    } catch (error) {
      toast.dismiss();
      toast.error("Network error while updating password");
    } finally {
      setIsUpdating(false);
    }
  };

  return (
    <div className="p-8 max-w-4xl mx-auto space-y-8 animate-in fade-in duration-500">
      
      <div className="mb-8">
        <h1 className="text-lg font-bold text-slate-900 dark:text-white tracking-tight flex items-center gap-3">
          <User className="h-5 w-5 text-cyan-700 dark:text-cyan-500" /> My Profile
        </h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
        {/* Profile Card */}
        <div className="md:col-span-1 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 rounded-3xl p-8 shadow-sm dark:shadow-xl h-fit">
          <div className="flex flex-col items-center text-center">
            <div className="w-20 h-20 bg-cyan-500/10 border border-cyan-500/30 rounded-full flex items-center justify-center text-cyan-700 dark:text-cyan-500 mb-4 shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="h-10 w-10" />
            </div>
            <h2 className="text-xl font-black text-slate-900 dark:text-white uppercase tracking-wider">{user?.full_name || user?.username}</h2>
            <p className="text-[10px] text-slate-600 uppercase tracking-widest mt-1 mb-4">{user?.email}</p>
            <span className="px-4 py-1.5 bg-cyan-50 text-cyan-700 dark:bg-cyan-500/10 dark:text-cyan-400 border border-cyan-200 dark:border-cyan-500/20 rounded-full text-[10px] font-black uppercase tracking-widest">
              Role: {user?.role || "VIEWER"}
            </span>
          </div>
        </div>

        {/* Security / Password Change */}
        <div className="md:col-span-2 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 rounded-3xl p-8 shadow-sm dark:shadow-xl">
          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-widest mb-6 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-cyan-700 dark:text-cyan-500" /> Security Credentials
          </h3>

          <form onSubmit={handleUpdatePassword} className="space-y-5">
            <div>
              <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-2">Current Password</label>
              <input 
                type="password" 
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-3 px-4 rounded-xl outline-none focus:border-cyan-500/50 transition-colors"
                required
              />
            </div>
            
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
              <div>
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-2">New Password</label>
                <input 
                  type="password" 
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-3 px-4 rounded-xl outline-none focus:border-cyan-500/50 transition-colors"
                  required
                />
              </div>
              <div>
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-2">Confirm New Password</label>
                <input 
                  type="password" 
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-3 px-4 rounded-xl outline-none focus:border-cyan-500/50 transition-colors"
                  required
                />
              </div>
            </div>

            <div className="p-4 bg-yellow-50 dark:bg-yellow-500/10 border border-yellow-200 dark:border-yellow-500/20 rounded-xl flex items-start gap-3 mt-6">
              <AlertTriangle className="h-5 w-5 text-yellow-700 dark:text-yellow-500 shrink-0" />
              <p className="text-[10px] font-bold text-yellow-800 dark:text-yellow-400 uppercase tracking-wider leading-relaxed">
                New password must be at least 12 characters long. Use it the next time you sign in.
              </p>
            </div>

            <div className="pt-4 flex justify-end">
              <button 
                type="submit" 
                disabled={isUpdating}
                className="bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest py-3 px-8 rounded-xl transition-all shadow-md disabled:opacity-50"
              >
                {isUpdating ? "Saving..." : "Update Password"}
              </button>
            </div>
          </form>
        </div>

        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 rounded-2xl p-6 sm:p-8 shadow-sm">
          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center gap-2 mb-4">
            <ShieldCheck className="h-4 w-4 text-cyan-700 dark:text-cyan-500" /> Multi-Factor Authentication
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400 mb-4">Add a second factor to your sign-in from the Security page. A password change signs out every session for your account.</p>
          <a href="/security" className="inline-block bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest py-3 px-8 rounded-xl transition-all shadow-md">Open Security Settings</a>
        </div>
      </div>
    </div>
  );
}
