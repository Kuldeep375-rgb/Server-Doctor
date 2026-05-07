import { User, Lock, Shield, Smartphone, Key, Save, Eye, EyeOff } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useState } from "react";
import { toast } from "sonner";

export default function UserProfile() {
  const [showPass, setShowPass] = useState(false);

  return (
    <div className="space-y-8 max-w-5xl transition-colors duration-500">
      <div>
        <h1 className="text-3xl font-black text-slate-900 dark:text-white tracking-tight flex items-center gap-3 italic uppercase transition-colors duration-500">
          <User className="h-8 w-8 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" /> My Account Security
        </h1>
        <p className="text-slate-500 mt-2 font-medium uppercase text-[10px] tracking-widest transition-colors duration-500">Manage your personal credentials and session security.</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">

        {/* LEFT: PERSONAL INFO */}
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-3xl p-8 space-y-8 shadow-md dark:shadow-2xl transition-colors duration-500">
           <h2 className="text-[10px] font-black text-cyan-600 dark:text-cyan-500 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
              <User className="h-4 w-4" /> Personal Details
           </h2>

           <div className="flex items-center gap-6">
              <div className="h-20 w-20 rounded-full bg-slate-100 dark:bg-slate-800 border-2 border-cyan-300 dark:border-cyan-500/50 flex items-center justify-center text-2xl font-black text-cyan-600 dark:text-cyan-400 transition-colors duration-500 shadow-sm dark:shadow-none">
                 AR
              </div>
              <div>
                 <Button variant="outline" size="sm" className="border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 bg-white dark:bg-transparent text-xs font-bold transition-colors duration-300 hover:bg-slate-50 dark:hover:bg-white/5">CHANGE AVATAR</Button>
                 <p className="text-[9px] text-slate-500 mt-2 transition-colors duration-500">Max file size: 2MB</p>
              </div>
           </div>

           <div className="space-y-4">
              <div className="space-y-2">
                 <label className="text-[10px] font-bold text-slate-500 uppercase transition-colors duration-500">Display Name</label>
                 <Input className="bg-slate-50 dark:bg-black/40 border-slate-200 dark:border-slate-800 text-slate-900 dark:text-white focus:border-cyan-400 dark:focus:border-cyan-500/50 transition-colors duration-300 shadow-sm dark:shadow-none" defaultValue="Admin Root" />
              </div>
              <div className="space-y-2">
                 <label className="text-[10px] font-bold text-slate-500 uppercase transition-colors duration-500">Email Address</label>
                 <Input className="bg-slate-100 dark:bg-black/40 border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 cursor-not-allowed transition-colors duration-300 shadow-sm dark:shadow-none" defaultValue="admin@server-doctor.io" disabled />
              </div>
           </div>
        </div>

        {/* RIGHT: SECURITY & PASSWORD */}
        <div className="space-y-8">
            <div className="bg-slate-50 dark:bg-slate-900/40 border border-red-200 dark:border-red-500/20 rounded-3xl p-8 space-y-6 transition-colors duration-500 shadow-sm dark:shadow-none">
               <h2 className="text-[10px] font-black text-red-600 dark:text-red-400 uppercase tracking-widest flex items-center gap-2 transition-colors duration-500">
                  <Lock className="h-4 w-4" /> Password Reset
               </h2>

               <div className="space-y-4">
                  <div className="relative">
                     <Input
                        type={showPass ? "text" : "password"}
                        placeholder="Current Password"
                        className="bg-white dark:bg-black/40 border-slate-200 dark:border-slate-800 text-slate-900 dark:text-white pr-10 focus:border-red-400 dark:focus:border-red-500/50 transition-colors duration-300 shadow-sm dark:shadow-none"
                     />
                     <button onClick={() => setShowPass(!showPass)} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 dark:text-slate-500 hover:text-slate-600 dark:hover:text-white transition-colors duration-300">
                        {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                     </button>
                  </div>
                  <Input type="password" placeholder="New Password" className="bg-white dark:bg-black/40 border-slate-200 dark:border-slate-800 text-slate-900 dark:text-white focus:border-red-400 dark:focus:border-red-500/50 transition-colors duration-300 shadow-sm dark:shadow-none" />
                  <Input type="password" placeholder="Confirm New Password" className="bg-white dark:bg-black/40 border-slate-200 dark:border-slate-800 text-slate-900 dark:text-white focus:border-red-400 dark:focus:border-red-500/50 transition-colors duration-300 shadow-sm dark:shadow-none" />

                  <Button onClick={() => toast.success("Password Updated!")} className="w-full bg-red-600 hover:bg-red-500 text-white font-bold text-xs uppercase shadow-sm dark:shadow-md transition-colors duration-300">
                     Update Credentials
                  </Button>
               </div>
            </div>

            {/* 2FA TOGGLE */}
            <div className="bg-blue-50 dark:bg-blue-500/5 border border-blue-200 dark:border-blue-500/20 rounded-3xl p-6 flex items-center justify-between transition-colors duration-500 shadow-sm dark:shadow-none">
               <div className="flex gap-4">
                  <div className="p-3 bg-blue-100 dark:bg-blue-500/10 rounded-xl text-blue-600 dark:text-blue-400 transition-colors duration-500"><Smartphone className="h-6 w-6" /></div>
                  <div>
                     <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase transition-colors duration-500">Two-Factor Auth</h3>
                     <p className="text-[10px] text-blue-600/70 dark:text-blue-300/60 font-medium mt-1 transition-colors duration-500">Secure account via Authenticator App.</p>
                  </div>
               </div>
               <Switch className="data-[state=checked]:bg-blue-500 dark:data-[state=checked]:bg-blue-500" />
            </div>
        </div>

      </div>
    </div>
  );
}
