import { useState } from "react";
import { Activity, Lock, Mail, ArrowRight, ShieldCheck, Key } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";

export default function Login() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [pass, setPass] = useState("");
  const [loading, setLoading] = useState(false);

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);

    setTimeout(() => {
      if (email === "admin" && pass === "admin") {
        toast.success("Identity Verified. Access Granted.");
        navigate("/dashboard");
      } else {
        toast.error("ACCESS DENIED: Invalid Credentials");
        setLoading(false);
      }
    }, 1500);
  };

  return (
    <div className="min-h-screen flex items-center justify-center relative overflow-hidden bg-slate-100 dark:bg-slate-950 transition-colors duration-500">

      {/* 🟢 LAYER 1: GENERATED IMAGE BACKGROUND (Fixed Scaling & Blurring) */}
      {/* cover ki jagah object-cover aur pure viewport pe fix kar diya hai */}
      <div 
        className="absolute inset-0 bg-cover bg-center bg-no-repeat transition-opacity duration-1000 opacity-90 dark:opacity-70"
        style={{ backgroundImage: "url('/login-bg.jpg')" }}
      ></div>

      {/* 🟢 LAYER 2: THEME TINT (No Blur on Image, just Tint) */}
      {/* Light mode mein halka safed, Dark mode mein gehra neela */}
      <div className="absolute inset-0 bg-white/40 dark:bg-[#020617]/80 transition-colors duration-500"></div>

      {/* 🟢 LAYER 3: DYNAMIC GRID PATTERN */}
      <div className="absolute inset-0 bg-[linear-gradient(to_right,#80808020_1px,transparent_1px),linear-gradient(to_bottom,#80808020_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_50%_at_50%_0%,#000_70%,transparent_100%)] transition-colors duration-500 pointer-events-none"></div>

      {/* 🟢 MAIN CONTENT CONTAINER (Fully Responsive) */}
      <div className="w-full max-w-md relative z-10 px-6 sm:px-0 animate-in fade-in zoom-in duration-700">

        {/* LOGO AREA */}
        <div className="text-center mb-8 space-y-3">
          <div className="h-16 w-16 bg-white dark:bg-slate-900 rounded-2xl border border-cyan-300 dark:border-cyan-500/30 flex items-center justify-center mx-auto shadow-xl dark:shadow-[0_0_40px_rgba(8,145,178,0.3)] transition-colors duration-500">
             <Activity className="h-8 w-8 text-cyan-600 dark:text-cyan-400 transition-colors duration-500" />
          </div>
          <div>
              <h1 className="text-3xl sm:text-4xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase transition-colors duration-500 drop-shadow-sm">
                 SERVER <span className="text-cyan-700 dark:text-cyan-400 transition-colors duration-500">DOCTOR</span>
              </h1>
              <p className="text-[10px] sm:text-xs font-bold text-slate-700 dark:text-slate-400 uppercase tracking-[0.3em] transition-colors duration-500 mt-1 drop-shadow-sm">Infrastructure Sentinel v1.0</p>
          </div>
        </div>

        {/* LOGIN FORM (Glassmorphism UI - Blur is applied HERE, not on the background) */}
        <div className="bg-white/80 dark:bg-[#0B1120]/80 border border-white/60 dark:border-white/10 rounded-[2rem] p-6 sm:p-8 shadow-2xl backdrop-blur-xl transition-colors duration-500">
           <form onSubmit={handleLogin} className="space-y-5">

              <div className="space-y-1.5">
                 <label className="text-[10px] font-black text-slate-700 dark:text-slate-400 uppercase tracking-widest ml-1 transition-colors duration-500">Operator ID</label>
                 <div className="relative group">
                    <Mail className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500 group-focus-within:text-cyan-600 dark:group-focus-within:text-cyan-500 transition-colors duration-300" />
                    <Input
                      className="pl-11 h-12 bg-white/60 dark:bg-black/40 border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-200 focus:border-cyan-500 transition-all duration-300 rounded-xl font-bold"
                      placeholder="admin"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                    />
                 </div>
              </div>

              <div className="space-y-1.5">
                 <div className="flex justify-between items-center ml-1">
                    <label className="text-[10px] font-black text-slate-700 dark:text-slate-400 uppercase tracking-widest transition-colors duration-500">Access Key</label>
                    <span className="text-[9px] font-bold text-cyan-700 dark:text-cyan-500 cursor-pointer hover:text-cyan-800 hover:underline transition-colors duration-300 flex items-center gap-1"><Key className="h-3 w-3"/> Forgot?</span>
                 </div>
                 <div className="relative group">
                    <Lock className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500 group-focus-within:text-cyan-600 dark:group-focus-within:text-cyan-500 transition-colors duration-300" />
                    <Input
                      type="password"
                      className="pl-11 h-12 bg-white/60 dark:bg-black/40 border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-200 focus:border-cyan-500 transition-all duration-300 rounded-xl font-bold"
                      placeholder="admin"
                      value={pass}
                      onChange={(e) => setPass(e.target.value)}
                    />
                 </div>
              </div>

              <Button
                disabled={loading}
                className="w-full h-12 bg-cyan-600 hover:bg-cyan-500 font-black text-[11px] uppercase tracking-widest text-white shadow-lg dark:shadow-[0_0_20px_rgba(8,145,178,0.3)] transition-all duration-300 rounded-xl mt-2"
              >
                {loading ? "Authenticating..." : <span className="flex items-center gap-2">Initialize Session <ArrowRight className="h-4 w-4" /></span>}
              </Button>
           </form>

           <div className="mt-6 pt-5 border-t border-slate-300/50 dark:border-white/5 flex flex-col items-center gap-3 transition-colors duration-500">
              <div className="flex items-center gap-2 px-4 py-1.5 rounded-full bg-green-100 dark:bg-green-500/10 border border-green-300 dark:border-green-500/20 transition-colors duration-500 shadow-sm dark:shadow-none">
                 <ShieldCheck className="h-3.5 w-3.5 text-green-700 dark:text-green-500 transition-colors duration-500" />
                 <span className="text-[9px] font-bold text-green-800 dark:text-green-400 uppercase transition-colors duration-500">Secure Environment</span>
              </div>
              <p className="text-[9px] text-slate-600 dark:text-slate-500 font-bold transition-colors duration-500 text-center px-4">By logging in, you accept the Enterprise Sentinel EULA.</p>
           </div>
        </div>
      </div>
    </div>
  );
}
