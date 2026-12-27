import { useState, useEffect } from "react";
import { Activity, Lock, Mail, ArrowRight, Key } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { useAuth } from "@/context/AuthContext";
import { API_BASE } from "@/lib/api";

export default function Login() {
  const navigate = useNavigate();
  const { login, verifyMfa } = useAuth();
  const [username, setUsername] = useState("");
  const [pass, setPass] = useState("");
  const [loading, setLoading] = useState(false);
  // Security Round (2026-11-18): MFA second step. After the password
  // step the server returns a challenge token; the code step exchanges
  // it for the real session token.
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  // Offline expiry (2026-11-21): when sign-in is blocked because
  // the licence expired (or was revoked/inactive), say so in plain
  // words in a banner that stays on the page — a toast alone
  // disappears before the operator can act on it.
  const [licenseError, setLicenseError] = useState("");

  // Owner flow (2026-12-20): an activated-but-inactive/expired
  // licence stays on this login page (never /register) and says so
  // immediately on arrival, not only after a failed sign-in attempt.
  useEffect(() => {
    fetch(`${API_BASE}/api/v1/license/status`)
      .then((res) => res.json())
      .then((data) => {
        if (data.activation_reason === "revoked") {
          setLicenseError("Licence inactive. Please contact Deep Softwares.");
        } else if (data.activation_reason === "expired") {
          setLicenseError("Licence expired. Please renew to continue.");
        } else if (data.activation_reason === "grace_exhausted") {
          setLicenseError("Licence verification due. Connect to the internet and sign in again.");
        } else if (data.lease_warning) {
          setLicenseError(`Licence verification due in ${data.lease_days_left} day(s).`);
        } else if (data.activation_reason === "tampered") {
          setLicenseError("Licence could not be verified. Please contact Deep Softwares.");
        }
      })
      .catch(() => {});
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    // Audit fix NB-AUDIT-6: empty credentials used to be sent to the
    // server and answered with a generic 401. Say so up front.
    if (!username.trim() || !pass) {
      toast.error("Enter your username and password.");
      return;
    }
    setLoading(true);
    // Keep the licence banner through the attempt (2026-12-20):
    // clearing it here made it vanish on submit.

    const result = await login(username, pass);

    if ((result as any).mfa_required) {
      setMfaToken((result as any).mfa_token);
      toast.info("Enter the verification code from your authenticator app.");
    } else if (result.success) {
      toast.success("Identity Verified. Access Granted.");
      navigate("/dashboard");
    } else {
      if (/licen[cs]e|software is (inactive|expired)|not activated/i.test(result.message || "")) {
        setLicenseError(result.message);
      }
      toast.error(result.message || "ACCESS DENIED: Invalid Credentials");
    }
    setLoading(false);
  };

  const handleMfaVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaCode.trim() || !mfaToken) {
      toast.error("Enter the 6-digit verification code.");
      return;
    }
    setLoading(true);
    const result = await verifyMfa(mfaToken, mfaCode.trim());
    if (result.success) {
      toast.success("Identity Verified. Access Granted.");
      navigate("/dashboard");
    } else {
      toast.error(result.message || "Invalid verification code");
    }
    setLoading(false);
  };

  return (
    <div className="min-h-screen flex items-center justify-center relative overflow-hidden bg-slate-100 dark:bg-slate-950 transition-colors duration-500">
      <div
        className="absolute inset-0 bg-cover bg-center bg-no-repeat transition-opacity duration-1000 opacity-90 dark:opacity-70"
        style={{ backgroundImage: "url('/login-bg.jpg')" }}
      ></div>
      <div className="absolute inset-0 bg-white/40 dark:bg-[#020617]/80 transition-colors duration-500"></div>
      <div className="absolute inset-0 bg-[linear-gradient(to_right,#80808020_1px,transparent_1px),linear-gradient(to_bottom,#80808020_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_50%_at_50%_0%,#000_70%,transparent_100%)] transition-colors duration-500 pointer-events-none"></div>

      <div className="w-full max-w-md relative z-10 px-6 sm:px-0 animate-in fade-in zoom-in duration-700">
        <div className="text-center mb-8 space-y-3">
          <div className="h-16 w-16 bg-white dark:bg-slate-900 rounded-2xl border border-cyan-300 dark:border-cyan-500/30 flex items-center justify-center mx-auto shadow-xl dark:shadow-[0_0_40px_rgba(8,145,178,0.3)] transition-colors duration-500">
             <Activity className="h-8 w-8 text-cyan-700 dark:text-cyan-400 transition-colors duration-500" />
          </div>
          <div>
              <h1 className="text-3xl sm:text-4xl font-black text-slate-900 dark:text-white tracking-tighter italic uppercase transition-colors duration-500 drop-shadow-sm">
                 SERVER <span className="text-cyan-700 dark:text-cyan-400 transition-colors duration-500">DOCTOR</span>
              </h1>
          </div>
        </div>

        <div className="bg-white/80 dark:bg-[#0B1120]/80 border border-white/60 dark:border-white/10 rounded-[2rem] p-6 sm:p-8 shadow-2xl backdrop-blur-xl transition-colors duration-500">
           {licenseError && (
             <div className="mb-5 p-3 rounded-xl bg-red-50 dark:bg-red-950/60 border border-red-300 dark:border-red-500/40 text-center">
               <p className="text-sm font-black text-red-700 dark:text-red-400">Licence</p>
               <p className="text-[11px] font-bold text-red-600 dark:text-red-300/90 mt-1">{licenseError}</p>
             </div>
           )}
           {mfaToken ? (
           <form onSubmit={handleMfaVerify} className="space-y-5">
              <div className="space-y-1.5">
                 <label className="text-[10px] font-black text-slate-700 dark:text-slate-400 uppercase tracking-widest ml-1 transition-colors duration-500">Verification Code</label>
                 <div className="relative group">
                    <Key className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-600 group-focus-within:text-cyan-700 dark:group-focus-within:text-cyan-500 transition-colors duration-300" />
                    <Input
                      className="pl-11 h-12 bg-white/60 dark:bg-black/40 border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-200 focus:border-cyan-500 transition-all duration-300 rounded-xl font-bold tracking-[0.3em]"
                      placeholder="6-digit code or backup code"
                      value={mfaCode}
                      onChange={(e) => setMfaCode(e.target.value)}
                      autoFocus
                    />
                 </div>
                 <p className="text-[10px] text-slate-600 dark:text-slate-500 font-bold px-1 pt-1">Enter the 6-digit code from your authenticator app. A backup code works too, and can only be used once.</p>
              </div>
              <Button
                disabled={loading}
                className="w-full h-12 bg-cyan-700 hover:bg-cyan-800 font-black text-[11px] uppercase tracking-widest text-white shadow-lg dark:shadow-[0_0_20px_rgba(8,145,178,0.3)] transition-all duration-300 rounded-xl mt-2"
              >
                {loading ? "Verifying..." : <span className="flex items-center gap-2">Verify &amp; Sign In <ArrowRight className="h-4 w-4" /></span>}
              </Button>
              <button type="button" onClick={() => { setMfaToken(null); setMfaCode(""); }} className="w-full text-center text-[10px] font-bold text-cyan-700 dark:text-cyan-500 hover:underline">Back to username and password</button>
           </form>
           ) : (
           <form onSubmit={handleLogin} className="space-y-5">
              <div className="space-y-1.5">
                 <label className="text-[10px] font-black text-slate-700 dark:text-slate-400 uppercase tracking-widest ml-1 transition-colors duration-500">Username</label>
                 <div className="relative group">
                    <Mail className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-600 group-focus-within:text-cyan-700 dark:group-focus-within:text-cyan-500 transition-colors duration-300" />
                    <Input
                      className="pl-11 h-12 bg-white/60 dark:bg-black/40 border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-200 focus:border-cyan-500 transition-all duration-300 rounded-xl font-bold"
                      placeholder="Enter your username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                 </div>
              </div>

              <div className="space-y-1.5">
                 <div className="flex justify-between items-center ml-1">
                    <label className="text-[10px] font-black text-slate-700 dark:text-slate-400 uppercase tracking-widest transition-colors duration-500">Password</label>
                 </div>
                 <div className="relative group">
                    <Lock className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-600 group-focus-within:text-cyan-700 dark:group-focus-within:text-cyan-500 transition-colors duration-300" />
                    <Input
                      type="password"
                      className="pl-11 h-12 bg-white/60 dark:bg-black/40 border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-200 focus:border-cyan-500 transition-all duration-300 rounded-xl font-bold"
                      placeholder="Enter your password"
                      value={pass}
                      onChange={(e) => setPass(e.target.value)}
                    />
                 </div>
              </div>

              <Button
                disabled={loading}
                className="w-full h-12 bg-cyan-700 hover:bg-cyan-800 font-black text-[11px] uppercase tracking-widest text-white shadow-lg dark:shadow-[0_0_20px_rgba(8,145,178,0.3)] transition-all duration-300 rounded-xl mt-2"
              >
                {loading ? "Authenticating..." : <span className="flex items-center gap-2">Sign In <ArrowRight className="h-4 w-4" /></span>}
              </Button>
           </form>
           )}

           <div className="mt-6 pt-5 border-t border-slate-300/50 dark:border-white/5 flex flex-col items-center gap-3 transition-colors duration-500">
              {/* Audit fix NB-AUDIT-6: the old footer claimed a "Secure
                  Environment" and an "Enterprise Sentinel EULA" that does
                  not exist. Both are gone; the footer now says plainly
                  what to do when sign-in fails. */}
              <p className="text-[9px] text-slate-600 dark:text-slate-500 font-bold transition-colors duration-500 text-center px-4">Sign in to continue. If you cannot sign in, contact your administrator.</p>
           </div>
        </div>
      </div>
    </div>
  );
}
