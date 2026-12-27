import { useLocation, Link } from "react-router-dom";
import { useEffect } from "react";
import { AlertCircle, Undo2, Brain } from "lucide-react";

/**
 * Server Doctor - Route Error Portal
 * Standard 404 page for the Server Doctor (56.20) admin portal.
 * Logs navigation failures and provides a safe route back to the monitoring hub.
 */

const NotFound = () => {
  const location = useLocation();

  useEffect(() => {
    // Logging the path failure for Server Doctor diagnostics
    console.error(
      "Infrastructure Error: Navigation attempt to non-existent route:", 
      location.pathname
    );
  }, [location.pathname]);

  return (
    <div className="relative flex min-h-screen items-center justify-center p-6 bg-background overflow-hidden">
      {/* Background Neon Glow */}
      <div className="absolute inset-0 pointer-events-none">
        <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[500px] h-[500px] bg-red-500/5 rounded-full blur-[120px] opacity-40" />
      </div>

      <div className="relative bg-white/80 dark:bg-[#020617]/80 backdrop-blur-xl max-w-md w-full p-10 text-center border border-red-500/20 shadow-[0_0_30px_rgba(239,68,68,0.05)] animate-in fade-in zoom-in-95 duration-500 rounded-2xl">
        {/* Diagnostic Icon */}
        <div className="flex flex-col items-center gap-4 mb-6">
          <div className="flex h-16 w-16 items-center justify-center rounded-2xl bg-red-900/10 border border-red-900/20 shadow-[0_0_15px_rgba(239,68,68,0.2)]">
            <AlertCircle className="h-10 w-10 text-red-700 dark:text-red-500 animate-pulse" />
          </div>
          <h1 className="text-6xl font-black text-slate-100/90 tracking-tighter uppercase italic">
            404
          </h1>
        </div>

        {/* Error Message */}
        <div className="space-y-2 mb-8">
          <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100">Route Not Found</h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            The requested monitoring endpoint <span className="font-mono text-red-400/80 italic">{location.pathname}</span> is not registered in the Server Doctor infrastructure.
          </p>
        </div>

        {/* Action Link */}
        <Link 
          to="/" 
          className="group relative flex items-center justify-center gap-2 w-full h-11 rounded-xl bg-blue-600 text-white font-black uppercase tracking-widest text-xs hover:shadow-[0_0_20px_rgba(59,130,246,0.4)] transition-all active:scale-95"
        >
          <Undo2 className="h-4 w-4 transition-transform group-hover:-translate-x-1" />
          Return to Command Center
        </Link>

        {/* Branding */}
        <div className="mt-8 pt-6 border-t border-slate-200 dark:border-slate-800 flex items-center justify-center gap-2 opacity-30">
          <Brain className="h-3 w-3" />
          <span className="text-[10px] font-mono uppercase tracking-[0.2em] text-slate-600">Server Doctor OS</span>
        </div>
      </div>
    </div>
  );
};

export default NotFound;
