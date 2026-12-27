import { useState, useEffect } from "react";
import { Activity } from "lucide-react";
import { API_BASE } from "@/lib/api";
import ServerDoctorShell from "./ServerDoctorShell";

// Layout wrapper: licence grace logic lives here exactly as before;
// the shell (sidebar/header/account) is ServerDoctorShell (GPT package).
const Index = ({ children }: { children: React.ReactNode }) => {
  // Licence offline-grace banner (Workstream B, 2026-11-18): when the
  // server is activated but the License Manager cannot be reached, the
  // tool keeps working on its 30-day offline grace — show how many
  // grace days are left so the operator reconnects in time.
  const [graceDaysLeft, setGraceDaysLeft] = useState<number | null>(null);
  useEffect(() => {
    let cancelled = false;
    fetch(`${API_BASE}/api/v1/license/status`)
      .then((res) => res.json())
      .then((data) => {
        if (cancelled) return;
        if (data.activated && data.manager_reachable === false &&
            typeof data.grace_days_left === "number" &&
            data.grace_days_left > 0) {
          setGraceDaysLeft(data.grace_days_left);
        } else {
          setGraceDaysLeft(null);
        }
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  const graceBanner = graceDaysLeft !== null ? (
    <div className="mb-6 p-4 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/50 rounded-xl">
      <p className="text-sm font-bold text-amber-800 dark:text-amber-400">
        The License Manager is unreachable. The tool keeps working on offline grace — {graceDaysLeft} day(s) left. Reconnect the License Manager before grace runs out, or access will lock.
      </p>
    </div>
  ) : null;

  const brand = (
    <span className="flex items-center gap-3">
      <span className="p-2 bg-cyan-50 dark:bg-cyan-500/10 rounded-lg border border-cyan-200 dark:border-cyan-500/20">
        <Activity className="h-5 w-5 text-cyan-700 dark:text-cyan-400" />
      </span>
      <span>
        <span className="text-base font-black tracking-tighter italic uppercase block leading-none">SERVER</span>
        <span className="text-[10px] font-bold tracking-[0.25em] text-cyan-700 dark:text-cyan-500 uppercase block leading-none mt-0.5">DOCTOR</span>
      </span>
    </span>
  );

  return (
    <ServerDoctorShell graceBanner={graceBanner} brand={brand}>
      {children}
    </ServerDoctorShell>
  );
};

export default Index;
