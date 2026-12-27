import { useState, useEffect } from "react";
import { FileText, Printer, CalendarDays } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";

const REPORTS_BASE = `${API_BASE}/api/v1/reports`;

// Monthly client report (Roadmap Phase 2). On-screen view of the same
// data the printable document carries: fleet or single-server uptime,
// incidents with recovery time, resource trend, service reliability,
// backups and certificates. The client-facing document is the printed
// page itself — "Print / Save as PDF" fetches the standalone print
// version (its own print stylesheet, no sidebar or app chrome) and
// opens it for printing. Nothing here is estimated: a server with no
// data in the period says so, and incidents still open are listed as
// unresolved, never averaged into the recovery time.
export default function MonthlyReport() {
  const { user } = useAuth();
  const [months, setMonths] = useState<any[]>([]);
  const [month, setMonth] = useState("");
  const [scope, setScope] = useState<"fleet" | "node">("fleet");
  const [nodes, setNodes] = useState<any[]>([]);
  const [nodeId, setNodeId] = useState("");
  const [report, setReport] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [printing, setPrinting] = useState(false);

  const canNodeReport = user?.role === "ADMINISTRATOR" ||
    (user?.permissions || []).includes("report_node");

  useEffect(() => {
    axios.get(`${REPORTS_BASE}/months`, { headers: authHeaders() })
      .then((res) => {
        const list = Array.isArray(res.data?.months) ? res.data.months : [];
        setMonths(list);
        const current = list.find((m: any) => m.current) || list[list.length - 1];
        if (current) setMonth(current.month);
      })
      .catch(() => toast.error("Could not load the months a report can cover."));
    axios.get(`${API_BASE}/api/v1/nodes`, { headers: authHeaders() })
      .then((res) => setNodes(Array.isArray(res.data) ? res.data : []))
      .catch(() => setNodes([]));
  }, []);

  const fetchReport = async (m: string, s: "fleet" | "node", nid: string) => {
    if (!m) return;
    setLoading(true);
    try {
      const url = s === "node"
        ? `${REPORTS_BASE}/monthly/node?month=${m}&node_id=${encodeURIComponent(nid)}`
        : `${REPORTS_BASE}/monthly?month=${m}`;
      const res = await axios.get(url, { headers: authHeaders() });
      setReport(res.data);
    } catch (error: any) {
      const detail = error?.response?.data?.detail || "Could not load the report.";
      toast.error(String(detail));
      setReport(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!month) return;
    if (scope === "node" && !nodeId) { setReport(null); return; }
    fetchReport(month, scope, nodeId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [month, scope, nodeId]);

  const printReport = async () => {
    if (!report) return;
    setPrinting(true);
    try {
      const url = scope === "node"
        ? `${REPORTS_BASE}/monthly/node/print?month=${month}&node_id=${encodeURIComponent(nodeId)}`
        : `${REPORTS_BASE}/monthly/print?month=${month}&scope=fleet`;
      const res = await axios.get(url, { headers: authHeaders(), responseType: "text" });
      const win = window.open("", "_blank");
      if (!win) {
        toast.error("The browser blocked the print window. Allow pop-ups for this page and try again.");
        return;
      }
      win.document.write(res.data);
      win.document.close();
      win.focus();
      setTimeout(() => win.print(), 300);
    } catch (error: any) {
      toast.error(error?.response?.data?.detail || "Could not load the printable report.");
    } finally {
      setPrinting(false);
    }
  };

  const pct = (v: number | null | undefined) =>
    v === null || v === undefined ? "No data in this period" : `${v.toFixed(2)}%`;
  const num = (v: number | null | undefined) =>
    v === null || v === undefined ? "—" : v.toFixed(1);

  return (
    <div className="space-y-6 pb-10">
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <p className="text-lg font-bold text-slate-900 dark:text-white">Monthly Report</p>
        <p className="text-xs text-slate-600 mt-1">
          A client-ready monthly report for the whole fleet or one server: uptime, incidents and
          recovery time, resource trend, service reliability, backups and certificates. The printed
          document is the copy to hand to a client.
        </p>
      </div>

      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-4">
        <div className="flex items-center gap-3 flex-wrap">
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest flex items-center gap-2">
            <CalendarDays className="h-4 w-4" /> Month
          </label>
          <select
            value={month}
            onChange={(e) => setMonth(e.target.value)}
            className="bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-lg px-3 py-2 text-xs font-bold text-slate-900 dark:text-slate-100"
          >
            {months.map((m) => (
              <option key={m.month} value={m.month}>
                {m.label}{m.current ? " (current month, to date)" : ""} — data from {m.data_from}
              </option>
            ))}
          </select>
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Scope</label>
          <select
            value={scope}
            onChange={(e) => setScope(e.target.value as "fleet" | "node")}
            className="bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-lg px-3 py-2 text-xs font-bold text-slate-900 dark:text-slate-100"
          >
            <option value="fleet">Whole fleet</option>
            {canNodeReport && <option value="node">One server</option>}
          </select>
          {scope === "node" && (
            <select
              value={nodeId}
              onChange={(e) => setNodeId(e.target.value)}
              className="bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-lg px-3 py-2 text-xs font-bold text-slate-900 dark:text-slate-100"
            >
              <option value="">Choose a server…</option>
              {nodes.map((n) => (
                <option key={n.id || n.node_id} value={n.id || n.node_id}>
                  {n.hostname || n.id || n.node_id}
                </option>
              ))}
            </select>
          )}
          <Button
            onClick={printReport}
            disabled={!report || printing}
            className="bg-cyan-700 hover:bg-cyan-800 text-white text-[10px] font-black uppercase tracking-widest h-10 px-6 rounded-xl"
          >
            <Printer className="h-3.5 w-3.5 mr-1" /> {printing ? "Loading…" : "Print / Save as PDF"}
          </Button>
        </div>
        <p className="text-xs text-slate-600">
          Server metrics and incident records are kept for 30 days, so only months inside that
          window can be reported. A month older than that has no data left to report.
        </p>
      </div>

      {loading && <p className="text-xs text-slate-600">Loading…</p>}
      {!loading && report && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5">
              <p className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Fleet uptime</p>
              <p className="text-lg font-bold text-slate-900 dark:text-white mt-1">{pct(report.summary?.fleet_uptime_pct)}</p>
            </div>
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5">
              <p className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Incidents</p>
              <p className="text-lg font-bold text-slate-900 dark:text-white mt-1">
                {report.summary?.incidents_total ?? 0} ({report.summary?.incidents_unresolved ?? 0} still open)
              </p>
            </div>
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5">
              <p className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Average recovery time</p>
              <p className="text-lg font-bold text-slate-900 dark:text-white mt-1">{report.summary?.mttr_text || "No resolved incidents"}</p>
            </div>
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5">
              <p className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Servers in report</p>
              <p className="text-lg font-bold text-slate-900 dark:text-white mt-1">
                {report.summary?.nodes_with_data ?? 0} of {report.summary?.nodes_total ?? 0} with data
              </p>
            </div>
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
            <p className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <FileText className="h-4 w-4 text-cyan-700 dark:text-cyan-500" /> Server uptime — {report.period_label}
              {!report.period_complete && <Badge className="bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400">To date</Badge>}
            </p>
            {(report.uptime || []).length === 0 && <p className="text-xs text-slate-600">No servers in this report.</p>}
            {(report.uptime || []).map((row: any) => (
              <div key={row.node_id} className="flex items-center justify-between gap-3 p-3 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl flex-wrap">
                <p className="text-xs font-bold text-slate-900 dark:text-white">{row.hostname}</p>
                {row.has_data ? (
                  <p className="text-xs text-slate-600">
                    Uptime {pct(row.uptime_pct)} · Downtime {row.downtime_text} · Data covers {row.coverage_pct}% of the period · {row.first_seen} – {row.last_seen}
                  </p>
                ) : (
                  <p className="text-xs text-slate-600 italic">No data in this period</p>
                )}
              </div>
            ))}
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
            <p className="text-sm font-bold text-slate-900 dark:text-white">Incidents and recovery time</p>
            <p className="text-xs text-slate-600">
              Recovery time is the average from when an incident was first seen to when the server
              or service was confirmed working again. Only incidents that both started and finished
              inside this period are included; incidents still open are listed but never averaged in.
            </p>
            {(report.incidents?.episodes || []).length === 0 && (
              <p className="text-xs text-slate-600 italic">No incidents recorded in this period.</p>
            )}
            {(report.incidents?.episodes || []).map((ep: any, i: number) => (
              <div key={i} className="flex items-center justify-between gap-3 p-3 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl flex-wrap">
                <p className="text-xs font-bold text-slate-900 dark:text-white">
                  {ep.hostname} — {(ep.types || []).join(", ") || "Incident"}
                  {ep.started_before_period ? " (started before this period)" : ""}
                </p>
                <p className="text-xs text-slate-600">
                  {ep.severity} · {ep.first_seen} → {ep.recovered_at || "Still open"} · {ep.duration_text}
                </p>
              </div>
            ))}
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
            <p className="text-sm font-bold text-slate-900 dark:text-white">Resource trend</p>
            {report.trend?.summary?.days_with_data === 0 ? (
              <p className="text-xs text-slate-600 italic">No resource data in this period.</p>
            ) : (
              <p className="text-xs text-slate-600">
                Average CPU {num(report.trend?.summary?.avg_cpu)}%, memory {num(report.trend?.summary?.avg_ram)}%,
                disk {num(report.trend?.summary?.avg_disk)}%. Highest disk usage {num(report.trend?.summary?.peak_disk)}%.
                CPU moved {num(report.trend?.summary?.cpu_change_points)} points from the first day with data to the last.
                Days with data: {report.trend?.summary?.days_with_data} of {report.trend?.summary?.days_in_period}.
              </p>
            )}
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
            <p className="text-sm font-bold text-slate-900 dark:text-white">Service reliability</p>
            {(report.services || []).length === 0 && (
              <p className="text-xs text-slate-600 italic">No services on the watchlist for this report.</p>
            )}
            {(report.services || []).map((svc: any, i: number) => (
              <div key={i} className="flex items-center justify-between gap-3 p-3 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl flex-wrap">
                <p className="text-xs font-bold text-slate-900 dark:text-white">{svc.hostname} — {svc.service}</p>
                <p className="text-xs text-slate-600">
                  {svc.crashes} stops · {svc.restarts} restarts · {svc.restarts_held_back} held back ·
                  Downtime {svc.downtime_text} · Uptime {svc.uptime_pct === null ? "No interruptions recorded" : `${svc.uptime_pct.toFixed(2)}%`}
                  {svc.still_down ? " (still down)" : ""}
                </p>
              </div>
            ))}
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
            <p className="text-sm font-bold text-slate-900 dark:text-white">Backups and certificates</p>
            <p className="text-xs text-slate-600">{report.backup?.per_server_note}</p>
            <p className="text-xs text-slate-600">
              {report.backup?.last_good_at
                ? `Latest verified backup of the monitoring database: ${report.backup.last_good_at} (${report.backup.last_good_age_hours} hours ago). Status: ${report.backup.rpo_state}.`
                : "No verified backup of the monitoring database exists yet."}
            </p>
            {(report.backup?.node_backups || []).length > 0 && (
              <div className="space-y-1">
                <p className="text-xs font-bold text-slate-900 dark:text-white">
                  Backup jobs on this server — 3-2-1-1-0 score: {report.backup.node_scorecard?.score_text || "—"}
                </p>
                {report.backup.node_backups.map((job: any, i: number) => (
                  <p key={i} className="text-xs text-slate-600">
                    {job.name}: {job.status}
                    {job.last_good_at ? `, last good backup ${job.last_good_at} (${job.last_good_age_hours} hours ago)` : ", no good backup observed yet"}
                    {`, RPO target ${job.rpo_hours} hours.`}
                    {job.size_anomaly ? ` Size anomaly: ${job.anomaly_detail}` : ""}
                  </p>
                ))}
              </div>
            )}
            {report.scope === "fleet" && (report.backup?.nodes_with_backup_jobs ?? 0) > 0 && (
              <p className="text-xs text-slate-600">
                {report.backup.nodes_with_backup_jobs} server(s) have backup jobs configured;{" "}
                {report.backup.nodes_in_rpo_breach ?? 0} of them are past their RPO target.
              </p>
            )}
            <p className="text-xs text-slate-600">
              Certificates tracked: {report.ssl?.total ?? 0}. {report.ssl?.expired?.length ?? 0} already expired,{" "}
              {report.ssl?.expiring_in_period?.length ?? 0} expire later in this period,{" "}
              {report.ssl?.healthy_count ?? 0} healthy.
            </p>
          </div>
        </>
      )}
    </div>
  );
}
