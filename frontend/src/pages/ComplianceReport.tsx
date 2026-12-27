import { useState, useEffect } from "react";
import { Printer, RefreshCw, ShieldCheck, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";

const BASE = `${API_BASE}/api/v1/phase7`;

// Compliance report (Phase 7). A checklist built only from data
// Server Doctor already stores — nothing is invented. Every line
// shows PASS / FAIL / Not applicable / Not checked with the evidence
// (what was measured, when, from where), and every FAIL names the
// fix. Scores count applicable lines only. "Print / Save as PDF"
// fetches the standalone print document (its own print stylesheet,
// no sidebar or app chrome). This report is a checklist over the
// fleet Server Doctor can see; it is not a certification, and it
// does not audit the client's own applications.
export default function ComplianceReport() {
  const [report, setReport] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [printing, setPrinting] = useState(false);
  const [licData, setLicData] = useState<any>(null);
  const { user } = useAuth();
  const isAdmin = user?.role === "ADMINISTRATOR";

  const fetchLicense = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/license/status`, { headers: authHeaders() });
      setLicData(res.data);
    } catch (error) {
      setLicData(null);
    }
  };

  const copyMaskedKey = async () => {
    // Round 4 (2026-11-21): the full software key is shown (no
    // masking anywhere), so the copy takes the full key too.
    const full = licData?.software_key || licData?.software_key_masked || licData?.key_masked || "";
    if (!full) {
      toast.error("No licence key is stored to copy.");
      return;
    }
    try {
      await navigator.clipboard.writeText(full);
      toast.success("Software key copied.");
    } catch (e) {
      toast.error("Could not copy the key.");
    }
  };

  const fetchReport = async () => {
    setLoading(true);
    try {
      const res = await axios.get(`${BASE}/compliance`, { headers: authHeaders() });
      setReport(res.data);
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not load the compliance report."));
      setReport(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchReport(); fetchLicense(); }, []);

  const printReport = async () => {
    setPrinting(true);
    try {
      const res = await axios.get(`${BASE}/compliance/print`, { headers: authHeaders(), responseType: "text" });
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

  const statusBadge = (s: string) =>
    s === "PASS" ? <Badge className="bg-emerald-100 text-emerald-800">PASS</Badge>
    : s === "FAIL" ? <Badge className="bg-red-100 text-red-800">FAIL</Badge>
    : s === "NOT_APPLICABLE" ? <Badge className="bg-slate-200 text-slate-700">Not applicable</Badge>
    : <Badge className="bg-amber-100 text-amber-800">Not checked</Badge>;

  const checkRow = (c: any) => (
    <tr key={c.id} className="border-b last:border-0 align-top">
      <td className="py-2 pr-2 font-medium">{c.title}</td>
      <td className="py-2 pr-2">{statusBadge(c.status)}</td>
      <td className="py-2 pr-2 text-slate-600 dark:text-slate-400">
        {c.evidence}
        <span className="block text-xs text-slate-400">Source: {c.source}; measured {c.measured_at}</span>
      </td>
      <td className="py-2">{c.fix || "—"}</td>
    </tr>
  );

  const fleetChecks = (report?.checks || []).filter((c: any) => c.scope === "fleet");
  const nodeEntries = report?.nodes ? Object.entries(report.nodes) : [];

  return (
    <div className="space-y-6 pb-10">
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <div className="flex items-center justify-between flex-wrap gap-3">
          <div>
            <p className="text-lg font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <ShieldCheck className="h-5 w-5" /> Compliance Report
            </p>
            <p className="text-xs text-slate-600 mt-1">
              A checklist built only from data Server Doctor already stores. Every FAIL names the
              fix. This is not a certification, and it does not audit the client&apos;s own applications.
            </p>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={fetchReport} disabled={loading}>
              <RefreshCw className="h-4 w-4 mr-1" /> Refresh
            </Button>
            <Button size="sm" onClick={printReport} disabled={printing || !report}>
              <Printer className="h-4 w-4 mr-1" /> Print / Save as PDF
            </Button>
          </div>
        </div>
        {report && (
          <div className="flex gap-4 mt-4">
            <div className="border border-slate-200 dark:border-white/10 rounded-xl px-5 py-3 text-center">
              <p className="text-2xl font-bold">{report.fleet_score === null || report.fleet_score === undefined ? "—" : `${report.fleet_score}%`}</p>
              <p className="text-xs text-slate-600">Fleet score</p>
            </div>
            <div className="border border-slate-200 dark:border-white/10 rounded-xl px-5 py-3 text-center">
              <p className="text-2xl font-bold">{report.fleet_passed} / {report.fleet_applicable}</p>
              <p className="text-xs text-slate-600">Checks passed</p>
            </div>
            <div className="border border-slate-200 dark:border-white/10 rounded-xl px-5 py-3 text-center">
              <p className="text-2xl font-bold">{nodeEntries.length}</p>
              <p className="text-xs text-slate-600">Servers checked</p>
            </div>
          </div>
        )}
        {report?.methodology && <p className="text-xs text-slate-600 mt-4">{report.methodology}</p>}
      </div>

      {/* Licence (Workstream B, 2026-11-18; Round 4, 2026-11-21): the
          same activation facts as the Licence page — company,
          hardware key, FULL software key (no masking anywhere),
          node usage, expiry and days left, last verified, License
          Manager URL. */}
      {licData && (
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
          <p className="font-bold text-slate-900 dark:text-white flex items-center gap-2">
            <ShieldCheck className="h-5 w-5" /> Licence
            <span className="text-slate-600 font-normal text-sm ml-1">
              {licData.activated ? "Activated" : "Not activated"} · {licData.status || ""}
            </span>
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mt-4 text-sm">
            <div><p className="text-xs text-slate-600">Company</p><p className="font-bold text-slate-900 dark:text-white">{licData.company || "-"}</p></div>
            <div><p className="text-xs text-slate-600">Hardware key</p><p className="font-mono font-bold text-slate-900 dark:text-white truncate">{licData.hw_key || "-"}</p></div>
            <div>
              <p className="text-xs text-slate-600">Software key</p>
              <p className="font-mono font-bold text-slate-900 dark:text-white truncate">
                {licData.software_key || licData.software_key_masked || licData.key_masked || "-"}
                {isAdmin && (licData.software_key || licData.software_key_masked || licData.key_masked) && (
                  <button onClick={copyMaskedKey} title="Copy software key" className="ml-2 inline-flex items-center gap-1 text-cyan-700 dark:text-cyan-400 hover:underline text-xs">
                    <Copy className="h-3.5 w-3.5" /> Copy
                  </button>
                )}
              </p>
            </div>
            <div><p className="text-xs text-slate-600">Nodes used / max nodes</p><p className="font-bold text-slate-900 dark:text-white">{licData.nodes_used ?? 0} / {licData.node_limit ?? licData.max_nodes ?? "-"}</p></div>
            <div><p className="text-xs text-slate-600">Expiry</p><p className="font-bold text-slate-900 dark:text-white">{licData.expiry || "-"} ({licData.days_to_expiry === null || licData.days_to_expiry === undefined ? "—" : `${licData.days_to_expiry} day(s) left`})</p></div>
            <div><p className="text-xs text-slate-600">Last verified</p><p className="font-bold text-slate-900 dark:text-white">{licData.last_verified_at || licData.last_validated_at || "-"}</p></div>
            <div><p className="text-xs text-slate-600">License Manager</p><p className="font-bold text-slate-900 dark:text-white truncate">{licData.manager_url || "-"}</p></div>
            <div><p className="text-xs text-slate-600">Plan tier</p><p className="font-bold text-slate-900 dark:text-white">{licData.plan_tier || licData.tier || "-"}</p></div>
            {licData.manager_reachable === false && typeof licData.grace_days_left === "number" && (
              <div><p className="text-xs text-slate-600">Offline grace left</p><p className="font-bold text-amber-700 dark:text-amber-400">{licData.grace_days_left} day(s) — License Manager unreachable</p></div>
            )}
          </div>
        </div>
      )}

      {report && (
        <>
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
            <p className="font-bold text-slate-900 dark:text-white">Fleet checks</p>
            <table className="w-full text-sm mt-3">
              <thead><tr className="text-left text-slate-600 border-b">
                <th className="py-2 pr-2">Check</th><th className="py-2 pr-2">Result</th><th className="py-2 pr-2">Evidence</th><th className="py-2">Fix</th>
              </tr></thead>
              <tbody>{fleetChecks.map(checkRow)}</tbody>
            </table>
          </div>

          {nodeEntries.map(([nodeId, node]: [string, any]) => (
            <div key={nodeId} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
              <p className="font-bold text-slate-900 dark:text-white">
                Server: {node.hostname}
                <span className="text-slate-600 font-normal text-sm ml-2">
                  Score: {node.score === null || node.score === undefined ? "No applicable checks" : `${node.score}%`} ({node.passed} of {node.applicable} passed)
                </span>
              </p>
              <table className="w-full text-sm mt-3">
                <thead><tr className="text-left text-slate-600 border-b">
                  <th className="py-2 pr-2">Check</th><th className="py-2 pr-2">Result</th><th className="py-2 pr-2">Evidence</th><th className="py-2">Fix</th>
                </tr></thead>
                <tbody>{(node.checks || []).map(checkRow)}</tbody>
              </table>
            </div>
          ))}
          {nodeEntries.length === 0 && (
            <p className="text-sm text-slate-600">No servers known yet. Enrol a server first — a compliance report with no servers would be guessing.</p>
          )}
        </>
      )}
    </div>
  );
}
