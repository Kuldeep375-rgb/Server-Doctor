import { useState, useEffect } from "react";
import { CalendarClock, Trash2, XOctagon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";

const MAINT_BASE = `${API_BASE}/api/v1/maintenance`;

// Maintenance windows (Phase 5, NB-B1). Create / list / delete from
// the frontend; alerts are muted inside a window by the central
// queue_alert() check, Watchdog v2 pauses restarts, and deleting a
// node cancels its windows. "End early" is the break-glass override:
// it is audit-logged and the row is kept, so an early end is visible
// in the audit log instead of looking like a natural expiry.
export default function Maintenance() {
  const [windows, setWindows] = useState<any[]>([]);
  const [nodes, setNodes] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [scopeType, setScopeType] = useState("fleet");
  const [scopeValue, setScopeValue] = useState("");
  const [startsAt, setStartsAt] = useState("");
  const [endsAt, setEndsAt] = useState("");
  const [reason, setReason] = useState("");

  const fetchWindows = async () => {
    try {
      const res = await axios.get(MAINT_BASE, { headers: authHeaders() });
      setWindows(Array.isArray(res.data?.windows) ? res.data.windows : []);
    } catch (error) { toast.error("Could not load maintenance windows."); }
    finally { setLoading(false); }
  };

  const fetchNodes = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes`, { headers: authHeaders() });
      setNodes(Array.isArray(res.data) ? res.data : []);
    } catch (error) { setNodes([]); }
  };

  useEffect(() => { fetchWindows(); fetchNodes(); }, []);

  const createWindow = async () => {
    try {
      const res = await axios.post(MAINT_BASE, {
        scope_type: scopeType,
        scope_value: scopeType === "fleet" ? "" : scopeValue,
        starts_at: startsAt.replace("T", " ") + (startsAt.length === 16 ? ":00" : ""),
        ends_at: endsAt.replace("T", " ") + (endsAt.length === 16 ? ":00" : ""),
        reason,
      }, { headers: authHeaders() });
      if (res.data?.status === "success") {
        toast.success("Maintenance window created.");
        setReason(""); fetchWindows();
      } else { toast.error(res.data?.message || "Could not create the window."); }
    } catch (error: any) {
      toast.error(error?.response?.data?.message || "Could not create the window.");
    }
  };

  const deleteWindow = async (id: number) => {
    if (!confirm("Delete this maintenance window? Alerts will no longer be muted for it.")) return;
    try {
      await axios.delete(`${MAINT_BASE}/${id}`, { headers: authHeaders() });
      toast.success("Maintenance window deleted."); fetchWindows();
    } catch (error) { toast.error("Could not delete the window."); }
  };

  const endEarly = async (id: number) => {
    if (!confirm("End this window early? This is the break-glass override and it is recorded in the audit log.")) return;
    try {
      const res = await axios.post(`${MAINT_BASE}/${id}/end`, {}, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success("Window ended early."); fetchWindows(); }
      else { toast.error(res.data?.message || "Could not end the window."); }
    } catch (error: any) {
      toast.error(error?.response?.data?.message || "Could not end the window.");
    }
  };

  return (
    <div className="space-y-6 pb-10">
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <p className="text-lg font-bold text-slate-900 dark:text-white">Maintenance Windows</p>
        <p className="text-xs text-slate-600 mt-1">While a window is active, alerts for its scope are muted but recorded, and Watchdog restarts are paused. Deleting a node cancels its windows.</p>
      </div>

      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-4">
        <p className="text-sm font-bold text-slate-900 dark:text-white">New window</p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Scope
            <select value={scopeType} onChange={(e) => setScopeType(e.target.value)} className="mt-1 w-full bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2 text-xs text-slate-900 dark:text-white">
              <option value="fleet">Whole fleet</option>
              <option value="node">One node</option>
              <option value="tag">One tag</option>
            </select>
          </label>
          {scopeType === "node" && (
            <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Node
              <select value={scopeValue} onChange={(e) => setScopeValue(e.target.value)} className="mt-1 w-full bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2 text-xs text-slate-900 dark:text-white">
                <option value="">Select a node…</option>
                {nodes.map((n: any) => <option key={n.node_id || n.id} value={n.node_id || n.id}>{n.hostname || n.node_id || n.id}</option>)}
              </select>
            </label>
          )}
          {scopeType === "tag" && (
            <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Tag
              <input value={scopeValue} onChange={(e) => setScopeValue(e.target.value)} placeholder="e.g. web" className="mt-1 w-full bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2 text-xs text-slate-900 dark:text-white" />
            </label>
          )}
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Starts at
            <input type="datetime-local" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} className="mt-1 w-full bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2 text-xs text-slate-900 dark:text-white" />
          </label>
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Ends at
            <input type="datetime-local" value={endsAt} onChange={(e) => setEndsAt(e.target.value)} className="mt-1 w-full bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2 text-xs text-slate-900 dark:text-white" />
          </label>
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest md:col-span-2">Reason
            <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. Kernel update on web servers" className="mt-1 w-full bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2 text-xs text-slate-900 dark:text-white" />
          </label>
        </div>
        <Button onClick={createWindow} disabled={!startsAt || !endsAt || (scopeType !== "fleet" && !scopeValue)} className="bg-cyan-700 hover:bg-cyan-800 text-white text-[10px] font-black uppercase tracking-widest h-10 px-6 rounded-xl">Create window</Button>
      </div>

      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
        <p className="text-sm font-bold text-slate-900 dark:text-white">Windows</p>
        {loading && <p className="text-xs text-slate-600">Loading…</p>}
        {!loading && windows.length === 0 && <p className="text-xs text-slate-600">No maintenance windows. Alerts are not muted anywhere.</p>}
        {windows.map((w: any) => (
          <div key={w.id} className="flex items-center justify-between gap-3 p-4 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl flex-wrap">
            <div className="flex items-center gap-3">
              <CalendarClock className="h-4 w-4 text-cyan-700 dark:text-cyan-500" />
              <div>
                <p className="text-xs font-bold text-slate-900 dark:text-white">{w.scope_type === "fleet" ? "Whole fleet" : `${w.scope_type}: ${w.scope_value}`} {w.active ? <Badge className="ml-2 bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400">Active now</Badge> : <Badge className="ml-2 bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400">Not active</Badge>} {w.ended_early ? <Badge className="ml-2 bg-amber-100 dark:bg-amber-500/10 text-amber-700 dark:text-amber-400">Ended early by {w.ended_by}</Badge> : null}</p>
                <p className="text-[11px] text-slate-600">{w.starts_at} → {w.ends_at}{w.reason ? ` — ${w.reason}` : ""} · by {w.created_by || "admin"}</p>
              </div>
            </div>
            <div className="flex gap-2">
              {w.active && (
                <Button onClick={() => endEarly(w.id)} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl"><XOctagon className="h-3.5 w-3.5 mr-1" /> End early</Button>
              )}
              <Button onClick={() => deleteWindow(w.id)} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl text-red-700 dark:text-red-500"><Trash2 className="h-3.5 w-3.5 mr-1" /> Delete</Button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
