import { useState, useEffect } from "react";
import { Database, Download, Trash2, RotateCcw, ShieldCheck, Package } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";

const BACKUP_BASE = `${API_BASE}/api/v1/backup`;
const UPDATES_BASE = `${API_BASE}/api/v1/updates`;

// Backups + staged updates (Phase 5). Backups hold the whole database
// file (licence vault + users included); a restore verifies the copy
// first and keeps a pre-restore safety copy. Retention is 7 backups.
// Agent updates are staged (checksummed + snapshotted), applied
// through the existing command channel, verified against the command
// queue, and rolled back by restoring the previous snapshot. Master
// self-update is not built — the page says exactly what it still needs.
export default function Backups() {
  const [backups, setBackups] = useState<any[]>([]);
  const [retentionNote, setRetentionNote] = useState("");
  const [retentionLimit, setRetentionLimit] = useState(7);
  const [schedule, setSchedule] = useState<any>({ enabled: false, hour: 2 });
  const [updates, setUpdates] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const fetchBackups = async () => {
    try {
      const res = await axios.get(BACKUP_BASE, { headers: authHeaders() });
      setBackups(Array.isArray(res.data?.backups) ? res.data.backups : []);
      setRetentionNote(res.data?.retention_note || "");
      setRetentionLimit(res.data?.retention_limit ?? 7);
      setSchedule(res.data?.schedule || { enabled: false, hour: 2 });
    } catch (error) { toast.error("Could not load backups."); }
    finally { setLoading(false); }
  };

  const fetchUpdates = async () => {
    try {
      const res = await axios.get(`${UPDATES_BASE}/status`, { headers: authHeaders() });
      setUpdates(res.data);
    } catch (error) { setUpdates(null); }
  };

  useEffect(() => { fetchBackups(); fetchUpdates(); }, []);

  const createBackup = async () => {
    setBusy(true);
    try {
      const res = await axios.post(BACKUP_BASE, {}, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success("Backup created and verified."); fetchBackups(); }
      else { toast.error(res.data?.message || "Backup failed."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Backup failed."); }
    finally { setBusy(false); }
  };

  const downloadBackup = async (id: number, filename: string) => {
    try {
      const res = await axios.get(`${BACKUP_BASE}/${id}/download`, { headers: authHeaders(), responseType: "blob" });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const a = document.createElement("a");
      a.href = url; a.download = filename; a.click();
      window.URL.revokeObjectURL(url);
    } catch (error) { toast.error("Could not download the backup."); }
  };

  const deleteBackup = async (id: number) => {
    if (!confirm("Delete this backup? The file and its record are removed.")) return;
    try {
      await axios.delete(`${BACKUP_BASE}/${id}`, { headers: authHeaders() });
      toast.success("Backup deleted."); fetchBackups();
    } catch (error) { toast.error("Could not delete the backup."); }
  };

  const restoreBackup = async (id: number, filename: string) => {
    if (!confirm(`Restore ${filename}? The backup is verified first, and the current database is kept as a pre-restore copy. The page will need a reload after the restore.`)) return;
    setBusy(true);
    try {
      const res = await axios.post(`${BACKUP_BASE}/${id}/restore`, {}, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success(res.data.message); fetchBackups(); }
      else { toast.error(res.data?.message || "Restore failed."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Restore failed."); }
    finally { setBusy(false); }
  };

  const saveSchedule = async () => {
    try {
      const res = await axios.post(`${BACKUP_BASE}/schedule`, { enabled: schedule.enabled, hour: Number(schedule.hour) }, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success(res.data.message || "Schedule saved."); fetchBackups(); }
      else { toast.error(res.data?.message || "Could not save the schedule."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Could not save the schedule."); }
  };

  const stageUpdate = async () => {
    setBusy(true);
    try {
      const res = await axios.post(`${UPDATES_BASE}/agent/stage`, {}, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success(res.data.message || "Update staged."); fetchUpdates(); }
      else { toast.error(res.data?.message || "Could not stage the update."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Could not stage the update."); }
    finally { setBusy(false); }
  };

  const applyUpdate = async (id: number) => {
    if (!confirm("Apply this staged agent update to the whole online fleet?")) return;
    try {
      const res = await axios.post(`${UPDATES_BASE}/agent/${id}/apply`, { node_id: "fleet" }, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success(res.data.message || "Update queued."); fetchUpdates(); }
      else { toast.error(res.data?.message || "Could not apply the update."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Could not apply the update."); }
  };

  const verifyUpdate = async (id: number) => {
    try {
      const res = await axios.post(`${UPDATES_BASE}/agent/${id}/verify`, {}, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success(res.data.message || "Verified."); fetchUpdates(); }
      else { toast.error(res.data?.message || "Could not verify the update."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Could not verify the update."); }
  };

  const rollbackUpdate = async (id: number) => {
    if (!confirm("Roll back this update? The previous version's templates are restored on the master and the upgrade is re-queued to the same nodes.")) return;
    try {
      const res = await axios.post(`${UPDATES_BASE}/agent/${id}/rollback`, {}, { headers: authHeaders() });
      if (res.data?.status === "success") { toast.success(res.data.message || "Rolled back."); fetchUpdates(); }
      else { toast.error(res.data?.message || "Could not roll back."); }
    } catch (error: any) { toast.error(error?.response?.data?.message || "Could not roll back."); }
  };

  const fmtSize = (bytes: number) => {
    if (!bytes && bytes !== 0) return "—";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div className="space-y-6 pb-10">
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <p className="text-lg font-bold text-slate-900 dark:text-white">Backups &amp; Updates</p>
        <p className="text-xs text-slate-600 mt-1">{retentionNote || "Backups contain the whole database file, including the licence vault and the users table."}</p>
      </div>

      {/* Backups */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-4">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <p className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2"><Database className="h-4 w-4 text-cyan-700 dark:text-cyan-500" /> Database backups <Badge className="bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400">Keep {retentionLimit}</Badge></p>
          <Button onClick={createBackup} disabled={busy} className="bg-cyan-700 hover:bg-cyan-800 text-white text-[10px] font-black uppercase tracking-widest h-10 px-6 rounded-xl">{busy ? "Working…" : "Create backup now"}</Button>
        </div>
        {loading && <p className="text-xs text-slate-600">Loading…</p>}
        {!loading && backups.length === 0 && <p className="text-xs text-slate-600">No backups yet. Create the first one above — it is verified before it is listed.</p>}
        {backups.map((b: any) => (
          <div key={b.id} className="flex items-center justify-between gap-3 p-4 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl flex-wrap">
            <div>
              <p className="text-xs font-bold text-slate-900 dark:text-white">{b.filename} {b.verified ? <Badge className="ml-2 bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400">Verified</Badge> : <Badge className="ml-2 bg-red-100 dark:bg-red-500/10 text-red-700 dark:text-red-400">Not verified</Badge>} {!b.file_exists && <Badge className="ml-2 bg-red-100 dark:bg-red-500/10 text-red-700 dark:text-red-400">File missing</Badge>}</p>
              <p className="text-[11px] text-slate-600">{b.created_at} · {fmtSize(b.size_bytes)} · by {b.created_by || "admin"} · {b.includes}</p>
              <p className="text-[10px] text-slate-600 dark:text-slate-400 font-mono break-all">SHA-256 {b.sha256}</p>
            </div>
            <div className="flex gap-2">
              <Button onClick={() => downloadBackup(b.id, b.filename)} disabled={!b.file_exists} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl"><Download className="h-3.5 w-3.5 mr-1" /> Download</Button>
              <Button onClick={() => restoreBackup(b.id, b.filename)} disabled={!b.file_exists || busy} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl"><RotateCcw className="h-3.5 w-3.5 mr-1" /> Restore</Button>
              <Button onClick={() => deleteBackup(b.id)} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl text-red-700 dark:text-red-500"><Trash2 className="h-3.5 w-3.5 mr-1" /> Delete</Button>
            </div>
          </div>
        ))}
        <div className="flex items-center gap-3 flex-wrap pt-2 border-t border-slate-200 dark:border-white/5">
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest flex items-center gap-2">
            <input type="checkbox" checked={!!schedule.enabled} onChange={(e) => setSchedule({ ...schedule, enabled: e.target.checked })} /> Daily scheduled backup
          </label>
          <label className="text-[10px] font-bold text-slate-600 uppercase tracking-widest">Hour
            <input type="number" min={0} max={23} value={schedule.hour} onChange={(e) => setSchedule({ ...schedule, hour: e.target.value })} className="w-16 ml-2 bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-lg px-2 py-1 text-slate-900 dark:text-white" />
          </label>
          <Button onClick={saveSchedule} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl">Save schedule</Button>
          <p className="text-[11px] text-slate-600">Runs when the backend is up at that hour; if it is stopped then, the backup runs at the next hourly check after startup.</p>
        </div>
      </div>

      {/* Staged agent updates */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-4">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <p className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2"><Package className="h-4 w-4 text-cyan-700 dark:text-cyan-500" /> Staged agent updates {updates?.agent_version ? <Badge className="bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400">Agent {updates.agent_version}</Badge> : null}</p>
          <Button onClick={stageUpdate} disabled={busy} className="bg-cyan-700 hover:bg-cyan-800 text-white text-[10px] font-black uppercase tracking-widest h-10 px-6 rounded-xl">Stage current version</Button>
        </div>
        <p className="text-xs text-slate-600">Staging checksums and snapshots the master&apos;s current agent templates. Applying queues the upgrade through the existing command channel; Verify confirms every agent actually applied it — queuing alone is not proof.</p>
        {(!updates?.updates || updates.updates.length === 0) && <p className="text-xs text-slate-600">No staged updates yet.</p>}
        {(updates?.updates || []).map((u: any) => (
          <div key={u.id} className="flex items-center justify-between gap-3 p-4 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl flex-wrap">
            <div>
              <p className="text-xs font-bold text-slate-900 dark:text-white">Version {u.version} <Badge className="ml-2 bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400">{u.status}</Badge></p>
              <p className="text-[11px] text-slate-600">{u.created_at} · SHA-256 {String(u.sha256 || "").slice(0, 16)}…{u.previous_version ? ` · previous version ${u.previous_version}` : " · no previous version"} · by {u.created_by || "admin"}</p>
            </div>
            <div className="flex gap-2">
              {(u.status === "staged" || u.status === "failed") && <Button onClick={() => applyUpdate(u.id)} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl">Apply to fleet</Button>}
              {(u.status === "applying" || u.status === "applied" || u.status === "failed") && <Button onClick={() => verifyUpdate(u.id)} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl"><ShieldCheck className="h-3.5 w-3.5 mr-1" /> Verify</Button>}
              {(u.status === "applied" || u.status === "applying" || u.status === "failed") && <Button onClick={() => rollbackUpdate(u.id)} variant="outline" className="text-[10px] font-bold uppercase tracking-widest h-9 px-4 rounded-xl"><RotateCcw className="h-3.5 w-3.5 mr-1" /> Roll back</Button>}
            </div>
          </div>
        ))}
        {updates?.master_self_update && (
          <div className="p-4 bg-amber-50 dark:bg-amber-500/5 border border-amber-200 dark:border-amber-500/20 rounded-xl">
            <p className="text-xs font-bold text-amber-700 dark:text-amber-400">Master self-update is not available in this build.</p>
            <p className="text-[11px] text-slate-600 mt-1">{updates.master_self_update.reason}</p>
            <ul className="text-[11px] text-slate-600 mt-2 list-disc pl-4 space-y-1">
              {(updates.master_self_update.needs || []).map((n: string, i: number) => <li key={i}>{n}</li>)}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
