import { useState, useEffect } from "react";
import { Database, ShieldAlert, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";

const BACKUP_MONITOR_BASE = `${API_BASE}/api/v1/backup-monitor`;
const BACKUP_L2_BASE = `${API_BASE}/api/v1/backup-l2`;

// Restore wizard (Backup Manager Level 2, roadmap section 7):
// pick a node, a job, a recorded snapshot, the files to restore and
// the destination on the node. A restore is a real write to the node,
// so the page says so plainly, requires an explicit confirmation
// checkbox, and refuses — before a byte is written — a destination
// that is the filesystem root, a system directory, or the job's live
// source, and a snapshot larger than the policy's maximum restore
// size. Progress is the restore record's status, polled here; there
// is no fake byte-level progress bar.
export default function BackupRestore() {
  const [jobs, setJobs] = useState<any[]>([]);
  const [nodeList, setNodeList] = useState<any[]>([]);
  const [jobId, setJobId] = useState<string>("");
  const [snapshots, setSnapshots] = useState<any[]>([]);
  const [snapshotId, setSnapshotId] = useState<string>("");
  const [filesText, setFilesText] = useState<string>("");
  const [destination, setDestination] = useState<string>("");
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [restore, setRestore] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  const job = jobs.find((j: any) => String(j.id) === String(jobId));

  const fetchJobs = async () => {
    try {
      const [jRes, nodesRes] = await Promise.all([
        axios.get(`${BACKUP_MONITOR_BASE}/jobs`, { headers: authHeaders() }),
        axios.get(`${API_BASE}/api/v1/nodes`, { headers: authHeaders() }),
      ]);
      setJobs(Array.isArray(jRes.data?.jobs) ? jRes.data.jobs : []);
      const allNodes = Array.isArray(nodesRes.data) ? nodesRes.data : (nodesRes.data?.nodes || []);
      setNodeList(allNodes);
    } catch (error) {
      toast.error("Could not load backup jobs.");
    } finally { setLoading(false); }
  };

  useEffect(() => { fetchJobs(); }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("job");
    if (q) setJobId(q);
  }, []);

  useEffect(() => {
    if (!jobId) { setSnapshots([]); setSnapshotId(""); return; }
    (async () => {
      try {
        const res = await axios.get(`${BACKUP_L2_BASE}/jobs/${jobId}/snapshots`, { headers: authHeaders() });
        setSnapshots(Array.isArray(res.data?.snapshots) ? res.data.snapshots : []);
        setSnapshotId("");
      } catch (error) { setSnapshots([]); }
    })();
  }, [jobId]);

  useEffect(() => {
    if (!restore || restore.status === "completed" || restore.status === "failed" || restore.status === "refused") return;
    const timer = setInterval(async () => {
      try {
        const res = await axios.get(`${BACKUP_L2_BASE}/restores/${restore.id}`, { headers: authHeaders() });
        setRestore(res.data?.restore || null);
      } catch (error) { /* keep polling; a transient failure is not a restore failure */ }
    }, 5000);
    return () => clearInterval(timer);
  }, [restore]);

  const fmtSize = (bytes: any) => {
    if (bytes === null || bytes === undefined) return "—";
    const n = Number(bytes);
    if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`;
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  };

  const nodeName = (nodeId: string) => {
    const n = nodeList.find((x: any) => (x.node_id || x.id) === nodeId);
    return (n?.hostname || n?.display_name || nodeId);
  };

  const requestRestore = async () => {
    if (!jobId || !snapshotId || !destination.trim()) {
      toast.error("Pick a job, a snapshot and a destination path.");
      return;
    }
    if (!confirm) {
      toast.error("Confirm the restore first — it writes real files to the node.");
      return;
    }
    const files = filesText.split("\n").map((s) => s.trim()).filter(Boolean);
    setBusy(true);
    try {
      const res = await axios.post(`${BACKUP_L2_BASE}/jobs/${jobId}/restores`,
        { snapshot_id: snapshotId, files, destination: destination.trim(), confirm: true },
        { headers: authHeaders() });
      if (res.data?.status === "success") {
        toast.success(res.data.message || "Restore requested.");
        setRestore({ id: res.data.restore_id, status: "pending", result: "" });
      } else { toast.error("Could not request the restore."); }
    } catch (error: any) { toast.error(error?.response?.data?.detail || "Could not request the restore."); }
    finally { setBusy(false); }
  };

  const statusBadge = (status: string) => {
    if (status === "completed") return <Badge className="bg-emerald-500/15 text-emerald-500">Completed</Badge>;
    if (status === "failed") return <Badge className="bg-red-500/15 text-red-500">Failed</Badge>;
    if (status === "refused") return <Badge className="bg-amber-500/15 text-amber-500">Refused</Badge>;
    if (status === "running") return <Badge variant="secondary">Running</Badge>;
    return <Badge variant="secondary">Pending</Badge>;
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><Database className="h-6 w-6" /> Backup Restore</h1>
        <p className="text-sm text-muted-foreground mt-1">
          Restore files from a recorded snapshot back to a server. Only snapshots the Master
          recorded from completed backup runs can be restored.
        </p>
      </div>

      <div className="bg-amber-500/10 border border-amber-500/30 rounded-2xl p-4 flex items-start gap-3">
        <ShieldAlert className="h-5 w-5 text-amber-500 mt-0.5" />
        <p className="text-sm">
          <strong>A restore is a real write to the node.</strong> Files are written to the
          destination path below. Restoring over the live source, the filesystem root, or a
          system directory is refused. Restores larger than the policy&apos;s maximum restore
          size are refused before anything is written. If you need the files back where they
          came from, restore to a different directory first and move them by hand.
        </p>
      </div>

      {loading ? <p className="text-sm text-muted-foreground">Loading backup jobs…</p> : (
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <label className="text-xs">Backup job
              <select className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                value={jobId} onChange={(e) => setJobId(e.target.value)}>
                <option value="">Select a job…</option>
                {jobs.map((j: any) => (
                  <option key={j.id} value={j.id}>{j.name} · {nodeName(j.node_id)}</option>
                ))}
              </select>
            </label>
            <label className="text-xs">Snapshot (recorded from completed runs)
              <select className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                value={snapshotId} onChange={(e) => setSnapshotId(e.target.value)}>
                <option value="">Select a snapshot…</option>
                {snapshots.map((s: any) => (
                  <option key={s.snapshot_id} value={s.snapshot_id}>
                    {String(s.snapshot_id).slice(0, 12)} · {s.finished_at} · {fmtSize(s.size_bytes)} · {s.engine}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {jobId && snapshots.length === 0 && (
            <p className="text-xs text-muted-foreground">
              No snapshots recorded for this job yet — a snapshot appears here after the first
              completed backup run. Check that the job has a Level 2 policy with a repository.
            </p>
          )}
          <label className="text-xs block">Files to restore (one relative path per line; leave empty to restore the whole snapshot)
            <textarea className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent" rows={4}
              value={filesText} onChange={(e) => setFilesText(e.target.value)}
              placeholder={"dump.sql.gz\nconfig/app.conf"} />
          </label>
          <label className="text-xs block">Destination path on the node
            <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
              value={destination} onChange={(e) => setDestination(e.target.value)}
              placeholder="/srv/restored/mysql" />
          </label>
          {job && (
            <p className="text-xs text-muted-foreground">
              This job backs up {job.target_path}. The destination must not be that path, the
              filesystem root, or a system directory.
            </p>
          )}
          <label className="text-sm flex items-start gap-2">
            <input type="checkbox" className="mt-0.5" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
            <span>I understand this restore writes real files to the node at the destination above.</span>
          </label>
          <div className="flex gap-2">
            <Button size="sm" disabled={busy || !confirm} onClick={requestRestore}>Request restore</Button>
            <Button size="sm" variant="outline" onClick={fetchJobs}><RefreshCw className="h-4 w-4 mr-2" /> Refresh</Button>
          </div>
        </div>
      )}

      {restore && (
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-2">
          <div className="flex items-center gap-2">
            <h2 className="font-semibold">Restore #{restore.id}</h2>
            {statusBadge(restore.status)}
          </div>
          <p className="text-xs text-muted-foreground">
            Snapshot {String(restore.snapshot_id || snapshotId).slice(0, 12)} · Destination {restore.destination || destination}
            {restore.result ? ` · ${restore.result}` : ""}
          </p>
          {(restore.status === "pending" || restore.status === "running") && (
            <p className="text-xs text-muted-foreground">The agent is restoring. This page checks the result every few seconds — a large restore can take a while.</p>
          )}
        </div>
      )}
    </div>
  );
}
