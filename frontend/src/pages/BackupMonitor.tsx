import { useState, useEffect } from "react";
import { Database, ShieldCheck, ShieldAlert, Plus, Trash2, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";

const BACKUP_MONITOR_BASE = `${API_BASE}/api/v1/backup-monitor`;
const BACKUP_L2_BASE = `${API_BASE}/api/v1/backup-l2`;

// Backup Manager Level 1 (Roadmap Phase 5 L1): monitoring of backups
// that already run on client nodes — this product watches them. Jobs
// are defined here, the agent checks the target (freshness + size)
// and reports in the heartbeat, the Master computes RPO state, size
// anomalies and the 3-2-1-1-0 scorecard. Every scorecard line says
// whether it is observed or declared; a declaration is the
// administrator's word, never a verified fact.
//
// Level 2 (Roadmap Phase 5 L2, roadmap section 7) adds orchestration
// on top of the same jobs: a central policy per job (engine, repo,
// schedule, retention, throttle, restore-test cadence) is synced to
// the agent, which runs restic / borg / a native fallback, verifies
// restores with scheduled restore tests, and restores through the
// wizard on the Restore page. The repository password lives on the
// node only — it is never sent to this Master, and there is no
// password recovery, so keep a copy somewhere safe.
export default function BackupMonitor() {
  const [nodes, setNodes] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [templates, setTemplates] = useState<any[]>([]);
  const [nodeList, setNodeList] = useState<any[]>([]);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [l2Node, setL2Node] = useState<any>(null);
  const [policyForm, setPolicyForm] = useState<any>({});
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState<any>({
    node_id: "", name: "", template_id: "", type: "generic_folder",
    observation_mode: "newest_file", target_path: "",
    status_file_path: "", success_marker: "", failure_marker: "",
    rpo_hours: 24, offsite: false, media: "", notes: "",
  });
  const [declForm, setDeclForm] = useState<any>({
    copies_declared: 0, offline_immutable: false, offline_method: "",
  });

  const fetchAll = async () => {
    try {
      const [nRes, jRes, tRes, nodesRes] = await Promise.all([
        axios.get(`${BACKUP_MONITOR_BASE}/nodes`, { headers: authHeaders() }),
        axios.get(`${BACKUP_MONITOR_BASE}/jobs`, { headers: authHeaders() }),
        axios.get(`${BACKUP_MONITOR_BASE}/templates`, { headers: authHeaders() }),
        axios.get(`${API_BASE}/api/v1/nodes`, { headers: authHeaders() }),
      ]);
      setNodes(Array.isArray(nRes.data?.nodes) ? nRes.data.nodes : []);
      setJobs(Array.isArray(jRes.data?.jobs) ? jRes.data.jobs : []);
      setTemplates(Array.isArray(tRes.data?.templates) ? tRes.data.templates : []);
      const allNodes = Array.isArray(nodesRes.data) ? nodesRes.data : (nodesRes.data?.nodes || []);
      setNodeList(allNodes);
    } catch (error) {
      toast.error("Could not load backup monitoring data.");
    } finally { setLoading(false); }
  };

  useEffect(() => { fetchAll(); }, []);

  const openNode = async (nodeId: string) => {
    try {
      const res = await axios.get(`${BACKUP_MONITOR_BASE}/nodes/${encodeURIComponent(nodeId)}`, { headers: authHeaders() });
      setSelectedNode(res.data);
      setDeclForm({
        copies_declared: res.data?.declaration?.copies_declared ?? 0,
        offline_immutable: res.data?.declaration?.offline_immutable ?? false,
        offline_method: res.data?.declaration?.offline_method ?? "",
      });
    } catch (error) { toast.error("Could not load that node."); }
    try {
      const l2Res = await axios.get(`${BACKUP_L2_BASE}/nodes/${encodeURIComponent(nodeId)}`, { headers: authHeaders() });
      setL2Node(l2Res.data);
      const forms: any = {};
      (l2Res.data?.jobs || []).forEach((j: any) => {
        const p = j.policy || {};
        forms[j.job_id] = {
          engine: p.engine || "auto", repo_path: p.repo_path || "",
          schedule_hours: p.schedule_hours ?? 24, window_start: p.window_start || "01:00",
          window_end: p.window_end || "05:00", keep_last: p.keep_last ?? 7,
          keep_daily: p.keep_daily ?? 7, keep_weekly: p.keep_weekly ?? 4,
          keep_monthly: p.keep_monthly ?? 6, upload_kbps: p.upload_kbps ?? 0,
          download_kbps: p.download_kbps ?? 0, append_only: !!p.append_only,
          restore_test_hours: p.restore_test_hours ?? 168,
          restore_test_enabled: p.restore_test_enabled !== 0,
          max_restore_bytes: p.max_restore_bytes ?? 10737418240,
        };
      });
      setPolicyForm(forms);
    } catch (error) { setL2Node(null); }
  };

  const l2ForJob = (jobId: number) => (l2Node?.jobs || []).find((j: any) => j.job_id === jobId);

  const savePolicy = async (jobId: number) => {
    const f = policyForm[jobId] || {};
    if (!String(f.repo_path || "").trim()) {
      toast.error("A repository path is required — without it the agent runs nothing.");
      return;
    }
    try {
      const res = await axios.put(`${BACKUP_L2_BASE}/jobs/${jobId}/policy`, {
        ...f,
        schedule_hours: Number(f.schedule_hours), keep_last: Number(f.keep_last),
        keep_daily: Number(f.keep_daily), keep_weekly: Number(f.keep_weekly),
        keep_monthly: Number(f.keep_monthly), upload_kbps: Number(f.upload_kbps),
        download_kbps: Number(f.download_kbps),
        restore_test_hours: Number(f.restore_test_hours),
        max_restore_bytes: Number(f.max_restore_bytes),
      }, { headers: authHeaders() });
      if (res.data?.status === "success") {
        toast.success(res.data.message || "Backup policy saved.");
        if (selectedNode) openNode(selectedNode.node_id);
      } else { toast.error("Could not save the policy."); }
    } catch (error: any) { toast.error(error?.response?.data?.detail || "Could not save the policy."); }
  };

  const deletePolicy = async (jobId: number, name: string) => {
    if (!confirm(`Remove the orchestration policy for job "${name}"? The job goes back to monitoring only — the agent stops running backups for it.`)) return;
    try {
      await axios.delete(`${BACKUP_L2_BASE}/jobs/${jobId}/policy`, { headers: authHeaders() });
      toast.success("Backup policy removed.");
      if (selectedNode) openNode(selectedNode.node_id);
    } catch (error) { toast.error("Could not remove the policy."); }
  };

  const createJob = async () => {
    if (!form.node_id || !form.name.trim() || !form.target_path.trim()) {
      toast.error("Pick a node, a job name and a target path.");
      return;
    }
    setBusy(true);
    try {
      const payload: any = { ...form, rpo_hours: Number(form.rpo_hours) };
      if (!payload.template_id) delete payload.template_id;
      const res = await axios.post(`${BACKUP_MONITOR_BASE}/jobs`, payload, { headers: authHeaders() });
      if (res.data?.status === "success") {
        toast.success(res.data.message || "Backup job created.");
        setForm({ ...form, name: "", target_path: "", status_file_path: "", success_marker: "", failure_marker: "", notes: "" });
        fetchAll();
        if (form.node_id) openNode(form.node_id);
      } else { toast.error(res.data?.message || "Could not create the job."); }
    } catch (error: any) { toast.error(error?.response?.data?.detail || "Could not create the job."); }
    finally { setBusy(false); }
  };

  const deleteJob = async (id: number, name: string) => {
    if (!confirm(`Delete backup job "${name}"? Its observations and alert state are deleted too.`)) return;
    try {
      await axios.delete(`${BACKUP_MONITOR_BASE}/jobs/${id}`, { headers: authHeaders() });
      toast.success("Backup job deleted.");
      fetchAll();
      if (selectedNode) openNode(selectedNode.node_id);
    } catch (error) { toast.error("Could not delete the job."); }
  };

  const saveDeclaration = async () => {
    if (!selectedNode) return;
    try {
      const res = await axios.post(
        `${BACKUP_MONITOR_BASE}/nodes/${encodeURIComponent(selectedNode.node_id)}/declaration`,
        { copies_declared: Number(declForm.copies_declared), offline_immutable: declForm.offline_immutable, offline_method: declForm.offline_method },
        { headers: authHeaders() });
      if (res.data?.status === "success") {
        toast.success(res.data.message || "Declaration saved.");
        openNode(selectedNode.node_id);
      } else { toast.error("Could not save the declaration."); }
    } catch (error: any) { toast.error(error?.response?.data?.detail || "Could not save the declaration."); }
  };

  const applyTemplate = (templateId: string) => {
    const t = templates.find((x: any) => x.id === templateId);
    setForm((f: any) => ({
      ...f,
      template_id: templateId,
      type: t ? t.type : f.type,
      observation_mode: t ? t.observation_mode : f.observation_mode,
      target_path: t ? t.suggested_target : f.target_path,
      rpo_hours: t ? t.rpo_hours : f.rpo_hours,
      media: t ? t.media : f.media,
      offsite: t ? !!t.offsite : f.offsite,
      notes: t ? t.notes : f.notes,
    }));
  };

  const statusBadge = (status: string) => {
    if (status === "ok") return <Badge className="bg-emerald-500/15 text-emerald-500">Within RPO</Badge>;
    if (status === "breach") return <Badge className="bg-red-500/15 text-red-500">RPO breach</Badge>;
    if (status === "fail") return <Badge className="bg-red-500/15 text-red-500">Backup failed</Badge>;
    if (status === "error") return <Badge className="bg-amber-500/15 text-amber-500">Target error</Badge>;
    return <Badge variant="secondary">No data yet</Badge>;
  };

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

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><Database className="h-6 w-6" /> Backup Monitoring</h1>
          <p className="text-sm text-muted-foreground mt-1">
            Level 1 watches backups that already run on your servers, and Level 2 runs them:
            set a policy per job (engine, repository, schedule, retention, throttle) and the
            agent backs up on schedule, tests restores every week, and restores through the
            Restore page. The repository password lives on the node only — keep a copy safe,
            there is no recovery.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={fetchAll}><RefreshCw className="h-4 w-4 mr-2" /> Refresh</Button>
      </div>

      {loading ? <p className="text-sm text-muted-foreground">Loading backup monitoring data…</p> : (
        <>
          <div>
            <h2 className="font-semibold mb-2">Servers with backup jobs ({nodes.length})</h2>
            {nodes.length === 0 && (
              <p className="text-sm text-muted-foreground">No backup jobs configured yet. Create the first job below — a server with no jobs sends nothing extra and is not monitored here.</p>
            )}
            <div className="grid gap-3 md:grid-cols-2">
              {nodes.map((n: any) => {
                const breach = (n.jobs || []).filter((j: any) => j.status === "breach" || j.status === "fail").length;
                return (
                  <button key={n.node_id} onClick={() => openNode(n.node_id)}
                    className="text-left bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-4 hover:border-slate-300">
                    <div className="flex items-center justify-between gap-2">
                      <p className="font-semibold text-sm">{nodeName(n.node_id)}</p>
                      <span className="text-xs font-bold">{n.scorecard?.score_text || "—"} · 3-2-1-1-0</span>
                    </div>
                    <p className="text-xs text-muted-foreground mt-1">
                      {(n.jobs || []).length} job(s) · {(n.jobs || []).filter((j: any) => j.status === "ok").length} within RPO
                      {breach > 0 ? ` · ${breach} in breach or failed` : ""}
                    </p>
                    <div className="flex gap-1 mt-2 flex-wrap">
                      {(n.scorecard?.lines || []).map((line: any) => (
                        <Badge key={line.rule} variant="secondary" className="text-[10px]">
                          {line.rule}: {line.state === "met" ? "met" : line.state === "partial" ? "partial" : "not met"}
                        </Badge>
                      ))}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {selectedNode && (
            <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <h2 className="font-semibold">{nodeName(selectedNode.node_id)} — 3-2-1-1-0 scorecard: {selectedNode.scorecard?.score_text}</h2>
                <Button variant="ghost" size="sm" onClick={() => setSelectedNode(null)}>Close</Button>
              </div>
              <p className="text-xs text-muted-foreground">{selectedNode.scorecard?.honesty_note}</p>
              <div className="space-y-2">
                {(selectedNode.scorecard?.lines || []).map((line: any) => (
                  <div key={line.rule} className="flex items-start gap-3 p-3 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl">
                    {line.state === "met"
                      ? <ShieldCheck className="h-4 w-4 text-emerald-500 mt-0.5" />
                      : <ShieldAlert className="h-4 w-4 text-amber-500 mt-0.5" />}
                    <div>
                      <p className="text-xs font-bold">{line.rule} — {line.state === "met" ? "Met" : line.state === "partial" ? "Partial" : "Not met"} <span className="font-normal text-muted-foreground">({line.source})</span></p>
                      <p className="text-xs text-muted-foreground">{line.detail}</p>
                    </div>
                  </div>
                ))}
              </div>

              <h3 className="font-semibold text-sm pt-2">Jobs on this server</h3>
              {(selectedNode.jobs || []).map((job: any) => {
                const l2 = l2ForJob(job.job_id);
                const pf = policyForm[job.job_id] || {};
                const setPf = (patch: any) => setPolicyForm((prev: any) => ({ ...prev, [job.job_id]: { ...pf, ...patch } }));
                return (
                <div key={job.job_id} className="p-3 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl space-y-2">
                  <div className="flex items-center justify-between gap-3 flex-wrap">
                    <div>
                      <p className="text-xs font-bold">{job.name} <span className="font-normal text-muted-foreground">· {job.observation_mode} · {job.target_path}</span></p>
                      <p className="text-xs text-muted-foreground">
                        Last good backup: {job.last_good_at ? `${job.last_good_at} (${job.last_good_age_hours} hours ago)` : "none observed yet"} ·
                        Size: {fmtSize(job.last_size_bytes)} · RPO target: {job.rpo_hours} hours
                        {job.size_anomaly ? ` · Size anomaly: ${job.anomaly_detail}` : ""}
                        {job.last_error ? ` · ${job.last_error}` : ""}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {statusBadge(job.status)}
                      <Button variant="ghost" size="sm" onClick={() => deleteJob(job.job_id, job.name)}><Trash2 className="h-4 w-4" /></Button>
                    </div>
                  </div>
                  <div className="border-t border-slate-200 dark:border-white/5 pt-2">
                    <p className="text-xs font-bold">Level 2 orchestration {l2?.policy ? <span className="font-normal text-emerald-500">· enabled</span> : <span className="font-normal text-muted-foreground">· not enabled (monitoring only)</span>}</p>
                    {l2?.last_run && (
                      <p className="text-xs text-muted-foreground">
                        Last run: {l2.last_run.finished_at || l2.last_run.started_at} · {l2.last_run.status} · {l2.last_run.engine || "—"} · snapshot {String(l2.last_run.snapshot_id || "—").slice(0, 12)} · {fmtSize(l2.last_run.size_bytes)}
                        {l2.last_run.append_only_note ? ` · ${l2.last_run.append_only_note}` : ""}
                        {l2.last_run.error ? ` · ${l2.last_run.error}` : ""}
                      </p>
                    )}
                    {l2?.last_restore_test && (
                      <p className="text-xs text-muted-foreground">
                        Last restore test: {l2.last_restore_test.run_at} · {l2.last_restore_test.status}
                        {l2.last_restore_test.error ? ` · ${l2.last_restore_test.error}` : ""}
                      </p>
                    )}
                    {(l2?.snapshots || []).length > 0 && (
                      <p className="text-xs text-muted-foreground">
                        Snapshots recorded: {l2.snapshots.length} (newest {String(l2.snapshots[0].snapshot_id).slice(0, 12)} · {l2.snapshots[0].finished_at})
                        {" — "}<a className="underline" href={`/backup-restore?job=${job.job_id}`}>Restore…</a>
                      </p>
                    )}
                    <div className="grid gap-2 md:grid-cols-3 pt-2">
                      <label className="text-xs">Engine
                        <select className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                          value={pf.engine || "auto"} onChange={(e) => setPf({ engine: e.target.value })}>
                          <option value="auto">Auto (restic, then borg, then native)</option>
                          <option value="restic">restic</option>
                          <option value="borg">borg</option>
                          <option value="native">Native (copy + hash manifest)</option>
                        </select>
                      </label>
                      <label className="text-xs">Repository path (on the node)
                        <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                          value={pf.repo_path || ""} onChange={(e) => setPf({ repo_path: e.target.value })} placeholder="/srv/backups/mysql" />
                      </label>
                      <label className="text-xs">Backup every (hours)
                        <input type="number" min={1} max={720} className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                          value={pf.schedule_hours ?? 24} onChange={(e) => setPf({ schedule_hours: e.target.value })} />
                      </label>
                      <label className="text-xs">Off-peak window (local node time)
                        <span className="flex gap-1 mt-1">
                          <input type="text" className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.window_start || "01:00"} onChange={(e) => setPf({ window_start: e.target.value })} />
                          <input type="text" className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.window_end || "05:00"} onChange={(e) => setPf({ window_end: e.target.value })} />
                        </span>
                      </label>
                      <label className="text-xs">Keep last / daily / weekly / monthly
                        <span className="flex gap-1 mt-1">
                          <input type="number" min={0} max={365} className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.keep_last ?? 7} onChange={(e) => setPf({ keep_last: e.target.value })} />
                          <input type="number" min={0} max={365} className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.keep_daily ?? 7} onChange={(e) => setPf({ keep_daily: e.target.value })} />
                          <input type="number" min={0} max={365} className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.keep_weekly ?? 4} onChange={(e) => setPf({ keep_weekly: e.target.value })} />
                          <input type="number" min={0} max={365} className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.keep_monthly ?? 6} onChange={(e) => setPf({ keep_monthly: e.target.value })} />
                        </span>
                      </label>
                      <label className="text-xs">Throttle up / down (KiB/s, 0 = unlimited)
                        <span className="flex gap-1 mt-1">
                          <input type="number" min={0} className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.upload_kbps ?? 0} onChange={(e) => setPf({ upload_kbps: e.target.value })} />
                          <input type="number" min={0} className="w-full border rounded-lg px-2 py-1 bg-transparent" value={pf.download_kbps ?? 0} onChange={(e) => setPf({ download_kbps: e.target.value })} />
                        </span>
                      </label>
                      <label className="text-xs">Restore test every (hours)
                        <input type="number" min={24} max={720} className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                          value={pf.restore_test_hours ?? 168} onChange={(e) => setPf({ restore_test_hours: e.target.value })} />
                      </label>
                      <label className="text-xs">Maximum restore size (bytes)
                        <input type="number" min={1048576} className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                          value={pf.max_restore_bytes ?? 10737418240} onChange={(e) => setPf({ max_restore_bytes: e.target.value })} />
                      </label>
                      <label className="text-xs flex items-center gap-2 pt-5">
                        <input type="checkbox" checked={!!pf.append_only} onChange={(e) => setPf({ append_only: e.target.checked })} />
                        Append-only repository (enforced only by borg; restic local repos cannot enforce it)
                      </label>
                      <label className="text-xs flex items-center gap-2 pt-5">
                        <input type="checkbox" checked={pf.restore_test_enabled !== false} onChange={(e) => setPf({ restore_test_enabled: e.target.checked })} />
                        Scheduled restore tests enabled
                      </label>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      The agent creates the repository password on the node and never sends it here.
                      A policy with no repository path does nothing.
                    </p>
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => savePolicy(job.job_id)}>Save policy</Button>
                      {l2?.policy && <Button size="sm" variant="outline" onClick={() => deletePolicy(job.job_id, job.name)}>Remove policy</Button>}
                    </div>
                  </div>
                </div>
                );
              })}

              <h3 className="font-semibold text-sm pt-2">Declarations for this server</h3>
              <p className="text-xs text-muted-foreground">
                The scorecard lines observation cannot prove are your word, not a measurement:
                how many copies exist in total, and whether an offline or immutable copy exists.
                Declared lines are shown as declared, never as verified.
              </p>
              <div className="flex gap-3 flex-wrap items-end">
                <label className="text-xs">Declared copies
                  <input type="number" min={0} max={20} className="block mt-1 border rounded-lg px-2 py-1 bg-transparent w-24"
                    value={declForm.copies_declared} onChange={(e) => setDeclForm({ ...declForm, copies_declared: e.target.value })} />
                </label>
                <label className="text-xs flex items-center gap-2 pb-1">
                  <input type="checkbox" checked={!!declForm.offline_immutable}
                    onChange={(e) => setDeclForm({ ...declForm, offline_immutable: e.target.checked })} />
                  Offline / immutable copy exists
                </label>
                <label className="text-xs">How (method)
                  <input type="text" placeholder="e.g. object lock on the backup bucket" className="block mt-1 border rounded-lg px-2 py-1 bg-transparent w-72"
                    value={declForm.offline_method} onChange={(e) => setDeclForm({ ...declForm, offline_method: e.target.value })} />
                </label>
                <Button size="sm" onClick={saveDeclaration}>Save declaration</Button>
              </div>
            </div>
          )}

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-3">
            <h2 className="font-semibold flex items-center gap-2"><Plus className="h-4 w-4" /> New backup job</h2>
            <p className="text-xs text-muted-foreground">
              A template pre-fills the job — you still confirm the path and the schedule.
              The agent picks the job up on its next heartbeat and reports its first observation within a minute.
              Once a job exists, open the server above to set its Level 2 policy (engine, repository,
              schedule, retention, throttle) — the agent then runs the backups itself and tests
              restores on schedule. Restores run from the Restore page.
            </p>
            <div className="grid gap-3 md:grid-cols-2">
              <label className="text-xs">Server
                <select className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                  value={form.node_id} onChange={(e) => setForm({ ...form, node_id: e.target.value })}>
                  <option value="">Select a server…</option>
                  {nodeList.map((n: any) => (
                    <option key={n.node_id || n.id} value={n.node_id || n.id}>{n.hostname || n.display_name || n.node_id || n.id}</option>
                  ))}
                </select>
              </label>
              <label className="text-xs">Template
                <select className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                  value={form.template_id} onChange={(e) => applyTemplate(e.target.value)}>
                  <option value="">No template (custom job)</option>
                  {templates.map((t: any) => <option key={t.id} value={t.id}>{t.name}</option>)}
                </select>
              </label>
              <label className="text-xs">Job name
                <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                  value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Nightly MySQL dump" />
              </label>
              <label className="text-xs">Target path (directory or file the backup leaves behind)
                <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                  value={form.target_path} onChange={(e) => setForm({ ...form, target_path: e.target.value })} placeholder="/var/backups/mysql" />
              </label>
              <label className="text-xs">How the agent observes it
                <select className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                  value={form.observation_mode} onChange={(e) => setForm({ ...form, observation_mode: e.target.value })}>
                  <option value="newest_file">Newest file under the target</option>
                  <option value="status_file">Status / log file (markers below)</option>
                </select>
              </label>
              <label className="text-xs">RPO target (hours — alert when the last good backup is older)
                <input type="number" min={1} max={720} className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                  value={form.rpo_hours} onChange={(e) => setForm({ ...form, rpo_hours: e.target.value })} />
              </label>
              {form.observation_mode === "status_file" && (
                <>
                  <label className="text-xs">Status file path
                    <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                      value={form.status_file_path} onChange={(e) => setForm({ ...form, status_file_path: e.target.value })} placeholder="/var/log/backup.log" />
                  </label>
                  <label className="text-xs">Success marker (text in the log that means the backup worked)
                    <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                      value={form.success_marker} onChange={(e) => setForm({ ...form, success_marker: e.target.value })} placeholder="Backup completed successfully" />
                  </label>
                  <label className="text-xs">Failure marker
                    <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                      value={form.failure_marker} onChange={(e) => setForm({ ...form, failure_marker: e.target.value })} placeholder="Backup failed" />
                  </label>
                </>
              )}
              <label className="text-xs">Media type (as you declare it: disk, NAS, cloud, tape…)
                <input type="text" className="block mt-1 w-full border rounded-lg px-2 py-1 bg-transparent"
                  value={form.media} onChange={(e) => setForm({ ...form, media: e.target.value })} placeholder="disk" />
              </label>
              <label className="text-xs flex items-center gap-2 pt-5">
                <input type="checkbox" checked={!!form.offsite} onChange={(e) => setForm({ ...form, offsite: e.target.checked })} />
                This job's target is offsite
              </label>
            </div>
            <Button size="sm" disabled={busy} onClick={createJob}>Create backup job</Button>
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-2">
            <h2 className="font-semibold">All jobs ({jobs.length})</h2>
            {jobs.length === 0 && <p className="text-xs text-muted-foreground">No jobs yet.</p>}
            {jobs.map((job: any) => (
              <div key={job.id} className="flex items-center justify-between gap-3 p-3 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl flex-wrap">
                <div>
                  <p className="text-xs font-bold">{job.name} <span className="font-normal text-muted-foreground">· {nodeName(job.node_id)} · {job.type}</span></p>
                  <p className="text-xs text-muted-foreground">{job.target_path} · RPO {job.rpo_hours} hours · {job.offsite ? "offsite" : "on-site"} · {job.media || "media not declared"}</p>
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="ghost" size="sm" onClick={() => openNode(job.node_id)}>Details</Button>
                  <Button variant="ghost" size="sm" onClick={() => deleteJob(job.id, job.name)}><Trash2 className="h-4 w-4" /></Button>
                </div>
              </div>
            ))}
          </div>

          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6 space-y-2">
            <h2 className="font-semibold">Job templates</h2>
            {templates.map((t: any) => (
              <div key={t.id} className="p-3 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl">
                <p className="text-xs font-bold">{t.name} <span className="font-normal text-muted-foreground">· RPO {t.rpo_hours} hours · {t.observation_mode}</span></p>
                <p className="text-xs text-muted-foreground">{t.description} {t.notes}</p>
              </div>
            ))}
            <p className="text-xs text-muted-foreground pt-1">
              Level 2 (orchestration, scheduled restore tests and the restore wizard) is built:
              set a policy per job on the server detail above. The Mothership database backup itself
              lives on the Backups &amp; Updates page.
            </p>
          </div>
        </>
      )}
    </div>
  );
}
