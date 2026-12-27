import { useState, useEffect } from "react";
import { ShieldCheck, Wrench, Play, Plus, RefreshCw, AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";

const BASE = `${API_BASE}/api/v1/phase7`;

// Patching + runbook / script libraries (Phase 7).
//
// Patching is approval-gated and staged: a job is created awaiting
// approval, approval patches the FIRST server only, and the next
// server starts only after the previous one heartbeats again after
// its install. A failed install stops the rollout and raises an
// incident. Patching cannot be undone by Server Doctor — the form
// requires confirming a snapshot or backup exists first (see Backup
// Monitoring for the rollback). A pending reboot is shown until the
// server actually reboots; nothing here reboots a server.
//
// Library scripts are versioned and admin-only, run through the
// sealed command channel, and refused on a server whose OS does not
// match the script. Dangerous patterns are refused by a denylist
// (a guardrail against accidents, not a sandbox — see the design
// note). Every run stores its per-node output.
export default function Patching() {
  const { user } = useAuth();
  const isAdmin = user?.role === "ADMINISTRATOR";
  const [patchNodes, setPatchNodes] = useState<any[]>([]);
  const [knownNodes, setKnownNodes] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [scripts, setScripts] = useState<any[]>([]);
  const [selectedJob, setSelectedJob] = useState<any>(null);
  const [selectedScript, setSelectedScript] = useState<any>(null);
  const [scriptRuns, setScriptRuns] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  // Job form
  const [jobNodes, setJobNodes] = useState<string[]>([]);
  const [jobMode, setJobMode] = useState("security");
  const [snapshotOk, setSnapshotOk] = useState(false);
  const [jobNote, setJobNote] = useState("");

  // Script form
  const [scriptName, setScriptName] = useState("");
  const [scriptOs, setScriptOs] = useState("linux");
  const [scriptDesc, setScriptDesc] = useState("");
  const [scriptExpected, setScriptExpected] = useState("");
  const [scriptGated, setScriptGated] = useState(false);
  const [scriptBody, setScriptBody] = useState("");

  // Run form
  const [runNodes, setRunNodes] = useState<string[]>([]);
  const [runConfirmed, setRunConfirmed] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const [ps, js, ss] = await Promise.all([
        axios.get(`${BASE}/patch/status`, { headers: authHeaders() }),
        axios.get(`${BASE}/patch/jobs`, { headers: authHeaders() }),
        axios.get(`${BASE}/scripts`, { headers: authHeaders() }),
      ]);
      setPatchNodes(ps.data?.nodes || []);
      setKnownNodes(ps.data?.known_nodes || []);
      setJobs(js.data?.jobs || []);
      setScripts(ss.data?.scripts || []);
    } catch {
      toast.error("Could not load patching data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const toggle = (list: string[], set: (v: string[]) => void, id: string) =>
    set(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);

  const createJob = async () => {
    if (jobNodes.length === 0) { toast.error("Select at least one server."); return; }
    if (!snapshotOk) {
      toast.error("Confirm that a snapshot or backup exists before patching. Patching cannot be undone.");
      return;
    }
    try {
      await axios.post(`${BASE}/patch/jobs`, {
        node_ids: jobNodes, mode: jobMode,
        snapshot_confirmed: true, note: jobNote,
      }, { headers: authHeaders() });
      toast.success("Patch job created. It waits for approval — nothing is patched yet.");
      setJobNodes([]); setSnapshotOk(false); setJobNote("");
      load();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not create the patch job."));
    }
  };

  const approveJob = async (id: number) => {
    try {
      await axios.post(`${BASE}/patch/jobs/${id}/approve`, {}, { headers: authHeaders() });
      toast.success("Approved. The first server is being patched; the next starts only after it is healthy again.");
      load();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not approve the patch job."));
    }
  };

  const cancelJob = async (id: number) => {
    try {
      await axios.post(`${BASE}/patch/jobs/${id}/cancel`, {}, { headers: authHeaders() });
      toast.success("Patch job cancelled. Servers not yet patched stay unpatched.");
      load();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not cancel the patch job."));
    }
  };

  const createScript = async () => {
    try {
      await axios.post(`${BASE}/scripts`, {
        name: scriptName, os_type: scriptOs, body: scriptBody,
        description: scriptDesc, expected_output: scriptExpected,
        requires_approval: scriptGated,
      }, { headers: authHeaders() });
      toast.success("Script saved as version 1.");
      setScriptName(""); setScriptDesc(""); setScriptExpected(""); setScriptBody(""); setScriptGated(false);
      load();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not save the script."));
    }
  };

  const loadRuns = async (script: any) => {
    setSelectedScript(script);
    try {
      const res = await axios.get(`${BASE}/scripts/${script.id}/runs`, { headers: authHeaders() });
      setScriptRuns(res.data?.runs || []);
    } catch {
      setScriptRuns([]);
    }
  };

  const runScript = async () => {
    if (!selectedScript) return;
    if (runNodes.length === 0) { toast.error("Select at least one server."); return; }
    try {
      const res = await axios.post(`${BASE}/scripts/${selectedScript.id}/run`, {
        node_ids: runNodes, confirmed: runConfirmed,
      }, { headers: authHeaders() });
      toast.success(`${(res.data?.runs || []).length} run(s) dispatched. Output appears below when the servers report back.`);
      setRunNodes([]); setRunConfirmed(false);
      loadRuns(selectedScript);
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not run the script."));
    }
  };

  const statusBadge = (s: string) =>
    s === "done" || s === "completed" ? <Badge className="bg-emerald-100 text-emerald-800">Done</Badge>
    : s === "failed" ? <Badge className="bg-red-100 text-red-800">Failed</Badge>
    : s === "dispatched" || s === "in_progress" ? <Badge className="bg-blue-100 text-blue-800">Running</Badge>
    : s === "awaiting_approval" ? <Badge className="bg-amber-100 text-amber-800">Awaiting approval</Badge>
    : s === "waiting_health" ? <Badge className="bg-amber-100 text-amber-800">Waiting for server health</Badge>
    : s === "cancelled" || s === "skipped" ? <Badge className="bg-slate-200 text-slate-700">{s}</Badge>
    : <Badge className="bg-slate-200 text-slate-700">{s}</Badge>;

  return (
    <div className="space-y-6 pb-10">
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-lg font-bold text-slate-900 dark:text-white">Patching &amp; Runbooks</p>
            <p className="text-xs text-slate-600 mt-1">
              Operating-system patches, staged one server at a time behind a health gate — and a
              versioned library of scripts that run through the sealed command channel.
            </p>
          </div>
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <RefreshCw className="h-4 w-4 mr-1" /> Refresh
          </Button>
        </div>
        <p className="text-xs text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg p-3 mt-4 flex gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>
            Patching cannot be undone by Server Doctor. Confirm a snapshot or a backup exists
            before patching — that is the rollback. A patch that needs a reboot says so plainly;
            Server Doctor never reboots a server as part of patching.
          </span>
        </p>
      </div>

      {/* Patch status */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <p className="font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <ShieldCheck className="h-4 w-4" /> Patch status
        </p>
        {patchNodes.length === 0 ? (
          <p className="text-sm text-slate-600 mt-2">No server has sent a patch scan yet. Agents scan at most once every 6 hours and report with the heartbeat.</p>
        ) : (
          <table className="w-full text-sm mt-3">
            <thead><tr className="text-left text-slate-600 border-b">
              <th className="py-2">Server</th><th>OS</th><th>Security updates</th><th>Total pending</th><th>Last scan</th><th>Reboot</th>
            </tr></thead>
            <tbody>
              {patchNodes.map((n: any) => (
                <tr key={n.node_id} className="border-b last:border-0">
                  <td className="py-2 font-medium">{n.hostname}</td>
                  <td>{n.os_type || "—"}</td>
                  <td>{n.security_pending > 0
                    ? <Badge className="bg-red-100 text-red-800">{n.security_pending} pending</Badge>
                    : <Badge className="bg-emerald-100 text-emerald-800">0 pending</Badge>}</td>
                  <td>{n.total_pending}</td>
                  <td className="text-slate-600">{n.last_scan_at || "Never"}</td>
                  <td>{n.reboot_required
                    ? <Badge className="bg-amber-100 text-amber-800">Reboot required</Badge> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Patch jobs */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <p className="font-bold text-slate-900 dark:text-white">Patch jobs</p>
        {isAdmin && (
          <div className="mt-3 space-y-3">
            <div>
              <p className="text-xs font-semibold text-slate-600 mb-1">Servers (patched one at a time, in this order)</p>
              <div className="flex flex-wrap gap-2">
                {knownNodes.map((n: any) => (
                  <button key={n.node_id} type="button"
                    onClick={() => toggle(jobNodes, setJobNodes, n.node_id)}
                    className={`text-xs px-3 py-1.5 rounded-full border ${jobNodes.includes(n.node_id) ? "bg-blue-600 text-white border-blue-600" : "border-slate-300 dark:border-white/10"}`}>
                    {n.hostname} ({n.os_type || "OS not reported"})
                  </button>
                ))}
                {knownNodes.length === 0 && <p className="text-xs text-slate-600">No servers known yet.</p>}
              </div>
            </div>
            <div className="flex gap-3 items-end flex-wrap">
              <label className="text-xs text-slate-600">Mode
                <select value={jobMode} onChange={(e) => setJobMode(e.target.value)}
                  className="block mt-1 bg-white dark:bg-[#0B1120] border border-slate-300 dark:border-white/10 rounded-md px-2 py-1.5 text-sm">
                  <option value="security">Security updates only</option>
                  <option value="all">All updates</option>
                </select>
              </label>
              <Input placeholder="Note (optional)" value={jobNote} onChange={(e) => setJobNote(e.target.value)} className="max-w-xs" />
              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input type="checkbox" checked={snapshotOk} onChange={(e) => setSnapshotOk(e.target.checked)} />
                A snapshot or backup exists (the rollback)
              </label>
              <Button onClick={createJob}><Plus className="h-4 w-4 mr-1" /> Create job</Button>
            </div>
          </div>
        )}
        <div className="mt-4 space-y-3">
          {jobs.length === 0 && <p className="text-sm text-slate-600">No patch jobs yet.</p>}
          {jobs.map((j: any) => (
            <div key={j.id} className="border border-slate-200 dark:border-white/10 rounded-xl p-4">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <p className="text-sm font-semibold">Job #{j.id} — {j.mode === "security" ? "Security updates" : "All updates"} · by {j.created_by} · {j.created_at}</p>
                {statusBadge(j.status)}
              </div>
              {j.note && <p className="text-xs text-slate-600 mt-1">{j.note}</p>}
              <div className="mt-2 space-y-1">
                {j.nodes.map((n: any) => (
                  <p key={n.node_id} className="text-xs flex gap-2 items-center">
                    <span className="font-medium">{n.node_id}</span> {statusBadge(n.status)}
                    {n.result && <span className="text-slate-600 truncate max-w-xl">{n.result}</span>}
                  </p>
                ))}
              </div>
              {isAdmin && j.status === "awaiting_approval" && (
                <div className="flex gap-2 mt-3">
                  <Button size="sm" onClick={() => approveJob(j.id)}>Approve — patch first server</Button>
                  <Button size="sm" variant="outline" onClick={() => cancelJob(j.id)}>Cancel</Button>
                </div>
              )}
              {isAdmin && (j.status === "in_progress" || j.status === "waiting_health") && (
                <Button size="sm" variant="outline" className="mt-3" onClick={() => cancelJob(j.id)}>Cancel remaining servers</Button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Script library */}
      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-6">
        <p className="font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <Wrench className="h-4 w-4" /> Script library
        </p>
        <p className="text-xs text-slate-600 mt-1">
          Named, versioned scripts. Editing a script bumps its version and archives the old text,
          so a run can always be traced to the exact text that ran. Dangerous patterns are refused
          by a denylist — a guardrail against accidents, not a sandbox.
        </p>
        {isAdmin && (
          <div className="mt-3 space-y-3">
            <div className="flex gap-3 flex-wrap">
              <Input placeholder="Script name" value={scriptName} onChange={(e) => setScriptName(e.target.value)} className="max-w-xs" />
              <select value={scriptOs} onChange={(e) => setScriptOs(e.target.value)}
                className="bg-white dark:bg-[#0B1120] border border-slate-300 dark:border-white/10 rounded-md px-2 py-1.5 text-sm">
                <option value="linux">Linux (bash)</option>
                <option value="windows">Windows (PowerShell)</option>
              </select>
              <label className="flex items-center gap-2 text-xs">
                <input type="checkbox" checked={scriptGated} onChange={(e) => setScriptGated(e.target.checked)} />
                Requires a second confirmation to run
              </label>
            </div>
            <Input placeholder="Description" value={scriptDesc} onChange={(e) => setScriptDesc(e.target.value)} />
            <Input placeholder="Expected output (what a good run looks like)" value={scriptExpected} onChange={(e) => setScriptExpected(e.target.value)} />
            <textarea placeholder={"Script body — one script, run as-is on each selected server."}
              value={scriptBody} onChange={(e) => setScriptBody(e.target.value)}
              rows={5} className="w-full bg-white dark:bg-[#0B1120] border border-slate-300 dark:border-white/10 rounded-md px-3 py-2 text-sm font-mono" />
            <Button onClick={createScript}><Plus className="h-4 w-4 mr-1" /> Save script</Button>
          </div>
        )}
        <div className="mt-4 space-y-2">
          {scripts.length === 0 && <p className="text-sm text-slate-600">No scripts saved yet.</p>}
          {scripts.map((s: any) => (
            <div key={s.id} className="border border-slate-200 dark:border-white/10 rounded-xl p-4">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <p className="text-sm font-semibold">{s.name} <span className="text-slate-600 font-normal">· v{s.version} · {s.os_type} · by {s.created_by}</span></p>
                <div className="flex gap-2">
                  {s.requires_approval && <Badge className="bg-amber-100 text-amber-800">Needs confirmation</Badge>}
                  <Button size="sm" variant="outline" onClick={() => loadRuns(s)}>Runs</Button>
                </div>
              </div>
              {s.description && <p className="text-xs text-slate-600 mt-1">{s.description}</p>}
              {s.expected_output && <p className="text-xs text-slate-600">Expected output: {s.expected_output}</p>}
            </div>
          ))}
        </div>
        {selectedScript && isAdmin && (
          <div className="mt-4 border-t border-slate-200 dark:border-white/10 pt-4">
            <p className="text-sm font-semibold">Run “{selectedScript.name}” (v{selectedScript.version}, {selectedScript.os_type})</p>
            <div className="flex flex-wrap gap-2 mt-2">
              {knownNodes.map((n: any) => (
                <button key={n.node_id} type="button"
                  onClick={() => toggle(runNodes, setRunNodes, n.node_id)}
                  className={`text-xs px-3 py-1.5 rounded-full border ${runNodes.includes(n.node_id) ? "bg-blue-600 text-white border-blue-600" : "border-slate-300 dark:border-white/10"}`}>
                  {n.hostname} ({n.os_type || "OS not reported"})
                </button>
              ))}
            </div>
            {selectedScript.requires_approval && (
              <label className="flex items-center gap-2 text-xs mt-2">
                <input type="checkbox" checked={runConfirmed} onChange={(e) => setRunConfirmed(e.target.checked)} />
                I confirm this run (this script requires a second confirmation)
              </label>
            )}
            <Button size="sm" className="mt-3" onClick={runScript}><Play className="h-4 w-4 mr-1" /> Run on selected servers</Button>
            <div className="mt-3 space-y-2">
              {scriptRuns.map((r: any) => (
                <div key={r.id} className="text-xs border border-slate-200 dark:border-white/10 rounded-lg p-3">
                  <p className="flex gap-2 items-center"><span className="font-medium">{r.hostname}</span> {statusBadge(r.status)} <span className="text-slate-600">{r.started_at}{r.finished_at ? ` → ${r.finished_at}` : ""}</span></p>
                  {r.output && <pre className="mt-1 whitespace-pre-wrap font-mono text-xs bg-slate-50 dark:bg-white/5 rounded p-2 max-h-48 overflow-auto">{r.output}</pre>}
                </div>
              ))}
              {scriptRuns.length === 0 && <p className="text-xs text-slate-600">No runs yet for this script.</p>}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
