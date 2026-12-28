import { useEffect, useState, useRef } from "react";
import axios from "axios";
import { Link, useNavigate, useLocation } from "react-router-dom";
import { Server, Activity, AlertTriangle, Plus, Power, RotateCw, Cpu, Database, HardDrive, Trash2, LineChart, DownloadCloud, Download, Clock, Search, Monitor, Terminal, Loader2, AlertCircle, Lock, X, ArrowUpDown, Zap } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useAuth } from "@/context/AuthContext";
import { isCritical } from "@/lib/thresholds";
import { API_BASE } from "@/lib/api";


function nodeState(node: any): string {
  return (node.derived_state || "unknown").toLowerCase();
}

// Manual refreshes and scheduled reads share one request per resource.
function useVisiblePoll(read: (signal: AbortSignal) => Promise<void>, delay: number, key: string | null) {
  const refresh = useRef<() => void>(() => {});
  useEffect(() => {
    if (key === null) return;
    let active: AbortController | undefined;
    let timer: number | undefined;
    let stopped = false;
    async function run() {
      if (stopped || active || document.hidden) return;
      window.clearTimeout(timer);
      active = new AbortController();
      try {
        await read(active.signal);
      } finally {
        const aborted = active.signal.aborted;
        active = undefined;
        if (!stopped && !document.hidden) {
          if (aborted) void run();
          else if (delay) timer = window.setTimeout(run, delay);
        }
      }
    }
    function visibility() {
      window.clearTimeout(timer);
      if (document.hidden) active?.abort();
      else void run();
    }
    refresh.current = run;
    document.addEventListener("visibilitychange", visibility);
    void run();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      active?.abort();
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [key, delay]);
  return () => refresh.current();
}

export default function Servers() {
  const { user, token } = useAuth();
  const canDownloadNodeReport = user?.role === "ADMINISTRATOR" || (user?.permissions || []).includes("report_node");
  const canControlNodes = user?.role === "ADMINISTRATOR" || (user?.permissions || []).includes("servers_control");

  const [nodes, setNodes] = useState<any[]>(() => { try { return JSON.parse(sessionStorage.getItem('sd_nodes_cache') || '[]'); } catch { return []; } });
  const [loading, setLoading] = useState(() => !sessionStorage.getItem('sd_nodes_cache'));
  const [fetchError, setFetchError] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'ONLINE' | 'OFFLINE'>('ALL');
  const [osFilter, setOsFilter] = useState<'ALL' | 'WINDOWS' | 'LINUX'>('ALL');

  // 🟢 Node groups/tags + group filter
  const [tags, setTags] = useState<Record<string, string>>({});
  const [groupFilter, setGroupFilter] = useState<string>('ALL');
  const [tagEditingId, setTagEditingId] = useState<string | null>(null);
  const [tagInput, setTagInput] = useState("");

  // 🟢 Sorting
  const [sortKey, setSortKey] = useState<'name' | 'cpu' | 'ram' | 'disk' | 'status' | 'sync'>('name');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  // License usage meter (Phase 3): licMax is the licensed limit; the
  // meter itself is drawn against the operative enrolment cap, which is
  // the licensed limit while the licence is active/in grace and the free
  // tier (5 nodes) otherwise. licWarning carries the 80%/95% warning
  // text from the backend when one applies.
  const [licUsed, setLicUsed] = useState(0);
  const [licMax, setLicMax] = useState(1);
  const [licEnrollLimit, setLicEnrollLimit] = useState(5);
  const [licWarning, setLicWarning] = useState("");




  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  // Pagination (100-node scale)
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 20;

  const [confirmOpen, setConfirmOpen] = useState(false);
  // Dedup guard: one update-queueing request at a time (ref, so a fast
  // double-click cannot slip past a not-yet-rendered disabled state).
  const [queueingUpdate, setQueueingUpdate] = useState(false);
  const queueingUpdateRef = useRef(false);
  // Update Agents dialog (Assets page owns the whole update flow:
  // stage a version, then update selected / all / one node. There
  // is no separate Agent Updates page and no opt-in step — the
  // admin selecting nodes and pressing update is the action.)
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);
  const [updateStatus, setUpdateStatus] = useState<any>(null);
  const [stageVersionInput, setStageVersionInput] = useState("");
  const [staging, setStaging] = useState(false);
  const [currentAction, setCurrentAction] = useState({ type: "", nodeId: "", hostname: "" });
  // Uninstall is now always performed on delete (no checkbox).

  const [analyticsOpen, setAnalyticsOpen] = useState(false);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [nodeGraphData, setNodeGraphData] = useState([]);
  const [timeRange, setTimeRange] = useState('live');

  const [isDark, setIsDark] = useState(false);

  const authHeaders = () => {
    const tk = token || localStorage.getItem("sd_token") || localStorage.getItem("token") || "";
    return { Authorization: `Bearer ${tk}` };
  };

  useEffect(() => {
    const checkTheme = () => setIsDark(document.documentElement.classList.contains('dark'));
    checkTheme();
    const observer = new MutationObserver(checkTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  const fetchNodes = useVisiblePoll(async signal => {
    try {
      const response = await axios.get(`${API_BASE}/api/v1/nodes`, { signal, headers: authHeaders(), timeout: 12000 });
      if (signal.aborted) return;
      setNodes(Array.isArray(response.data) ? response.data : []);
      try { sessionStorage.setItem('sd_nodes_cache', JSON.stringify(response.data)); } catch {}
      setFetchError(false);
    } catch (error) {
      if (signal.aborted) return;
      console.error("Server Doctor Sync Offline!", error);
      setFetchError(true);
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, 3000, token);

  useVisiblePoll(async signal => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/fleet/tags`, { signal, headers: authHeaders(), timeout: 12000 });
      if (!signal.aborted) setTags(res.data.tags || {});
    } catch (e) { /* tags optional — leave empty on failure */ }
  }, 0, token);

  const fetchLicenseUsage = useVisiblePoll(async signal => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/fleet/license-usage`, { signal, headers: authHeaders(), timeout: 12000 });
      if (signal.aborted) return;
      setLicUsed(res.data.used || 0);
      setLicMax(res.data.max_nodes || 1);
      setLicEnrollLimit(res.data.enrollment_limit || res.data.max_nodes || 1);
      setLicWarning((res.data.warnings && res.data.warnings[0] && res.data.warnings[0].message) || "");
    } catch (e) { /* meter optional */ }
  }, 30000, token);

  // Backend contract: upgrade endpoints return
  //   results[] {node_id, state: queued|pending_offline|already_queued|
  //              up_to_date|failed, message} + counts.
  // The toast is built from those real per-node states — never a
  // blanket success. Counts are derived from results[] when present
  // (authoritative), else read from the counts object.
  type UpgradeState = 'queued' | 'pending_offline' | 'already_queued' | 'up_to_date' | 'failed';
  const tallyUpgrade = (data: any, acc: Record<UpgradeState, number>) => {
    const results = Array.isArray(data?.results) ? data.results : null;
    if (results) {
      results.forEach((r: any) => {
        const st = (r?.state || 'failed') as UpgradeState;
        if (st in acc) acc[st] += 1; else acc.failed += 1;
      });
      return;
    }
    const c = data?.counts || {};
    (Object.keys(acc) as UpgradeState[]).forEach(k => { acc[k] += Number(c[k]) || 0; });
    // Legacy shape fallback (pre-contract backend): {queued: n}
    if (!data?.counts && typeof data?.queued === 'number') acc.queued += data.queued;
  };

  const toastUpgradeResult = (acc: Record<UpgradeState, number>) => {
    const parts: string[] = [];
    if (acc.queued) parts.push(`${acc.queued} queued`);
    if (acc.pending_offline) parts.push(`${acc.pending_offline} pending (offline — updates on reconnect)`);
    if (acc.already_queued) parts.push(`${acc.already_queued} already queued`);
    if (acc.up_to_date) parts.push(`${acc.up_to_date} already up to date (skipped)`);
    if (acc.failed) parts.push(`${acc.failed} failed`);
    const msg = parts.length ? `Agent update: ${parts.join(', ')}.` : 'Agent update: no nodes needed an update.';
    const progressed = acc.queued + acc.pending_offline;
    if (acc.failed && progressed) toast.warning(msg);
    else if (acc.failed) toast.error(msg);
    else if (progressed) toast.success(msg);
    else toast.info(msg); // only already-queued / up-to-date — not a fresh success
  };

  // ids = null updates every node with an update available (fleet
  // endpoint); ids = [...] updates exactly those nodes (selected
  // nodes, or one node from its row button).
  const upgradeAgents = async (ids: string[] | null) => {
    if (!canControlNodes) {
      toast.error("You don't have permission to control nodes.");
      return;
    }
    if (queueingUpdateRef.current) return; // dedup: already queueing
    queueingUpdateRef.current = true;
    setQueueingUpdate(true);
    const acc: Record<UpgradeState, number> = { queued: 0, pending_offline: 0, already_queued: 0, up_to_date: 0, failed: 0 };
    try {
      if (ids && ids.length > 0) {
        const settled = await Promise.allSettled(ids.map(id => axios.post(`${API_BASE}/api/v1/nodes/${id}/upgrade-agent`, {}, { headers: authHeaders() })));
        settled.forEach(r => {
          if (r.status === 'fulfilled') tallyUpgrade(r.value.data, acc);
          else if (Array.isArray((r.reason as any)?.response?.data?.results)) tallyUpgrade((r.reason as any).response.data, acc);
          else acc.failed += 1;
        });
        // Clear the selection only when this update covered exactly
        // the selected nodes, and keep it when everything failed so
        // it can be retried. A single-node update never clears it.
        const coversSelection = selectedIds.size > 0 && ids.length === selectedIds.size && ids.every(id => selectedIds.has(id));
        if (coversSelection && !(acc.failed === ids.length)) setSelectedIds(new Set());
      } else {
        const res = await axios.post(`${API_BASE}/api/v1/nodes/fleet/upgrade-agents`, {}, { headers: authHeaders() });
        tallyUpgrade(res.data, acc);
      }
      toastUpgradeResult(acc);
      fetchNodes(); // refresh per-node update badges/status right away
    } catch (e: any) {
      if (Array.isArray(e?.response?.data?.results)) { tallyUpgrade(e.response.data, acc); toastUpgradeResult(acc); fetchNodes(); }
      else toast.error(e?.response?.data?.detail || e?.response?.data?.message || "Failed to queue agent update");
    } finally {
      queueingUpdateRef.current = false;
      setQueueingUpdate(false);
    }
  };

  // Update Agents dialog data: live version + staged version.
  const fetchUpdateStatus = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/updates/status`, { headers: authHeaders(), timeout: 12000 });
      setUpdateStatus(res.data || null);
    } catch { setUpdateStatus(null); }
  };

  const openUpdateDialog = () => {
    if (!canControlNodes) {
      toast.error("You don't have permission to control nodes.");
      return;
    }
    setUpdateDialogOpen(true);
    fetchUpdateStatus();
  };

  // Staging pins the current agent templates as that version with
  // their checksums. A staged version newer than the live version
  // becomes the update target; nodes then show it as the available
  // update and download the pinned package, checksum-verified.
  const stageAgentVersion = async () => {
    const v = stageVersionInput.trim();
    if (!v || staging) return;
    setStaging(true);
    try {
      const res = await axios.post(`${API_BASE}/api/v1/updates/agent/stage`, { version: v }, { headers: authHeaders() });
      toast.success(res.data?.message || `Version ${v} staged.`);
      setStageVersionInput("");
      await fetchUpdateStatus();
      fetchNodes(); // update-available badges now target the staged version
    } catch (e: any) {
      toast.error(e?.response?.data?.message || e?.response?.data?.detail || "Could not stage that version.");
    } finally {
      setStaging(false);
    }
  };

  const runDialogUpdate = async (ids: string[] | null) => {
    setUpdateDialogOpen(false);
    await upgradeAgents(ids);
  };

  // Dashboard & Global Search deep-link: /servers?search=<hostname>&status=<ONLINE|OFFLINE>
  useEffect(() => {
    try {
      const params = new URLSearchParams(location.search || window.location.search);
      const _q = params.get('node_id') ?? params.get('search');
      setSearch(_q ?? '');
      if (params.has('node_id')) {
        setStatusFilter('ALL');
        setOsFilter('ALL');
        setGroupFilter('ALL');
      }
      const _st = (params.get('status') || '').toUpperCase();
      if (_st === 'ONLINE' || _st === 'OFFLINE' || _st === 'ALL') setStatusFilter(_st as any);
    } catch { /* ignore */ }
  }, [location.search]);

  const statsPath = analyticsOpen && selectedNode
    ? `${API_BASE}/api/v1/nodes/${encodeURIComponent(selectedNode.id)}/stats?range=${timeRange}`
    : null;
  useVisiblePoll(async signal => {
    if (!statsPath) return;
    try {
      const res = await axios.get(statsPath, { signal, headers: authHeaders(), timeout: 12000 });
      if (!signal.aborted) setNodeGraphData(res.data);
    } catch {
      if (!signal.aborted) setNodeGraphData([]);
    }
  }, timeRange === 'live' ? 5000 : 0, statsPath && token ? statsPath + token : null);

  const formatRelativeTime = (dateString: string) => {
    if (!dateString) return "Never";
    try {
      const date = new Date(dateString);
      if (isNaN(date.getTime())) return "—";
      const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
      if (diffSec < 10) return "Just now";
      if (diffSec < 60) return `${diffSec}s ago`;
      const diffMin = Math.floor(diffSec / 60);
      if (diffMin < 60) return `${diffMin}m ago`;
      const diffHr = Math.floor(diffMin / 60);
      if (diffHr < 24) return `${diffHr}h ago`;
      const diffDay = Math.floor(diffHr / 24);
      return `${diffDay}d ago`;
    } catch (e) { return "—"; }
  };

  const triggerAction = (type: string, nodeId: string, hostname: string) => {
    if (!canControlNodes) {
      toast.error("You don't have permission to control nodes.");
      return;
    }
    setCurrentAction({ type, nodeId, hostname });
    // uninstallAgent state removed - always uninstalls
    setConfirmOpen(true);
  };

  const triggerBulkAction = (type: 'REBOOT' | 'POWER OFF') => {
    if (!canControlNodes) {
      toast.error("You don't have permission to control nodes.");
      return;
    }
    if (selectedIds.size === 0) return;
    setCurrentAction({ type, nodeId: 'BULK', hostname: `${selectedIds.size} selected node(s)` });
    setConfirmOpen(true);
  };

  const toggleSelect = (nodeId: string) => {
    setSelectedIds(prev => {
      const next = new Set(prev);
      if (next.has(nodeId)) next.delete(nodeId); else next.add(nodeId);
      return next;
    });
  };

  const saveTag = async (nodeId: string) => {
    if (tagEditingId !== nodeId) return;
    setTagEditingId(null);
    const t = tagInput.trim().slice(0, 64);
    if ((tags[nodeId] || "") === t) return;
    try {
      await axios.put(`${API_BASE}/api/v1/nodes/fleet/tags/${nodeId}`, { tag: t }, { headers: authHeaders() });
      setTags(prev => { const n = { ...prev }; if (t) n[nodeId] = t; else delete n[nodeId]; return n; });
      toast.success(t ? `Group set: ${t}` : "Group tag removed");
    } catch (e: any) {
      toast.error(e?.response?.status === 403 ? "You don't have permission to edit tags." : "Failed to save tag.");
    }
  };

  const openAnalytics = (node: any) => {
    setNodeGraphData([]);
    setSelectedNode(node);
    setTimeRange('live');
    setAnalyticsOpen(true);
  };

  const executeAction = async () => {
    setConfirmOpen(false);

    if (currentAction.type === 'UPDATE AGENTS') {
      if (currentAction.nodeId === 'BULK') {
        await upgradeAgents(Array.from(selectedIds));
      } else if (currentAction.nodeId === 'ALL') {
        await upgradeAgents(null);
      } else {
        await upgradeAgents([currentAction.nodeId]);
      }
      return;
    }

    if (currentAction.type === 'DELETE') {
      const delUrl = `${API_BASE}/api/v1/nodes/${currentAction.nodeId}`;
      const promise = axios.delete(delUrl, { headers: authHeaders(), timeout: 15000 });
      toast.promise(promise, {
          loading: `Decommissioning ${currentAction.hostname}...`,
          success: (res: any) => { fetchNodes(); fetchLicenseUsage(); return res?.data?.uninstall_queued ? `Node removed. Agent uninstall queued.` : `Node removed.`; },
          error: `Failed to remove node.`
      });
      return;
    }

    const actionPayload = currentAction.type === 'POWER OFF' ? 'poweroff' : 'reboot';

    if (currentAction.nodeId === 'BULK') {
      const ids = Array.from(selectedIds);
      const promise = Promise.allSettled(ids.map(id => axios.post(`${API_BASE}/api/v1/nodes/${id}/action`, { action: actionPayload }, { headers: authHeaders() })));
      toast.promise(promise, {
          loading: `Sending ${currentAction.type} to ${ids.length} nodes...`,
          success: (results: any) => { const ok = results.filter((r: any) => r.status === 'fulfilled').length; setSelectedIds(new Set()); fetchNodes(); return ok === ids.length ? `${currentAction.type} command sent to ${ok} node(s).` : `${currentAction.type} sent to ${ok} of ${ids.length} node(s) — ${ids.length - ok} failed (offline or no permission).`; },
          error: `Failed to send ${currentAction.type}.`
      });
      return;
    }

    const promise = axios.post(`${API_BASE}/api/v1/nodes/${currentAction.nodeId}/action`, { action: actionPayload }, { headers: authHeaders() });
    toast.promise(promise, {
        loading: `Sending ${currentAction.type} to ${currentAction.hostname}...`,
        // Honest: backend queues the command for the agent; a rebooting
        // node cannot confirm. Never claim agent confirmation here.
        success: () => { fetchNodes(); return `${currentAction.type} command sent to ${currentAction.hostname}.`; },
        error: (e: any) => e?.response?.status === 409 ? `${currentAction.hostname} is offline — command not sent.` : e?.response?.status === 403 ? `You don't have permission to control nodes.` : `Failed to send ${currentAction.type}.`
    });
  };

  const downloadNodeReport = async () => {
    if (!selectedNode) return;
    if (!canDownloadNodeReport) {
      toast.error("You don't have permission to download this report.");
      return;
    }
    const toastId = toast.loading(`Extracting logs for ${selectedNode.hostname}...`);
    try {
      const res = await axios.get(`${API_BASE}/api/v1/report/node?range=${timeRange}&node_id=${selectedNode.id}`, {
        responseType: 'blob',
        headers: authHeaders()
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `${selectedNode.hostname}_Isolated_Report_${timeRange.toUpperCase()}.csv`);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      toast.success(`Isolated report ready!`, { id: toastId });
    } catch (error: any) {
      const msg = error?.response?.status === 403 ? "You don't have permission to download this report." : "Failed to extract node report.";
      toast.error(msg, { id: toastId });
    }
  };

  const exportCSV = () => {
    const header = ["Hostname", "Node ID", "IP Address", "OS", "Status", "Group", "Agent Version", "CPU %", "RAM %", "Disk %", "Uptime", "Last Sync"];
    const lines: any[] = [header];
    sortedNodes.forEach((n: any) => {
      lines.push([
        n.hostname || "", n.id || "", n.ip_address || "", n.os_type || "",
        (nodeState(n) === "online" ? "ONLINE" : "OFFLINE"), tags[n.id] || "",
        n.agent_version || "legacy",
        nodeState(n) === "online" ? (n.cpu_usage ?? n.cpu ?? "—") : "—",
        nodeState(n) === "online" ? (n.ram_usage ?? n.ram ?? "—") : "—",
        nodeState(n) === "online" ? (n.disk_usage ?? n.disk ?? "—") : "—",
        n.uptime || "", n.last_heartbeat || ""
      ]);
    });
    const csv = lines.map(r => r.map((c: any) => `"${String(c).replace(/"/g, '""')}"`).join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    const d = new Date();
    const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
    link.setAttribute("download", `server-doctor-fleet-${stamp}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
    toast.success(`Fleet CSV exported (${sortedNodes.length} nodes)`);
  };

  const exactId = new URLSearchParams(location.search).get("node_id");
  const filteredNodes = nodes.filter((node: any) => {
    const q = search.trim().toLowerCase();
    const matchesSearch = exactId && search === exactId ? node.id === exactId : !q ||
      (node.hostname || "").toLowerCase().includes(q) ||
      (node.ip_address || "").toLowerCase().includes(q) ||
      (node.id || "").toLowerCase().includes(q) ||
      (tags[node.id] || "").toLowerCase().includes(q);
    // Phase 4: filter on the derived liveness state (online / stale /
    // unknown / offline) from last-seen timestamps, never on a stale
    // is_online flag alone. A node that stops reporting is STALE,
    // then UNKNOWN — it never shows as ONLINE.

    // Display rule: stale/unknown IS offline on screen, so the
    // OFFLINE filter must include them (never hide a silent node).
    const matchesStatus = statusFilter === 'ALL' || (statusFilter === 'ONLINE' ? nodeState(node) === 'online' : nodeState(node) !== 'online');
    const matchesOs = osFilter === 'ALL' || (node.os_type || "").toUpperCase().includes(osFilter);
    const nodeTag = tags[node.id] || "";
    const matchesGroup = groupFilter === 'ALL' || (groupFilter === 'UNTAGGED' ? !nodeTag : nodeTag === groupFilter);
    return matchesSearch && matchesStatus && matchesOs && matchesGroup;
  });

  const sortedNodes = [...filteredNodes].sort((a: any, b: any) => {
    let va: any, vb: any;
    switch (sortKey) {
      case 'cpu': va = a.cpu_usage ?? a.cpu ?? 0; vb = b.cpu_usage ?? b.cpu ?? 0; break;
      case 'ram': va = a.ram_usage ?? a.ram ?? 0; vb = b.ram_usage ?? b.ram ?? 0; break;
      case 'disk': va = a.disk_usage ?? a.disk ?? 0; vb = b.disk_usage ?? b.disk ?? 0; break;
      // Phase 4: sort by derived liveness rank — online first, then
      // stale, unknown, offline last — so silent nodes never sort
      // above healthy ones.
      case 'status': { const _rank = (s: string) => ({ online: 4, reporting_late: 3, unreachable: 2, unknown: 1, clock_error: 0, offline: 0 } as any)[(s || '').toLowerCase()] ?? 0; va = _rank(nodeState(a)); vb = _rank(nodeState(b)); break; }
      case 'sync': va = new Date(a.last_heartbeat || 0).getTime(); vb = new Date(b.last_heartbeat || 0).getTime(); break;
      default: va = (a.hostname || "").toLowerCase(); vb = (b.hostname || "").toLowerCase();
    }
    if (va < vb) return sortDir === 'asc' ? -1 : 1;
    if (va > vb) return sortDir === 'asc' ? 1 : -1;
    return 0;
  });

  const groupList = Array.from(new Set(Object.values(tags))).sort();

  useEffect(() => { setPage(1); }, [search, statusFilter, osFilter, groupFilter]);

  // Drop selections for nodes that no longer exist (deleted elsewhere),
  // so bulk actions never target ghosts.
  useEffect(() => {
    setSelectedIds(prev => {
      if (prev.size === 0) return prev;
      const alive = new Set(nodes.map((n: any) => n.id));
      const next = new Set(Array.from(prev).filter(id => alive.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [nodes]);

  const totalPages = Math.max(1, Math.ceil(sortedNodes.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedNodes = sortedNodes.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  const isNodeCritical = (node: any) => {
    // Phase 4: only a node with fresh data can be HIGH LOAD. A stale
    // or unknown node shows its liveness state, never a load badge
    // computed from old numbers.
    const _state = nodeState(node);
    if (_state !== 'online') return false;
    const cpu = node.cpu_usage ?? node.cpu ?? 0;
    const ram = node.ram_usage ?? node.ram ?? 0;
    const disk = node.disk_usage ?? node.disk ?? 0;
    return isCritical(cpu, ram, disk);
  };

  const isDeleteAction = currentAction.type === 'DELETE';
  const updateAvailableCount = nodes.filter((n: any) => n.update_available).length;
  const selectedUpdateCount = nodes.filter((n: any) => selectedIds.has(n.id) && n.update_available).length;
  const latestAgentVersion = nodes.find((n: any) => n.latest_agent_version)?.latest_agent_version || "";
  // Update Agents dialog: live vs staged version. The update target
  // is the staged version only when it is newer than the live one.
  const liveAgentVersion = updateStatus?.agent_version || "";
  const stagedRecord = updateStatus?.staged || null;
  const verTuple = (v: string) => String(v || "").split(".").map(x => parseInt(x, 10)).filter(x => !isNaN(x));
  const verGt = (a: string, b: string) => {
    const ta = verTuple(a), tb = verTuple(b);
    for (let i = 0; i < Math.max(ta.length, tb.length); i++) {
      if ((ta[i] || 0) !== (tb[i] || 0)) return (ta[i] || 0) > (tb[i] || 0);
    }
    return false;
  };
  const stagedIsTarget = !!(stagedRecord && liveAgentVersion && verGt(stagedRecord.version, liveAgentVersion));
  const licPct = Math.min(100, Math.round((licUsed / Math.max(1, licEnrollLimit)) * 100));

  return (
    <div className="space-y-2 pb-2 sm:-mx-4 sm:-mt-4 transition-colors duration-500">

      {fetchError && (
        <div className="flex items-center gap-3 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-xl px-5 py-3 text-red-700 dark:text-red-400 transition-colors duration-500">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <p className="text-[10px] font-black uppercase tracking-widest">Sync Offline — cannot reach Server Doctor backend. Retrying automatically...</p>
        </div>
      )}

      {/* 🟢 Search + Filters + Sort + Export */}
      <div className="flex flex-row flex-wrap gap-2 items-center bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 px-2 py-1.5 rounded-xl shadow-sm dark:shadow-none transition-colors duration-500">
        <div className="relative flex-[1_1_140px] min-w-[130px] max-w-[190px]">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-600 dark:text-slate-400" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search hostname, IP, node ID or group..."
            className="w-full bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-md pl-8 pr-7 py-1.5 text-[11px] font-bold text-slate-900 dark:text-white outline-none focus:border-cyan-500/50 transition-colors"
          />
          {search && (
            <button onClick={() => setSearch("")} title="Clear search" aria-label="Clear search" className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-600 hover:text-slate-700 dark:hover:text-white">
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800">
          {(['ALL', 'ONLINE', 'OFFLINE'] as const).map(s => (
            <button key={s} onClick={() => setStatusFilter(s)} className={`px-2 py-1 rounded text-[8px] font-black uppercase tracking-wide transition-all ${statusFilter === s ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm' : 'text-slate-600 hover:text-slate-900 dark:hover:text-white'}`}>
              {s}
            </button>
          ))}
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800">
          {(['ALL', 'LINUX', 'WINDOWS'] as const).map(o => (
            <button key={o} onClick={() => setOsFilter(o)} className={`px-2 py-1 rounded text-[8px] font-black uppercase tracking-wide transition-all ${osFilter === o ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm' : 'text-slate-600 hover:text-slate-900 dark:hover:text-white'}`}>
              {o}
            </button>
          ))}
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800 items-center">
          <select value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)}
            className="bg-transparent text-[8px] font-black uppercase tracking-wide text-slate-600 outline-none px-1 py-1 cursor-pointer dark:[&>option]:bg-slate-900">
            <option value="ALL">ALL GROUPS</option>
            <option value="UNTAGGED">UNTAGGED</option>
            {groupList.map(g => <option key={g} value={g}>{g.toUpperCase()}</option>)}
          </select>
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800 items-center">
          <select value={sortKey} onChange={(e) => setSortKey(e.target.value as any)}
            className="bg-transparent text-[8px] font-black uppercase tracking-wide text-slate-600 outline-none px-1 py-1 cursor-pointer dark:[&>option]:bg-slate-900">
            <option value="name">SORT: NAME</option>
            <option value="cpu">SORT: CPU</option>
            <option value="ram">SORT: RAM</option>
            <option value="disk">SORT: DISK</option>
            <option value="status">SORT: STATUS</option>
            <option value="sync">SORT: LAST SYNC</option>
          </select>
          <button onClick={() => setSortDir(d => d === 'asc' ? 'desc' : 'asc')} title={sortDir === 'asc' ? 'Sort ascending — click for descending' : 'Sort descending — click for ascending'} aria-label="Toggle sort direction"
            className="p-1.5 text-slate-600 hover:text-cyan-700 dark:hover:text-cyan-400 transition-colors">
            <ArrowUpDown className="h-3.5 w-3.5" />
          </button>
        </div>

        <Button onClick={() => navigate('/agent-setup')} className="h-7 text-[8px] font-black uppercase tracking-wide px-2.5 bg-cyan-700 hover:bg-cyan-800 text-white rounded-lg shadow-sm dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all">
          <Plus className="h-3 w-3 mr-1" /> Add Node
        </Button>

        <Button onClick={exportCSV} variant="outline" className="h-7 text-[8px] font-black uppercase tracking-wide px-2.5 bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-400 hover:text-cyan-700 dark:hover:text-cyan-400 hover:border-cyan-300 dark:hover:border-cyan-500/30 transition-all">
          <Download className="h-3 w-3 mr-1" /> CSV
        </Button>

        {canControlNodes && (
          <Button onClick={openUpdateDialog} disabled={queueingUpdate || loading} variant="outline" title={queueingUpdate ? "Queueing agent update…" : updateAvailableCount === 0 ? `All agents are up to date${latestAgentVersion ? ` (v${latestAgentVersion})` : ""} — open to stage a new version` : `Stage a version, or update ${updateAvailableCount} agent(s) over LAN (no internet required). Offline nodes update on reconnect; up-to-date nodes are skipped.`} className="h-7 text-[8px] font-black uppercase tracking-wide px-2.5 bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-500/10 hover:border-cyan-500/30 transition-all disabled:opacity-40 disabled:cursor-not-allowed">
            {queueingUpdate ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <Zap className="h-3 w-3 mr-1" />}
            {queueingUpdate ? "Queueing…" : "Update Agents"}
            {!queueingUpdate && (
              <span className={`ml-1.5 px-1.5 py-0.5 rounded-full text-[7px] font-black ${updateAvailableCount > 0 ? 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400' : 'bg-slate-100 dark:bg-white/10 text-slate-600 dark:text-slate-400'}`}>
                {loading ? "Checking…" : updateAvailableCount > 0 ? `${updateAvailableCount} available` : "Up to date"}
              </span>
            )}
          </Button>
        )}

        <div className="ml-auto flex items-center gap-2 min-w-0 max-w-full">
          <div className="text-right">
            <div title={`Licensed limit: ${licMax} nodes`} className={`text-[9px] font-black uppercase tracking-widest ${licUsed >= licEnrollLimit ? 'text-red-700' : licWarning ? 'text-amber-700' : 'text-slate-600 dark:text-slate-400'}`}>{licUsed} / {licEnrollLimit} nodes</div>
            {licWarning ? (
              <div className="text-[8px] font-black uppercase tracking-widest text-amber-700 dark:text-amber-500 mt-0.5" title={licWarning}>Near licence limit — plan an upgrade</div>
            ) : licUsed >= licEnrollLimit ? (
              <div className="text-[8px] font-black uppercase tracking-widest text-red-700 dark:text-red-500 mt-0.5">Limit reached — new nodes blocked</div>
            ) : null}
            <div className="h-1 w-16 bg-slate-200 dark:bg-white/10 rounded-full mt-1 overflow-hidden ml-auto">
              <div className={`h-1 rounded-full transition-all ${licUsed >= licEnrollLimit ? 'bg-red-500' : licWarning ? 'bg-amber-500' : 'bg-cyan-500'}`} style={{ width: `${licPct}%` }} />
            </div>
          </div>
        </div>
      </div>

      {/* 🟢 Bulk Action Bar */}
      {selectedIds.size > 0 && (
        <div className="flex flex-wrap items-center gap-2 bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/20 rounded-lg px-3 py-1.5 transition-colors duration-500">
          <span className="text-[9px] font-black text-cyan-700 dark:text-cyan-400 uppercase tracking-widest">{selectedIds.size} node(s) selected</span>
          <div className="flex flex-wrap gap-2 sm:ml-auto min-w-0">
            <Button onClick={() => triggerBulkAction('REBOOT')} disabled={!canControlNodes} className="h-7 text-[8px] font-black uppercase bg-blue-700 hover:bg-blue-800 text-white px-2.5 disabled:opacity-40">
              <RotateCw className="h-3 w-3 mr-1.5" /> Reboot Selected
            </Button>
            <Button onClick={() => triggerBulkAction('POWER OFF')} disabled={!canControlNodes} className="h-7 text-[8px] font-black uppercase bg-orange-700 hover:bg-orange-800 text-white px-2.5 disabled:opacity-40">
              <Power className="h-3 w-3 mr-1.5" /> Power Off Selected
            </Button>
            <Button onClick={openUpdateDialog} disabled={!canControlNodes || queueingUpdate} title={queueingUpdate ? "Queueing agent update…" : selectedUpdateCount === 0 ? "Selected node(s) are already up to date — open to stage a new version" : `Update ${selectedUpdateCount} of ${selectedIds.size} selected node(s); up-to-date nodes are skipped, offline nodes update on reconnect`} className="h-7 text-[8px] font-black uppercase bg-cyan-700 hover:bg-cyan-800 text-white px-2.5 disabled:opacity-40 disabled:cursor-not-allowed">
              {queueingUpdate ? <Loader2 className="h-3 w-3 mr-1.5 animate-spin" /> : <Zap className="h-3 w-3 mr-1.5" />}
              {queueingUpdate ? "Queueing…" : `Update Selected${selectedUpdateCount > 0 ? ` (${selectedUpdateCount})` : " (up to date)"}`}
            </Button>
            <Button onClick={() => setSelectedIds(new Set(pagedNodes.map((n: any) => n.id)))} variant="outline" className="h-7 text-[8px] font-black uppercase px-4" title="Select all nodes on this page">
              Select Page
            </Button>
            <Button onClick={() => setSelectedIds(new Set())} variant="outline" className="h-7 text-[8px] font-black uppercase px-4">
              Clear
            </Button>
          </div>
        </div>
      )}




      {/* 🟢 Loading Skeleton */}
      {loading && (
        <div className="space-y-1.5">
          {[1, 2, 3].map(i => (
            <div key={i} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5 h-24 animate-pulse flex items-center gap-4">
              <Loader2 className="h-5 w-5 text-slate-600 dark:text-slate-700 animate-spin" />
              <span className="text-[10px] font-black text-slate-600 dark:text-slate-700 uppercase tracking-widest">Loading fleet data...</span>
            </div>
          ))}
        </div>
      )}

      {/* 🟢 Empty States */}
      {!loading && nodes.length === 0 && (
        <div className="bg-white dark:bg-[#0B1120] border border-dashed border-slate-300 dark:border-slate-700 rounded-2xl p-16 flex flex-col items-center justify-center text-center transition-colors duration-500">
          <Server className="h-10 w-10 text-slate-600 dark:text-slate-700 mb-4" />
          <p className="text-sm font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest mb-1">No Nodes Connected</p>
          <p className="text-[10px] text-slate-600 uppercase tracking-widest mb-6">Install the agent on your first server to begin monitoring</p>
          <Button onClick={() => navigate('/agent-setup')} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl">
            <Plus className="h-3.5 w-3.5 mr-2" /> Add Your First Node
          </Button>
        </div>
      )}

      {!loading && nodes.length > 0 && sortedNodes.length === 0 && (
        <div className="bg-white dark:bg-[#0B1120] border border-dashed border-slate-300 dark:border-slate-700 rounded-2xl p-12 flex flex-col items-center justify-center text-center transition-colors duration-500">
          <Search className="h-8 w-8 text-slate-600 dark:text-slate-700 mb-3" />
          <p className="text-xs font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest">No nodes match your filters</p>
        </div>
      )}

      <div className="space-y-1.5">
        {!loading && pagedNodes.map((node: any) => {
          const critical = isNodeCritical(node);
          // Display rule: derived stale/unknown shows as Offline everywhere.
          const _ds = nodeState(node);
          const _online = _ds === 'online';
          const borderClass = critical
            ? 'border-amber-300 dark:border-amber-500/40'
            : _ds === 'online'
              ? 'border-slate-200 dark:border-white/5 hover:border-cyan-300 dark:hover:border-cyan-500/30'
              : 'border-red-200 dark:border-red-500/20 opacity-80';

          return (
          <div key={node.id} className={`bg-white dark:bg-[#0B1120] border rounded-lg px-3 py-2 flex flex-row flex-wrap items-center gap-x-3 gap-y-1.5 min-w-0 transition-all duration-300 group relative overflow-hidden shadow-sm hover:shadow-md dark:shadow-none ${borderClass}`}>
              <div className="flex items-center gap-2 min-w-0 flex-[1_1_210px]">
                  <input
                    type="checkbox"
                    aria-label={`Select ${node.hostname}`}
                    title={`Select ${node.hostname}`}
                    checked={selectedIds.has(node.id)}
                    onChange={() => toggleSelect(node.id)}
                    className="h-4 w-4 rounded border-slate-300 dark:border-slate-700 accent-cyan-600 cursor-pointer shrink-0"
                  />
                  {/* Phase 4: badge shows ONLINE or OFFLINE only. A node
                      that stops reporting is shown Offline (red) — never
                      green, never a separate stale/unknown label. The
                      reason (last heartbeat) is the hover text. */}
                  <div className={`p-1.5 rounded-lg border shrink-0 transition-colors duration-500 ${_ds === 'online' ? 'bg-green-50 dark:bg-green-500/10 border-green-200 dark:border-green-500/20 text-green-700 dark:text-green-400' : 'bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/20 text-red-700 dark:text-red-400'}`}>
                      <Server className="h-4 w-4" />
                  </div>
                  <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                          <h3 className="text-xs font-black break-all min-w-0 text-slate-900 dark:text-white uppercase italic transition-colors duration-500">
                            <Link className="hover:underline" to={`/servers?node_id=${encodeURIComponent(node.id)}`}>{node.hostname}</Link>
                          </h3>
                          <Badge title={node.state_reason || ''} className={`text-[7px] font-black uppercase transition-colors duration-500 ${_ds === 'online' ? 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400' : _ds === 'reporting_late' ? 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400' : 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400'}`}>
                              {_ds === 'online' ? 'ONLINE' : _ds === 'reporting_late' ? 'REPORTING LATE' : _ds === 'unreachable' ? 'UNREACHABLE' : _ds === 'clock_error' ? 'CLOCK ERROR' : 'UNKNOWN'}
                          </Badge>
                          <Badge className="text-[7px] font-black uppercase bg-slate-100 dark:bg-white/10 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-white/10">
                              {node.agent_version ? `v${node.agent_version}` : 'legacy agent'}
                          </Badge>
                          {node.update_available && (
                            <Badge className="text-[7px] font-black uppercase bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 flex items-center gap-1" title={`Agent update available: ${node.agent_version ? `v${node.agent_version}` : 'legacy'} → v${node.latest_agent_version || latestAgentVersion || 'latest'}${_online ? '' : ' (offline — will update on reconnect)'}`}>
                              <DownloadCloud className="h-2.5 w-2.5" /> Update available{node.latest_agent_version ? ` → v${node.latest_agent_version}` : ''}
                            </Badge>
                          )}
                          {node.update_status?.state && (
                            <Badge
                              title={[node.update_status.message, node.update_status.at ? new Date(node.update_status.at).toLocaleString() : ''].filter(Boolean).join(' — ')}
                              className={`text-[7px] font-black uppercase flex items-center gap-1 ${node.update_status.state === 'done' ? 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400' : node.update_status.state === 'failed' ? 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400' : 'bg-cyan-100 dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400'}`}>
                              {node.update_status.state === 'queued' && <Loader2 className="h-2.5 w-2.5 animate-spin" />}
                              {node.update_status.state === 'done' ? `Updated${node.update_status.target_version ? ` to v${node.update_status.target_version}` : ''}`
                                : node.update_status.state === 'failed' ? 'Update failed'
                                : `Update queued${node.update_status.target_version ? ` → v${node.update_status.target_version}` : ''}${_online ? '' : ' (on reconnect)'}`}
                            </Badge>
                          )}
                          {(node.active_installs || 0) > 1 && (
                            <Badge className="text-[7px] font-black uppercase bg-orange-100 dark:bg-orange-500/20 text-orange-700 dark:text-orange-400 flex items-center gap-1" title={`${node.active_installs} active agent installs detected - possible duplicate agents`}>
                              <AlertTriangle className="h-2.5 w-2.5" /> {node.active_installs} AGENTS
                            </Badge>
                          )}
                          {critical && (
                            <Badge className="text-[7px] font-black uppercase bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 flex items-center gap-1">
                              <AlertTriangle className="h-2.5 w-2.5" /> HIGH LOAD
                            </Badge>
                          )}
                      </div>
                      <p className="text-[10px] text-slate-600 font-mono mt-0 flex items-center gap-1.5 transition-colors duration-500">
                        {(node.os_type || "").toLowerCase().includes("win") ? <Monitor className="h-3 w-3" /> : <Terminal className="h-3 w-3" />}
                        {node.ip_address} • {node.os_type}
                      </p>
                      <div className="mt-0.5">
                        {tagEditingId === node.id ? (
                          <input
                            autoFocus
                            value={tagInput}
                            onChange={(e) => setTagInput(e.target.value)}
                            onKeyDown={(e) => { if (e.key === 'Enter') saveTag(node.id); if (e.key === 'Escape') setTagEditingId(null); }}
                            onBlur={() => saveTag(node.id)}
                            placeholder="Group name…"
                            maxLength={64}
                            className="text-[10px] font-bold px-2 py-1 rounded-md border border-cyan-300 dark:border-cyan-500/40 bg-white dark:bg-slate-900 text-slate-900 dark:text-white outline-none w-36"
                          />
                        ) : tags[node.id] ? (
                          <button
                            onClick={() => { if (!canControlNodes) { toast.error("You don't have permission to edit tags."); return; } setTagEditingId(node.id); setTagInput(tags[node.id]); }}
                            className="text-[8px] font-black uppercase tracking-widest px-1.5 py-0.5 rounded bg-cyan-100 dark:bg-cyan-500/15 text-cyan-700 dark:text-cyan-400 border border-cyan-200 dark:border-cyan-500/25 hover:bg-cyan-200 dark:hover:bg-cyan-700/25 transition-colors">
                            {tags[node.id]}
                          </button>
                        ) : canControlNodes ? (
                          <button onClick={() => { setTagEditingId(node.id); setTagInput(""); }}
                            className="text-[8px] font-black uppercase tracking-widest px-1.5 py-0.5 rounded border border-dashed border-slate-300 dark:border-slate-700 text-slate-600 hover:text-cyan-700 dark:hover:text-cyan-400 hover:border-cyan-400 transition-colors">
                            + tag
                          </button>
                        ) : null}
                      </div>
                  </div>
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 flex-[3_1_540px] min-w-0">
              <div className="grid grid-cols-3 gap-3 flex-[1_1_290px] min-w-[250px]">
                  <MetricColumn icon={<Cpu className="h-3 w-3" />} label="CPU" value={_online && (node.cpu_usage ?? node.cpu) != null ? `${node.cpu_usage ?? node.cpu}%` : "—"} percent={_online ? (node.cpu_usage ?? node.cpu ?? 0) : 0} color="bg-cyan-500" />
                  <MetricColumn icon={<Database className="h-3 w-3" />} label="RAM" value={_online && (node.ram_usage ?? node.ram) != null ? `${node.ram_usage ?? node.ram}%` : "—"} percent={_online ? (node.ram_usage ?? node.ram ?? 0) : 0} color="bg-purple-500" />
                  <MetricColumn icon={<HardDrive className="h-3 w-3" />} label="DISK" value={_online && (node.disk_usage ?? node.disk) != null ? `${node.disk_usage ?? node.disk}%` : "—"} percent={_online ? (node.disk_usage ?? node.disk ?? 0) : 0} color="bg-emerald-500" />
              </div>

              <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                  <div className="text-left min-w-[92px] leading-tight">
                      <p className="text-[9px] font-black text-slate-600 dark:text-slate-600 uppercase transition-colors duration-500">
                        <Clock className="inline-block h-2.5 w-2.5 mr-0.5" />
                        UPTIME: <span className="text-slate-700 dark:text-slate-300 ml-1 transition-colors duration-500">{_online ? (node.uptime || "—") : "OFFLINE"}</span>
                      </p>
                      <p className="text-[9px] font-black text-slate-600 dark:text-slate-600 uppercase transition-colors duration-500">Last Sync</p>
                      <p className={`text-[11px] font-bold font-mono transition-colors duration-500 ${_online ? 'text-cyan-700 dark:text-cyan-500' : 'text-red-700 dark:text-red-500'}`}>
                        {formatRelativeTime(node.last_heartbeat)}
                      </p>
                  </div>

                  <Button onClick={() => openAnalytics(node)} title={`View ${node.hostname} graph`} aria-label={`View ${node.hostname} graph`} variant="outline" className="h-7 text-[8px] font-black uppercase tracking-wide bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-400 hover:bg-purple-50 hover:border-purple-200 dark:hover:bg-purple-500/10 dark:hover:border-purple-500/30 hover:text-purple-700 dark:hover:text-purple-400 px-2 transition-all duration-300 shadow-sm dark:shadow-none">
                      <LineChart className="h-3 w-3 mr-1" /> Graph
                  </Button>
                  <Button onClick={() => triggerAction('UPDATE AGENTS', node.id, node.hostname)} disabled={!canControlNodes || !node.update_available || queueingUpdate} title={!canControlNodes ? "You don't have permission to control nodes" : node.update_available ? `Update ${node.hostname} agent${node.latest_agent_version ? ` to v${node.latest_agent_version}` : ''}${_online ? '' : ' — offline, updates on reconnect'}` : `Agent is up to date${node.agent_version ? ` (v${node.agent_version})` : ''}`} aria-label={`Update ${node.hostname} agent`} variant="outline" className={`h-7 text-[8px] font-black uppercase tracking-wide px-2 transition-all duration-300 shadow-sm dark:shadow-none bg-white dark:bg-transparent ${canControlNodes && node.update_available && !queueingUpdate ? 'border-slate-200 dark:border-white/10 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-50 hover:border-cyan-200 dark:hover:bg-cyan-500/10 dark:hover:border-cyan-500/30' : 'border-slate-100 dark:border-white/5 text-slate-600 dark:text-slate-700 cursor-not-allowed'}`}>
                      {canControlNodes ? <Zap className="h-3 w-3 mr-1" /> : <Lock className="h-3 w-3 mr-1" />} Update
                  </Button>
                  <Button onClick={() => triggerAction('REBOOT', node.id, node.hostname)} disabled={!_online || !canControlNodes} title={!canControlNodes ? "You don't have permission to control nodes" : !_online ? "Node is offline" : `Reboot ${node.hostname}`} aria-label={`Reboot ${node.hostname}`} variant="outline" className={`h-7 text-[8px] font-black uppercase tracking-wide px-2 transition-all duration-300 shadow-sm dark:shadow-none bg-white dark:bg-transparent ${_online && canControlNodes ? 'border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-400 hover:bg-blue-50 hover:border-blue-200 dark:hover:bg-blue-500/10 dark:hover:border-blue-500/30 hover:text-blue-700 dark:hover:text-blue-400' : 'border-slate-100 dark:border-white/5 text-slate-600 dark:text-slate-700 cursor-not-allowed'}`}>
                      {canControlNodes ? <RotateCw className="h-3 w-3 mr-1" /> : <Lock className="h-3 w-3 mr-1" />} Reboot
                  </Button>
                  <Button onClick={() => triggerAction('POWER OFF', node.id, node.hostname)} disabled={!_online || !canControlNodes} title={!canControlNodes ? "You don't have permission to control nodes" : !_online ? "Node is offline" : `Power off ${node.hostname}`} aria-label={`Power off ${node.hostname}`} variant="outline" className={`h-7 text-[8px] font-black uppercase tracking-wide px-2 transition-all duration-300 shadow-sm dark:shadow-none bg-white dark:bg-transparent ${_online && canControlNodes ? 'border-slate-200 dark:border-white/10 text-slate-600 dark:text-slate-400 hover:bg-orange-50 hover:border-orange-200 dark:hover:bg-orange-500/10 dark:hover:border-orange-500/30 hover:text-orange-700 dark:hover:text-orange-400' : 'border-slate-100 dark:border-white/5 text-slate-600 dark:text-slate-700 cursor-not-allowed'}`}>
                      {canControlNodes ? <Power className="h-3 w-3 mr-1" /> : <Lock className="h-3 w-3 mr-1" />} Power
                  </Button>
                  <Button onClick={() => triggerAction('DELETE', node.id, node.hostname)} disabled={!canControlNodes} title={!canControlNodes ? "You don't have permission to control nodes" : `Delete ${node.hostname}`} aria-label={`Delete ${node.hostname}`} variant="destructive" className="h-7 text-[8px] font-black uppercase tracking-wide bg-red-50 dark:bg-red-600/10 text-red-700 dark:text-red-500 border border-red-200 dark:border-red-600/20 hover:bg-red-600 hover:text-white px-2 transition-all duration-300 shadow-sm dark:shadow-none disabled:opacity-40 disabled:cursor-not-allowed">
                      {canControlNodes ? <Trash2 className="h-3 w-3 mr-1" /> : <Lock className="h-3 w-3 mr-1" />} Delete
                  </Button>
              </div>
              </div>
          </div>
        )})}
      </div>

      {!loading && totalPages > 1 && (
        <div className="flex items-center justify-center gap-3 pt-2">
          <Button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={safePage <= 1} variant="outline" className="h-8 text-[10px] font-black uppercase tracking-widest px-2.5 disabled:opacity-40">
            Prev
          </Button>
          <span className="text-[10px] font-black uppercase tracking-widest text-slate-600">
            Page {safePage} / {totalPages}
          </span>
          <Button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={safePage >= totalPages} variant="outline" className="h-8 text-[10px] font-black uppercase tracking-widest px-2.5 disabled:opacity-40">
            Next
          </Button>
        </div>
      )}

      <Dialog open={analyticsOpen} onOpenChange={setAnalyticsOpen}>
        <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white shadow-2xl max-w-4xl transition-colors duration-500">
          <DialogHeader className="flex flex-row justify-between items-center border-b border-slate-200 dark:border-white/5 pb-4 transition-colors duration-500">
            <div>
              <DialogTitle className="uppercase italic font-black text-xl flex items-center gap-3 transition-colors duration-500">
                <Activity className="h-6 w-6 text-cyan-700 dark:text-cyan-400" /> {selectedNode?.hostname} Analytics
              </DialogTitle>
              <p className="text-[10px] text-slate-600 uppercase tracking-widest mt-1 transition-colors duration-500">Deep Dive Node Telemetry</p>
            </div>

            <div className="flex items-center gap-3 mr-6">
              <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                {[ { id: 'live', label: 'LIVE' }, { id: '24h', label: '24 HOURS' }, { id: '7d', label: '7 DAYS' }, { id: '30d', label: '1 MONTH' } ].map((tab) => (
                  <button key={tab.id} onClick={() => setTimeRange(tab.id)}
                    className={`px-4 py-1.5 rounded-lg text-[9px] font-black tracking-widest transition-all duration-300 ${
                      timeRange === tab.id ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 border border-slate-200 dark:border-cyan-500/30 shadow-sm dark:shadow-none' : 'text-slate-600 hover:text-slate-900 dark:hover:text-white border border-transparent'
                    }`}
                  > {tab.label} </button>
                ))}
              </div>

              <button onClick={downloadNodeReport} disabled={!canDownloadNodeReport} title={canDownloadNodeReport ? "Download node report (CSV)" : "You don't have permission to download this report"} aria-label="Download node report" className="p-2 bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-white/5 rounded-xl hover:bg-cyan-50 dark:hover:bg-cyan-700/20 hover:border-cyan-200 dark:hover:border-cyan-500/30 transition-all duration-300 text-slate-600 dark:text-slate-400 hover:text-cyan-700 dark:hover:text-cyan-400 shadow-sm dark:shadow-none disabled:opacity-40 disabled:cursor-not-allowed">
                 {canDownloadNodeReport ? <DownloadCloud className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
              </button>
            </div>

          </DialogHeader>
          <div className="h-[300px] w-full mt-4">
            {(!nodeGraphData || nodeGraphData.length === 0) ? (
              <div className="h-full flex flex-col items-center justify-center text-center">
                <LineChart className="h-8 w-8 text-slate-600 dark:text-slate-700 mb-3" />
                <p className="text-xs font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest">No graph data for this period</p>
                <p className="text-[10px] text-slate-600 uppercase tracking-widest mt-1">Data appears once the agent reports metrics</p>
              </div>
            ) : (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={nodeGraphData}>
                <defs>
                  <linearGradient id="cpuNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4}/><stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/></linearGradient>
                  <linearGradient id="ramNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#a855f7" stopOpacity={0.4}/><stop offset="95%" stopColor="#a855f7" stopOpacity={0}/></linearGradient>
                  <linearGradient id="diskNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#10b981" stopOpacity={0.4}/><stop offset="95%" stopColor="#10b981" stopOpacity={0}/></linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={isDark ? "#ffffff05" : "#00000010"} vertical={false} />
                <XAxis dataKey="time" stroke={isDark ? "#475569" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} />
                <YAxis domain={[0, 100]} stroke={isDark ? "#475569" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} unit="%" />
                <Tooltip contentStyle={{ backgroundColor: isDark ? '#020617' : '#ffffff', border: isDark ? '1px solid #1e293b' : '1px solid #e2e8f0', borderRadius: '12px', color: isDark ? '#fff' : '#0f172a', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1)' }} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: '11px', fontWeight: 'bold', color: isDark ? '#94a3b8' : '#475569' }} />
                <Area type="monotone" dataKey="cpu" name="CPU Usage" stroke="#06b6d4" strokeWidth={2} fill="url(#cpuNode)" />
                <Area type="monotone" dataKey="ram" name="RAM Usage" stroke="#a855f7" strokeWidth={2} fill="url(#ramNode)" />
                <Area type="monotone" dataKey="disk" name="Disk Usage" stroke="#10b981" strokeWidth={2} fill="url(#diskNode)" />
              </AreaChart>
            </ResponsiveContainer>
            )}
          </div>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent className="bg-white dark:bg-slate-950 border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white shadow-xl transition-colors duration-500">
          <AlertDialogHeader>
            <AlertDialogTitle className="font-extrabold flex items-center gap-2 text-slate-900 dark:text-white text-base pb-3 border-b border-slate-200 dark:border-white/10">
              <AlertTriangle className={`h-5 w-5 ${isDeleteAction ? 'text-red-700 dark:text-red-500' : 'text-amber-700'}`} />
              {isDeleteAction ? 'Delete node' : currentAction.type === 'UPDATE AGENTS' ? 'Update agents' : `${currentAction.type.charAt(0)}${currentAction.type.slice(1).toLowerCase()} node`}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-slate-600 dark:text-slate-400 pt-2 leading-relaxed">
              {isDeleteAction ? (
                <>This will permanently remove <span className="font-semibold text-slate-900 dark:text-white">{currentAction.hostname}</span> from Server Doctor.</>
              ) : currentAction.type === 'UPDATE AGENTS' ? (
                <>This will queue an agent update{latestAgentVersion ? <> to <span className="font-semibold text-slate-900 dark:text-white">v{latestAgentVersion}</span></> : null} for <span className="font-semibold text-slate-900 dark:text-white">{currentAction.hostname}</span> over LAN
                {currentAction.nodeId === 'BULK'
                  ? <> — {selectedUpdateCount} of {selectedIds.size} selected node(s) have an update available</>
                  : currentAction.nodeId === 'ALL'
                    ? <> — {updateAvailableCount} of {nodes.length} node(s) have an update available</>
                    : null}.
                Nodes already on the latest version are skipped, nodes with an update already queued are not queued twice, and offline nodes stay pending and update automatically when they reconnect. The agent verifies the checksum before installing and keeps its current version if anything does not match.</>
              ) : (
                <>This will {currentAction.type.toLowerCase()} <span className="font-semibold text-slate-900 dark:text-white">{currentAction.hostname}</span>. The node may be briefly unreachable.</>
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>

          {isDeleteAction && (
            <p className="text-[11px] leading-snug text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-white/5 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2.5">
              <span className="font-black uppercase tracking-widest text-[10px] text-slate-700 dark:text-slate-300">
                Agent will be uninstalled automatically
              </span>
              <br />
              Stops the service and removes agent files from this node. If the node is
              offline, the uninstall is queued and runs when it reconnects.
            </p>
          )}
          <AlertDialogFooter className="mt-4">
            <AlertDialogCancel className="font-semibold">Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={executeAction} disabled={currentAction.type === 'UPDATE AGENTS' && queueingUpdate} className={`${isDeleteAction ? 'bg-red-600 hover:bg-red-700' : 'bg-cyan-700 hover:bg-cyan-800'} text-white font-semibold`}>{isDeleteAction ? 'Delete node' : currentAction.type === 'UPDATE AGENTS' ? 'Update agents' : currentAction.type.charAt(0) + currentAction.type.slice(1).toLowerCase()}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Update Agents dialog: stage a version, then update the
          selected nodes or all nodes. Selecting nodes and pressing
          update is the admin's explicit action — no opt-in step.
          Checksum verification, rollback on mismatch, offline
          queueing and same-version skip all stay in force. */}
      <Dialog open={updateDialogOpen} onOpenChange={setUpdateDialogOpen}>
        <DialogContent className="bg-white dark:bg-slate-950 border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white shadow-xl max-w-lg transition-colors duration-500">
          <DialogHeader>
            <DialogTitle className="font-extrabold flex items-center gap-2 text-slate-900 dark:text-white text-base pb-3 border-b border-slate-200 dark:border-white/10">
              <Zap className="h-5 w-5 text-cyan-700 dark:text-cyan-400" /> Update agents
            </DialogTitle>
          </DialogHeader>

          <div className="space-y-4 pt-1">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-lg border border-slate-200 dark:border-white/10 px-3 py-2.5">
                <div className="text-[9px] font-black uppercase tracking-widest text-slate-600 dark:text-slate-400">Live agent version</div>
                <div className="text-lg font-black mt-0.5">{liveAgentVersion ? `v${liveAgentVersion}` : "—"}</div>
                <div className="text-[10px] text-slate-600 dark:text-slate-400">Fresh installs use this version.</div>
              </div>
              <div className="rounded-lg border border-slate-200 dark:border-white/10 px-3 py-2.5">
                <div className="text-[9px] font-black uppercase tracking-widest text-slate-600 dark:text-slate-400">Staged version</div>
                <div className="text-lg font-black mt-0.5">{stagedRecord ? `v${stagedRecord.version}` : "None"}</div>
                <div className="text-[10px] text-slate-600 dark:text-slate-400">
                  {stagedRecord
                    ? stagedIsTarget
                      ? "Update target — nodes download this pinned package."
                      : "Not newer than the live version, so updates target the live version."
                    : "Stage a version below to make it the update target."}
                </div>
              </div>
            </div>

            <div>
              <label htmlFor="stage-version" className="text-[9px] font-black uppercase tracking-widest text-slate-600 dark:text-slate-400">Stage a new version</label>
              <div className="flex gap-2 mt-1.5">
                <input
                  id="stage-version"
                  value={stageVersionInput}
                  onChange={(e) => setStageVersionInput(e.target.value)}
                  onKeyDown={(e) => { if (e.key === 'Enter') stageAgentVersion(); }}
                  placeholder="e.g. 1.2"
                  disabled={staging}
                  className="flex-1 min-w-0 bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-md px-3 py-2 text-xs font-bold text-slate-900 dark:text-white outline-none focus:border-cyan-500/50 transition-colors disabled:opacity-40"
                />
                <Button onClick={stageAgentVersion} disabled={staging || !stageVersionInput.trim()} variant="outline" className="h-9 text-[10px] font-black uppercase tracking-wide px-3 border-slate-200 dark:border-white/10 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-500/10 hover:border-cyan-500/30 disabled:opacity-40 disabled:cursor-not-allowed">
                  {staging ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> : null}
                  Stage version
                </Button>
              </div>
              <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-1.5 leading-snug">
                Staging pins the current agent as that version with its checksum. Stage a version newer than the live one, then update the nodes below — each agent verifies the checksum before installing and keeps its current version if anything does not match.
              </p>
            </div>

            <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-snug bg-slate-50 dark:bg-white/5 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2.5">
              {updateAvailableCount > 0
                ? <><span className="font-semibold text-slate-900 dark:text-white">{updateAvailableCount} of {nodes.length} node(s)</span> have an update available{latestAgentVersion ? <> to <span className="font-semibold text-slate-900 dark:text-white">v{latestAgentVersion}</span></> : null}. </>
                : <>All agents are up to date{latestAgentVersion ? <> on <span className="font-semibold text-slate-900 dark:text-white">v{latestAgentVersion}</span></> : null}. </>}
              Nodes already on the latest version are skipped, an update already queued is never queued twice, and offline nodes stay pending and update automatically when they reconnect.
            </p>
          </div>

          <div className="flex flex-wrap justify-end gap-2 mt-2">
            <Button onClick={() => setUpdateDialogOpen(false)} variant="outline" className="h-9 text-[10px] font-black uppercase tracking-wide px-3">
              Close
            </Button>
            {selectedIds.size > 0 && (
              <Button onClick={() => runDialogUpdate(Array.from(selectedIds))} disabled={queueingUpdate || selectedUpdateCount === 0} title={selectedUpdateCount === 0 ? "Selected node(s) are already up to date" : `Update ${selectedUpdateCount} of ${selectedIds.size} selected node(s)`} className="h-9 text-[10px] font-black uppercase tracking-wide px-3 bg-cyan-700 hover:bg-cyan-800 text-white disabled:opacity-40 disabled:cursor-not-allowed">
                {queueingUpdate ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> : <Zap className="h-3.5 w-3.5 mr-1.5" />}
                Update selected ({selectedUpdateCount} of {selectedIds.size})
              </Button>
            )}
            <Button onClick={() => runDialogUpdate(null)} disabled={queueingUpdate || updateAvailableCount === 0} title={updateAvailableCount === 0 ? "All agents are up to date" : `Update all ${updateAvailableCount} node(s) with an update available`} className="h-9 text-[10px] font-black uppercase tracking-wide px-3 bg-cyan-700 hover:bg-cyan-800 text-white disabled:opacity-40 disabled:cursor-not-allowed">
              {queueingUpdate ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> : <Zap className="h-3.5 w-3.5 mr-1.5" />}
              Update all ({updateAvailableCount} available)
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function MetricColumn({ icon, label, value, percent, color }: any) {
    return (
        <div className="flex-1 min-w-0 space-y-1">
            <div className="flex justify-between items-start">
                <span className="flex items-center gap-1 text-[9px] font-black uppercase text-slate-600 tracking-wide transition-colors duration-500">{icon} {label}</span>
                <div className="text-right flex flex-col">
                    <span className="text-slate-900 dark:text-white font-mono text-[11px] font-bold transition-colors duration-500">{value}</span>
                </div>
            </div>
            <div className="h-1 w-full bg-slate-100 dark:bg-slate-900 rounded-full overflow-hidden border border-slate-200 dark:border-white/[0.02] transition-colors duration-500">
                <div className={`h-full ${color} rounded-full transition-all duration-1000`} style={{ width: `${percent}%` }}></div>
            </div>
        </div>
    )
}
