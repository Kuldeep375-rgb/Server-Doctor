import { useEffect, useState, useRef } from "react";
import axios from "axios";
import { useNavigate, useLocation } from "react-router-dom";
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

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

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

  // 🟢 License usage meter & 30d uptime map
  const [licUsed, setLicUsed] = useState(0);
  const [licMax, setLicMax] = useState(1);
  const [uptimes, setUptimes] = useState<Record<string, number>>({});



  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  // Pagination (100-node scale)
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 20;

  const [confirmOpen, setConfirmOpen] = useState(false);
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

  const fetchSeqRef = useRef(0);

  const fetchNodes = async () => {
    const seq = ++fetchSeqRef.current;
    try {
      const response = await axios.get(`${API_BASE}/api/v1/nodes`, { headers: authHeaders(), timeout: 12000 });
      if (seq !== fetchSeqRef.current) return;
      setNodes(response.data);
      try { sessionStorage.setItem('sd_nodes_cache', JSON.stringify(response.data)); } catch {}
      setFetchError(false);
    } catch (error) {
      if (seq !== fetchSeqRef.current) return;
      console.error("Server Doctor Sync Offline!", error);
      setFetchError(true);
    } finally {
      if (seq === fetchSeqRef.current) setLoading(false);
    }
  };

  const fetchTags = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/fleet/tags`, { headers: authHeaders(), timeout: 12000 });
      setTags(res.data.tags || {});
    } catch (e) { /* tags optional — chupchaap empty rakho */ }
  };

  const fetchLicenseUsage = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/fleet/license-usage`, { headers: authHeaders(), timeout: 12000 });
      setLicUsed(res.data.used || 0);
      setLicMax(res.data.max_nodes || 1);
    } catch (e) { /* meter optional */ }
  };

  const fetchUptimes = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/nodes/fleet/uptimes`, { headers: authHeaders(), timeout: 12000 });
      if (res.data && res.data.uptimes) setUptimes(res.data.uptimes);
    } catch (e) { /* uptimes optional */ }
  };

  const upgradeFleetAgents = async (onlySelected = false) => {
    if (!canControlNodes) {
      toast.error("You don't have permission to control nodes.");
      return;
    }
    try {
      if (onlySelected && selectedIds.size > 0) {
        const ids = Array.from(selectedIds);
        await Promise.all(ids.map(id => axios.post(`${API_BASE}/api/v1/nodes/${id}/upgrade-agent`, {}, { headers: authHeaders() })));
        toast.success(`LAN Agent Update queued for ${ids.length} selected node(s)`);
        setSelectedIds(new Set());
      } else {
        const res = await axios.post(`${API_BASE}/api/v1/nodes/fleet/upgrade-agents`, {}, { headers: authHeaders() });
        toast.success(`LAN Agent Update queued for ${res.data.queued ?? "all"} online node(s)`);
      }
    } catch {
      toast.error("Failed to queue LAN agent update");
    }
  };

  // Dashboard & Global Search deep-link: /servers?search=<hostname>&status=<ONLINE|OFFLINE>
  useEffect(() => {
    try {
      const params = new URLSearchParams(location.search || window.location.search);
      const _q = params.get('search');
      if (_q !== null) setSearch(_q);
      const _st = (params.get('status') || '').toUpperCase();
      if (_st === 'ONLINE' || _st === 'OFFLINE' || _st === 'ALL') setStatusFilter(_st as any);
    } catch { /* ignore */ }
  }, [location.search]);

  useEffect(() => {
    if (!token && !localStorage.getItem("sd_token") && !localStorage.getItem("token")) return;
    fetchNodes();
    fetchTags();
    fetchLicenseUsage();

    const interval = setInterval(fetchNodes, 3000);
    const licInterval = setInterval(() => { fetchLicenseUsage(); }, 30000);
    return () => { clearInterval(interval); clearInterval(licInterval); };
  }, [token]);

  useEffect(() => {
    if (!analyticsOpen || !selectedNode) return;
    const fetchNodeStats = async () => {
      try {
        const res = await axios.get(`${API_BASE}/api/v1/nodes/${selectedNode.id}/stats?range=${timeRange}`, { headers: authHeaders(), timeout: 12000 });
        setNodeGraphData(prev => {
            if (JSON.stringify(prev) === JSON.stringify(res.data)) return prev;
            return res.data;
        });
      } catch (e) { console.error("Failed to fetch node stats"); }
    };

    fetchNodeStats();

    let interval: any;
    if (timeRange === 'live') interval = setInterval(fetchNodeStats, 5000);

    return () => clearInterval(interval);
  }, [analyticsOpen, selectedNode, timeRange]);

  const formatRelativeTime = (dateString: string) => {
    if (!dateString) return "Never";
    try {
      const date = new Date(dateString);
      if (isNaN(date.getTime())) return "Unknown";
      const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
      if (diffSec < 10) return "Just now";
      if (diffSec < 60) return `${diffSec}s ago`;
      const diffMin = Math.floor(diffSec / 60);
      if (diffMin < 60) return `${diffMin}m ago`;
      const diffHr = Math.floor(diffMin / 60);
      if (diffHr < 24) return `${diffHr}h ago`;
      const diffDay = Math.floor(diffHr / 24);
      return `${diffDay}d ago`;
    } catch (e) { return "Unknown"; }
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
    setSelectedNode(node);
    setTimeRange('live');
    setAnalyticsOpen(true);
  };

  const executeAction = async () => {
    setConfirmOpen(false);

    if (currentAction.type === 'UPDATE AGENTS') {
      if (currentAction.nodeId === 'BULK') {
        await upgradeFleetAgents(true);
      } else {
        await upgradeFleetAgents(false);
      }
      return;
    }

    if (currentAction.type === 'DELETE') {
      const delUrl = `${API_BASE}/api/v1/nodes/${currentAction.nodeId}`;
      const promise = axios.delete(delUrl, { headers: authHeaders(), timeout: 15000 });
      toast.promise(promise, {
          loading: `Decommissioning ${currentAction.hostname}...`,
          success: () => { fetchNodes(); fetchLicenseUsage(); return `Node removed. Agent uninstall dispatched.`; },
          error: `Failed to remove node.`
      });
      return;
    }

    const actionPayload = currentAction.type === 'POWER OFF' ? 'poweroff' : 'reboot';

    if (currentAction.nodeId === 'BULK') {
      const ids = Array.from(selectedIds);
      const promise = Promise.all(ids.map(id => axios.post(`${API_BASE}/api/v1/nodes/${id}/action`, { action: actionPayload }, { headers: authHeaders() })));
      toast.promise(promise, {
          loading: `Transmitting ${currentAction.type} to ${ids.length} nodes...`,
          success: () => { setSelectedIds(new Set()); fetchNodes(); return `Bulk ${currentAction.type} dispatched.`; },
          error: `Some nodes failed to receive the signal.`
      });
      return;
    }

    const promise = axios.post(`${API_BASE}/api/v1/nodes/${currentAction.nodeId}/action`, { action: actionPayload }, { headers: authHeaders() });
    toast.promise(promise, {
        loading: `Transmitting ${currentAction.type} packet...`,
        success: () => { fetchNodes(); return `Node confirmed signal. Executing.`; },
        error: `Signal Interrupted. Agent offline.`
    });
  };

  const formatLastSync = (dateString: string) => {
      if (!dateString || dateString === "Never") return "Syncing...";
      try {
          const date = new Date(dateString);
          if (isNaN(date.getTime())) return "Syncing...";
          return date.toLocaleTimeString('en-IN');
      } catch (e) { return "Syncing..."; }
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
        n.is_online ? "ONLINE" : "OFFLINE", tags[n.id] || "",
        n.agent_version || "legacy",
        n.is_online ? (n.cpu_usage ?? n.cpu ?? 0) : 0,
        n.is_online ? (n.ram_usage ?? n.ram ?? 0) : 0,
        n.is_online ? (n.disk_usage ?? n.disk ?? 0) : 0,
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

  const filteredNodes = nodes.filter((node: any) => {
    const q = search.toLowerCase();
    const matchesSearch = !search ||
      (node.hostname || "").toLowerCase().includes(q) ||
      (node.ip_address || "").toLowerCase().includes(q) ||
      (node.id || "").toLowerCase().includes(q) ||
      (tags[node.id] || "").toLowerCase().includes(q);
    const matchesStatus = statusFilter === 'ALL' || (statusFilter === 'ONLINE' && node.is_online) || (statusFilter === 'OFFLINE' && !node.is_online);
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
      case 'status': va = a.is_online ? 1 : 0; vb = b.is_online ? 1 : 0; break;
      case 'sync': va = new Date(a.last_heartbeat || 0).getTime(); vb = new Date(b.last_heartbeat || 0).getTime(); break;
      default: va = (a.hostname || "").toLowerCase(); vb = (b.hostname || "").toLowerCase();
    }
    if (va < vb) return sortDir === 'asc' ? -1 : 1;
    if (va > vb) return sortDir === 'asc' ? 1 : -1;
    return 0;
  });

  const groupList = Array.from(new Set(Object.values(tags))).sort();

  useEffect(() => { setPage(1); }, [search, statusFilter, osFilter, groupFilter]);

  const totalPages = Math.max(1, Math.ceil(sortedNodes.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedNodes = sortedNodes.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  const isNodeCritical = (node: any) => {
    if (!node.is_online) return false;
    const cpu = node.cpu_usage || node.cpu || 0;
    const ram = node.ram_usage || node.ram || 0;
    const disk = node.disk_usage || node.disk || 0;
    return isCritical(cpu, ram, disk);
  };

  const isDeleteAction = currentAction.type === 'DELETE';
  const licPct = Math.min(100, Math.round((licUsed / Math.max(1, licMax)) * 100));

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">

      {fetchError && (
        <div className="flex items-center gap-3 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-xl px-5 py-3 text-red-700 dark:text-red-400 transition-colors duration-500">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <p className="text-[10px] font-black uppercase tracking-widest">Sync Offline — cannot reach Server Doctor backend. Retrying automatically...</p>
        </div>
      )}

      {/* 🟢 Search + Filters + Sort + Export */}
      <div className="flex flex-col lg:flex-row flex-wrap gap-3 items-start lg:items-center bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-4 rounded-2xl shadow-sm dark:shadow-none transition-colors duration-500">
        <div className="relative flex-1 w-full lg:max-w-xs">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search hostname, IP, node ID or group..."
            className="w-full bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-lg pl-9 pr-8 py-2 text-xs font-bold text-slate-900 dark:text-white outline-none focus:border-cyan-500/50 transition-colors"
          />
          {search && (
            <button onClick={() => setSearch("")} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-white">
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800">
          {(['ALL', 'ONLINE', 'OFFLINE'] as const).map(s => (
            <button key={s} onClick={() => setStatusFilter(s)} className={`px-3 py-1.5 rounded-md text-[9px] font-black uppercase tracking-widest transition-all ${statusFilter === s ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm' : 'text-slate-500 hover:text-slate-900 dark:hover:text-white'}`}>
              {s}
            </button>
          ))}
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800">
          {(['ALL', 'LINUX', 'WINDOWS'] as const).map(o => (
            <button key={o} onClick={() => setOsFilter(o)} className={`px-3 py-1.5 rounded-md text-[9px] font-black uppercase tracking-widest transition-all ${osFilter === o ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm' : 'text-slate-500 hover:text-slate-900 dark:hover:text-white'}`}>
              {o}
            </button>
          ))}
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800 items-center">
          <select value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)}
            className="bg-transparent text-[9px] font-black uppercase tracking-widest text-slate-500 outline-none px-2 py-1.5 cursor-pointer dark:[&>option]:bg-slate-900">
            <option value="ALL">ALL GROUPS</option>
            <option value="UNTAGGED">UNTAGGED</option>
            {groupList.map(g => <option key={g} value={g}>{g.toUpperCase()}</option>)}
          </select>
        </div>

        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800 items-center">
          <select value={sortKey} onChange={(e) => setSortKey(e.target.value as any)}
            className="bg-transparent text-[9px] font-black uppercase tracking-widest text-slate-500 outline-none px-2 py-1.5 cursor-pointer dark:[&>option]:bg-slate-900">
            <option value="name">SORT: NAME</option>
            <option value="cpu">SORT: CPU</option>
            <option value="ram">SORT: RAM</option>
            <option value="disk">SORT: DISK</option>
            <option value="status">SORT: STATUS</option>
            <option value="sync">SORT: LAST SYNC</option>
          </select>
          <button onClick={() => setSortDir(d => d === 'asc' ? 'desc' : 'asc')} title={sortDir === 'asc' ? 'Ascending' : 'Descending'}
            className="p-1.5 text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 transition-colors">
            <ArrowUpDown className="h-3.5 w-3.5" />
          </button>
        </div>

        <Button onClick={() => navigate('/agent-setup')} className="h-9 text-[9px] font-black uppercase tracking-widest px-4 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg shadow-sm dark:shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all">
          <Plus className="h-3.5 w-3.5 mr-1.5" /> Add Node
        </Button>

        <Button onClick={exportCSV} variant="outline" className="h-9 text-[9px] font-black uppercase tracking-widest px-4 bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400 hover:border-cyan-300 dark:hover:border-cyan-500/30 transition-all">
          <Download className="h-3.5 w-3.5 mr-1.5" /> CSV
        </Button>

        {canControlNodes && (
          <Button onClick={() => { if (!canControlNodes) { toast.error("You don't have permission to control nodes."); return; } setCurrentAction({ type: 'UPDATE AGENTS', nodeId: 'ALL', hostname: 'all online nodes' }); setConfirmOpen(true); }} variant="outline" title="Update all online agents over LAN (no internet required)" className="h-9 text-[9px] font-black uppercase tracking-widest px-4 bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-cyan-600 dark:text-cyan-400 hover:bg-cyan-500/10 hover:border-cyan-500/30 transition-all">
            <Zap className="h-3.5 w-3.5 mr-1.5" /> Update Agents
          </Button>
        )}

        <div className="ml-auto flex items-center gap-5">
          <div className="text-right">
            <div className={`text-[9px] font-black uppercase tracking-widest ${licUsed >= licMax ? 'text-red-500' : 'text-slate-400'}`}>{licUsed} / {licMax} licensed</div>
            {licUsed >= licMax && (
              <div className="text-[8px] font-black uppercase tracking-widest text-red-500 mt-0.5">Limit reached — new nodes blocked</div>
            )}
            {/* legacy-auth warning removed per user request */}
            <div className="h-1.5 w-28 bg-slate-200 dark:bg-white/10 rounded-full mt-1 overflow-hidden ml-auto">
              <div className={`h-1.5 rounded-full transition-all ${licUsed >= licMax ? 'bg-red-500' : 'bg-cyan-500'}`} style={{ width: `${licPct}%` }} />
            </div>
          </div>
          <div className="text-[10px] font-black text-slate-400 uppercase tracking-widest whitespace-nowrap">
            {sortedNodes.length} / {nodes.length} nodes
          </div>
        </div>
      </div>

      {/* 🟢 Bulk Action Bar */}
      {selectedIds.size > 0 && (
        <div className="flex items-center gap-3 bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/20 rounded-xl px-5 py-3 transition-colors duration-500">
          <span className="text-[10px] font-black text-cyan-700 dark:text-cyan-400 uppercase tracking-widest">{selectedIds.size} node(s) selected</span>
          <div className="flex gap-2 ml-auto">
            <Button onClick={() => triggerBulkAction('REBOOT')} disabled={!canControlNodes} className="h-8 text-[9px] font-black uppercase bg-blue-600 hover:bg-blue-500 text-white px-4 disabled:opacity-40">
              <RotateCw className="h-3 w-3 mr-1.5" /> Reboot Selected
            </Button>
            <Button onClick={() => triggerBulkAction('POWER OFF')} disabled={!canControlNodes} className="h-8 text-[9px] font-black uppercase bg-orange-600 hover:bg-orange-500 text-white px-4 disabled:opacity-40">
              <Power className="h-3 w-3 mr-1.5" /> Power Off Selected
            </Button>
            <Button onClick={() => { if (!canControlNodes) { toast.error("You don't have permission to control nodes."); return; } setCurrentAction({ type: 'UPDATE AGENTS', nodeId: 'BULK', hostname: `${selectedIds.size} selected node(s)` }); setConfirmOpen(true); }} disabled={!canControlNodes} className="h-8 text-[9px] font-black uppercase bg-cyan-600 hover:bg-cyan-500 text-white px-4 disabled:opacity-40">
              <Zap className="h-3 w-3 mr-1.5" /> Update Selected
            </Button>
            <Button onClick={() => setSelectedIds(new Set())} variant="outline" className="h-8 text-[9px] font-black uppercase px-4">
              Clear
            </Button>
          </div>
        </div>
      )}




      {/* 🟢 Loading Skeleton */}
      {loading && (
        <div className="space-y-4">
          {[1, 2, 3].map(i => (
            <div key={i} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-5 h-24 animate-pulse flex items-center gap-4">
              <Loader2 className="h-5 w-5 text-slate-300 dark:text-slate-700 animate-spin" />
              <span className="text-[10px] font-black text-slate-300 dark:text-slate-700 uppercase tracking-widest">Loading fleet data...</span>
            </div>
          ))}
        </div>
      )}

      {/* 🟢 Empty States */}
      {!loading && nodes.length === 0 && (
        <div className="bg-white dark:bg-[#0B1120] border border-dashed border-slate-300 dark:border-slate-700 rounded-2xl p-16 flex flex-col items-center justify-center text-center transition-colors duration-500">
          <Server className="h-10 w-10 text-slate-300 dark:text-slate-700 mb-4" />
          <p className="text-sm font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest mb-1">No Nodes Connected</p>
          <p className="text-[10px] text-slate-500 uppercase tracking-widest mb-6">Install the agent on your first server to begin monitoring</p>
          <Button onClick={() => navigate('/agent-setup')} className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl">
            <Plus className="h-3.5 w-3.5 mr-2" /> Add Your First Node
          </Button>
        </div>
      )}

      {!loading && nodes.length > 0 && sortedNodes.length === 0 && (
        <div className="bg-white dark:bg-[#0B1120] border border-dashed border-slate-300 dark:border-slate-700 rounded-2xl p-12 flex flex-col items-center justify-center text-center transition-colors duration-500">
          <Search className="h-8 w-8 text-slate-300 dark:text-slate-700 mb-3" />
          <p className="text-xs font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest">No nodes match your filters</p>
        </div>
      )}

      <div className="space-y-4">
        {!loading && pagedNodes.map((node: any) => {
          const critical = isNodeCritical(node);
          const borderClass = critical
            ? 'border-amber-300 dark:border-amber-500/40'
            : node.is_online
              ? 'border-slate-200 dark:border-white/5 hover:border-cyan-300 dark:hover:border-cyan-500/30'
              : 'border-red-200 dark:border-red-500/20 opacity-80';

          return (
          <div key={node.id} className={`bg-white dark:bg-[#0B1120] border rounded-2xl p-5 flex flex-col lg:flex-row items-center justify-between gap-6 transition-all duration-300 group relative overflow-hidden shadow-sm hover:shadow-md dark:shadow-none ${borderClass}`}>
              <div className="flex items-center gap-4 w-full lg:w-[27%]">
                  <input
                    type="checkbox"
                    checked={selectedIds.has(node.id)}
                    onChange={() => toggleSelect(node.id)}
                    className="h-4 w-4 rounded border-slate-300 dark:border-slate-700 accent-cyan-600 cursor-pointer shrink-0"
                  />
                  <div className={`p-3 rounded-xl border transition-colors duration-500 ${node.is_online ? 'bg-green-50 dark:bg-green-500/10 border-green-200 dark:border-green-500/20 text-green-600 dark:text-green-400' : 'bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/20 text-red-600 dark:text-red-400'}`}>
                      <Server className="h-6 w-6" />
                  </div>
                  <div>
                      <div className="flex items-center gap-2 flex-wrap">
                          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase italic transition-colors duration-500">{node.hostname}</h3>
                          <Badge className={`text-[7px] font-black uppercase transition-colors duration-500 ${node.is_online ? 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400' : 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400'}`}>
                              {node.is_online ? 'ONLINE' : 'OFFLINE'}
                          </Badge>
                          <Badge className="text-[7px] font-black uppercase bg-slate-100 dark:bg-white/10 text-slate-500 dark:text-slate-400 border border-slate-200 dark:border-white/10">
                              {node.agent_version ? `v${node.agent_version}` : 'legacy agent'}
                          </Badge>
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
                      <p className="text-[9px] text-slate-500 font-mono mt-1 flex items-center gap-1.5 transition-colors duration-500">
                        {(node.os_type || "").toLowerCase().includes("win") ? <Monitor className="h-3 w-3" /> : <Terminal className="h-3 w-3" />}
                        {node.ip_address} • {node.os_type}
                      </p>
                      <div className="mt-1.5">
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
                            className="text-[8px] font-black uppercase tracking-widest px-2 py-1 rounded-md bg-cyan-100 dark:bg-cyan-500/15 text-cyan-700 dark:text-cyan-400 border border-cyan-200 dark:border-cyan-500/25 hover:bg-cyan-200 dark:hover:bg-cyan-500/25 transition-colors">
                            {tags[node.id]}
                          </button>
                        ) : canControlNodes ? (
                          <button onClick={() => { setTagEditingId(node.id); setTagInput(""); }}
                            className="text-[8px] font-black uppercase tracking-widest px-2 py-1 rounded-md border border-dashed border-slate-300 dark:border-slate-700 text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400 hover:border-cyan-400 transition-colors">
                            + tag
                          </button>
                        ) : null}
                      </div>
                  </div>
              </div>

              <div className="w-full lg:w-[38%] flex gap-6 px-6 border-l border-slate-200 dark:border-white/5 transition-colors duration-500">
                  <MetricColumn icon={<Cpu className="h-3 w-3" />} label="CPU" value={`${node.is_online ? (node.cpu_usage || node.cpu || 0) : 0}%`} percent={node.is_online ? (node.cpu_usage || node.cpu || 0) : 0} color="bg-cyan-500" />
                  <MetricColumn icon={<Database className="h-3 w-3" />} label="RAM" value={`${node.is_online ? (node.ram_usage || node.ram || 0) : 0}%`} percent={node.is_online ? (node.ram_usage || node.ram || 0) : 0} color="bg-purple-500" />
                  <MetricColumn icon={<HardDrive className="h-3 w-3" />} label="DISK" value={`${node.is_online ? (node.disk_usage || node.disk || 0) : 0}%`} percent={node.is_online ? (node.disk_usage || node.disk || 0) : 0} color="bg-emerald-500" />
              </div>

              <div className="flex items-center gap-3 w-full lg:w-[35%] justify-end pl-6 border-l border-slate-200 dark:border-white/5 transition-colors duration-500">
                  <div className="text-right mr-4 hidden xl:block">
                      <p className="text-[8px] font-black text-slate-500 dark:text-slate-600 uppercase mb-1 transition-colors duration-500">
                        <Clock className="inline-block h-2.5 w-2.5 mr-0.5" />
                        UPTIME: <span className="text-slate-700 dark:text-slate-300 ml-1 transition-colors duration-500">{node.is_online ? (node.uptime || "Calc...") : "OFFLINE"}</span>
                      </p>
                      <p className="text-[8px] font-black text-slate-500 dark:text-slate-600 uppercase transition-colors duration-500">Last Sync</p>
                      <p className={`text-[10px] font-bold font-mono transition-colors duration-500 ${node.is_online ? 'text-cyan-600 dark:text-cyan-500' : 'text-red-600 dark:text-red-500'}`}>
                        {formatRelativeTime(node.last_heartbeat)}
                      </p>
                  </div>

                  <Button onClick={() => openAnalytics(node)} variant="outline" className="h-10 text-[9px] font-black uppercase tracking-widest bg-white dark:bg-transparent border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:bg-purple-50 hover:border-purple-200 dark:hover:bg-purple-500/10 dark:hover:border-purple-500/30 hover:text-purple-600 dark:hover:text-purple-400 px-3 transition-all duration-300 shadow-sm dark:shadow-none">
                      <LineChart className="h-3.5 w-3.5" />
                  </Button>
                  <Button onClick={() => triggerAction('REBOOT', node.id, node.hostname)} disabled={!node.is_online || !canControlNodes} title={!canControlNodes ? "You don't have permission to control nodes" : "Reboot"} variant="outline" className={`h-10 text-[9px] font-black uppercase tracking-widest px-3 transition-all duration-300 shadow-sm dark:shadow-none bg-white dark:bg-transparent ${node.is_online && canControlNodes ? 'border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:bg-blue-50 hover:border-blue-200 dark:hover:bg-blue-500/10 dark:hover:border-blue-500/30 hover:text-blue-600 dark:hover:text-blue-400' : 'border-slate-100 dark:border-white/5 text-slate-400 dark:text-slate-700 cursor-not-allowed'}`}>
                      {canControlNodes ? <RotateCw className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
                  </Button>
                  <Button onClick={() => triggerAction('POWER OFF', node.id, node.hostname)} disabled={!node.is_online || !canControlNodes} title={!canControlNodes ? "You don't have permission to control nodes" : "Power Off"} variant="outline" className={`h-10 text-[9px] font-black uppercase tracking-widest px-3 transition-all duration-300 shadow-sm dark:shadow-none bg-white dark:bg-transparent ${node.is_online && canControlNodes ? 'border-slate-200 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:bg-orange-50 hover:border-orange-200 dark:hover:bg-orange-500/10 dark:hover:border-orange-500/30 hover:text-orange-600 dark:hover:text-orange-400' : 'border-slate-100 dark:border-white/5 text-slate-400 dark:text-slate-700 cursor-not-allowed'}`}>
                      {canControlNodes ? <Power className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
                  </Button>
                  <Button onClick={() => triggerAction('DELETE', node.id, node.hostname)} disabled={!canControlNodes} title={!canControlNodes ? "You don't have permission to control nodes" : "Delete"} variant="destructive" className="h-10 text-[9px] font-black uppercase tracking-widest bg-red-50 dark:bg-red-600/10 text-red-600 dark:text-red-500 border border-red-200 dark:border-red-600/20 hover:bg-red-600 hover:text-white px-3 transition-all duration-300 shadow-sm dark:shadow-none disabled:opacity-40 disabled:cursor-not-allowed">
                      {canControlNodes ? <Trash2 className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
                  </Button>
              </div>
          </div>
        )})}
      </div>

      {!loading && totalPages > 1 && (
        <div className="flex items-center justify-center gap-3 pt-2">
          <Button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={safePage <= 1} variant="outline" className="h-8 text-[10px] font-black uppercase tracking-widest px-4 disabled:opacity-40">
            Prev
          </Button>
          <span className="text-[10px] font-black uppercase tracking-widest text-slate-500">
            Page {safePage} / {totalPages}
          </span>
          <Button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={safePage >= totalPages} variant="outline" className="h-8 text-[10px] font-black uppercase tracking-widest px-4 disabled:opacity-40">
            Next
          </Button>
        </div>
      )}

      <Dialog open={analyticsOpen} onOpenChange={setAnalyticsOpen}>
        <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white shadow-2xl max-w-4xl transition-colors duration-500">
          <DialogHeader className="flex flex-row justify-between items-center border-b border-slate-200 dark:border-white/5 pb-4 transition-colors duration-500">
            <div>
              <DialogTitle className="uppercase italic font-black text-xl flex items-center gap-3 transition-colors duration-500">
                <Activity className="h-6 w-6 text-cyan-600 dark:text-cyan-400" /> {selectedNode?.hostname} Analytics
              </DialogTitle>
              <p className="text-[10px] text-slate-500 uppercase tracking-widest mt-1 transition-colors duration-500">Deep Dive Node Telemetry</p>
            </div>

            <div className="flex items-center gap-3 mr-6">
              <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                {[ { id: 'live', label: 'LIVE' }, { id: '24h', label: '24 HOURS' }, { id: '7d', label: '7 DAYS' }, { id: '30d', label: '1 MONTH' } ].map((tab) => (
                  <button key={tab.id} onClick={() => setTimeRange(tab.id)}
                    className={`px-4 py-1.5 rounded-lg text-[9px] font-black tracking-widest transition-all duration-300 ${
                      timeRange === tab.id ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 border border-slate-200 dark:border-cyan-500/30 shadow-sm dark:shadow-none' : 'text-slate-500 hover:text-slate-900 dark:hover:text-white border border-transparent'
                    }`}
                  > {tab.label} </button>
                ))}
              </div>

              <button onClick={downloadNodeReport} disabled={!canDownloadNodeReport} title={canDownloadNodeReport ? "Download isolated node report" : "You don't have permission to download this report"} className="p-2 bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-white/5 rounded-xl hover:bg-cyan-50 dark:hover:bg-cyan-500/20 hover:border-cyan-200 dark:hover:border-cyan-500/30 transition-all duration-300 text-slate-500 dark:text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400 shadow-sm dark:shadow-none disabled:opacity-40 disabled:cursor-not-allowed">
                 {canDownloadNodeReport ? <DownloadCloud className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
              </button>
            </div>

          </DialogHeader>
          <div className="h-[300px] w-full mt-4">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={nodeGraphData}>
                <defs>
                  <linearGradient id="cpuNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4}/><stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/></linearGradient>
                  <linearGradient id="ramNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#a855f7" stopOpacity={0.4}/><stop offset="95%" stopColor="#a855f7" stopOpacity={0}/></linearGradient>
                  <linearGradient id="diskNode" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#10b981" stopOpacity={0.4}/><stop offset="95%" stopColor="#10b981" stopOpacity={0}/></linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={isDark ? "#ffffff05" : "#00000010"} vertical={false} />
                <XAxis dataKey="time" stroke={isDark ? "#475569" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} />
                <YAxis stroke={isDark ? "#475569" : "#94a3b8"} fontSize={10} tickLine={false} axisLine={false} unit="%" />
                <Tooltip contentStyle={{ backgroundColor: isDark ? '#020617' : '#ffffff', border: isDark ? '1px solid #1e293b' : '1px solid #e2e8f0', borderRadius: '12px', color: isDark ? '#fff' : '#0f172a', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1)' }} />
                <Legend iconType="circle" wrapperStyle={{ fontSize: '11px', fontWeight: 'bold', color: isDark ? '#94a3b8' : '#475569' }} />
                <Area type="monotone" dataKey="cpu" name="CPU Usage" stroke="#06b6d4" strokeWidth={2} fill="url(#cpuNode)" />
                <Area type="monotone" dataKey="ram" name="RAM Usage" stroke="#a855f7" strokeWidth={2} fill="url(#ramNode)" />
                <Area type="monotone" dataKey="disk" name="Disk Usage" stroke="#10b981" strokeWidth={2} fill="url(#diskNode)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent className="bg-white dark:bg-slate-950 border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white shadow-xl transition-colors duration-500">
          <AlertDialogHeader>
            <AlertDialogTitle className="font-extrabold flex items-center gap-2 text-slate-900 dark:text-white text-base pb-3 border-b border-slate-200 dark:border-white/10">
              <AlertTriangle className={`h-5 w-5 ${isDeleteAction ? 'text-red-500' : 'text-amber-500'}`} />
              {isDeleteAction ? 'Delete node' : `${currentAction.type.charAt(0)}${currentAction.type.slice(1).toLowerCase()} node`}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-slate-600 dark:text-slate-400 pt-2 leading-relaxed">
              {isDeleteAction ? (
                <>This will permanently remove <span className="font-semibold text-slate-900 dark:text-white">{currentAction.hostname}</span> from Server Doctor.</>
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
            <AlertDialogAction onClick={executeAction} className={`${isDeleteAction ? 'bg-red-600 hover:bg-red-500' : 'bg-cyan-600 hover:bg-cyan-500'} text-white font-semibold`}>{isDeleteAction ? 'Delete node' : currentAction.type.charAt(0) + currentAction.type.slice(1).toLowerCase()}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function MetricColumn({ icon, label, value, percent, color }: any) {
    return (
        <div className="flex-1 space-y-2">
            <div className="flex justify-between items-start">
                <span className="flex items-center gap-1 text-[9px] font-black uppercase text-slate-500 tracking-widest mt-1 transition-colors duration-500">{icon} {label}</span>
                <div className="text-right flex flex-col">
                    <span className="text-slate-900 dark:text-white font-mono text-[11px] font-bold transition-colors duration-500">{value}</span>
                </div>
            </div>
            <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-900 rounded-full overflow-hidden border border-slate-200 dark:border-white/[0.02] transition-colors duration-500">
                <div className={`h-full ${color} rounded-full transition-all duration-1000`} style={{ width: `${percent}%` }}></div>
            </div>
        </div>
    )
}
