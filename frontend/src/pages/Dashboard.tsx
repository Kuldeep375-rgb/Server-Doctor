import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import {
  AlertTriangle,
  BellRing,
  Cpu,
  Database,
  DownloadCloud,
  HardDrive,
  Lock,
  Server,
  ShieldCheck,
} from 'lucide-react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import { toast } from 'sonner';
import { useAuth } from '@/context/AuthContext';
import { WARN_CPU, CRIT_CPU, WARN_RAM, CRIT_RAM, WARN_DISK, CRIT_DISK, LATEST_AGENT } from '@/lib/thresholds';

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

interface FleetNode {
  [key: string]: any;
  node_id?: string;
  hostname?: string;
  cpu_usage?: number;
  ram_usage?: number;
  disk_usage?: number;
  is_online?: boolean;
  os_type?: string;
  agent_version?: string;
}

interface SummaryState {
  total_nodes: number;
  online_nodes: number;
  cpuUsage: number;
  memoryUsage: number;
  diskUsage: number;
  nodes: FleetNode[];
}

const cardCls =
  'bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[1.75rem] p-5 shadow-sm dark:shadow-none transition-colors duration-500';

const labelCls =
  'text-[10px] font-black text-slate-500 dark:text-slate-400 uppercase tracking-widest';

export default function Dashboard() {
  const { user, token } = useAuth();
  const navigate = useNavigate();
  const [stats, setStats] = useState<SummaryState>({
    total_nodes: 0,
    online_nodes: 0,
    cpuUsage: 0,
    memoryUsage: 0,
    diskUsage: 0,
    nodes: [],
  });
  const [graphData, setGraphData] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [timeRange, setTimeRange] = useState('live');
  const [lastSync, setLastSync] = useState<Date | null>(null);
  const [isDark, setIsDark] = useState(false);
  const [syncFails, setSyncFails] = useState(0);
  const [authExpired, setAuthExpired] = useState(false);
  const [fleetUptime, setFleetUptime] = useState<number | null>(null);

  const canDownloadReport =
    user?.role === 'ADMINISTRATOR' ||
    (user?.permissions || []).includes('report_dashboard');

  useEffect(() => {
    const checkTheme = () =>
      setIsDark(document.documentElement.classList.contains('dark'));
    checkTheme();
    const observer = new MutationObserver(checkTheme);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['class'],
    });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    let cancelled = false;
    const fetchData = async () => {
      try {
        const sRes = await axios.get(`${API_BASE}/api/v1/dashboard/summary`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (cancelled) return;
        const nodes = Array.isArray(sRes.data?.nodes) ? sRes.data.nodes : [];
        setStats({
          total_nodes: sRes.data?.total_nodes || 0,
          online_nodes: sRes.data?.online_nodes || 0,
          cpuUsage: sRes.data?.cpuUsage || 0,
          memoryUsage: sRes.data?.memoryUsage || 0,
          diskUsage: sRes.data?.diskUsage || 0,
          nodes,
        });
        setLastSync(new Date());
        setSyncFails(0);
        setAuthExpired(false);
      } catch (e: any) {
        console.error('Summary sync error:', e);
        if (e?.response?.status === 401) {
          setAuthExpired(true);
        } else {
          setSyncFails((f) => f + 1);
        }
      }
      try {
        const gRes = await axios.get(
          `${API_BASE}/api/v1/fleet/stats?range=${timeRange}`
        );
        if (cancelled) return;
        setGraphData(Array.isArray(gRes.data) ? gRes.data : []);
      } catch (e) {
        console.error('Graph sync error:', e);
      }
      try {
        const aRes = await axios.get(`${API_BASE}/api/v1/audit/logs?limit=30`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (cancelled) return;
        const raw = Array.isArray(aRes.data)
          ? aRes.data
          : aRes.data?.logs || aRes.data?.data || aRes.data?.items || [];
        /* Incidents = actionable events only. INFO handshakes are telemetry noise, not incidents. */
        setAlerts(raw.filter(isRealIncident).slice(0, 8));
      } catch (e) {
        setAlerts([]);
      }
      /* Uptime is historical - meaningless for 'live'. Fetched only on range
         change, never on the 5s live-poll tick, to avoid hot-path DB load. */
      if (timeRange !== 'live') {
        try {
          const uRes = await axios.get(`${API_BASE}/api/v1/dashboard/uptime?range=${timeRange}`, {
            headers: token ? { Authorization: `Bearer ${token}` } : {},
          });
          if (!cancelled) setFleetUptime(uRes.data?.fleet_uptime_pct ?? null);
        } catch (e) {
          if (!cancelled) setFleetUptime(null);
        }
      } else if (!cancelled) {
        setFleetUptime(null);
      }
    };
    fetchData();
    let interval: any;
    if (timeRange === 'live') {
      interval = setInterval(fetchData, 5000);
    }
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [timeRange, token]);

  /* ---------- derived fleet intelligence (all from real node data) ---------- */
  const nodes = stats.nodes || [];
  const onlineNodes = nodes.filter((n) => n.is_online);
  const offlineNodes = nodes.filter((n) => !n.is_online);

  const isCrit = (n: FleetNode) =>
    (n.cpu_usage || 0) >= CRIT_CPU || (n.ram_usage || 0) >= CRIT_RAM || (n.disk_usage || 0) >= CRIT_DISK;
  const isWarn = (n: FleetNode) =>
    !isCrit(n) &&
    ((n.cpu_usage || 0) >= WARN_CPU || (n.ram_usage || 0) >= WARN_RAM || (n.disk_usage || 0) >= WARN_DISK);
  const critNodes = onlineNodes.filter(isCrit);
  const warnNodes = onlineNodes.filter(isWarn);

  const osSplit = { Linux: 0, Windows: 0, Other: 0 };
  nodes.forEach((n) => {
    const t = String(n.os_type || '').toLowerCase();
    if (t.includes('win')) osSplit.Windows += 1;
    else if (
      t.includes('linux') || t.includes('ubuntu') || t.includes('debian') ||
      t.includes('centos') || t.includes('rhel') || t.includes('fedora') ||
      t.includes('alpine') || t.includes('arch') || t.includes('suse')
    )
      osSplit.Linux += 1;
    else osSplit.Other += 1;
  });

  const outdatedAgents = nodes.filter(
    (n) => String(n.agent_version ?? '') !== LATEST_AGENT
  );

  const topBy = (key: 'cpu_usage' | 'ram_usage' | 'disk_usage') =>
    [...onlineNodes]
      .sort((a, b) => (b[key] || 0) - (a[key] || 0))
      .slice(0, 5);

  /* Honest range labels for subtitles. */
  const RANGE_LABEL: Record<string, string> = {
    live: 'live',
    '24h': 'last 24 hours',
    '7d': 'last 7 days',
    '30d': 'last 30 days',
  };
  const rangeLabel = RANGE_LABEL[timeRange] || timeRange;

  /* Range-aware card averages — computed from the SAME history the graph draws,
     so the cards change instantly with the range buttons (no extra request). */
  const rangeAvg = (() => {
    if (timeRange === 'live') return null;
    if (!Array.isArray(graphData) || graphData.length === 0) return null;
    const pick = (k: string) =>
      graphData.map((d) => Number(d?.[k])).filter((v) => Number.isFinite(v));
    const avg = (a: number[]) =>
      a.length ? Math.round((a.reduce((x, y) => x + y, 0) / a.length) * 10) / 10 : null;
    const cpu = avg(pick('cpu'));
    const ram = avg(pick('ram'));
    const disk = avg(pick('disk'));
    if (cpu === null && ram === null && disk === null) return null;
    return { cpu: cpu ?? 0, ram: ram ?? 0, disk: disk ?? 0 };
  })();

  const downloadReport = async () => {
    if (!canDownloadReport) {
      toast.error("You don't have permission to download this report.");
      return;
    }
    const toastId = toast.loading('Downloading Enterprise Report...');
    try {
      const res = await axios.get(`${API_BASE}/api/v1/report?range=${timeRange}`, {
        responseType: 'blob',
        headers: { Authorization: `Bearer ${token}` },
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute(
        'download',
        `ServerDoctor_Fleet_Report_${timeRange.toUpperCase()}.csv`
      );
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      toast.success('Report downloaded successfully!', { id: toastId });
    } catch (error: any) {
      const msg =
        error?.response?.status === 403
          ? "You don't have permission to download reports."
          : 'Failed to generate report.';
      toast.error(msg, { id: toastId });
    }
  };

  /* Export the aggregate graph as PNG — serialize the rendered SVG to canvas. */
  const downloadGraphPNG = () => {
    /* Largest SVG in the card = the chart surface (not legend icons). */
    const candidates = Array.from(
      document.querySelectorAll('#fleet-graph .recharts-wrapper svg')
    ) as SVGSVGElement[];
    const svg =
      candidates.sort(
        (a, b) => b.getBoundingClientRect().width - a.getBoundingClientRect().width
      )[0] || null;
    if (!svg) {
      toast.error('Graph is not ready yet.');
      return;
    }
    try {
      const rect = svg.getBoundingClientRect();
      const w = Math.max(1, Math.round(rect.width) || 800);
      const h = Math.max(1, Math.round(rect.height) || 320);
      const clone = svg.cloneNode(true) as SVGSVGElement;
      clone.setAttribute('width', String(w));
      clone.setAttribute('height', String(h));
      clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
      const xml = new XMLSerializer().serializeToString(clone);
      const img = new Image();
      img.onload = () => {
        const scale = 2;
        const canvas = document.createElement('canvas');
        canvas.width = w * scale;
        canvas.height = h * scale;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          toast.error('Failed to export graph.');
          return;
        }
        ctx.fillStyle = isDark ? '#0B1120' : '#ffffff';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0, w, h);
        const a = document.createElement('a');
        a.download = `ServerDoctor_Fleet_Graph_${timeRange.toUpperCase()}.png`;
        a.href = canvas.toDataURL('image/png');
        a.click();
        toast.success('Graph PNG downloaded.');
      };
      img.onerror = () => toast.error('Failed to export graph.');
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(xml);
    } catch (e) {
      toast.error('Failed to export graph.');
    }
  };

  const statCards = [
    {
      label: 'Fleet Status',
      value: `${stats.online_nodes}/${stats.total_nodes}`,
      icon: Server,
      iconColor: 'text-cyan-600 dark:text-cyan-400',
      sub: !lastSync
        ? 'connecting…'
        : stats.total_nodes === 0
          ? 'no nodes reporting'
          : offlineNodes.length > 0
            ? `${offlineNodes.length} offline`
            : 'all systems operational',
      subColor:
        !lastSync || stats.total_nodes === 0
          ? 'text-slate-400 dark:text-slate-500'
          : offlineNodes.length > 0
            ? 'text-red-500'
            : 'text-emerald-500',
    },
    {
      label: 'Avg CPU Load',
      value: `${rangeAvg ? rangeAvg.cpu : stats.cpuUsage || 0}%`,
      icon: Cpu,
      iconColor: 'text-purple-600 dark:text-purple-400',
      sub: rangeAvg ? `avg \u00b7 ${rangeLabel}` : `avg across ${onlineNodes.length} online ${onlineNodes.length === 1 ? 'node' : 'nodes'}`,
      subColor: 'text-slate-400 dark:text-slate-500',
    },
    {
      label: 'Memory Usage',
      value: `${rangeAvg ? rangeAvg.ram : stats.memoryUsage || 0}%`,
      icon: Database,
      iconColor: 'text-amber-500 dark:text-yellow-400',
      sub: rangeAvg ? `avg \u00b7 ${rangeLabel}` : `avg across ${onlineNodes.length} online ${onlineNodes.length === 1 ? 'node' : 'nodes'}`,
      subColor: 'text-slate-400 dark:text-slate-500',
    },
    {
      label: 'Avg Disk Usage',
      value: `${rangeAvg ? rangeAvg.disk : stats.diskUsage || 0}%`,
      icon: HardDrive,
      iconColor: 'text-emerald-600 dark:text-emerald-400',
      sub: rangeAvg ? `avg \u00b7 ${rangeLabel}` : `avg across ${onlineNodes.length} online ${onlineNodes.length === 1 ? 'node' : 'nodes'}`,
      subColor: 'text-slate-400 dark:text-slate-500',
    },
  ];

  const healthRows = [
    { dot: 'bg-emerald-500', label: 'Online', count: onlineNodes.length },
    { dot: 'bg-red-500', label: 'Offline', count: offlineNodes.length },
    { dot: 'bg-amber-500', label: 'Warning', count: warnNodes.length },
    { dot: 'bg-red-600', label: 'Critical', count: critNodes.length },
  ];

  const osRows = [
    { label: 'Linux', count: osSplit.Linux, bar: 'bg-amber-500' },
    { label: 'Windows', count: osSplit.Windows, bar: 'bg-sky-500' },
    ...(osSplit.Other > 0
      ? [{ label: 'Other', count: osSplit.Other, bar: 'bg-slate-400' }]
      : []),
  ];

  const talkerGroups = [
    {
      title: 'Top CPU',
      icon: Cpu,
      iconColor: 'text-cyan-600 dark:text-cyan-400',
      bar: 'bg-cyan-500',
      items: topBy('cpu_usage'),
      key: 'cpu_usage' as const,
    },
    {
      title: 'Top Memory',
      icon: Database,
      iconColor: 'text-purple-600 dark:text-purple-400',
      bar: 'bg-purple-500',
      items: topBy('ram_usage'),
      key: 'ram_usage' as const,
    },
    {
      title: 'Top Disk',
      icon: HardDrive,
      iconColor: 'text-emerald-600 dark:text-emerald-400',
      bar: 'bg-emerald-500',
      items: topBy('disk_usage'),
      key: 'disk_usage' as const,
    },
  ];

  /* Only WARNING/CRITICAL-class events count as incidents. Items with no
     status field are still shown - never hide data we do not understand. */
  const isRealIncident = (a: any) => {
    const s = String(a.status || a.severity || '').toUpperCase();
    if (!s) return true;
    return (s.includes('CRIT') || s.includes('WARN') || s.includes('ERROR') || s.includes('ALERT'));
  };
  /* log_lifecycle_event appends "| No deep logs ..." to every DB message.
     Stripped for display only; the DB keeps the full text. */
  const cleanIncidentText = (m: any) =>
    String(m || '').replace(/\s*\|\s*No deep logs.*$/i, '').trim();
  const alertColor = (a: any) => {
    const s = String(a.status || a.severity || '').toUpperCase();
    if (s.includes('CRIT')) return 'bg-red-500';
    if (s.includes('WARN')) return 'bg-amber-500';
    return 'bg-sky-500';
  };
  const alertText = (a: any) =>
    cleanIncidentText(a.message || a.incident_type || a.type) || 'System event';
  const alertMeta = (a: any) => {
    const parts = [];
    const nodeName = a.hostname || a.node_name;
    if (nodeName) parts.push(nodeName);
    if (a.node_ip) parts.push(a.node_ip);
    const ts = a.timestamp || a.created_at || a.time;
    if (ts) parts.push(ts);
    if (a.occurrence_count && a.occurrence_count > 1)
      parts.push(`\u00d7${a.occurrence_count}`);
    if (a.acknowledged_by)
      parts.push(`Acked by ${a.acknowledged_by}`);
    return parts.join(' \u00b7 ');
  };
  const handleAcknowledge = async (e: React.MouseEvent, incident: any) => {
    e.stopPropagation();
    if (!incident.id) return;
    try {
      await axios.post(
        `${API_BASE}/api/v1/audit/logs/${incident.id}/acknowledge`, {},
        { headers: token ? { Authorization: `Bearer ${token}` } : {} }
      );
      setAlerts((prev: any[]) =>
        prev.map((x) => x.id === incident.id ? { ...x, acknowledged_by: 'you', acknowledged_at: new Date().toISOString() } : x)
      );
    } catch (err) { /* silent - do not break dashboard */ }
  };
  const goToNode = (a: any) => {
    const q = a.hostname || a.node_id;
    if (q) navigate(`/servers?search=${encodeURIComponent(q)}`);
  };

  return (
    <div className="space-y-6 pb-12 transition-colors duration-500">
      {/* ---------- slim header (no giant banner, no fake pill) ---------- */}
      <div className="flex flex-wrap justify-between items-center gap-3">
        <div>
          <h1 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
            Dashboard
          </h1>
          <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
            Fleet overview · {stats.online_nodes}/{stats.total_nodes} online · {rangeLabel}
            {lastSync && ` · synced ${lastSync.toLocaleTimeString()}`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-xl border border-slate-200 dark:border-white/5">
            {[
              { id: 'live', label: 'LIVE' },
              { id: '24h', label: '24 HOURS' },
              { id: '7d', label: '7 DAYS' },
              { id: '30d', label: '1 MONTH' },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => setTimeRange(tab.id)}
                className={`px-4 py-1.5 rounded-lg text-[9px] font-black tracking-widest transition-all duration-300 ${
                  timeRange === tab.id
                    ? 'bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm border border-slate-200 dark:border-cyan-500/30'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-white border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <button
            onClick={downloadReport}
            disabled={!canDownloadReport}
            title={
              canDownloadReport
                ? 'Download report for selected range'
                : "You don't have permission to download reports"
            }
            className="p-2 bg-white dark:bg-slate-800/50 border border-slate-200 dark:border-white/5 rounded-xl hover:bg-slate-50 dark:hover:bg-slate-700 transition-all text-slate-600 dark:text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {canDownloadReport ? (
              <DownloadCloud className="h-4 w-4" />
            ) : (
              <Lock className="h-4 w-4" />
            )}
          </button>
        </div>
      </div>

      {/* ---------- stat cards (real numbers only, no fake trends) ---------- */}
      {(syncFails >= 2 || authExpired) && (
        <div className="mb-5 flex items-center gap-3 rounded-2xl border border-red-500/30 bg-red-500/10 px-4 py-3">
          <AlertTriangle className="h-4 w-4 shrink-0 text-red-500" />
          <p className="text-xs font-bold uppercase tracking-widest text-red-500">
            {authExpired
              ? "Session expired — please log in again."
              : "Sync offline — cannot reach Server Doctor backend. Retrying automatically…"}
          </p>
        </div>
      )}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {statCards.map((item, i) => (
          <div key={i} className={cardCls}>
            <item.icon className={`h-5 w-5 ${item.iconColor} mb-3`} />
            <p className={labelCls}>{item.label}</p>
            <h3 className="text-3xl font-black text-slate-900 dark:text-white mt-1 italic">
              {item.value}
            </h3>
            <p className={`mt-3 text-[10px] font-bold uppercase tracking-wider ${item.subColor}`}>
              {item.sub}
            </p>
          </div>
        ))}
      </div>

      {/* ---------- fleet health + OS split + agent health ---------- */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className={cardCls}>
          <div className="flex items-center gap-2 mb-4">
            <AlertTriangle className="h-4 w-4 text-amber-500" />
            <h3 className="text-xs font-extrabold text-slate-900 dark:text-white uppercase tracking-widest">
              Fleet Health
            </h3>
          </div>
          <div className="space-y-2.5">
            {healthRows.map((r) => (
              <div key={r.label} className="flex items-center gap-3">
                <span className={`h-2.5 w-2.5 rounded-full ${r.dot}`} />
                <span className="text-xs font-semibold text-slate-600 dark:text-slate-300 flex-1">
                  {r.label}
                </span>
                <span className="text-sm font-black text-slate-900 dark:text-white">
                  {r.count}
                </span>
              </div>
            ))}
          </div>
          {timeRange !== 'live' && (
            <p className="mt-3 text-[10px] font-bold text-cyan-600 dark:text-cyan-400">
              Fleet Uptime ({rangeLabel}): {fleetUptime !== null ? `${fleetUptime}%` : 'No data'}
            </p>
          )}
          <p className="mt-4 text-[9px] text-slate-400 dark:text-slate-500 leading-relaxed">
            Warn ≥ {WARN_CPU}% CPU / {WARN_RAM}% RAM / {WARN_DISK}% Disk · Crit ≥{' '}
            {CRIT_CPU}% CPU / {CRIT_RAM}% RAM / {CRIT_DISK}% Disk
          </p>
        </div>

        <div className={cardCls}>
          <h3 className="text-xs font-extrabold text-slate-900 dark:text-white uppercase tracking-widest mb-4">
            OS Split
          </h3>
          <div className="space-y-3">
            {osRows.map((r) => (
              <div key={r.label}>
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                    {r.label}
                  </span>
                  <span className="text-sm font-black text-slate-900 dark:text-white">
                    {r.count}
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                  <div
                    className={`h-full rounded-full ${r.bar} transition-all duration-500`}
                    style={{
                      width: `${nodes.length ? (r.count / nodes.length) * 100 : 0}%`,
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
          <p className="mt-4 text-[9px] text-slate-400 dark:text-slate-500 leading-relaxed">
            Agent reports OS type only — per-version reporting needs an agent
            update.
          </p>
        </div>

        <div className={cardCls}>
          <div className="flex items-center gap-2 mb-4">
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
            <h3 className="text-xs font-extrabold text-slate-900 dark:text-white uppercase tracking-widest">
              Agent Health
            </h3>
          </div>
          <div className="flex items-center gap-3 mb-1">
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
            <span className="text-xs font-semibold text-slate-600 dark:text-slate-300 flex-1">
              Up to date (v{LATEST_AGENT})
            </span>
            <span className="text-sm font-black text-slate-900 dark:text-white">
              {nodes.length - outdatedAgents.length}
            </span>
          </div>
          <div className="flex items-center gap-3 mb-3">
            <span className="h-2.5 w-2.5 rounded-full bg-amber-500" />
            <span className="text-xs font-semibold text-slate-600 dark:text-slate-300 flex-1">
              Outdated
            </span>
            <span className="text-sm font-black text-slate-900 dark:text-white">
              {outdatedAgents.length}
            </span>
          </div>
          {outdatedAgents.length > 0 && (
            <div className="mt-2 space-y-1">
              {outdatedAgents.slice(0, 4).map((n, i) => (
                <p
                  key={i}
                  className="text-[10px] text-slate-500 dark:text-slate-400 truncate"
                >
                  {n.hostname || n.node_id || 'unknown'} · v
                  {n.agent_version || '?'}
                </p>
              ))}
              {outdatedAgents.length > 4 && (
                <p className="text-[10px] text-slate-400">
                  +{outdatedAgents.length - 4} more
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      {/* ---------- top talkers ---------- */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {talkerGroups.map((g) => (
          <div key={g.title} className={cardCls}>
            <div className="flex items-center gap-2 mb-3">
              <g.icon className={`h-4 w-4 ${g.iconColor}`} />
              <h3 className="text-xs font-extrabold text-slate-900 dark:text-white uppercase tracking-widest">
                {g.title}
              </h3>
            </div>
            {g.items.length === 0 ? (
              <p className="text-xs text-slate-400 dark:text-slate-500 py-4">
                No online nodes.
              </p>
            ) : (
              <div className="space-y-1">
                {g.items.map((n, i) => {
                  const pct = Math.round(n[g.key] || 0);
                  return (
                    <button
                      key={n.node_id || i}
                      onClick={() =>
                        navigate(`/servers?search=${encodeURIComponent(n.hostname || n.node_id || '')}`)
                      }
                      title="Open in Infrastructure Assets"
                      className="w-full flex items-center gap-3 py-1.5 px-2 -mx-2 rounded-lg hover:bg-slate-50 dark:hover:bg-white/5 transition-colors text-left"
                    >
                      <span className="text-[10px] font-black text-slate-400 w-4">
                        {i + 1}
                      </span>
                      <span className="text-xs font-semibold text-slate-700 dark:text-slate-200 truncate flex-1">
                        {n.hostname || n.node_id || 'unknown'}
                      </span>
                      <span className="w-20 h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden shrink-0">
                        <span
                          className={`block h-full rounded-full ${g.bar}`}
                          style={{ width: `${Math.min(pct, 100)}%` }}
                        />
                      </span>
                      <span className="text-xs font-black text-slate-900 dark:text-white w-11 text-right shrink-0">
                        {pct}%
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        ))}
      </div>

      {/* ---------- graph + recent incidents ---------- */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div id="fleet-graph" className="xl:col-span-2 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-6 rounded-[2rem] shadow-sm dark:shadow-none transition-colors duration-500">
          <div className="mb-6 flex items-start justify-between gap-3">
            <div>
            <h2 className="text-sm font-extrabold text-slate-900 dark:text-white uppercase tracking-widest">
              Infrastructure Aggregate Pulse
            </h2>
            <p className="text-[9px] font-bold text-slate-500 dark:text-slate-400 uppercase tracking-widest mt-1">
              Mode: average across {onlineNodes.length} active{' '}
              {onlineNodes.length === 1 ? 'node' : 'nodes'} · {rangeLabel}
            </p>
            </div>
            <button
              onClick={downloadGraphPNG}
              title="Download graph as PNG"
              className="p-2 bg-white dark:bg-slate-800/50 border border-slate-200 dark:border-white/5 rounded-xl hover:bg-slate-50 dark:hover:bg-slate-700 transition-all text-slate-600 dark:text-slate-300 shrink-0"
            >
              <DownloadCloud className="h-4 w-4" />
            </button>
          </div>
          <div className="h-[320px] w-full">
            {!lastSync ? (
              <div className="h-full flex items-center justify-center">
                <p className="text-xs font-bold uppercase tracking-widest text-slate-400 dark:text-slate-500 animate-pulse">
                  Connecting to fleet…
                </p>
              </div>
            ) : timeRange === 'live' && onlineNodes.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center gap-2 text-center px-6">
                <p className="text-sm font-extrabold uppercase tracking-widest text-slate-500 dark:text-slate-400">
                  No live data
                </p>
                <p className="text-xs text-slate-400 dark:text-slate-500 max-w-sm">
                  All agents are offline — the chart resumes automatically when
                  telemetry arrives. Historical ranges still work.
                </p>
              </div>
            ) : (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={graphData}>
                <defs>
                  <linearGradient id="cpu" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="ram" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#a855f7" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#a855f7" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="disk" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="currentColor"
                  className="text-slate-200 dark:text-white/5"
                  vertical={false}
                />
                <XAxis
                  dataKey="time"
                  stroke={isDark ? '#64748b' : '#94a3b8'}
                  fontSize={10}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  stroke={isDark ? '#64748b' : '#94a3b8'}
                  fontSize={10}
                  tickLine={false}
                  axisLine={false}
                  unit="%"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: isDark ? '#0f172a' : '#ffffff',
                    border: isDark ? '1px solid #1e293b' : '1px solid #e2e8f0',
                    borderRadius: '12px',
                    color: isDark ? '#f8fafc' : '#0f172a',
                  }}
                  itemStyle={{ fontWeight: 'bold' }}
                />
                <Legend
                  iconType="circle"
                  wrapperStyle={{
                    fontSize: '11px',
                    fontWeight: 'bold',
                    paddingTop: '16px',
                    color: isDark ? '#94a3b8' : '#475569',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="cpu"
                  name="Avg CPU"
                  stroke="#06b6d4"
                  strokeWidth={3}
                  fill="url(#cpu)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="ram"
                  name="Avg RAM"
                  stroke="#a855f7"
                  strokeWidth={3}
                  fill="url(#ram)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="disk"
                  name="Avg Disk"
                  stroke="#10b981"
                  strokeWidth={3}
                  fill="url(#disk)"
                  isAnimationActive={false}
                />
              </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className={cardCls}>
          <div className="flex items-center gap-2 mb-4">
            <BellRing className="h-4 w-4 text-amber-500" />
            <h3 className="text-xs font-extrabold text-slate-900 dark:text-white uppercase tracking-widest">
              Recent Incidents
            </h3>
          </div>
          <div className="space-y-3 max-h-[330px] overflow-y-auto pr-1">
            {alerts.length === 0 ? (
              <p className="text-xs text-slate-400 dark:text-slate-500 py-6 text-center">
                No recent incidents — fleet is quiet.
              </p>
            ) : (
              alerts.map((a, i) => (
                <div
                  key={a.id || i}
                  className="flex gap-3 items-start cursor-pointer rounded-lg px-2 py-1.5 -mx-2 hover:bg-slate-100 dark:hover:bg-slate-800/60 transition-colors"
                  onClick={() => goToNode(a)}
                  title={a.hostname ? `View ${a.hostname} in Servers` : 'View in Servers'}
                >
                  <span
                    className={`mt-1.5 h-2 w-2 rounded-full shrink-0 ${alertColor(a)}`}
                  />
                  <div className="min-w-0">
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-xs font-semibold text-slate-700 dark:text-slate-200 break-words flex-1">
                        {alertText(a)}
                      </p>
                      {!a.acknowledged_by && a.id && (
                        <button
                          onClick={(e) => handleAcknowledge(e, a)}
                          className="shrink-0 text-[10px] font-medium px-2 py-0.5 rounded-full border border-slate-300 dark:border-slate-600 text-slate-500 dark:text-slate-400 hover:bg-emerald-50 hover:text-emerald-600 hover:border-emerald-300 dark:hover:bg-emerald-900/30 transition-colors"
                          title="Mark as acknowledged"
                        >
                          Ack
                        </button>
                      )}
                    </div>
                    {alertMeta(a) && (
                      <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-0.5 truncate">
                        {alertMeta(a)}
                      </p>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
