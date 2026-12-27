import { useEffect, useRef, useState, useCallback } from "react";
import axios from "axios";
import {
  Server, Zap, Play, Square, RotateCw, Search, RefreshCw, Settings, Terminal,
  Clock, History, AlertTriangle, PauseCircle, ShieldCheck, ShieldAlert, Lock,
  Loader2, Plus, Star, List, Eye,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { toast } from "sonner";
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter,
} from "@/components/ui/dialog";
import { useAuth } from "@/context/AuthContext";
import { API_BASE } from "@/lib/api";

const PAGE_SIZE = 25;

// ─── Recommended stack (auto-detected from catalog) ─────────────────────────
const RECOMMENDED_SET = new Set([
  "nginx", "apache2", "httpd", "mysql", "mariadb", "mysqld", "postgresql",
  "redis", "docker", "asterisk", "ssh", "sshd", "anydesk", "ultraviewservice",
  "w3svc", "mssqlserver", "php-fpm", "mongodb", "rabbitmq", "elasticsearch",
  "kibana", "grafana", "prometheus", "jenkins", "gitlab-runner", "haproxy",
  "varnish", "memcached", "tomcat", "tomcat9", "tomcat10", "caddy", "traefik",
]);

// ─── Status metadata ─────────────────────────────────────────────────────────
const STATUS_META: Record<string, { label: string; dot: string; badge: string }> = {
  running: {
    label: "RUNNING",
    dot: "bg-emerald-500",
    badge: "bg-emerald-100 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-500/30",
  },
  down: {
    label: "DOWN (ALERT)",
    dot: "bg-red-500 animate-pulse",
    badge: "bg-red-100 dark:bg-red-500/15 text-red-700 dark:text-red-400 border-red-200 dark:border-red-500/30",
  },
  standby: {
    label: "STANDBY",
    dot: "bg-slate-400",
    badge: "bg-slate-100 dark:bg-white/5 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-white/10",
  },
  failed: {
    label: "FAILED",
    dot: "bg-orange-500",
    badge: "bg-orange-100 dark:bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-200 dark:border-orange-500/30",
  },
  unknown: {
    label: "NOT REPORTED",
    dot: "bg-slate-400",
    badge: "bg-slate-100 dark:bg-slate-500/10 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-transparent",
  },
  maintenance: {
    label: "MAINTENANCE",
    dot: "bg-amber-500",
    badge: "bg-amber-100 dark:bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-500/30",
  },
  healing: {
    label: "WORKING",
    dot: "bg-blue-500 animate-pulse",
    badge: "bg-blue-100 dark:bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-200 dark:border-blue-500/30",
  },
};

const CMD_LABEL: Record<string, string> = {
  PENDING: "Pending", SENT: "Sent", ACKNOWLEDGED: "Acknowledged",
  COMPLETED: "Completed", FAILED: "Failed", TIMEOUT: "Timeout",
  EXPIRED: "Expired", NOOP: "No-op", DENIED: "Denied",
};

const ACTION_VERB: Record<string, string> = {
  start: "Starting", stop: "Stopping", restart: "Restarting",
};

function denyMessage(d: string): string {
  if (d === "policy_blocked") return "Protected system service — action is blocked for safety.";
  if (d === "duplicate_install") return "Duplicate agents detected on this node — resolve duplicates first.";
  if (d === "node_offline") return "Target node is currently offline.";
  if (d === "bad_name") return "Invalid service name.";
  return "Denied: " + d;
}

function normStatus(s: any): string {
  const v = String(s || "").toLowerCase();
  if (["running", "up", "active"].includes(v)) return "running";
  if (["stopped", "inactive", "dead", "down", "stop"].includes(v)) return "stopped";
  if (["failed", "error"].includes(v)) return "failed";
  return "unknown";
}

function normStartType(st: any): "auto" | "manual" | "disabled" {
  const v = String(st || "auto").toLowerCase();
  if (v.includes("disable") || v.includes("mask")) return "disabled";
  if (v.includes("manual") || v.includes("demand") || v.includes("static") || v.includes("indirect")) return "manual";
  return "auto";
}

function formatScanAgo(epochSec: number): string {
  if (!epochSec) return "";
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - epochSec));
  if (diff < 15) return "just now";
  if (diff < 60) return diff + "s ago";
  if (diff < 3600) return Math.floor(diff / 60) + "m ago";
  if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
  return Math.floor(diff / 86400) + "d ago";
}

// ─── Tabs ────────────────────────────────────────────────────────────────────
type MainTab = "watchlist" | "recommended" | "all";

export default function Services() {
  const { user, token } = useAuth();
  const canControl = user?.role === "ADMINISTRATOR" || (user?.permissions || []).includes("servers_control");
  const authHeaders = useCallback(() => ({ Authorization: "Bearer " + token }), [token]);

  // ── State ──────────────────────────────────────────────────────────────────
  const [nodes, setNodes] = useState<any[]>([]);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [services, setServices] = useState<any[]>([]);
  const [rules, setRules] = useState<any[]>([]);
  const [policies, setPolicies] = useState<Record<string, string>>({});
  const [lastScannedAt, setLastScannedAt] = useState<number>(0);
  const [isDiscovering, setIsDiscovering] = useState(false);
  const [activeCmd, setActiveCmd] = useState<any>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [history, setHistory] = useState<any[]>([]);
  const [detail, setDetail] = useState<any>(null);
  const [detailTab, setDetailTab] = useState("overview");
  const [logText, setLogText] = useState("");
  const [logLoading, setLogLoading] = useState(false);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [confirmBox, setConfirmBox] = useState<any>(null);
  const [typedName, setTypedName] = useState("");
  const [maintBox, setMaintBox] = useState<any>(null);
  const [maintHours, setMaintHours] = useState(1);
  const [maintReason, setMaintReason] = useState("");

  // Tab & filter state
  const [mainTab, setMainTab] = useState<MainTab>("watchlist");
  const [searchQuery, setSearchQuery] = useState("");
  const [page, setPage] = useState(1);
  const pollToken = useRef(0);

  // Detail-panel form state
  const [fHeal, setFHeal] = useState(false);
  const [fRetries, setFRetries] = useState(3);
  const [fDesired, setFDesired] = useState("keep_running");
  const [fChannel, setFChannel] = useState("NONE");
  const [fMsg, setFMsg] = useState("");

  // ── Node polling (10s) ────────────────────────────────────────────────────
  useEffect(() => {
    let alive = true;
    const fetchNodes = async () => {
      if (document.hidden) return;
      try {
        const res = await axios.get(API_BASE + "/api/v1/nodes", { headers: authHeaders(), timeout: 10000 });
        if (!alive) return;
        const list = Array.isArray(res.data) ? res.data : [];
        setNodes(list);
        setSelectedNode((prev: any) => {
          if (prev) {
            const still = list.find((n: any) => n.id === prev.id);
            return still || prev;
          }
          try {
            const qNode = new URLSearchParams(window.location.search).get("node");
            if (qNode) {
              const found = list.find((n: any) => n.id === qNode || n.hostname === qNode);
              if (found) return found;
            }
          } catch {}
          return list.length > 0 ? list[0] : null;
        });
      } catch { /* silent */ }
    };
    fetchNodes();
    const id = setInterval(fetchNodes, 10000);
    return () => { alive = false; clearInterval(id); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const nid = () => selectedNode?.id;

  // ── Load node service data ────────────────────────────────────────────────
  const loadNodeData = useCallback(async (nodeId: string) => {
    try {
      const [cat, rl, pol] = await Promise.all([
        axios.get(API_BASE + "/api/v1/nodes/" + nodeId + "/svc/catalog", { headers: authHeaders(), timeout: 10000 }),
        axios.get(API_BASE + "/api/v1/nodes/" + nodeId + "/svc/rules", { headers: authHeaders(), timeout: 10000 }),
        axios.get(API_BASE + "/api/v1/nodes/" + nodeId + "/svc/policy", { headers: authHeaders(), timeout: 10000 }).catch(() => ({ data: [] })),
      ]);
      const rawCat = Array.isArray(cat.data) ? cat.data : [];
      let maxSeen = 0;
      const mapped = rawCat.map((c: any) => {
        const ls = Number(c.last_seen || 0);
        if (ls > maxSeen) maxSeen = ls;
        return {
          name: c.service_name,
          displayName: c.display_name || c.service_name,
          status: normStatus(c.status),
          startType: normStartType(c.start_type),
          lastSeen: ls,
        };
      });
      setServices(mapped);
      setLastScannedAt(maxSeen);
      setRules(Array.isArray(rl.data) ? rl.data : []);
      const pMap: Record<string, string> = {};
      (Array.isArray(pol.data) ? pol.data : []).forEach((p: any) => {
        if (p?.service_name && p?.tier) pMap[String(p.service_name).toLowerCase()] = String(p.tier).toUpperCase();
      });
      setPolicies(pMap);
    } catch { /* silent on first load */ }
  }, [authHeaders]);

  useEffect(() => {
    setPage(1);
    if (selectedNode?.id) loadNodeData(selectedNode.id);
    else { setServices([]); setRules([]); setPolicies({}); setLastScannedAt(0); }
  }, [selectedNode?.id, loadNodeData]);

  useEffect(() => { setPage(1); }, [searchQuery, mainTab]);

  // ── Derived maps & counts ─────────────────────────────────────────────────
  const ruleMap: Record<string, any> = Object.fromEntries(rules.map((r: any) => [r.service_name, r]));
  const nowSec = Date.now() / 1000;

  const getTier = (svcName: string): string => policies[String(svcName || "").toLowerCase()] || "SAFE";

  const effStatus = (svc: any): string => {
    if (activeCmd && activeCmd.service === svc.name) return "healing";
    const r = ruleMap[svc.name];
    if (r && r.maintenance_until && r.maintenance_until > nowSec) return "maintenance";
    if (svc.status === "running") return "running";
    if (svc.status === "failed") return "down";
    if (svc.status === "stopped") {
      if (r && r.desired_state === "keep_running") return "down";
      return "standby";
    }
    return "unknown";
  };

  const counts = {
    monitored: rules.length,
    healthy: 0, down: 0, standby: 0, healing: 0, maintenance: 0,
  };
  services.forEach((s) => {
    const st = effStatus(s);
    if (st === "running") counts.healthy++;
    else if (st === "down") counts.down++;
    else if (st === "standby") counts.standby++;
    else if (st === "healing") counts.healing++;
    else if (st === "maintenance") counts.maintenance++;
  });

  // ── Per-tab filtering ─────────────────────────────────────────────────────
  const getTabServices = (): any[] => {
    let base: any[];
    if (mainTab === "watchlist") {
      // ONLY services explicitly in service_rules
      base = services.filter((s) => !!ruleMap[s.name]);
    } else if (mainTab === "recommended") {
      // From catalog that match recommended set, NOT already monitored
      base = services.filter((s) => RECOMMENDED_SET.has(s.name.toLowerCase()));
    } else {
      // All OS services
      base = services;
    }

    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      base = base.filter((s) =>
        s.name.toLowerCase().includes(q) ||
        String(s.displayName || "").toLowerCase().includes(q)
      );
    }

    return base.sort((a, b) => {
      const order: Record<string, number> = { healing: 0, down: 1, running: 2, maintenance: 3, standby: 4, unknown: 5 };
      const oa = order[effStatus(a)] ?? 5;
      const ob = order[effStatus(b)] ?? 5;
      if (oa !== ob) return oa - ob;
      return a.name.localeCompare(b.name);
    });
  };

  const filtered = getTabServices();
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedServices = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  // ── Actions ───────────────────────────────────────────────────────────────
  const discover = async () => {
    if (!selectedNode) return;
    setIsDiscovering(true);
    try {
      const res = await axios.post(API_BASE + "/api/v1/nodes/" + nid() + "/svc/discover", {}, { headers: authHeaders(), timeout: 15000 });
      if (res.data.denied) { toast.error(denyMessage(res.data.denied)); return; }
      const cmdId = res.data.cmd_id;
      for (let i = 0; i < 60; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        const st = await axios.get(API_BASE + "/api/v1/nodes/" + nid() + "/svc/discover/" + cmdId, { headers: authHeaders(), timeout: 10000 });
        if (st.data.state === "COMPLETED") {
          toast.success((st.data.services?.length || 0) + " services discovered on " + selectedNode.hostname);
          await loadNodeData(nid());
          return;
        }
        if (["FAILED", "EXPIRED", "NOT_FOUND"].includes(st.data.state)) {
          toast.error("Discover " + st.data.state.toLowerCase());
          return;
        }
      }
      toast.info("Agent is still scanning — refresh in a moment");
    } catch { toast.error("Discover failed"); }
    finally { setIsDiscovering(false); }
  };

  const doAction = async (svc: any, action: string, confirmed = false) => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    const myToken = ++pollToken.current;
    try {
      const res = await axios.post(
        API_BASE + "/api/v1/nodes/" + nid() + "/svc/action",
        { service: svc.name, action, reason: "", confirmed },
        { headers: authHeaders(), timeout: 15000 }
      );
      const d = res.data;
      if (d.denied) { toast.error(denyMessage(d.denied)); return; }
      if (d.needs_confirm) { setConfirmBox({ svc, action }); return; }
      if (d.state === "NOOP") { toast.info(svc.name + " is already " + (action === "start" ? "running" : "stopped")); return; }
      if (!d.cmd_id) { toast.error("No command id"); return; }
      setActiveCmd({ cmdId: d.cmd_id, service: svc.name, action });
      for (let i = 0; i < 40; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        if (pollToken.current !== myToken) return;
        try {
          const st = await axios.get(
            API_BASE + "/api/v1/nodes/" + nid() + "/svc/commands/" + d.cmd_id,
            { headers: authHeaders(), timeout: 10000 }
          );
          const s = st.data.state;
          if (["COMPLETED", "FAILED", "TIMEOUT", "EXPIRED", "DENIED", "NOOP"].includes(s)) {
            if (pollToken.current === myToken) setActiveCmd(null);
            if (s === "COMPLETED") {
              toast.success(st.data.result || (svc.name + " " + action + " confirmed"));
              loadNodeData(nid());
            } else {
              toast.error(svc.name + ": " + (st.data.error || st.data.result || action + " " + s.toLowerCase()));
              loadNodeData(nid());
            }
            return;
          }
        } catch { /* keep polling */ }
      }
      setActiveCmd(null);
      toast.info("Still pending — check Command History");
    } catch { toast.error("Action failed"); setActiveCmd(null); }
  };

  // 1-click auto-heal toggle from service row
  const quickToggleHeal = async (svc: any) => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    const existing = ruleMap[svc.name];
    const nextHeal = !(existing && existing.auto_heal_on);
    try {
      const res = await axios.put(API_BASE + "/api/v1/nodes/" + nid() + "/svc/rules", {
        service: svc.name,
        desired_state: nextHeal ? "keep_running" : (existing?.desired_state || "keep_running"),
        auto_heal_on: nextHeal,
        retry_limit: existing?.retry_limit ?? 3,
        alert_channel: existing?.alert_channel || "TELEGRAM",
        custom_message: existing?.custom_message || "",
      }, { headers: authHeaders(), timeout: 15000 });
      if (res.data.error) { toast.error(res.data.error); return; }
      toast.success(svc.name + ": Auto-Heal " + (nextHeal ? "ENABLED" : "DISABLED"));
      loadNodeData(nid());
    } catch { toast.error("Failed to update Auto-Heal rule"); }
  };

  // 1-click Monitor (Recommended tab): adds to watchlist with safe defaults
  const quickMonitor = async (svc: any) => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    if (ruleMap[svc.name]) { toast.info(svc.name + " is already monitored."); return; }
    try {
      const res = await axios.put(API_BASE + "/api/v1/nodes/" + nid() + "/svc/rules", {
        service: svc.name,
        desired_state: svc.status === "running" ? "keep_running" : "intentionally_stopped",
        auto_heal_on: false,
        retry_limit: 3,
        alert_channel: "NONE",
        custom_message: "",
      }, { headers: authHeaders(), timeout: 15000 });
      if (res.data.error) { toast.error(res.data.error); return; }
      toast.success(svc.name + " added to Watchlist (Monitor-Only). Enable Auto-Heal in Settings.");
      loadNodeData(nid());
    } catch { toast.error("Failed to add monitor rule"); }
  };

  const fetchHistory = async () => {
    try {
      const r = await axios.get(API_BASE + "/api/v1/nodes/" + nid() + "/svc/commands?limit=50", { headers: authHeaders(), timeout: 10000 });
      setHistory(Array.isArray(r.data) ? r.data : []);
    } catch { setHistory([]); }
    setHistoryOpen(true);
  };

  const retryCmd = async (c: any) => {
    try {
      const r = await axios.post(
        API_BASE + "/api/v1/nodes/" + nid() + "/svc/commands/" + c.cmd_id + "/retry",
        {}, { headers: authHeaders(), timeout: 15000 }
      );
      if (r.data.error) toast.error(r.data.error);
      else { toast.success("Command requeued"); fetchHistory(); }
    } catch { toast.error("Retry failed"); }
  };

  const openDetail = (svc: any) => {
    const r = ruleMap[svc.name];
    setFHeal(!!r?.auto_heal_on);
    setFRetries(r?.retry_limit ?? 3);
    setFDesired(r?.desired_state || "keep_running");
    setFChannel(r?.alert_channel || "NONE");
    setFMsg(r?.custom_message || "");
    setDetail(svc);
    setDetailTab("overview");
    setTimeline([]);
    setLogText("");
  };

  const savePolicy = async () => {
    if (!detail) return;
    try {
      const res = await axios.put(
        API_BASE + "/api/v1/nodes/" + nid() + "/svc/rules",
        { service: detail.name, desired_state: fDesired, auto_heal_on: fHeal, retry_limit: fRetries, alert_channel: fChannel, custom_message: fMsg },
        { headers: authHeaders(), timeout: 15000 }
      );
      if (res.data.error) { toast.error(res.data.error); return; }
      toast.success(res.data.applied === "queued" ? "Policy saved & queued for agent sync!" : "Policy saved");
      loadNodeData(nid());
    } catch { toast.error("Save failed"); }
  };

  // Roadmap Phase 1 (1a): delete a rule. The master is the only
  // authority — deleting here removes the rule from the master and
  // bumps the node rule version, so every agent drops it from its
  // cache on the next heartbeat (or at once, when online). A deleted
  // rule stops being enforced everywhere; there is no agent-side
  // copy left behind to keep healing the service.
  const deleteRule = async () => {
    if (!detail || !ruleMap[detail.name]) return;
    if (!confirm(`Remove the monitoring rule for ${detail.name}? The agent will stop watching and healing this service.`)) return;
    try {
      const res = await axios.delete(
        API_BASE + "/api/v1/nodes/" + nid() + "/svc/rules/" + encodeURIComponent(detail.name),
        { headers: authHeaders(), timeout: 15000 }
      );
      if (res.data.error) { toast.error(res.data.error); return; }
      toast.success(detail.name + ": Rule removed — agents will stop enforcing it.");
      setDetail(null);
      loadNodeData(nid());
    } catch { toast.error("Failed to remove rule"); }
  };

  const fetchLogs = async (svc: any) => {
    setLogLoading(true); setLogText("");
    try {
      const q = await axios.post(
        API_BASE + "/api/v1/nodes/" + nid() + "/svc/logs/" + encodeURIComponent(svc.name),
        {}, { headers: authHeaders(), timeout: 15000 }
      );
      if (q.data.denied) { setLogText("Denied: " + q.data.denied); return; }
      const cmdId = q.data.cmd_id;
      for (let i = 0; i < 20; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        const st = await axios.get(
          API_BASE + "/api/v1/nodes/" + nid() + "/svc/commands/" + cmdId,
          { headers: authHeaders(), timeout: 10000 }
        );
        if (st.data.state === "COMPLETED") { setLogText(st.data.result || "No logs."); break; }
        if (["FAILED", "TIMEOUT", "EXPIRED"].includes(st.data.state)) { setLogText(st.data.error || "Failed."); break; }
      }
    } catch { setLogText("Error fetching logs."); }
    finally { setLogLoading(false); }
  };

  const fetchTimeline = async (svc: any) => {
    try {
      const r = await axios.get(
        API_BASE + "/api/v1/nodes/" + nid() + "/svc/timeline/" + encodeURIComponent(svc.name) + "?limit=100",
        { headers: authHeaders(), timeout: 10000 }
      );
      setTimeline(Array.isArray(r.data) ? r.data : []);
    } catch { setTimeline([]); }
  };

  const doMaintenance = async () => {
    if (!maintBox) return;
    try {
      await axios.post(
        API_BASE + "/api/v1/nodes/" + nid() + "/svc/maintenance",
        { service: maintBox.name, hours: maintHours, reason: maintReason },
        { headers: authHeaders(), timeout: 15000 }
      );
      toast.success(maintHours > 0 ? "Maintenance set" : "Maintenance cleared");
      setMaintBox(null); setMaintReason("");
      loadNodeData(nid());
    } catch { toast.error("Failed"); }
  };

  // ─── KPI chips ────────────────────────────────────────────────────────────
  const chips = [
    { k: "monitored", label: "Monitored", v: counts.monitored, c: "text-cyan-700 dark:text-cyan-400" },
    { k: "running",   label: "Running",   v: counts.healthy,   c: "text-emerald-700 dark:text-emerald-400" },
    { k: "down",      label: "Down (Alert)", v: counts.down,   c: counts.down > 0 ? "text-red-700 dark:text-red-500" : "text-slate-600 dark:text-slate-400" },
    { k: "standby",   label: "Standby",   v: counts.standby,   c: "text-slate-600 dark:text-slate-400" },
    { k: "healing",   label: "Working",   v: counts.healing,   c: "text-blue-700 dark:text-blue-400" },
    { k: "maintenance", label: "Maint.",  v: counts.maintenance, c: "text-amber-700 dark:text-amber-400" },
  ];

  const hasDuplicateAgents = (selectedNode?.active_installs || 0) > 1;

  // ─── Service row renderer ─────────────────────────────────────────────────
  const renderServiceRow = (svc: any, showMonitorBtn = false) => {
    const st = effStatus(svc);
    const meta = STATUS_META[st] || STATUS_META.unknown;
    const isRunning = st === "running";
    const isWorking = st === "healing";
    const rule = ruleMap[svc.name];
    const tier = getTier(svc.name);
    const isBlocked = tier === "BLOCKED";
    const isRestricted = tier === "RESTRICTED";
    const hasDistinctTitle = svc.displayName && String(svc.displayName).toLowerCase() !== String(svc.name).toLowerCase();
    const alreadyMonitored = !!rule;

    return (
      <div
        key={svc.name}
        className={
          "bg-white dark:bg-[#0B1120] border rounded-[1.5rem] px-5 py-4 flex flex-col md:flex-row items-center gap-4 transition-all " +
          (st === "down" ? "border-red-300 dark:border-red-500/30" : "border-slate-200 dark:border-white/5 hover:border-slate-300 dark:hover:border-white/10")
        }
      >
        {/* Name + status */}
        <div className="flex items-center gap-3.5 w-full md:w-[40%] min-w-0">
          <span className={"h-3 w-3 rounded-full shrink-0 " + meta.dot} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-sm font-black uppercase text-slate-900 dark:text-white truncate">{svc.name}</h3>
              {isBlocked && (
                <Badge className="text-[8px] font-black uppercase bg-slate-200 dark:bg-white/10 text-slate-600 dark:text-slate-300">
                  <Lock className="h-2.5 w-2.5 mr-1" /> PROTECTED
                </Badge>
              )}
              {isRestricted && (
                <Badge className="text-[8px] font-black uppercase bg-amber-100 dark:bg-amber-500/15 text-amber-700 dark:text-amber-400">
                  <ShieldAlert className="h-2.5 w-2.5 mr-1" /> RESTRICTED
                </Badge>
              )}
            </div>
            <div className="flex items-center gap-2 mt-1 flex-wrap">
              <Badge className={"text-[8px] font-black uppercase " + meta.badge}>{meta.label}</Badge>
              <span className="text-[10px] font-mono text-slate-600 dark:text-slate-500 truncate">
                {String(svc.startType || "auto").toUpperCase()}{hasDistinctTitle ? " · " + svc.displayName : ""}
              </span>
            </div>
          </div>
        </div>

        {/* Auto-heal toggle / monitor badge */}
        <div className="w-full md:w-[24%] text-[10px] text-slate-600 font-bold uppercase tracking-wider">
          {showMonitorBtn && !alreadyMonitored ? (
            <button
              onClick={() => quickMonitor(svc)}
              disabled={!canControl}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-500/20 transition-all disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" /> + Monitor
            </button>
          ) : (
            <button
              onClick={() => quickToggleHeal(svc)}
              disabled={!canControl || isBlocked}
              title="Click to toggle Watchdog Auto-Heal"
              className={
                "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition-all " +
                (rule?.auto_heal_on
                  ? "bg-cyan-500/10 border-cyan-500/30 text-cyan-700 dark:text-cyan-400"
                  : "border-transparent text-slate-600 hover:border-slate-300 dark:hover:border-slate-700")
              }
            >
              <ShieldCheck className={"h-3.5 w-3.5 " + (rule?.auto_heal_on ? "text-cyan-700 dark:text-cyan-500" : "opacity-40")} />
              {rule
                ? (rule.auto_heal_on ? ("Auto-heal ON · " + rule.retry_limit + " tries") : "Monitored · heal OFF")
                : "Not monitored"}
            </button>
          )}
        </div>

        {/* Action buttons */}
        <div className="flex items-center gap-2 w-full md:w-[36%] justify-end shrink-0 flex-wrap sm:flex-nowrap">
          <Button variant="outline" size="icon" title="Policy & Details" onClick={() => openDetail(svc)} className="h-9 w-9 rounded-xl">
            <Settings className="h-4 w-4" />
          </Button>
          <Button
            variant="outline" size="icon"
            title={rule?.maintenance_until > nowSec ? "Resume" : "Maintenance"}
            onClick={() => setMaintBox(svc)}
            className="h-9 w-9 rounded-xl"
          >
            <PauseCircle className="h-4 w-4" />
          </Button>
          <Button
            variant="ghost" size="icon" title="Logs"
            onClick={() => { openDetail(svc); setDetailTab("logs"); fetchLogs(svc); }}
            className="h-9 w-9 rounded-xl"
          >
            <Terminal className="h-4 w-4" />
          </Button>

          {isWorking ? (
            <Button disabled className="h-9 px-4 text-[10px] font-black uppercase rounded-xl bg-blue-500/15 text-blue-700 dark:text-blue-400">
              <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> Working…
            </Button>
          ) : isBlocked ? (
            <Button disabled variant="outline" className="h-9 px-3 text-[9px] font-black uppercase rounded-xl opacity-50">
              <Lock className="h-3 w-3 mr-1.5" /> Locked
            </Button>
          ) : (
            <>
              {isRunning && (
                <Button
                  disabled={!canControl || hasDuplicateAgents || !selectedNode?.is_online}
                  variant="outline" size="icon" title="Restart"
                  onClick={() => doAction(svc, "restart")}
                  className="h-9 w-9 rounded-xl disabled:opacity-40"
                >
                  <RotateCw className="h-4 w-4" />
                </Button>
              )}
              {isRunning ? (
                <Button
                  disabled={!canControl || hasDuplicateAgents || !selectedNode?.is_online}
                  onClick={() => doAction(svc, "stop")}
                  className="h-9 px-4 text-[10px] font-black uppercase rounded-xl bg-red-500/10 text-red-700 dark:text-red-400 hover:bg-red-600 hover:text-white disabled:opacity-40"
                >
                  <Square className="h-3 w-3 mr-2 fill-current" /> Stop
                </Button>
              ) : (
                <Button
                  disabled={!canControl || hasDuplicateAgents || !selectedNode?.is_online}
                  onClick={() => doAction(svc, "start")}
                  className="h-9 px-4 text-[10px] font-black uppercase rounded-xl bg-emerald-700 text-white hover:bg-emerald-800 disabled:opacity-40"
                >
                  <Play className="h-3 w-3 mr-2 fill-current" /> Start
                </Button>
              )}
            </>
          )}
        </div>
      </div>
    );
  };

  // ─── Render ───────────────────────────────────────────────────────────────
  return (
    <div className="space-y-6 pb-10">
      {/* Header */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-lg font-black text-slate-900 dark:text-white tracking-tight flex items-center gap-2 uppercase">
            <Zap className="h-5 w-5 text-cyan-700 dark:text-cyan-400" /> Service Manager
          </h1>
          <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">
            {lastScannedAt > 0 ? ("Last synced " + formatScanAgo(lastScannedAt)) : "On-demand service control & auto-heal watchdog"}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <Button onClick={fetchHistory} variant="outline" className="h-10 px-4 text-[10px] font-black uppercase tracking-widest rounded-xl">
            <History className="h-3.5 w-3.5 mr-2" /> History
          </Button>
          <Button
            onClick={discover}
            disabled={isDiscovering || !selectedNode || !selectedNode?.is_online}
            className="bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl disabled:opacity-40"
          >
            <RefreshCw className={"h-3.5 w-3.5 mr-2 " + (isDiscovering ? "animate-spin" : "")} />
            {isDiscovering ? "Discovering..." : "Discover"}
          </Button>
        </div>
      </div>

      {/* Banners */}
      {hasDuplicateAgents && (
        <div className="flex items-center gap-3 bg-orange-50 dark:bg-orange-500/10 border border-orange-300 dark:border-orange-500/30 rounded-2xl px-4 py-3 text-orange-700 dark:text-orange-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span className="text-xs font-bold">
            Duplicate agent instances ({selectedNode.active_installs} AGENTS) detected on {selectedNode.hostname}. Control actions are locked until resolved.
          </span>
        </div>
      )}
      {activeCmd && (
        <div className="flex items-center gap-3 bg-blue-50 dark:bg-blue-500/10 border border-blue-200 dark:border-blue-500/30 rounded-2xl px-4 py-3">
          <RefreshCw className="h-4 w-4 text-blue-700 dark:text-blue-400 animate-spin" />
          <span className="text-xs font-bold text-blue-800 dark:text-blue-300">
            {(ACTION_VERB[activeCmd.action] || "Updating") + " " + activeCmd.service + "… waiting for agent OS confirmation"}
          </span>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {chips.map((ch) => (
          <div key={ch.label} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-4">
            <div className={"text-2xl font-black " + ch.c}>{ch.v}</div>
            <div className="text-[9px] font-black uppercase tracking-widest text-slate-600 mt-1">{ch.label}</div>
          </div>
        ))}
      </div>

      {/* Main layout */}
      <div className="grid grid-cols-12 gap-6">
        {/* Node selector */}
        <div className="col-span-12 lg:col-span-3 space-y-3">
          <h3 className="text-[10px] font-black text-slate-600 uppercase tracking-[0.2em] px-2">Target Node</h3>
          {nodes.map((node) => (
            <button
              key={node.id}
              onClick={() => { pollToken.current++; setActiveCmd(null); setSelectedNode(node); }}
              className={
                "w-full text-left p-4 rounded-2xl border transition-all flex items-center justify-between " +
                (selectedNode?.id === node.id
                  ? "bg-cyan-50 dark:bg-cyan-500/10 border-cyan-300 dark:border-cyan-500"
                  : "bg-white dark:bg-[#0B1120] border-slate-200 dark:border-white/5 hover:border-slate-300 dark:hover:border-white/10")
              }
            >
              <div className="flex items-center gap-3 min-w-0">
                <Server className={"h-5 w-5 shrink-0 " + (node.is_online ? "text-cyan-700 dark:text-cyan-400" : "text-red-700 dark:text-red-500")} />
                <div className="flex flex-col min-w-0">
                  <span className="text-sm font-black text-slate-900 dark:text-white flex items-center gap-2 truncate">
                    {node.hostname}
                    {!node.is_online && <Badge variant="outline" className="text-[8px] h-4 px-1 bg-red-100 dark:bg-red-500/10 text-red-700 dark:text-red-500">OFFLINE</Badge>}
                  </span>
                  <span className="text-[9px] font-mono text-slate-600 mt-0.5 truncate">{node.ip_address} · {node.os_type}</span>
                </div>
              </div>
              {selectedNode?.id === node.id && node.is_online && (
                <div className="h-2 w-2 bg-cyan-500 rounded-full animate-pulse shrink-0" />
              )}
            </button>
          ))}
        </div>

        {/* Right panel */}
        <div className="col-span-12 lg:col-span-9 space-y-4">
          {/* 3-Tab bar */}
          <div className="flex items-center gap-1 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-1.5 rounded-2xl">
            {([
              { id: "watchlist",    icon: Star,  label: "Watchlist",     desc: `${counts.monitored} monitored` },
              { id: "recommended",  icon: Eye,   label: "Recommended",   desc: "Critical stack" },
              { id: "all",          icon: List,  label: "All Services",  desc: `${services.length} total` },
            ] as { id: MainTab; icon: any; label: string; desc: string }[]).map((tab) => (
              <button
                key={tab.id}
                onClick={() => setMainTab(tab.id)}
                className={
                  "flex-1 flex items-center justify-center gap-2 py-2.5 px-3 rounded-xl text-[10px] font-black uppercase tracking-wider transition-all " +
                  (mainTab === tab.id
                    ? "bg-cyan-700 text-white shadow-sm"
                    : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-white/5")
                }
              >
                <tab.icon className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">{tab.label}</span>
                <span className={"text-[9px] font-medium " + (mainTab === tab.id ? "text-cyan-100" : "text-slate-600 dark:text-slate-400")}>
                  ({tab.desc})
                </span>
              </button>
            ))}
          </div>

          {/* Tab descriptions */}
          {mainTab === "watchlist" && (
            <div className="text-[11px] text-slate-600 dark:text-slate-400 px-1">
              Services explicitly added to the watchdog. Use <strong>Recommended</strong> or <strong>All Services</strong> tab to add new ones.
            </div>
          )}
          {mainTab === "recommended" && (
            <div className="text-[11px] text-slate-600 dark:text-slate-400 px-1">
              Critical services detected on this node. Click <strong>+ Monitor</strong> to add to watchlist with safe defaults (Monitor-Only, no auto-heal).
            </div>
          )}
          {mainTab === "all" && (
            <div className="text-[11px] text-slate-600 dark:text-slate-400 px-1">
              Full OS service catalog ({services.length} services). Search by name to find specific services.
            </div>
          )}

          {/* Search bar (only for recommended + all tabs) */}
          {(mainTab === "recommended" || mainTab === "all") && (
            <div className="relative">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-600 dark:text-slate-400" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-xl pl-10 pr-8 py-2.5 text-xs font-bold outline-none focus:border-cyan-400"
                placeholder={mainTab === "all" ? "Search all services by name…" : "Filter recommended services…"}
              />
              {searchQuery && (
                <button onClick={() => setSearchQuery("")} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-600 dark:text-slate-400 hover:text-slate-900 text-xs font-black">✕</button>
              )}
            </div>
          )}

          {/* Service list */}
          {!selectedNode ? (
            <div className="py-20 text-center text-slate-600 font-bold uppercase tracking-widest text-sm bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem]">
              Select a node
            </div>
          ) : filtered.length === 0 ? (
            <div className="py-16 text-center bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] space-y-3">
              <p className="text-slate-600 font-bold uppercase tracking-widest text-xs">
                {mainTab === "watchlist" && services.length === 0 && 'No services cached — click "Discover" to scan node'}
                {mainTab === "watchlist" && services.length > 0 && "No monitored services yet — add some from Recommended or All Services"}
                {mainTab === "recommended" && "No recommended services detected on this node"}
                {mainTab === "all" && (services.length === 0 ? 'No services cached — click "Discover" to scan node' : "No services match your search")}
              </p>
              {mainTab === "watchlist" && services.length > 0 && (
                <Button variant="outline" size="sm" onClick={() => setMainTab("recommended")} className="text-[10px] font-black uppercase">
                  Browse Recommended Stack
                </Button>
              )}
            </div>
          ) : (
            <div className="space-y-3">
              {pagedServices.map((svc) => renderServiceRow(svc, mainTab === "recommended"))}

              {totalPages > 1 && (
                <div className="flex items-center justify-between pt-3 px-2">
                  <span className="text-[10px] font-bold uppercase tracking-widest text-slate-600">
                    Showing {(safePage - 1) * PAGE_SIZE + 1}–{Math.min(safePage * PAGE_SIZE, filtered.length)} of {filtered.length}
                  </span>
                  <div className="flex items-center gap-2">
                    <Button variant="outline" size="sm" disabled={safePage <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))} className="h-8 text-[10px] font-black uppercase px-3">Prev</Button>
                    <span className="text-[10px] font-black uppercase tracking-widest text-slate-600 dark:text-slate-400 px-2">Page {safePage} / {totalPages}</span>
                    <Button variant="outline" size="sm" disabled={safePage >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))} className="h-8 text-[10px] font-black uppercase px-3">Next</Button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* ── Detail Dialog ───────────────────────────────────────────────────── */}
      <Dialog open={!!detail} onOpenChange={(o) => { if (!o) setDetail(null); }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2">
              <span className={"h-3 w-3 rounded-full " + (STATUS_META[detail ? effStatus(detail) : "unknown"] || STATUS_META.unknown).dot} />
              {detail?.displayName || detail?.name}
            </DialogTitle>
            <DialogDescription className="text-xs font-mono">
              {detail?.name} · Startup: {String(detail?.startType || "auto").toUpperCase()} · {ruleMap[detail?.name] ? ("Monitored · policy v" + ruleMap[detail?.name].version) : "Not monitored — set a policy to protect it"}
            </DialogDescription>
          </DialogHeader>

          <div className="flex gap-2 border-b pb-2 mb-4">
            {[["overview", "Overview"], ["policy", "Policy"], ["logs", "Logs"], ["timeline", "Timeline"]].map(([k, l]) => (
              <button
                key={k}
                onClick={() => {
                  setDetailTab(k);
                  if (k === "timeline" && detail) fetchTimeline(detail);
                  if (k === "logs" && detail && !logText) fetchLogs(detail);
                }}
                className={"text-[10px] font-black uppercase tracking-widest px-3 py-2 rounded-lg " + (detailTab === k ? "bg-cyan-100 dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-300" : "text-slate-600")}
              >
                {l}
              </button>
            ))}
          </div>

          {detailTab === "overview" && detail && (
            <div className="space-y-3 text-sm">
              <div className="flex justify-between"><span className="text-slate-600 font-bold uppercase text-[10px] tracking-widest">Status</span><b>{(STATUS_META[effStatus(detail)] || STATUS_META.unknown).label}</b></div>
              <div className="flex justify-between"><span className="text-slate-600 font-bold uppercase text-[10px] tracking-widest">Service Unit</span><b className="font-mono">{detail.name}</b></div>
              <div className="flex justify-between"><span className="text-slate-600 font-bold uppercase text-[10px] tracking-widest">Startup Type</span><b className="uppercase">{detail.startType || "auto"}</b></div>
              <div className="flex justify-between"><span className="text-slate-600 font-bold uppercase text-[10px] tracking-widest">Safety Tier</span><b>{getTier(detail.name)}</b></div>
              <div className="flex justify-between"><span className="text-slate-600 font-bold uppercase text-[10px] tracking-widest">Node</span><b>{selectedNode?.hostname}</b></div>
              <div className="flex justify-between"><span className="text-slate-600 font-bold uppercase text-[10px] tracking-widest">Policy version</span><b>{ruleMap[detail.name]?.version ?? "—"}</b></div>
              <div className="flex justify-between"><span className="text-slate-600 font-bold uppercase text-[10px] tracking-widest">Desired state</span><b>{ruleMap[detail.name]?.desired_state?.replace(/_/g, " ") ?? "—"}</b></div>
              {ruleMap[detail.name]?.desired_state === "intentionally_stopped" && (
                <div className="text-xs font-bold text-slate-600 dark:text-slate-300">Manually stopped — auto-heal will not restart this service until you start it again.</div>
              )}
              {ruleMap[detail.name]?.maintenance_until > nowSec && (
                <div className="flex items-center gap-2 text-yellow-700 dark:text-yellow-400 text-xs font-bold">
                  <Clock className="h-4 w-4" /> Maintenance until {new Date(ruleMap[detail.name].maintenance_until * 1000).toLocaleString()}
                </div>
              )}
            </div>
          )}

          {detailTab === "policy" && detail && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-black uppercase tracking-widest">Monitor this service</span>
                <Switch checked={fDesired !== "intentionally_stopped"} onCheckedChange={(v) => setFDesired(v ? "keep_running" : "intentionally_stopped")} />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-black uppercase tracking-widest">Auto-heal on crash</span>
                <Switch checked={fHeal} onCheckedChange={setFHeal} />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-black uppercase tracking-widest">Max retries</span>
                <input
                  type="number" min={0} max={20} value={fRetries}
                  onChange={(e) => setFRetries(parseInt(e.target.value) || 0)}
                  className="w-20 bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2 text-xs font-mono text-center"
                />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-black uppercase tracking-widest">Alert channel</span>
                <select
                  value={fChannel}
                  onChange={(e) => setFChannel(e.target.value)}
                  className="bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2 text-xs font-bold"
                >
                  {["NONE", "TELEGRAM", "EMAIL", "WEBHOOK"].map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>
              <div>
                <span className="text-xs font-black uppercase tracking-widest block mb-1">Custom alert message</span>
                <textarea
                  value={fMsg} onChange={(e) => setFMsg(e.target.value)}
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-xl p-3 text-xs font-mono resize-none"
                  rows={2} placeholder="Optional custom alert message…"
                />
              </div>
              <Button onClick={savePolicy} className="w-full bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs rounded-xl">
                Save Policy
              </Button>
              {ruleMap[detail.name] && (
                <Button onClick={deleteRule} variant="outline" className="w-full text-red-700 dark:text-red-400 border-red-300 dark:border-red-800 font-black uppercase text-xs rounded-xl">
                  Remove Rule
                </Button>
              )}
            </div>
          )}

          {detailTab === "logs" && (
            <div className="font-mono text-xs bg-white dark:bg-slate-950 text-emerald-700 dark:text-emerald-400 rounded-xl p-4 max-h-80 overflow-y-auto whitespace-pre-wrap">
              {logLoading ? "Fetching logs from agent…" : (logText || "No log data")}
            </div>
          )}

          {detailTab === "timeline" && (
            <div className="space-y-2 max-h-80 overflow-y-auto">
              {timeline.length === 0 && <p className="text-xs text-slate-600">No events yet.</p>}
              {timeline.map((ev: any) => {
                let dText = "";
                try {
                  const d = typeof ev.details === "string" ? JSON.parse(ev.details) : (ev.details || {});
                  if (d.action) dText = String(d.action).toUpperCase() + (d.state ? " · " + d.state : "") + (d.error ? " (" + d.error + ")" : "");
                  else if (d.desired_state) dText = "Policy v" + (d.version || 1) + " · " + d.desired_state + (d.auto_heal_on ? " (Auto-Heal ON)" : "");
                  else if (d.maintenance_hours !== undefined) dText = d.maintenance_hours > 0 ? ("Paused " + d.maintenance_hours + "h") : "Resumed";
                  else if (d.event) dText = d.event + (d.message ? ": " + d.message : "");
                } catch { dText = String(ev.details || ""); }
                return (
                  <div key={ev.id} className="flex items-center gap-3 text-xs border-b border-slate-100 dark:border-white/5 pb-2">
                    <Badge className="text-[8px] uppercase shrink-0">{ev.type}</Badge>
                    <span className="text-slate-600 shrink-0">{new Date(ev.ts * 1000).toLocaleString()}</span>
                    <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300 truncate">{dText}</span>
                    <span className="ml-auto text-slate-600 dark:text-slate-400 shrink-0">{ev.actor || "system"}</span>
                  </div>
                );
              })}
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* ── Command History Dialog ──────────────────────────────────────────── */}
      <Dialog open={historyOpen} onOpenChange={setHistoryOpen}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2"><History className="h-5 w-5" /> Command History</DialogTitle>
            <DialogDescription className="text-xs">Every control command with its honest state. Failed ones can be retried.</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            {history.length === 0 && <p className="text-xs text-slate-600">No commands yet.</p>}
            {history.map((c: any) => (
              <div key={c.cmd_id} className="flex items-center gap-3 text-xs border rounded-xl p-3">
                <div className="flex-1 min-w-0">
                  <b className="uppercase">{c.action}</b> <span className="font-mono">{c.service}</span>
                  <div className="text-slate-600">{new Date(c.created_at * 1000).toLocaleString()} · {c.requested_by || ""}</div>
                  {(c.error || c.result) && (
                    <div className={"text-[10px] font-mono mt-1 truncate " + (c.state === "FAILED" ? "text-red-700 dark:text-red-500" : "text-slate-600 dark:text-slate-400")}>
                      {c.error || c.result}
                    </div>
                  )}
                </div>
                <Badge className="text-[8px] uppercase">{CMD_LABEL[c.state] || c.state}</Badge>
                {["FAILED", "TIMEOUT", "EXPIRED"].includes(c.state) && (
                  <Button size="sm" variant="outline" onClick={() => retryCmd(c)} className="text-[9px] uppercase font-black">Retry</Button>
                )}
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>

      {/* ── Restricted Confirm Dialog ───────────────────────────────────────── */}
      <Dialog open={!!confirmBox} onOpenChange={(o) => { if (!o) { setConfirmBox(null); setTypedName(""); } }}>
        <DialogContent className="max-w-sm rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2 text-red-700 dark:text-red-600">
              <AlertTriangle className="h-5 w-5" /> Restricted service
            </DialogTitle>
            <DialogDescription className="text-xs font-bold">
              <span className="text-cyan-700 dark:text-cyan-600">{confirmBox?.svc?.name}</span> is RESTRICTED. Type its exact name to {confirmBox?.action} it.
            </DialogDescription>
          </DialogHeader>
          <input
            value={typedName} onChange={(e) => setTypedName(e.target.value)}
            placeholder="type service name"
            className="w-full bg-slate-100 dark:bg-black/40 border rounded-xl p-3 text-sm font-mono"
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => { setConfirmBox(null); setTypedName(""); }}>Abort</Button>
            <Button
              disabled={typedName !== confirmBox?.svc?.name}
              className="bg-red-600 hover:bg-red-700 text-white"
              onClick={() => { const b = confirmBox; setConfirmBox(null); setTypedName(""); doAction(b.svc, b.action, true); }}
            >
              Confirm {confirmBox?.action}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Maintenance Dialog ──────────────────────────────────────────────── */}
      <Dialog open={!!maintBox} onOpenChange={(o) => { if (!o) setMaintBox(null); }}>
        <DialogContent className="max-w-sm rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2">
              <Clock className="h-5 w-5 text-yellow-700 dark:text-yellow-500" /> Maintenance
            </DialogTitle>
            <DialogDescription className="text-xs">Pause auto-healing for <b>{maintBox?.name}</b>. Auto-expires.</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <select
              value={maintHours} onChange={(e) => setMaintHours(Number(e.target.value))}
              className="w-full bg-slate-100 dark:bg-black/40 border rounded-xl p-3 text-sm font-bold"
            >
              <option value={0}>Resume now</option>
              <option value={1}>1 hour</option>
              <option value={2}>2 hours</option>
              <option value={6}>6 hours</option>
              <option value={12}>12 hours</option>
              <option value={24}>24 hours</option>
            </select>
            <input
              value={maintReason} onChange={(e) => setMaintReason(e.target.value)}
              placeholder="Reason (optional)"
              className="w-full bg-slate-100 dark:bg-black/40 border rounded-xl p-3 text-sm"
            />
          </div>
          <DialogFooter>
            <Button onClick={doMaintenance} className="w-full bg-yellow-700 hover:bg-yellow-800 text-white font-black uppercase text-xs rounded-xl">Apply</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
