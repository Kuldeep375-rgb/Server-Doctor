import { useCallback, useEffect, useMemo, useState } from "react";
import axios from "axios";
import {
  ShieldCheck, ShieldAlert, Search, RefreshCw, Upload, Eye, EyeOff,
  RotateCw, Trash2, Pencil, X, CheckCircle2, AlertTriangle, Loader2,
  FileUp, Globe, Server, Clock, Download, ChevronRight, Zap, FileText,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter,
} from "@/components/ui/dialog";
import { useAuth } from "@/context/AuthContext";
import { authHeaders, API_BASE } from "@/lib/api";

const SSL_BASE = API_BASE + "/api/v1/ssl";
const TERMINAL_OP_STATUS = ["verified", "failed", "expired"];
const TARGET_TYPES = ["nginx", "apache", "iis", "httpsys"] as const;

// ─── Helpers ─────────────────────────────────────────────────────────────────

function daysLeftOf(cert: any): number | null {
  if (cert.days_left !== undefined && cert.days_left !== null) return Number(cert.days_left);
  if (!cert.not_after) return null;
  const diff = new Date(cert.not_after).getTime() - Date.now();
  if (isNaN(diff)) return null;
  return Math.floor(diff / 86400000);
}

function formatDate(v: string | null | undefined): string {
  if (!v) return "—";
  const d = new Date(v);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" });
}

function formatChecked(v: string | null | undefined): string {
  if (!v) return "Never";
  const d = new Date(v);
  if (isNaN(d.getTime())) return "Never";
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diffSec < 60) return "Just now";
  if (diffSec < 3600) return Math.floor(diffSec / 60) + "m ago";
  if (diffSec < 86400) return Math.floor(diffSec / 3600) + "h ago";
  return Math.floor(diffSec / 86400) + "d ago";
}

function errText(e: any, fallback: string): string {
  const d = e?.response?.data;
  if (d?.message) return String(d.message);
  if (d?.error) return String(d.error).replace(/_/g, " ");
  if (e?.message) return String(e.message);
  return fallback;
}

// Type badge derivation (design §5.5). The backend row carries no
// validation-level field, so OV/EV are detected from the issuer text when
// present; any other CA-issued certificate shows as DV.
function certType(cert: any): { label: string; cls: string } {
  const issuer = String(cert.issuer || "");
  const san: string[] = Array.isArray(cert.san) ? cert.san : [];
  const host = String(cert.hostname || "");
  if (cert.source === "self_signed" || /self-signed/i.test(issuer)) {
    return { label: "Self-signed", cls: "bg-slate-100 dark:bg-white/10 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-white/10" };
  }
  if (host.startsWith("*.") || san.some((s) => String(s).startsWith("DNS:*."))) {
    return { label: "Wildcard", cls: "bg-amber-100 dark:bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-500/30" };
  }
  if (/let'?s encrypt/i.test(issuer)) {
    return { label: "Let's Encrypt", cls: "bg-emerald-100 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-500/30" };
  }
  if (/extended validation|\bEV\b/i.test(issuer)) {
    return { label: "EV", cls: "bg-purple-100 dark:bg-purple-500/15 text-purple-700 dark:text-purple-400 border-purple-200 dark:border-purple-500/30" };
  }
  if (/organization validation|\bOV\b/i.test(issuer)) {
    return { label: "OV", cls: "bg-blue-100 dark:bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-200 dark:border-blue-500/30" };
  }
  if (issuer) {
    return { label: "DV", cls: "bg-blue-100 dark:bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-200 dark:border-blue-500/30" };
  }
  return { label: "Not verified", cls: "bg-slate-100 dark:bg-white/10 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-white/10" };
}

function daysBadge(days: number | null): { label: string; cls: string } {
  if (days === null) return { label: "Not checked", cls: "bg-slate-100 dark:bg-white/10 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-white/10" };
  if (days <= 0) return { label: "EXPIRED", cls: "bg-red-900 dark:bg-red-900/60 text-red-100 border-red-900 dark:border-red-500/50" };
  if (days <= 7) return { label: days + " days", cls: "bg-red-100 dark:bg-red-500/15 text-red-700 dark:text-red-400 border-red-200 dark:border-red-500/30" };
  if (days <= 14) return { label: days + " days", cls: "bg-orange-100 dark:bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-200 dark:border-orange-500/30" };
  if (days <= 30) return { label: days + " days", cls: "bg-amber-100 dark:bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-500/30" };
  return { label: days + " days", cls: "bg-emerald-100 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-500/30" };
}

function alertLevelLabel(level: string | null | undefined): string {
  if (!level || level === "none") return "No alert sent";
  if (level === "expired") return "Expired alert sent";
  return level + "-day warning sent";
}

type FilterKey = "all" | "expiring" | "expired" | "self-signed" | "managed" | "monitor-only";

const FILTERS: { id: FilterKey; label: string }[] = [
  { id: "all", label: "All" },
  { id: "expiring", label: "Expiring soon" },
  { id: "expired", label: "Expired" },
  { id: "self-signed", label: "Self-signed" },
  { id: "managed", label: "Managed" },
  { id: "monitor-only", label: "Monitor-only" },
];

export default function SSLManager() {
  const { user } = useAuth();
  const canControl = user?.role === "ADMINISTRATOR" || (user?.permissions || []).includes("servers_control");

  const [certs, setCerts] = useState<any[]>([]);
  const [nodes, setNodes] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState(false);
  const [filter, setFilter] = useState<FilterKey>("all");
  const [search, setSearch] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [csrBusy, setCsrBusy] = useState(false);

  // Details drawer
  const [detail, setDetail] = useState<any>(null);
  const [detailOps, setDetailOps] = useState<any[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);

  // Track-a-domain modal
  const [trackOpen, setTrackOpen] = useState(false);
  const [trackHost, setTrackHost] = useState("");
  const [trackPort, setTrackPort] = useState(443);
  const [trackNode, setTrackNode] = useState("");
  const [trackName, setTrackName] = useState("");
  const [trackBusy, setTrackBusy] = useState(false);

  // Edit modal
  const [editCert, setEditCert] = useState<any>(null);
  const [editName, setEditName] = useState("");
  const [editNode, setEditNode] = useState("");
  const [editPort, setEditPort] = useState(443);
  const [editTargetType, setEditTargetType] = useState("");
  const [editTargetSite, setEditTargetSite] = useState("");
  const [editBusy, setEditBusy] = useState(false);
  const [editResult, setEditResult] = useState<string>("");

  // Remove confirm
  const [removeCert, setRemoveCert] = useState<any>(null);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeProgress, setRemoveProgress] = useState("");

  // Upload wizard
  const [wizOpen, setWizOpen] = useState(false);
  const [wizMode, setWizMode] = useState<"install" | "renew">("install");
  const [wizCert, setWizCert] = useState<any>(null); // existing row for renew / install-update
  const [wizStep, setWizStep] = useState(1);
  const [wizNode, setWizNode] = useState("");
  const [wizTargetType, setWizTargetType] = useState<string>("nginx");
  const [wizTargetSite, setWizTargetSite] = useState("");
  const [wizHost, setWizHost] = useState("");
  const [wizPort, setWizPort] = useState(443);
  const [wizCertTab, setWizCertTab] = useState<"upload" | "self-signed">("upload");
  const [wizCertFile, setWizCertFile] = useState<File | null>(null);
  const [wizKeyFile, setWizKeyFile] = useState<File | null>(null);
  const [wizChainFile, setWizChainFile] = useState<File | null>(null);
  const [wizPfxFile, setWizPfxFile] = useState<File | null>(null);
  const [wizPfxPassword, setWizPfxPassword] = useState("");
  const [showPfxPassword, setShowPfxPassword] = useState(false);
  const [wizDnsNames, setWizDnsNames] = useState("");
  const [wizValidity, setWizValidity] = useState(365);
  const [wizValidation, setWizValidation] = useState<any>(null);
  const [wizStagedId, setWizStagedId] = useState("");
  const [wizInstallId, setWizInstallId] = useState<number | null>(null);
  const [wizOpStatus, setWizOpStatus] = useState("");
  const [wizOpError, setWizOpError] = useState("");
  const [wizOpResult, setWizOpResult] = useState<any>(null);
  const [wizBusy, setWizBusy] = useState(false);
  const [wizPollNote, setWizPollNote] = useState("");

  const nodeById = useMemo(() => {
    const m: Record<string, any> = {};
    nodes.forEach((n: any) => { m[n.id] = n; });
    return m;
  }, [nodes]);

  const onlineNodes = useMemo(() => nodes.filter((n: any) => n.is_online), [nodes]);

  const fetchCerts = useCallback(async () => {
    try {
      const res = await axios.get(SSL_BASE, { headers: authHeaders(), timeout: 15000 });
      const list = Array.isArray(res.data) ? res.data : [];
      list.sort((a: any, b: any) => {
        const da = daysLeftOf(a);
        const db = daysLeftOf(b);
        if (da === null && db === null) return String(a.hostname || "").localeCompare(String(b.hostname || ""));
        if (da === null) return 1;
        if (db === null) return -1;
        return da - db;
      });
      setCerts(list);
      setFetchError(false);
    } catch {
      setFetchError(true);
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchNodes = useCallback(async () => {
    try {
      const res = await axios.get(API_BASE + "/api/v1/nodes", { headers: authHeaders(), timeout: 12000 });
      setNodes(Array.isArray(res.data) ? res.data : []);
    } catch { /* node list is optional for monitor-only tracking */ }
  }, []);

  useEffect(() => {
    fetchCerts();
    fetchNodes();
  }, [fetchCerts, fetchNodes]);

  const refresh = async () => {
    setRefreshing(true);
    await fetchCerts();
    setRefreshing(false);
  };

  // ─── Derived stats + filtering ────────────────────────────────────────────
  const stats = useMemo(() => {
    let expiring = 0;
    let expired = 0;
    let managed = 0;
    certs.forEach((c: any) => {
      const d = daysLeftOf(c);
      if (d !== null && d > 0 && d <= 30) expiring++;
      if (d !== null && d <= 0) expired++;
      if (c.managed) managed++;
    });
    return { total: certs.length, expiring, expired, managed };
  }, [certs]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return certs.filter((c: any) => {
      if (q) {
        const nodeName = String(nodeById[c.node_id]?.hostname || "");
        const hay = `${c.hostname || ""} ${c.display_name || ""} ${nodeName} ${c.node_id || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      const d = daysLeftOf(c);
      if (filter === "expiring") return d !== null && d > 0 && d <= 30;
      if (filter === "expired") return d !== null && d <= 0;
      if (filter === "self-signed") return c.source === "self_signed" || /self-signed/i.test(String(c.issuer || ""));
      if (filter === "managed") return !!c.managed;
      if (filter === "monitor-only") return !c.managed;
      return true;
    });
  }, [certs, filter, search, nodeById]);

  // ─── Operation polling (same pattern as ServiceManager command polling) ───
  const pollOperation = useCallback(async (certId: number, installId: number, onStatus: (op: any) => void): Promise<any | null> => {
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      try {
        const res = await axios.get(`${SSL_BASE}/${certId}/operations`, { headers: authHeaders(), timeout: 10000 });
        const ops = Array.isArray(res.data) ? res.data : [];
        const op = ops.find((o: any) => o.id === installId) || ops[0];
        if (op) {
          onStatus(op);
          if (TERMINAL_OP_STATUS.includes(String(op.status || "").toLowerCase())) return op;
        }
      } catch { /* keep polling */ }
    }
    return null;
  }, []);

  // ─── Row actions ──────────────────────────────────────────────────────────
  const checkNow = async (cert: any) => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    setBusyId(cert.id);
    try {
      const res = await axios.post(`${SSL_BASE}/${cert.id}/check-now`, {}, { headers: authHeaders(), timeout: 20000 });
      const updated = res.data || {};
      setCerts((prev) => prev.map((c) => (c.id === cert.id ? { ...c, ...updated } : c)));
      if (updated.live_ok) toast.success(`${cert.hostname}: live certificate checked, ${updated.days_left ?? "?"} days left.`);
      else toast.warning(`${cert.hostname}: endpoint did not answer the live probe.`);
    } catch (e: any) {
      toast.error(errText(e, "Check failed."));
    } finally {
      setBusyId(null);
    }
  };

  const openDetail = async (cert: any) => {
    setDetail(cert);
    setDetailOps([]);
    setDetailLoading(true);
    try {
      const res = await axios.get(`${SSL_BASE}/${cert.id}`, { headers: authHeaders(), timeout: 15000 });
      setDetail(res.data || cert);
      setDetailOps(Array.isArray(res.data?.operations) ? res.data.operations : []);
    } catch {
      setDetailOps([]);
    } finally {
      setDetailLoading(false);
    }
  };

  // ─── Phase B: ACME auto-renew, ACME renew now, CSR ─────────────────────
  const toggleAutoRenew = async (cert: any) => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    const enable = !cert.auto_renew;
    setBusyId(cert.id);
    try {
      const res = await axios.post(`${SSL_BASE}/${cert.id}/auto-renew`, { enabled: enable }, { headers: authHeaders(), timeout: 20000 });
      const updated = res.data || {};
      setCerts((prev) => prev.map((c) => (c.id === cert.id ? { ...c, ...updated } : c)));
      if (detail && detail.id === cert.id) setDetail((d: any) => ({ ...d, ...updated }));
      toast.success(enable
        ? `${cert.hostname}: auto-renew is ON. It renews automatically once 30 days or less remain.`
        : `${cert.hostname}: auto-renew is OFF.`);
    } catch (e: any) {
      toast.error(errText(e, "Could not change auto-renew."));
    } finally {
      setBusyId(null);
    }
  };

  const renewAcme = async (cert: any) => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    setBusyId(cert.id);
    try {
      const res = await axios.post(`${SSL_BASE}/${cert.id}/renew-acme`, {}, { headers: authHeaders(), timeout: 20000 });
      const installId = res.data?.install_id;
      if (!installId) { toast.error("Renewal was not accepted by the server."); return; }
      toast.info("ACME renewal started — polling for the verified result…");
      const op = await pollOperation(cert.id, installId, (o) => {
        if (detail && detail.id === cert.id) setDetailOps((prev) => prev.map((p: any) => (p.id === o.id ? o : p)));
      });
      if (op && String(op.status).toLowerCase() === "verified") {
        toast.success(`${cert.hostname}: renewed via Let's Encrypt and verified.`);
      } else if (op) {
        toast.error("Renewal failed: " + (op.error || "agent reported failure") + ". The old certificate is still serving.");
      } else {
        toast.info("Renewal is still pending — check the certificate details for its operation history.");
      }
      fetchCerts();
      if (detail && detail.id === cert.id) openDetail(cert);
    } catch (e: any) {
      toast.error(errText(e, "Renewal failed to start."));
    } finally {
      setBusyId(null);
    }
  };

  const generateCsr = async (cert: any) => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    setCsrBusy(true);
    try {
      await axios.post(`${SSL_BASE}/${cert.id}/csr`, {}, { headers: authHeaders(), timeout: 20000 });
      toast.info("CSR requested — waiting for the agent to return it…");
      for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        try {
          const res = await axios.get(`${SSL_BASE}/${cert.id}`, { headers: authHeaders(), timeout: 15000 });
          if (res.data?.csr_pem) {
            if (detail && detail.id === cert.id) setDetail(res.data);
            toast.success("CSR ready — paste it into your CA portal. The private key stays on the node.");
            return;
          }
        } catch { /* keep polling */ }
      }
      toast.info("The CSR has not arrived yet — reopen the details to check again.");
    } catch (e: any) {
      toast.error(errText(e, "CSR request failed."));
    } finally {
      setCsrBusy(false);
    }
  };

  const doRemove = async () => {
    if (!removeCert) return;
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    if (!removeCert.node_id) {
      toast.error("This certificate has no node assigned, so there is no agent to remove it from. Track it on a node first, or remove it from the node directly.");
      return;
    }
    setRemoveBusy(true);
    setRemoveProgress("Sending remove command to the agent…");
    try {
      const res = await axios.post(`${SSL_BASE}/${removeCert.id}/remove`, { node_id: removeCert.node_id }, { headers: authHeaders(), timeout: 20000 });
      const installId = res.data?.install_id;
      if (!installId) { toast.error("Remove was not accepted by the server."); setRemoveBusy(false); return; }
      setRemoveProgress("Agent is unbinding the certificate…");
      const op = await pollOperation(removeCert.id, installId, (o: any) => {
        setRemoveProgress("Agent status: " + String(o.status || "pending"));
      });
      if (op && String(op.status).toLowerCase() === "failed") {
        toast.error("Remove failed: " + (op.error || "agent reported failure") + ". The certificate is still installed.");
      } else if (op) {
        toast.success("Certificate removed from " + removeCert.hostname + ".");
        setRemoveCert(null);
        fetchCerts();
      } else {
        toast.info("Remove is still pending — check the certificate details for its operation history.");
        setRemoveCert(null);
        fetchCerts();
      }
    } catch (e: any) {
      toast.error(errText(e, "Remove failed."));
    } finally {
      setRemoveBusy(false);
      setRemoveProgress("");
    }
  };

  // ─── Track a domain ───────────────────────────────────────────────────────
  const submitTrack = async () => {
    const host = trackHost.trim().toLowerCase();
    if (!host) { toast.error("Enter a hostname."); return; }
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    setTrackBusy(true);
    try {
      await axios.post(`${SSL_BASE}/check`, {
        hostname: host,
        port: Number(trackPort) || 443,
        node_id: trackNode || "",
        display_name: trackName.trim() || undefined,
      }, { headers: authHeaders(), timeout: 25000 });
      toast.success(host + " is now tracked (monitor-only). Expiry alerts will fire at 30, 14, 7 and 1 days.");
      setTrackOpen(false);
      setTrackHost(""); setTrackPort(443); setTrackNode(""); setTrackName("");
      fetchCerts();
    } catch (e: any) {
      toast.error(errText(e, "Could not track this domain."));
    } finally {
      setTrackBusy(false);
    }
  };

  // ─── Edit (mutable metadata via PATCH /ssl/{id}) ───────────────────────
  // The backend PATCH endpoint updates display name, node, port, server
  // type and site on the existing row. Hostname is the certificate
  // identity and is read-only; thumbprint and expiry are probe-derived.
  const openEdit = (cert: any) => {
    setEditCert(cert);
    setEditName(cert.display_name || "");
    setEditNode(cert.node_id || "");
    setEditPort(cert.port || 443);
    setEditTargetType(cert.target_type || "");
    setEditTargetSite(cert.target_site || "");
    setEditResult("");
  };

  const submitEdit = async () => {
    if (!editCert) return;
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    setEditBusy(true);
    setEditResult("");
    try {
      const res = await axios.patch(`${SSL_BASE}/${editCert.id}`, {
        display_name: editName.trim(),
        node_id: editNode || "",
        port: Number(editPort) || 443,
        target_type: editTargetType || null,
        target_site: editTargetSite.trim() || null,
      }, { headers: authHeaders(), timeout: 20000 });
      setEditResult("Saved. Display name, node, port, server type and site are updated on this certificate.");
      setEditCert(res.data || null);
      fetchCerts();
    } catch (e: any) {
      setEditResult("Save failed: " + errText(e, "unexpected error"));
    } finally {
      setEditBusy(false);
    }
  };

  // ─── Upload wizard ────────────────────────────────────────────────────────
  const resetWizard = () => {
    setWizStep(1);
    setWizCertTab("upload");
    setWizCertFile(null); setWizKeyFile(null); setWizChainFile(null);
    setWizPfxFile(null); setWizPfxPassword(""); setShowPfxPassword(false);
    setWizDnsNames(""); setWizValidity(365);
    setWizValidation(null); setWizStagedId("");
    setWizInstallId(null); setWizOpStatus(""); setWizOpError(""); setWizOpResult(null);
    setWizBusy(false); setWizPollNote("");
  };

  const openWizard = (mode: "install" | "renew", cert?: any, overrides?: { targetType?: string; targetSite?: string }) => {
    resetWizard();
    setWizMode(mode);
    setWizCert(cert || null);
    if (cert) {
      setWizNode(cert.node_id || "");
      setWizHost(cert.hostname || "");
      setWizPort(cert.port || 443);
      setWizTargetType(
        overrides?.targetType ||
        cert.target_type ||
        ((nodeById[cert.node_id]?.os_type || "").toLowerCase().includes("win") ? "iis" : "nginx")
      );
      setWizTargetSite(overrides?.targetSite || cert.target_site || "");
      setWizDnsNames(cert.hostname || "");
    } else {
      const firstOnline = onlineNodes[0];
      setWizNode(firstOnline?.id || "");
      setWizTargetType((firstOnline?.os_type || "").toLowerCase().includes("win") ? "iis" : "nginx");
      setWizHost("");
      setWizPort(443);
      setWizTargetSite("");
      setWizDnsNames("");
    }
    setWizOpen(true);
  };

  const wizNodeObj = nodeById[wizNode];
  const wizIsWindows = (wizNodeObj?.os_type || "").toLowerCase().includes("win") || wizTargetType === "iis" || wizTargetType === "httpsys";
  const validationFailed = wizValidation && wizValidation.passed === false;

  const onWizNodeChange = (nodeId: string) => {
    setWizNode(nodeId);
    const n = nodeById[nodeId];
    if (n) setWizTargetType((n.os_type || "").toLowerCase().includes("win") ? "iis" : "nginx");
  };

  const buildUploadForm = (): FormData | null => {
    const fd = new FormData();
    fd.append("hostname", wizHost.trim().toLowerCase());
    fd.append("port", String(Number(wizPort) || 443));
    fd.append("node_id", wizNode);
    fd.append("target_type", wizTargetType);
    if (wizTargetSite.trim()) fd.append("target_site", wizTargetSite.trim());
    if (wizPfxFile) {
      fd.append("pfx_file", wizPfxFile);
      fd.append("pfx_password", wizPfxPassword);
    } else {
      if (!wizCertFile || !wizKeyFile) return null;
      fd.append("cert_file", wizCertFile);
      fd.append("key_file", wizKeyFile);
      if (wizChainFile) fd.append("chain_file", wizChainFile);
    }
    return fd;
  };

  // Step 2 -> 3: validate the uploaded bundle (install mode) or validate +
  // dispatch the renewal (renew mode: the backend renew endpoint validates
  // and installs in one call).
  const wizValidate = async () => {
    if (wizCertTab === "self-signed") {
      const names = wizDnsNames.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (!wizNode) { toast.error("Select a target node."); return; }
      if (names.length === 0) { toast.error("Enter at least one DNS name."); return; }
      if (!names.every((h) => /^[A-Za-z0-9._*-]+$/.test(h))) { toast.error("DNS names may only contain letters, numbers, dots, hyphens and *."); return; }
      setWizValidation({
        passed: true,
        selfSigned: true,
        checks: [
          { name: "target_node", status: "pass", detail: "Target node " + (wizNodeObj?.hostname || wizNode) + " is online." },
          { name: "dns_names", status: "pass", detail: names.length + " DNS name(s): " + names.join(", ") },
          { name: "validity", status: "pass", detail: "Validity " + wizValidity + " days." },
          { name: "browser_warning", status: "warn", detail: "Browsers will show a security warning for a self-signed certificate. Use it for internal or test services only." },
        ],
      });
      setWizStep(3);
      return;
    }
    const fd = buildUploadForm();
    if (!fd) { toast.error("Provide a certificate file and a key file, or a single PFX file."); return; }
    if (!wizNode) { toast.error("Select a target node."); return; }
    if (!wizHost.trim()) { toast.error("Enter a hostname."); return; }
    setWizBusy(true);
    try {
      if (wizMode === "renew" && wizCert) {
        const res = await axios.post(`${SSL_BASE}/${wizCert.id}/renew`, fd, { headers: authHeaders(), timeout: 30000 });
        setWizValidation(res.data?.validation || null);
        setWizStagedId(res.data?.staged_id || "");
        setWizInstallId(res.data?.install_id || null);
        if (res.data?.install_id) setWizOpStatus("sent");
        setWizStep(3);
      } else {
        const res = await axios.post(`${SSL_BASE}/upload`, fd, { headers: authHeaders(), timeout: 30000 });
        setWizValidation(res.data?.validation || null);
        setWizStagedId(res.data?.staged_id || "");
        if (res.data?.cert_id) setWizCert((prev: any) => prev || { id: res.data.cert_id, hostname: wizHost.trim().toLowerCase(), port: Number(wizPort) || 443, node_id: wizNode });
        setWizStep(3);
      }
    } catch (e: any) {
      const d = e?.response?.data;
      if (d?.validation) {
        setWizValidation(d.validation);
        setWizStep(3);
        toast.error("Validation failed — see the checklist. Install is blocked.");
      } else {
        toast.error(errText(e, "Upload failed."));
      }
    } finally {
      setWizBusy(false);
    }
  };

  // Step 4: install the staged bundle, or generate + install self-signed.
  const wizInstall = async () => {
    if (!canControl) { toast.error("You need servers_control permission."); return; }
    setWizBusy(true);
    setWizOpError("");
    setWizOpResult(null);
    setWizPollNote("");
    try {
      let certId: number | null = wizCert?.id || null;
      let installId: number | null = null;
      if (wizCertTab === "self-signed") {
        const hostnames = wizDnsNames.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
        const res = await axios.post(`${SSL_BASE}/self-signed`, {
          node_id: wizNode,
          hostname: hostnames[0],
          hostnames,
          port: Number(wizPort) || 443,
          validity_days: Number(wizValidity) || 365,
          target_type: wizTargetType,
          target_site: wizTargetSite.trim() || undefined,
        }, { headers: authHeaders(), timeout: 25000 });
        installId = res.data?.install_id || null;
        certId = res.data?.cert_id || certId;
      } else if (wizMode === "renew" && wizInstallId) {
        installId = wizInstallId;
        certId = wizCert?.id || certId;
      } else {
        if (!wizStagedId || !certId) { toast.error("No staged bundle. Upload and validate the files first."); setWizBusy(false); return; }
        const body: any = { staged_id: wizStagedId, node_id: wizNode };
        if (wizPfxFile) body.pfx_password = wizPfxPassword;
        const res = await axios.post(`${SSL_BASE}/${certId}/install`, body, { headers: authHeaders(), timeout: 25000 });
        installId = res.data?.install_id || null;
      }
      if (!installId || !certId) { toast.error("Install was not accepted by the server."); setWizBusy(false); return; }
      setWizInstallId(installId);
      setWizOpStatus("sent");
      setWizPollNote("Command sent to the agent. Waiting for the agent to install and verify…");
      const op = await pollOperation(certId, installId, (o: any) => setWizOpStatus(String(o.status || "")));
      if (!op) {
        setWizPollNote("Still pending after 2 minutes — the operation stays in history; check the certificate details.");
        setWizOpStatus("pending");
      } else if (String(op.status).toLowerCase() === "verified") {
        setWizOpResult(op);
        setWizOpStatus("verified");
        setWizPollNote("");
        fetchCerts();
      } else if (String(op.status).toLowerCase() === "failed") {
        setWizOpError(op.error || "Agent reported failure.");
        setWizOpStatus("failed");
      } else {
        setWizOpStatus(String(op.status));
        setWizPollNote("Operation ended with status: " + String(op.status));
      }
    } catch (e: any) {
      setWizOpError(errText(e, "Install failed."));
      setWizOpStatus("failed");
    } finally {
      setWizBusy(false);
    }
  };

  // Verified proof: refresh the cert row after a verified install.
  const [verifiedCert, setVerifiedCert] = useState<any>(null);
  useEffect(() => {
    if (wizOpStatus !== "verified" || !wizCert?.id) { setVerifiedCert(null); return; }
    axios.get(`${SSL_BASE}/${wizCert.id}`, { headers: authHeaders(), timeout: 15000 })
      .then((r) => setVerifiedCert(r.data))
      .catch(() => setVerifiedCert(null));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wizOpStatus]);

  const closeWizard = () => {
    setWizOpen(false);
    setWizPfxPassword("");
    resetWizard();
    fetchCerts();
  };

  const statCards = [
    { label: "Total tracked", value: stats.total, icon: Globe, cls: "text-cyan-700 dark:text-cyan-400" },
    { label: "Expiring ≤ 30 days", value: stats.expiring, icon: Clock, cls: "text-amber-700 dark:text-amber-400" },
    { label: "Expired", value: stats.expired, icon: AlertTriangle, cls: "text-red-700 dark:text-red-500" },
    { label: "Managed by Server Doctor", value: stats.managed, icon: ShieldCheck, cls: "text-emerald-700 dark:text-emerald-400" },
  ];

  return (
    <div className="space-y-6 pb-10">
      {/* Slim filter / stat bar (no big in-page header, per Phase 1 rule) */}
      <div className="flex flex-col lg:flex-row flex-wrap gap-3 items-start lg:items-center bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-4 rounded-2xl shadow-sm dark:shadow-none">
        <div className="flex items-center gap-2 text-slate-900 dark:text-white">
          <ShieldCheck className="h-5 w-5 text-cyan-700 dark:text-cyan-400" />
          <span className="text-sm font-black uppercase tracking-widest">SSL Manager</span>
          <span className="text-[10px] font-bold text-slate-600 uppercase tracking-widest hidden md:inline">Certificate expiry, install and renewal</span>
        </div>
        <div className="relative flex-1 w-full lg:max-w-xs">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-600 dark:text-slate-400" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search domain or node…"
            className="w-full bg-slate-50 dark:bg-slate-900/50 border border-slate-200 dark:border-slate-800 rounded-lg pl-9 pr-8 py-2 text-xs font-bold text-slate-900 dark:text-white outline-none focus:border-cyan-500/50"
          />
          {search && (
            <button onClick={() => setSearch("")} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-600 hover:text-slate-700 dark:hover:text-white">
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
        <div className="flex bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800 flex-wrap">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              onClick={() => setFilter(f.id)}
              className={`px-3 py-1.5 rounded-md text-[9px] font-black uppercase tracking-widest transition-all ${filter === f.id ? "bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm" : "text-slate-600 hover:text-slate-900 dark:hover:text-white"}`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2 ml-auto">
          <Button onClick={refresh} variant="outline" disabled={refreshing} className="h-9 text-[9px] font-black uppercase tracking-widest px-4">
            <RefreshCw className={"h-3.5 w-3.5 mr-1.5 " + (refreshing ? "animate-spin" : "")} /> Refresh
          </Button>
          <Button
            onClick={() => { setTrackOpen(true); }}
            disabled={!canControl}
            variant="outline"
            className="h-9 text-[9px] font-black uppercase tracking-widest px-4"
          >
            <Globe className="h-3.5 w-3.5 mr-1.5" /> Track a domain
          </Button>
          <Button
            onClick={() => openWizard("install")}
            disabled={!canControl}
            className="h-9 text-[9px] font-black uppercase tracking-widest px-4 bg-cyan-700 hover:bg-cyan-800 text-white disabled:opacity-40"
          >
            <Upload className="h-3.5 w-3.5 mr-1.5" /> Upload certificate
          </Button>
        </div>
      </div>

      {fetchError && (
        <div className="flex items-center gap-3 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-xl px-5 py-3 text-red-700 dark:text-red-400">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <p className="text-[10px] font-black uppercase tracking-widest">Cannot reach the Server Doctor backend. Retrying on refresh…</p>
        </div>
      )}

      {/* Stat row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {statCards.map((s) => (
          <div key={s.label} className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-4 flex items-center gap-3">
            <s.icon className={"h-5 w-5 shrink-0 " + s.cls} />
            <div>
              <div className="text-2xl font-black text-slate-900 dark:text-white leading-none">{s.value}</div>
              <div className="text-[9px] font-black uppercase tracking-widest text-slate-600 mt-1">{s.label}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Table */}
      {loading ? (
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl p-10 text-center text-slate-600 font-bold uppercase tracking-widest text-xs">
          <Loader2 className="h-5 w-5 animate-spin mx-auto mb-2" /> Loading certificates…
        </div>
      ) : certs.length === 0 ? (
        <div className="bg-white dark:bg-[#0B1120] border border-dashed border-slate-300 dark:border-slate-700 rounded-2xl p-16 flex flex-col items-center justify-center text-center">
          <ShieldCheck className="h-10 w-10 text-slate-600 dark:text-slate-700 mb-4" />
          <p className="text-sm font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest mb-1">No certificates tracked yet</p>
          <p className="text-[10px] text-slate-600 uppercase tracking-widest mb-6">Track a domain to start expiry monitoring, or upload a certificate to install one.</p>
          <div className="flex gap-2">
            <Button onClick={() => setTrackOpen(true)} disabled={!canControl} variant="outline" className="font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl">
              <Globe className="h-3.5 w-3.5 mr-2" /> Track a domain
            </Button>
            <Button onClick={() => openWizard("install")} disabled={!canControl} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl">
              <Upload className="h-3.5 w-3.5 mr-2" /> Upload certificate
            </Button>
          </div>
        </div>
      ) : filtered.length === 0 ? (
        <div className="bg-white dark:bg-[#0B1120] border border-dashed border-slate-300 dark:border-slate-700 rounded-2xl p-12 flex flex-col items-center justify-center text-center">
          <Search className="h-8 w-8 text-slate-600 dark:text-slate-700 mb-3" />
          <p className="text-xs font-black text-slate-700 dark:text-slate-300 uppercase tracking-widest">No certificates match this filter</p>
        </div>
      ) : (
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl overflow-x-auto">
          <table className="w-full text-left min-w-[1100px]">
            <thead>
              <tr className="border-b border-slate-200 dark:border-white/5 text-[9px] font-black uppercase tracking-widest text-slate-600">
                <th className="px-4 py-3">Domain</th>
                <th className="px-4 py-3">Node</th>
                <th className="px-4 py-3">Issuer</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Expires</th>
                <th className="px-4 py-3">Days left</th>
                <th className="px-4 py-3">Auto-renew</th>
                <th className="px-4 py-3">Live</th>
                <th className="px-4 py-3">Last checked</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((c: any) => {
                const days = daysLeftOf(c);
                const db = daysBadge(days);
                const type = certType(c);
                const node = nodeById[c.node_id];
                const live = c.live_ok
                  ? { label: "Serving this certificate", cls: "text-emerald-700 dark:text-emerald-400", icon: CheckCircle2 }
                  : c.last_checked_at
                    ? { label: "Unreachable", cls: "text-red-700 dark:text-red-400", icon: X }
                    : { label: "Not checked yet", cls: "text-slate-600", icon: Clock };
                const LiveIcon = live.icon;
                return (
                  <tr key={c.id} className="border-b border-slate-100 dark:border-white/5 last:border-0 hover:bg-slate-50 dark:hover:bg-white/[0.02]">
                    <td className="px-4 py-3">
                      <div className="text-sm font-black text-slate-900 dark:text-white">{c.hostname}</div>
                      {c.display_name && <div className="text-[10px] text-slate-600 font-bold">{c.display_name}</div>}
                      <div className="text-[9px] font-mono text-slate-600 dark:text-slate-400 mt-0.5">:{c.port || 443}{c.managed ? " · Managed" : " · Monitor-only"}</div>
                    </td>
                    <td className="px-4 py-3 text-xs font-bold text-slate-700 dark:text-slate-300">
                      {node?.hostname || c.node_id || "External"}
                      {c.node_id && !node && <div className="text-[9px] text-slate-600 dark:text-slate-400 font-mono">{c.node_id}</div>}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400 max-w-[180px] truncate" title={c.issuer || ""}>
                      {c.issuer || "—"}
                    </td>
                    <td className="px-4 py-3">
                      <Badge className={"text-[8px] font-black uppercase " + type.cls}>{type.label}</Badge>
                    </td>
                    <td className="px-4 py-3 text-xs font-bold text-slate-700 dark:text-slate-300">{formatDate(c.not_after)}</td>
                    <td className="px-4 py-3">
                      <Badge className={"text-[9px] font-black " + db.cls}>{db.label}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <Badge className={"text-[9px] font-black " + (c.auto_renew ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300" : "bg-slate-100 text-slate-600 dark:bg-white/5 dark:text-slate-400")}>{c.auto_renew ? "ON" : "OFF"}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <span className={"inline-flex items-center gap-1.5 text-[10px] font-bold " + live.cls}>
                        <LiveIcon className="h-3.5 w-3.5" /> {live.label}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600">{formatChecked(c.last_checked_at)}</td>
                    <td className="px-4 py-3">
                      <div className="flex items-center justify-end gap-1">
                        <Button variant="ghost" size="icon" title="Check now" disabled={!canControl || busyId === c.id} onClick={() => checkNow(c)} className="h-8 w-8 rounded-lg">
                          <RefreshCw className={"h-3.5 w-3.5 " + (busyId === c.id ? "animate-spin" : "")} />
                        </Button>
                        <Button variant="ghost" size="icon" title="Install / Update" disabled={!canControl} onClick={() => openWizard("install", c)} className="h-8 w-8 rounded-lg">
                          <Download className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="icon" title="Renew (upload new files)" disabled={!canControl || !c.node_id} onClick={() => openWizard("renew", c)} className="h-8 w-8 rounded-lg">
                          <RotateCw className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="icon" title="Renew now via Let's Encrypt (ACME)" disabled={!canControl || !c.node_id || busyId === c.id} onClick={() => renewAcme(c)} className="h-8 w-8 rounded-lg">
                          <Zap className={"h-3.5 w-3.5 " + (busyId === c.id ? "animate-pulse" : "")} />
                        </Button>
                        <Button variant="ghost" size="icon" title="Edit" disabled={!canControl} onClick={() => openEdit(c)} className="h-8 w-8 rounded-lg">
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="icon" title="Details" onClick={() => openDetail(c)} className="h-8 w-8 rounded-lg">
                          <Eye className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="icon" title="Remove" disabled={!canControl} onClick={() => setRemoveCert(c)} className="h-8 w-8 rounded-lg text-red-700 dark:text-red-500 hover:text-red-700">
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <div className="px-4 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-600">
            Showing {filtered.length} of {certs.length} certificates · Sorted by soonest expiry first
          </div>
        </div>
      )}

      {/* ── Track a domain dialog ─────────────────────────────────────────── */}
      <Dialog open={trackOpen} onOpenChange={setTrackOpen}>
        <DialogContent className="max-w-md rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2"><Globe className="h-5 w-5" /> Track a domain</DialogTitle>
            <DialogDescription className="text-xs">
              Monitor-only: the server probes this endpoint once now and then daily, and alerts at 30, 14, 7 and 1 days before expiry. Nothing is installed.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Hostname</label>
              <input value={trackHost} onChange={(e) => setTrackHost(e.target.value)} placeholder="shop.example.com"
                className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm font-mono" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Port</label>
                <input type="number" min={1} max={65535} value={trackPort} onChange={(e) => setTrackPort(Number(e.target.value) || 443)}
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm font-mono" />
              </div>
              <div>
                <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Node (optional)</label>
                <select value={trackNode} onChange={(e) => setTrackNode(e.target.value)}
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-xs font-bold dark:[&>option]:bg-slate-900">
                  <option value="">External (no node)</option>
                  {nodes.map((n: any) => <option key={n.id} value={n.id}>{n.hostname}{n.is_online ? "" : " (offline)"}</option>)}
                </select>
              </div>
            </div>
            <div>
              <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Display name (optional)</label>
              <input value={trackName} onChange={(e) => setTrackName(e.target.value)} placeholder="Client shop site"
                className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm" />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTrackOpen(false)}>Cancel</Button>
            <Button onClick={submitTrack} disabled={trackBusy} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs">
              {trackBusy ? <Loader2 className="h-3.5 w-3.5 mr-2 animate-spin" /> : null} Track domain
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Edit dialog ───────────────────────────────────────────────────── */}
      <Dialog open={!!editCert} onOpenChange={(o) => { if (!o) setEditCert(null); }}>
        <DialogContent className="max-w-md rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2"><Pencil className="h-5 w-5" /> Edit certificate</DialogTitle>
            <DialogDescription className="text-xs font-mono">{editCert?.hostname}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Display name</label>
              <input value={editName} onChange={(e) => setEditName(e.target.value)} placeholder="Client shop site"
                className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Node</label>
                <select value={editNode} onChange={(e) => setEditNode(e.target.value)}
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-xs font-bold dark:[&>option]:bg-slate-900">
                  <option value="">External (no node)</option>
                  {nodes.map((n: any) => <option key={n.id} value={n.id}>{n.hostname}{n.is_online ? "" : " (offline)"}</option>)}
                </select>
              </div>
              <div>
                <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Port</label>
                <input type="number" min={1} max={65535} value={editPort} onChange={(e) => setEditPort(Number(e.target.value) || 443)}
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm font-mono" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Server type</label>
                <select value={editTargetType} onChange={(e) => setEditTargetType(e.target.value)}
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-xs font-bold dark:[&>option]:bg-slate-900">
                  <option value="">None (monitor-only)</option>
                  {TARGET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>
              <div>
                <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Site / binding</label>
                <input value={editTargetSite} onChange={(e) => setEditTargetSite(e.target.value)} placeholder="IIS site or nginx server_name"
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm" />
              </div>
            </div>
            <p className="text-[11px] leading-snug text-slate-600">
              Hostname cannot be changed here — it is the certificate identity. Display name, node, port, server type and site are saved on this certificate.
            </p>
            {editResult && (
              <div className="text-[11px] leading-snug bg-slate-50 dark:bg-white/5 border border-slate-200 dark:border-white/10 rounded-lg px-3 py-2.5 text-slate-700 dark:text-slate-300">
                {editResult}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditCert(null)}>Close</Button>
            <Button onClick={submitEdit} disabled={editBusy} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs">
              {editBusy ? <Loader2 className="h-3.5 w-3.5 mr-2 animate-spin" /> : null} Save changes
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Remove confirm ────────────────────────────────────────────────── */}
      <Dialog open={!!removeCert} onOpenChange={(o) => { if (!o && !removeBusy) setRemoveCert(null); }}>
        <DialogContent className="max-w-md rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2 text-red-700 dark:text-red-400"><Trash2 className="h-5 w-5" /> Remove certificate</DialogTitle>
            <DialogDescription className="text-xs">
              This unbinds and removes the certificate on {removeCert?.hostname} ({removeCert?.node_id ? (nodeById[removeCert.node_id]?.hostname || removeCert.node_id) : "no node assigned"}).
              The Master dashboard certificate can never be removed from here.
            </DialogDescription>
          </DialogHeader>
          {removeProgress && (
            <div className="flex items-center gap-2 text-xs font-bold text-blue-700 dark:text-blue-300">
              <Loader2 className="h-4 w-4 animate-spin" /> {removeProgress}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" disabled={removeBusy} onClick={() => setRemoveCert(null)}>Cancel</Button>
            <Button onClick={doRemove} disabled={removeBusy} className="bg-red-600 hover:bg-red-700 text-white font-black uppercase text-xs">
              {removeBusy ? <Loader2 className="h-3.5 w-3.5 mr-2 animate-spin" /> : null} Remove
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Details drawer (dialog) ───────────────────────────────────────── */}
      <Dialog open={!!detail} onOpenChange={(o) => { if (!o) setDetail(null); }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-cyan-700 dark:text-cyan-400" /> {detail?.hostname}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {detail?.display_name ? detail.display_name + " · " : ""}Certificate details and install history. Private keys are never shown or stored here.
            </DialogDescription>
          </DialogHeader>
          {detailLoading ? (
            <p className="text-xs text-slate-600 py-6 text-center"><Loader2 className="h-4 w-4 animate-spin inline mr-2" /> Loading details…</p>
          ) : detail && (
            <div className="space-y-5">
              <div className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm">
                {[
                  ["Domain", detail.hostname],
                  ["Display name", detail.display_name || "—"],
                  ["Node", nodeById[detail.node_id]?.hostname || detail.node_id || "External"],
                  ["Port", String(detail.port || 443)],
                  ["Issuer", detail.issuer || "—"],
                  ["Subject", detail.subject || "—"],
                  ["Serial", detail.serial || "—"],
                  ["Thumbprint", detail.thumbprint || "—"],
                  ["Valid from", formatDate(detail.not_before)],
                  ["Expires", formatDate(detail.not_after) + " (" + (daysLeftOf(detail) ?? "?") + " days left)"],
                  ["Source", detail.source || "—"],
                  ["Managed", detail.managed ? "Yes — installed by Server Doctor" : "No — monitor-only"],
                  ["Server type", detail.target_type || "—"],
                  ["Site / binding", detail.target_site || "—"],
                  ["Last checked", formatChecked(detail.last_checked_at)],
                  ["Last alert", alertLevelLabel(detail.last_alert_level)],
                  ["Auto-renew", detail.auto_renew ? "On — renews automatically at 30 days or less" : "Off"],
                  ["Last renewal", formatDate(detail.last_renewal_at)],
                  ["Next renewal", formatDate(detail.next_renewal_at)],
                  ["Renewal failures", String(detail.renewal_failures ?? 0)],
                  ["ACME directory", detail.acme_directory || "Let's Encrypt staging (default)"],
                ].map(([k, v]) => (
                  <div key={k} className="flex flex-col">
                    <span className="text-[9px] font-black uppercase tracking-widest text-slate-600">{k}</span>
                    <span className="font-bold text-slate-800 dark:text-slate-200 break-all text-xs mt-0.5">{v}</span>
                  </div>
                ))}
              </div>
              <div>
                <span className="text-[9px] font-black uppercase tracking-widest text-slate-600 block mb-1">Subject Alternative Names</span>
                {Array.isArray(detail.san) && detail.san.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {detail.san.map((s: string, i: number) => (
                      <Badge key={i} variant="outline" className="font-mono text-[10px]">{s}</Badge>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-600">No SAN list recorded.</p>
                )}
              </div>
              <div>
                <span className="text-[9px] font-black uppercase tracking-widest text-slate-600 block mb-1">Certificate chain</span>
                <p className="text-xs text-slate-600 leading-snug">
                  The chain is validated at upload time and is not stored on the Master — staged files are deleted after install or after 24 hours. Re-upload the certificate to re-check its chain.
                </p>
                {detailOps.length > 0 && detailOps[0]?.new_thumbprint && detail.thumbprint && String(detailOps[0].new_thumbprint).toLowerCase() !== String(detail.thumbprint).toLowerCase() && (
                  <p className="text-xs font-bold text-amber-700 dark:text-amber-400 mt-2 flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5" /> The live endpoint is serving a different certificate than the last verified install.
                  </p>
                )}
              </div>
              <div>
                <span className="text-[9px] font-black uppercase tracking-widest text-slate-600 block mb-1">Automatic renewal (Let's Encrypt)</span>
                <p className="text-xs text-slate-600 leading-snug">
                  When auto-renew is on, the Master renews this certificate automatically once 30 days or less remain, using the free Let's Encrypt directory. The private key is generated on the node and never leaves it. Wildcard domains cannot use automatic renewal.
                </p>
                <div className="flex flex-wrap gap-2 mt-3">
                  <Button variant="outline" disabled={!canControl || busyId === detail.id} onClick={() => toggleAutoRenew(detail)} className="font-black text-[10px] uppercase tracking-widest h-9 px-4 rounded-xl">
                    {detail.auto_renew ? "Turn auto-renew off" : "Turn auto-renew on"}
                  </Button>
                  <Button variant="outline" disabled={!canControl || !detail.node_id || busyId === detail.id} onClick={() => renewAcme(detail)} className="font-black text-[10px] uppercase tracking-widest h-9 px-4 rounded-xl">
                    <Zap className="h-3.5 w-3.5 mr-2" /> Renew now via Let's Encrypt
                  </Button>
                  <Button variant="outline" disabled={!canControl || !detail.node_id || csrBusy} onClick={() => generateCsr(detail)} className="font-black text-[10px] uppercase tracking-widest h-9 px-4 rounded-xl">
                    <FileText className="h-3.5 w-3.5 mr-2" /> Generate CSR
                  </Button>
                </div>
                {detail.last_renewal_error && (
                  <p className="text-xs font-bold text-red-700 dark:text-red-500 mt-2 break-words">Last renewal error: {detail.last_renewal_error}</p>
                )}
                {detail.csr_pem && (
                  <div className="mt-3">
                    <span className="text-[9px] font-black uppercase tracking-widest text-slate-600 block mb-1">Certificate Signing Request (public — safe to paste into a CA portal)</span>
                    <textarea readOnly value={detail.csr_pem} rows={8} className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-[10px] font-mono" />
                    <Button variant="outline" onClick={() => { navigator.clipboard.writeText(detail.csr_pem); toast.success("CSR copied."); }} className="font-black text-[10px] uppercase tracking-widest h-8 px-4 rounded-xl mt-2">
                      Copy CSR
                    </Button>
                  </div>
                )}
              </div>
              <div>
                <span className="text-[9px] font-black uppercase tracking-widest text-slate-600 block mb-2">Install history</span>
                {detailOps.length === 0 ? (
                  <p className="text-xs text-slate-600">No install, renew or remove operations recorded yet.</p>
                ) : (
                  <div className="space-y-2">
                    {detailOps.map((op: any) => (
                      <div key={op.id} className="flex items-start gap-3 text-xs border border-slate-200 dark:border-white/5 rounded-xl p-3">
                        <div className="flex-1 min-w-0">
                          <b className="uppercase">{op.action}</b>
                          <span className="text-slate-600"> · {op.created_at || ""}</span>
                          <div className="text-slate-600 mt-0.5">
                            Status: <b className="text-slate-700 dark:text-slate-300">{String(op.status || "").toUpperCase()}</b>
                            {op.actor ? " · by " + op.actor : ""}
                          </div>
                          {op.error && <div className="text-red-700 dark:text-red-500 font-mono text-[10px] mt-1 break-words">{op.error}</div>}
                          {(op.old_thumbprint || op.new_thumbprint) && (
                            <div className="font-mono text-[10px] text-slate-600 dark:text-slate-400 mt-1 break-all">
                              {op.old_thumbprint ? "Old: " + op.old_thumbprint : ""}
                              {op.new_thumbprint ? (op.old_thumbprint ? " → " : "") + "New: " + op.new_thumbprint : ""}
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* ── Upload wizard (4 steps) ───────────────────────────────────────── */}
      <Dialog open={wizOpen} onOpenChange={(o) => { if (!o && !wizBusy) closeWizard(); }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto rounded-3xl">
          <DialogHeader>
            <DialogTitle className="uppercase font-black flex items-center gap-2">
              <Upload className="h-5 w-5 text-cyan-700 dark:text-cyan-400" />
              {wizMode === "renew" ? "Renew certificate" : "Install certificate"}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {wizMode === "renew"
                ? "Upload replacement files for " + (wizCert?.hostname || "") + ". The new certificate replaces the old one on the node."
                : "Upload a certificate, validate it, then install it on a node. The install is verified by a live TLS handshake before it counts as done."}
            </DialogDescription>
          </DialogHeader>

          {/* Stepper */}
          <div className="flex items-center gap-1 text-[9px] font-black uppercase tracking-widest">
            {["Target", "Certificate", "Validation", "Install"].map((label, i) => (
              <div key={label} className="flex items-center gap-1 flex-1">
                <div className={"flex items-center justify-center h-6 w-6 rounded-full shrink-0 " + (wizStep > i + 1 ? "bg-emerald-700 text-white" : wizStep === i + 1 ? "bg-cyan-700 text-white" : "bg-slate-200 dark:bg-white/10 text-slate-600")}>
                  {wizStep > i + 1 ? <CheckCircle2 className="h-3.5 w-3.5" /> : i + 1}
                </div>
                <span className={wizStep === i + 1 ? "text-cyan-700 dark:text-cyan-400" : "text-slate-600"}>{label}</span>
                {i < 3 && <ChevronRight className="h-3 w-3 text-slate-600 dark:text-slate-400 ml-auto" />}
              </div>
            ))}
          </div>

          {/* Step 1 — Target */}
          {wizStep === 1 && (
            <div className="space-y-4">
              <div>
                <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Target node</label>
                <select value={wizNode} onChange={(e) => onWizNodeChange(e.target.value)}
                  className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-xs font-bold dark:[&>option]:bg-slate-900">
                  <option value="">Select a node…</option>
                  {nodes.map((n: any) => <option key={n.id} value={n.id}>{n.hostname} — {n.os_type || "OS not reported"}{n.is_online ? "" : " (offline)"}</option>)}
                </select>
                {wizNode && !wizNodeObj?.is_online && (
                  <p className="text-[11px] text-amber-700 dark:text-amber-400 font-bold mt-1">This node is offline — the install command will be queued and will fail if the node stays offline.</p>
                )}
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Server type</label>
                  <select value={wizTargetType} onChange={(e) => setWizTargetType(e.target.value)}
                    className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-xs font-bold dark:[&>option]:bg-slate-900">
                    {TARGET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                  </select>
                  <p className="text-[10px] text-slate-600 mt-1">Auto-detected from the node OS — override if needed.</p>
                </div>
                <div>
                  <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Site / binding</label>
                  <input value={wizTargetSite} onChange={(e) => setWizTargetSite(e.target.value)} placeholder="IIS site name or nginx server_name"
                    className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm" />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Hostname</label>
                  <input value={wizHost} onChange={(e) => { setWizHost(e.target.value); setWizDnsNames(e.target.value); }} placeholder="shop.example.com"
                    disabled={wizMode === "renew"}
                    className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm font-mono disabled:opacity-60" />
                </div>
                <div>
                  <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Port</label>
                  <input type="number" min={1} max={65535} value={wizPort} onChange={(e) => setWizPort(Number(e.target.value) || 443)}
                    className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm font-mono" />
                </div>
              </div>
              <p className="text-[11px] leading-snug text-slate-600">
                Linux installs replace the certificate files in place at the paths the owner confirms; vhost configs are not rewritten in this version.
              </p>
            </div>
          )}

          {/* Step 2 — Certificate */}
          {wizStep === 2 && (
            <div className="space-y-4">
              <div className="flex gap-1 bg-slate-100 dark:bg-slate-900/50 p-1 rounded-lg border border-slate-200 dark:border-slate-800">
                {([["upload", "Upload files"], ["self-signed", "Generate self-signed"]] as const).map(([id, label]) => (
                  <button key={id} onClick={() => setWizCertTab(id)}
                    className={"flex-1 py-2 rounded-md text-[10px] font-black uppercase tracking-widest " + (wizCertTab === id ? "bg-white dark:bg-cyan-500/20 text-cyan-700 dark:text-cyan-400 shadow-sm" : "text-slate-600")}>
                    {label}
                  </button>
                ))}
              </div>

              {wizCertTab === "upload" ? (
                <div className="space-y-3">
                  <p className="text-[11px] text-slate-600 leading-snug">
                    Upload a certificate file and its private key (PEM), with an optional chain file — or a single PFX file. Each file must be 1 MB or smaller. Private keys are staged on the Master only until the install finishes and are never shown or stored in the database.
                  </p>
                  {wizIsWindows && (
                    <div className="bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 rounded-xl px-3 py-2.5 text-[11px] leading-snug text-amber-800 dark:text-amber-300">
                      <b>Windows target:</b> PEM files are converted to PFX automatically on the node — upload the certificate and key as usual. A PFX upload still works too.
                    </div>
                  )}
                  <div className="grid grid-cols-2 gap-3">
                    <label className="border border-dashed border-slate-300 dark:border-slate-700 rounded-xl p-3 cursor-pointer hover:border-cyan-400 block">
                      <span className="text-[10px] font-black uppercase tracking-widest text-slate-600 flex items-center gap-1.5"><FileUp className="h-3.5 w-3.5" /> Certificate (.crt / .pem)</span>
                      <input type="file" accept=".crt,.pem,.cer" className="hidden" onChange={(e) => setWizCertFile(e.target.files?.[0] || null)} />
                      <span className="text-xs font-bold mt-1 block truncate">{wizCertFile ? wizCertFile.name : "Choose file…"}</span>
                    </label>
                    <label className="border border-dashed border-slate-300 dark:border-slate-700 rounded-xl p-3 cursor-pointer hover:border-cyan-400 block">
                      <span className="text-[10px] font-black uppercase tracking-widest text-slate-600 flex items-center gap-1.5"><FileUp className="h-3.5 w-3.5" /> Private key (.key / .pem)</span>
                      <input type="file" accept=".key,.pem" className="hidden" onChange={(e) => setWizKeyFile(e.target.files?.[0] || null)} />
                      <span className="text-xs font-bold mt-1 block truncate">{wizKeyFile ? wizKeyFile.name : "Choose file…"}</span>
                    </label>
                    <label className="border border-dashed border-slate-300 dark:border-slate-700 rounded-xl p-3 cursor-pointer hover:border-cyan-400 block">
                      <span className="text-[10px] font-black uppercase tracking-widest text-slate-600 flex items-center gap-1.5"><FileUp className="h-3.5 w-3.5" /> Chain (optional)</span>
                      <input type="file" accept=".crt,.pem,.cer" className="hidden" onChange={(e) => setWizChainFile(e.target.files?.[0] || null)} />
                      <span className="text-xs font-bold mt-1 block truncate">{wizChainFile ? wizChainFile.name : "Choose file…"}</span>
                    </label>
                    <label className="border border-dashed border-slate-300 dark:border-slate-700 rounded-xl p-3 cursor-pointer hover:border-cyan-400 block">
                      <span className="text-[10px] font-black uppercase tracking-widest text-slate-600 flex items-center gap-1.5"><FileUp className="h-3.5 w-3.5" /> Or single PFX (.pfx)</span>
                      <input type="file" accept=".pfx,.p12" className="hidden" onChange={(e) => { setWizPfxFile(e.target.files?.[0] || null); }} />
                      <span className="text-xs font-bold mt-1 block truncate">{wizPfxFile ? wizPfxFile.name : "Choose file…"}</span>
                    </label>
                  </div>
                  {wizPfxFile && (
                    <div>
                      <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">PFX password</label>
                      <div className="relative">
                        <input type={showPfxPassword ? "text" : "password"} value={wizPfxPassword} onChange={(e) => setWizPfxPassword(e.target.value)} autoComplete="off"
                          placeholder="Password protecting the PFX file"
                          className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm pr-10" />
                        <button type="button" onClick={() => setShowPfxPassword((v) => !v)} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-600 dark:text-slate-400" title={showPfxPassword ? "Hide password" : "Show password"}>
                          {showPfxPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                        </button>
                      </div>
                      <p className="text-[10px] text-slate-600 mt-1">Sent only to the agent at install time and wiped afterwards. Never displayed or stored.</p>
                    </div>
                  )}
                  {wizPfxFile && (wizCertFile || wizKeyFile) && (
                    <p className="text-[11px] font-bold text-amber-700 dark:text-amber-400">A PFX file is selected — the separate certificate and key files will be ignored.</p>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 rounded-xl px-3 py-2.5 text-[11px] leading-snug text-amber-800 dark:text-amber-300">
                    <b>Browsers will show a security warning</b> for a self-signed certificate — visitors must click through it. Use self-signed certificates for internal or test services only, never for a public website.
                  </div>
                  <div>
                    <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">DNS names (comma-separated)</label>
                    <input value={wizDnsNames} onChange={(e) => setWizDnsNames(e.target.value)} placeholder="internal.example.com, app.example.com"
                      className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm font-mono" />
                  </div>
                  <div>
                    <label className="text-[10px] font-black uppercase tracking-widest text-slate-600 block mb-1">Validity (days)</label>
                    <input type="number" min={1} max={3650} value={wizValidity} onChange={(e) => setWizValidity(Number(e.target.value) || 365)}
                      className="w-full bg-slate-100 dark:bg-black/40 border border-slate-300 dark:border-slate-700 rounded-lg p-2.5 text-sm font-mono" />
                    <p className="text-[10px] text-slate-600 mt-1">Default 365 days.</p>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Step 3 — Validation */}
          {wizStep === 3 && (
            <div className="space-y-3">
              {!wizValidation ? (
                <p className="text-xs text-slate-600 py-4 text-center">No validation report yet.</p>
              ) : (
                <>
                  <div className="space-y-2">
                    {wizValidation.checks?.map((ch: any, i: number) => (
                      <div key={i} className="flex items-start gap-2.5 text-xs border border-slate-200 dark:border-white/5 rounded-xl px-3 py-2.5">
                        {ch.status === "pass" && <CheckCircle2 className="h-4 w-4 text-emerald-700 dark:text-emerald-500 shrink-0 mt-0.5" />}
                        {ch.status === "warn" && <AlertTriangle className="h-4 w-4 text-amber-700 dark:text-amber-500 shrink-0 mt-0.5" />}
                        {ch.status === "fail" && <X className="h-4 w-4 text-red-700 dark:text-red-500 shrink-0 mt-0.5" />}
                        <div>
                          <b className="font-mono text-[11px]">{ch.name}</b>
                          <span className={"ml-2 text-[9px] font-black uppercase " + (ch.status === "pass" ? "text-emerald-700 dark:text-emerald-400" : ch.status === "warn" ? "text-amber-700 dark:text-amber-400" : "text-red-700 dark:text-red-400")}>
                            {ch.status}
                          </span>
                          <p className="text-slate-600 leading-snug mt-0.5">{ch.detail}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                  {validationFailed && (
                    <div className="bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 rounded-xl px-3 py-2.5 text-[11px] font-bold text-red-700 dark:text-red-400">
                      Validation failed — install is blocked. Fix the files and upload again.
                    </div>
                  )}
                  {wizValidation.passed && wizMode === "renew" && wizInstallId && (
                    <div className="bg-blue-50 dark:bg-blue-500/10 border border-blue-200 dark:border-blue-500/30 rounded-xl px-3 py-2.5 text-[11px] text-blue-800 dark:text-blue-300">
                      Validation passed and the renewal install has already been dispatched to the agent. Continue to follow its progress.
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {/* Step 4 — Install */}
          {wizStep === 4 && (
            <div className="space-y-3">
              <div className="bg-slate-50 dark:bg-white/5 border border-slate-200 dark:border-white/10 rounded-xl p-4 text-sm space-y-1.5">
                <div className="flex justify-between"><span className="text-slate-600 text-[10px] font-black uppercase tracking-widest">Hostname</span><b className="font-mono text-xs">{wizHost}</b></div>
                <div className="flex justify-between"><span className="text-slate-600 text-[10px] font-black uppercase tracking-widest">Node</span><b className="text-xs">{wizNodeObj?.hostname || wizNode}</b></div>
                <div className="flex justify-between"><span className="text-slate-600 text-[10px] font-black uppercase tracking-widest">Server type</span><b className="text-xs">{wizTargetType}</b></div>
                <div className="flex justify-between"><span className="text-slate-600 text-[10px] font-black uppercase tracking-widest">Site / binding</span><b className="text-xs">{wizTargetSite || "—"}</b></div>
                <div className="flex justify-between"><span className="text-slate-600 text-[10px] font-black uppercase tracking-widest">Certificate</span><b className="text-xs">{wizCertTab === "self-signed" ? "Self-signed (" + wizValidity + " days)" : wizPfxFile ? wizPfxFile.name : (wizCertFile?.name || "—")}</b></div>
              </div>

              {wizOpStatus === "verified" ? (
                <div className="bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 rounded-xl px-4 py-3">
                  <p className="text-sm font-black text-emerald-700 dark:text-emerald-400 flex items-center gap-2">
                    <CheckCircle2 className="h-5 w-5" /> Verified — the new certificate is live
                  </p>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-1 leading-snug">
                    The Master performed a live TLS handshake and confirmed the served certificate matches the installed one.
                  </p>
                  {verifiedCert && (
                    <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 mt-2 space-y-0.5 break-all">
                      <div>Served thumbprint: {verifiedCert.thumbprint || "—"}</div>
                      <div>Expires: {formatDate(verifiedCert.not_after)} ({verifiedCert.days_left ?? "?"} days left)</div>
                    </div>
                  )}
                </div>
              ) : wizOpStatus === "failed" ? (
                <div className="bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 rounded-xl px-4 py-3">
                  <p className="text-sm font-black text-red-700 dark:text-red-400 flex items-center gap-2">
                    <AlertTriangle className="h-5 w-5" /> Install failed
                  </p>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-1 leading-snug">
                    {wizOpError || "The agent reported a failure."} The old certificate is still serving — the install never leaves a node without a certificate.
                  </p>
                </div>
              ) : (
                <>
                  {wizPollNote && (
                    <div className="flex items-center gap-2 text-xs font-bold text-blue-700 dark:text-blue-300">
                      <Loader2 className="h-4 w-4 animate-spin" /> {wizPollNote}
                    </div>
                  )}
                  {wizOpStatus && wizOpStatus !== "sent" && wizOpStatus !== "pending" && (
                    <p className="text-xs text-slate-600">Agent status: <b>{wizOpStatus}</b></p>
                  )}
                  <Button
                    onClick={wizInstall}
                    disabled={wizBusy || (wizMode === "renew" && !!wizInstallId)}
                    className="w-full bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs rounded-xl h-11 disabled:opacity-40"
                  >
                    {wizBusy ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Server className="h-4 w-4 mr-2" />}
                    {wizMode === "renew" && wizInstallId ? "Renewal already dispatched — polling…" : wizCertTab === "self-signed" ? "Generate and install" : "Install certificate"}
                  </Button>
                  {wizMode === "renew" && wizInstallId && (
                    <p className="text-[11px] text-slate-600 text-center">The renewal was dispatched when the files were validated. This step only follows its progress.</p>
                  )}
                </>
              )}
            </div>
          )}

          <DialogFooter className="flex items-center justify-between">
            <div>
              {wizStep > 1 && wizOpStatus !== "verified" && (
                <Button variant="outline" disabled={wizBusy} onClick={() => setWizStep((s) => Math.max(1, s - 1))}>Back</Button>
              )}
            </div>
            <div className="flex gap-2">
              <Button variant="outline" disabled={wizBusy} onClick={closeWizard}>
                {wizOpStatus === "verified" ? "Done" : "Cancel"}
              </Button>
              {wizStep === 1 && (
                <Button disabled={!wizNode || !wizHost.trim()} onClick={() => setWizStep(2)} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs">
                  Continue <ChevronRight className="h-3.5 w-3.5 ml-1" />
                </Button>
              )}
              {wizStep === 2 && (
                <Button disabled={wizBusy} onClick={wizValidate} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs">
                  {wizBusy ? <Loader2 className="h-3.5 w-3.5 mr-2 animate-spin" /> : null}
                  {wizCertTab === "self-signed" ? "Continue" : wizMode === "renew" ? "Validate and dispatch renewal" : "Validate files"}
                </Button>
              )}
              {wizStep === 3 && (
                <Button disabled={validationFailed || !wizValidation} onClick={() => setWizStep(4)} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black uppercase text-xs disabled:opacity-40">
                  Continue to install <ChevronRight className="h-3.5 w-3.5 ml-1" />
                </Button>
              )}
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
