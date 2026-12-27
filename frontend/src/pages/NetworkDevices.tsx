import { useState, useEffect } from "react";
import { Network, RefreshCw, Monitor, Trash2, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";

const NETWORK_BASE = `${API_BASE}/api/v1/network`;

// Network devices (SNMP) + remote access (Network Phase, 2026-11-18).
// The master polls switches, routers, printers and UPS units over
// SNMP (v2c/v3) — devices need no agent. Credentials are stored
// encrypted on the server and are never shown back here, only as
// "set / not set". Discovery is admin-triggered and bounded to one
// range (max 256 addresses); found hosts are listed, never added
// silently. In-browser desktop streaming is NOT built (it needs a
// separate gateway service); this page holds the remote-access
// records, hands over a .rdp file, and tests reachability instead.
export default function NetworkDevices() {
  const [devices, setDevices] = useState<any[]>([]);
  const [nodes, setNodes] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("161");
  const [version, setVersion] = useState("v2c");
  const [community, setCommunity] = useState("");
  const [v3User, setV3User] = useState("");
  const [v3AuthProto, setV3AuthProto] = useState("SHA");
  const [v3AuthKey, setV3AuthKey] = useState("");
  const [v3PrivProto, setV3PrivProto] = useState("AES");
  const [v3PrivKey, setV3PrivKey] = useState("");
  const [discoverRange, setDiscoverRange] = useState("");
  const [discoverCommunity, setDiscoverCommunity] = useState("public");
  const [discovered, setDiscovered] = useState<any[]>([]);
  const [discovering, setDiscovering] = useState(false);
  const [pollingId, setPollingId] = useState("");
  const [raNodeId, setRaNodeId] = useState("");
  const [raRecords, setRaRecords] = useState<any[]>([]);
  const [raProtocol, setRaProtocol] = useState("RDP");
  const [raHost, setRaHost] = useState("");
  const [raPort, setRaPort] = useState("3389");
  const [raUsername, setRaUsername] = useState("");
  const [raNote, setRaNote] = useState("");
  const [raTest, setRaTest] = useState<any>(null);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [dRes, nRes] = await Promise.all([
        axios.get(`${NETWORK_BASE}/devices`, { headers: authHeaders() }),
        axios.get(`${API_BASE}/api/v1/nodes`, { headers: authHeaders() }),
      ]);
      setDevices(Array.isArray(dRes.data?.devices) ? dRes.data.devices : []);
      const list = Array.isArray(nRes.data?.nodes) ? nRes.data.nodes : (Array.isArray(nRes.data) ? nRes.data : []);
      setNodes(list);
    } catch {
      toast.error("Could not load network devices.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadAll(); }, []);

  const addDevice = async () => {
    if (!host.trim()) { toast.error("Enter a host (IP or hostname)."); return; }
    try {
      await axios.post(`${NETWORK_BASE}/devices`, {
        name: name.trim(), host: host.trim(), port: parseInt(port || "161", 10),
        version, community: version === "v2c" ? community : "",
        v3_user: v3User, v3_auth_proto: v3AuthProto, v3_auth_key: v3AuthKey,
        v3_priv_proto: v3PrivProto, v3_priv_key: v3PrivKey,
      }, { headers: authHeaders() });
      toast.success("Device added. It will be polled within a minute.");
      setName(""); setHost(""); setCommunity(""); setV3AuthKey(""); setV3PrivKey("");
      loadAll();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not add the device."));
    }
  };

  const pollDevice = async (id: string) => {
    setPollingId(id);
    try {
      const res = await axios.post(`${NETWORK_BASE}/devices/${encodeURIComponent(id)}/poll`, {}, { headers: authHeaders() });
      const poll = res.data?.poll || {};
      toast.success(poll.status ? `Poll finished: ${poll.status}.` : "Poll finished.");
      loadAll();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Poll failed."));
    } finally {
      setPollingId("");
    }
  };

  const deleteDevice = async (id: string) => {
    try {
      await axios.delete(`${NETWORK_BASE}/devices/${encodeURIComponent(id)}`, { headers: authHeaders() });
      toast.success("Device removed.");
      loadAll();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not remove the device."));
    }
  };

  const discover = async () => {
    if (!discoverRange.trim()) { toast.error("Enter a range, e.g. 192.168.1.0/24."); return; }
    setDiscovering(true);
    try {
      const res = await axios.post(`${NETWORK_BASE}/discover`, { range: discoverRange.trim(), community: discoverCommunity || "public" }, { headers: authHeaders() });
      setDiscovered(Array.isArray(res.data?.found) ? res.data.found : []);
      toast.success(`Discovery scanned ${res.data?.scanned || 0} addresses.`);
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Discovery failed."));
    } finally {
      setDiscovering(false);
    }
  };

  const loadRemoteAccess = async (nodeId: string) => {
    setRaNodeId(nodeId);
    setRaTest(null);
    try {
      const res = await axios.get(`${NETWORK_BASE}/nodes/${encodeURIComponent(nodeId)}/remote-access`, { headers: authHeaders() });
      setRaRecords(Array.isArray(res.data?.records) ? res.data.records : []);
    } catch {
      toast.error("Could not load remote-access records.");
    }
  };

  const saveRemoteAccess = async () => {
    if (!raNodeId) { toast.error("Pick a node first."); return; }
    if (!raHost.trim()) { toast.error("Enter a host for the remote-access record."); return; }
    try {
      const res = await axios.post(`${NETWORK_BASE}/nodes/${encodeURIComponent(raNodeId)}/remote-access`, {
        protocol: raProtocol, host: raHost.trim(), port: parseInt(raPort || "0", 10),
        username: raUsername, note: raNote,
      }, { headers: authHeaders() });
      setRaRecords(Array.isArray(res.data?.records) ? res.data.records : []);
      toast.success("Remote-access record saved.");
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not save the record."));
    }
  };

  const downloadRdp = async () => {
    try {
      const res = await axios.get(`${NETWORK_BASE}/nodes/${encodeURIComponent(raNodeId)}/remote-access/RDP/rdp`, { headers: authHeaders(), responseType: "blob" });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const a = document.createElement("a");
      a.href = url;
      a.download = `server-doctor-${raNodeId}.rdp`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not download the .rdp file."));
    }
  };

  const testRemoteAccess = async (protocol: string) => {
    try {
      const res = await axios.post(`${NETWORK_BASE}/nodes/${encodeURIComponent(raNodeId)}/remote-access/${encodeURIComponent(protocol)}/test`, {}, { headers: authHeaders() });
      setRaTest(res.data);
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Reachability test failed."));
    }
  };

  const statusBadge = (status: string) => {
    if (status === "up") return <Badge className="bg-emerald-600 text-white">Up</Badge>;
    if (status === "down") return <Badge variant="destructive">Down</Badge>;
    if (status === "degraded") return <Badge className="bg-amber-500 text-white">Degraded</Badge>;
    return <Badge variant="secondary">Not checked</Badge>;
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><Network className="h-6 w-6" /> Network Devices</h1>
          <p className="text-sm text-muted-foreground">Switches, routers, printers and UPS units, polled by the master over SNMP (v2c/v3). One poller thread, one device at a time, 60-second interval — no per-second storm. A device with no agent is covered here; a device that answers ping but not SNMP is never added silently.</p>
        </div>
        <Button variant="outline" onClick={loadAll} disabled={loading}><RefreshCw className="h-4 w-4 mr-2" /> Refresh</Button>
      </div>

      <div className="border rounded-lg p-4 space-y-3">
        <h2 className="font-semibold">Add a device</h2>
        <div className="flex flex-wrap gap-2">
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Name, e.g. Core Switch" value={name} onChange={(e) => setName(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Host (IP or hostname)" value={host} onChange={(e) => setHost(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background w-20" placeholder="Port" value={port} onChange={(e) => setPort(e.target.value)} />
          <select className="border rounded px-2 py-2 text-sm bg-background" value={version} onChange={(e) => setVersion(e.target.value)}>
            <option value="v2c">SNMP v2c</option>
            <option value="v3">SNMP v3</option>
          </select>
          {version === "v2c" ? (
            <input className="border rounded px-2 py-2 text-sm bg-background" type="password" placeholder="Community string" value={community} onChange={(e) => setCommunity(e.target.value)} autoComplete="off" />
          ) : (
            <>
              <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="v3 username" value={v3User} onChange={(e) => setV3User(e.target.value)} />
              <select className="border rounded px-2 py-2 text-sm bg-background" value={v3AuthProto} onChange={(e) => setV3AuthProto(e.target.value)}>
                <option value="MD5">Auth MD5</option>
                <option value="SHA">Auth SHA</option>
                <option value="SHA256">Auth SHA-256</option>
              </select>
              <input className="border rounded px-2 py-2 text-sm bg-background" type="password" placeholder="Auth key" value={v3AuthKey} onChange={(e) => setV3AuthKey(e.target.value)} autoComplete="off" />
              <select className="border rounded px-2 py-2 text-sm bg-background" value={v3PrivProto} onChange={(e) => setV3PrivProto(e.target.value)}>
                <option value="AES">Priv AES-128</option>
                <option value="">No privacy</option>
              </select>
              <input className="border rounded px-2 py-2 text-sm bg-background" type="password" placeholder="Priv key" value={v3PrivKey} onChange={(e) => setV3PrivKey(e.target.value)} autoComplete="off" />
            </>
          )}
          <Button onClick={addDevice}>Add device</Button>
        </div>
        <p className="text-xs text-muted-foreground">Credentials are encrypted on the server and never shown back — only &quot;set / not set&quot;. v3 supports auth MD5/SHA/SHA-256 with AES-128 privacy; DES and AES-192/256 are not in this build.</p>
      </div>

      <div className="border rounded-lg p-4 space-y-3">
        <h2 className="font-semibold">Discover (admin-triggered, bounded)</h2>
        <p className="text-sm text-muted-foreground">One range, at most 256 addresses, one host at a time. Found hosts are listed below — adding one is a separate action.</p>
        <div className="flex flex-wrap gap-2">
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Range, e.g. 192.168.1.0/24" value={discoverRange} onChange={(e) => setDiscoverRange(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Community for discovery" value={discoverCommunity} onChange={(e) => setDiscoverCommunity(e.target.value)} autoComplete="off" />
          <Button onClick={discover} disabled={discovering}>{discovering ? "Discovering…" : "Discover"}</Button>
        </div>
        {discovered.length > 0 && (
          <ul className="space-y-1">
            {discovered.map((d: any, i: number) => (
              <li key={i} className="text-sm"><span className="font-medium">{d.address}</span> — {d.snmp ? <span>{d.sys_descr || "SNMP answered"}{d.sys_name ? ` (${d.sys_name})` : ""}</span> : <span className="text-muted-foreground">{d.note}</span>}{d.already_added && <Badge variant="secondary" className="ml-2">Already added</Badge>}</li>
            ))}
          </ul>
        )}
      </div>

      <div className="border rounded-lg p-4 space-y-3">
        <h2 className="font-semibold">Devices ({devices.length})</h2>
        {devices.length === 0 && <p className="text-sm text-muted-foreground">No network devices yet. Add one above, or run a discovery.</p>}
        <ul className="space-y-3">
          {devices.map((d: any) => (
            <li key={d.id} className="border rounded p-3 space-y-2 text-sm">
              <div className="flex items-center justify-between gap-3">
                <span><span className="font-medium">{d.name || d.host}</span> <span className="text-muted-foreground">({d.host}:{d.port}, SNMP {d.version}{d.version === "v2c" ? (d.community_set ? ", community set" : ", no community") : `, user ${d.v3_user || "—"}`})</span></span>
                <span className="flex items-center gap-2">
                  {statusBadge(d.status)}
                  <Button size="sm" variant="outline" onClick={() => pollDevice(d.id)} disabled={pollingId === d.id}>Poll now</Button>
                  <Button size="sm" variant="outline" onClick={() => deleteDevice(d.id)}><Trash2 className="h-4 w-4" /></Button>
                </span>
              </div>
              {d.sys_descr && <div className="text-muted-foreground">{d.sys_descr}{d.sys_name ? ` — ${d.sys_name}` : ""}{d.sys_uptime ? ` — uptime ${d.sys_uptime}` : ""}</div>}
              {d.detail && d.status !== "up" && <div className="text-muted-foreground">{d.detail}</div>}
              {(d.cpu_pct != null || d.mem_used_pct != null) && <div className="text-muted-foreground">CPU {d.cpu_pct != null ? `${d.cpu_pct}%` : "—"} · Memory {d.mem_used_pct != null ? `${d.mem_used_pct}% used` : "—"}</div>}
              {Array.isArray(d.interfaces) && d.interfaces.length > 0 && (
                <ul className="space-y-1">
                  {d.interfaces.map((iface: any, i: number) => (
                    <li key={i} className="text-muted-foreground">
                      {iface.descr || `Interface ${iface.index}`} — {iface.oper_status === "1" ? "up" : `oper status ${iface.oper_status}`}
                      {iface.in_pct != null ? ` · in ${iface.in_pct}% / out ${iface.out_pct}% of ${iface.speed_bps ? `${Math.round(iface.speed_bps / 1000000)} Mbps` : "speed not reported"}` : " · rate not measurable yet"}
                      {iface.level && iface.level !== "ok" && iface.level !== "unknown" && <span> · {iface.level}</span>}
                    </li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      </div>

      <div className="border rounded-lg p-4 space-y-3">
        <h2 className="font-semibold flex items-center gap-2"><Monitor className="h-5 w-5" /> Remote access</h2>
        <p className="text-sm text-muted-foreground">In-browser desktop streaming is not built — it needs a separate gateway service, and a faked version would be worse than none. What this page holds is the record: protocol, host, port and username per node, a one-click .rdp file for Windows nodes, and a reachability test from the master.</p>
        <div className="flex flex-wrap gap-2">
          <select className="border rounded px-2 py-2 text-sm bg-background" value={raNodeId} onChange={(e) => loadRemoteAccess(e.target.value)}>
            <option value="">Pick a node…</option>
            {nodes.map((n: any) => (
              <option key={n.node_id || n.id} value={n.node_id || n.id}>{n.hostname || n.node_id || n.id}</option>
            ))}
          </select>
          <select className="border rounded px-2 py-2 text-sm bg-background" value={raProtocol} onChange={(e) => { setRaProtocol(e.target.value); setRaPort(e.target.value === "RDP" ? "3389" : e.target.value === "VNC" ? "5900" : "22"); }}>
            <option value="RDP">RDP</option>
            <option value="VNC">VNC</option>
            <option value="SSH">SSH</option>
          </select>
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Host" value={raHost} onChange={(e) => setRaHost(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background w-20" placeholder="Port" value={raPort} onChange={(e) => setRaPort(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Username" value={raUsername} onChange={(e) => setRaUsername(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Note (optional)" value={raNote} onChange={(e) => setRaNote(e.target.value)} />
          <Button onClick={saveRemoteAccess}>Save record</Button>
        </div>
        {raNodeId && raRecords.length === 0 && <p className="text-sm text-muted-foreground">Not configured — no remote-access record exists for this node.</p>}
        {raRecords.length > 0 && (
          <ul className="space-y-2">
            {raRecords.map((r: any, i: number) => (
              <li key={i} className="text-sm border rounded p-3 space-y-1">
                <div className="flex items-center justify-between gap-3">
                  <span><span className="font-medium">{r.protocol}</span> — {r.host}:{r.port}{r.username ? ` as ${r.username}` : ""}{r.note ? ` — ${r.note}` : ""}</span>
                  <span className="flex items-center gap-2">
                    {r.protocol === "RDP" && (
                      <Button size="sm" variant="outline" onClick={downloadRdp}><Download className="h-4 w-4 mr-1" /> .rdp file</Button>
                    )}
                    <Button size="sm" variant="outline" onClick={() => testRemoteAccess(r.protocol)}>Test reachability</Button>
                  </span>
                </div>
                <div className="text-muted-foreground">{r.guidance}</div>
              </li>
            ))}
          </ul>
        )}
        {raTest && (
          <p className="text-sm">Reachability test: {raTest.reachable ? `reachable (${raTest.latency_ms} ms)` : `not reachable — ${raTest.error}`}</p>
        )}
      </div>
    </div>
  );
}
