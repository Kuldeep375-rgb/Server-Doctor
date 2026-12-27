import { useState, useEffect } from "react";
import { Phone, RefreshCw, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import axios from "axios";
import { authHeaders, API_BASE } from "@/lib/api";

const TELEPHONY_BASE = `${API_BASE}/api/v1/telephony`;

// Telephony Pack v1 (Roadmap Phase 3). The PBX view: stack profiles
// applied to tags, per-node agent view vs external view, trunk
// verdicts with the evidence from both views, and the
// reload-before-restart ladder. A trunk down is shown as a carrier
// problem with its evidence — never as a restart candidate — and a
// planned restart waits for active calls and aborts after the
// timeout instead of dropping them. Nothing here is estimated: a
// node with no agent sample yet says so, and a check with no data
// is shown as unknown, never as healthy.
export default function Telephony() {
  const [profiles, setProfiles] = useState<any[]>([]);
  const [nodes, setNodes] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [applyProfile, setApplyProfile] = useState("freepbx_asterisk");
  const [applyTag, setApplyTag] = useState("");
  const [amiUser, setAmiUser] = useState("");
  const [amiSecret, setAmiSecret] = useState("");
  const [probing, setProbing] = useState(false);
  const [healing, setHealing] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [pRes, nRes] = await Promise.all([
        axios.get(`${TELEPHONY_BASE}/profiles`, { headers: authHeaders() }),
        axios.get(`${TELEPHONY_BASE}/nodes`, { headers: authHeaders() }),
      ]);
      setProfiles(Array.isArray(pRes.data?.profiles) ? pRes.data.profiles : []);
      setNodes(Array.isArray(nRes.data?.nodes) ? nRes.data.nodes : []);
    } catch {
      toast.error("Could not load the Telephony Pack status.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadAll(); }, []);

  const loadNode = async (nodeId: string) => {
    try {
      const res = await axios.get(`${TELEPHONY_BASE}/nodes/${encodeURIComponent(nodeId)}`, { headers: authHeaders() });
      setSelected(res.data);
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not load the node."));
    }
  };

  const apply = async () => {
    if (!applyTag.trim()) {
      toast.error("Enter the tag the profile should apply to.");
      return;
    }
    try {
      const res = await axios.post(`${TELEPHONY_BASE}/profiles/apply`, {
        profile: applyProfile, tag: applyTag.trim(),
        ami_user: amiUser.trim(), ami_secret: amiSecret,
      }, { headers: authHeaders() });
      toast.success(res.data?.message || "Profile applied.");
      setAmiSecret("");
      loadAll();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not apply the profile."));
    }
  };

  const probe = async (nodeId: string) => {
    setProbing(true);
    try {
      const res = await axios.post(`${TELEPHONY_BASE}/nodes/${encodeURIComponent(nodeId)}/probe`, {}, { headers: authHeaders() });
      toast.success(res.data?.ami_reachable ? "External probe reached the PBX." : "External probe could not reach the PBX.");
      loadNode(nodeId);
      loadAll();
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Probe failed."));
    } finally {
      setProbing(false);
    }
  };

  const heal = async (nodeId: string, service: string) => {
    setHealing(true);
    try {
      const res = await axios.post(`${TELEPHONY_BASE}/nodes/${encodeURIComponent(nodeId)}/heal`, { service }, { headers: authHeaders() });
      toast.success(res.data?.message || "Heal started.");
      loadNode(nodeId);
    } catch (error: any) {
      toast.error(String(error?.response?.data?.detail || "Could not start the heal."));
    } finally {
      setHealing(false);
    }
  };

  const levelBadge = (level: string) => {
    if (level === "critical") return <Badge variant="destructive">Critical</Badge>;
    if (level === "warning") return <Badge className="bg-amber-500 text-white">Warning</Badge>;
    if (level === "unknown") return <Badge variant="secondary">Not checked</Badge>;
    return <Badge className="bg-emerald-600 text-white">OK</Badge>;
  };

  const checkRows = (checks: any[]) => {
    if (!checks || checks.length === 0) return <p className="text-sm text-muted-foreground">No checks reported yet.</p>;
    return (
      <ul className="space-y-2">
        {checks.map((c: any, i: number) => (
          <li key={i} className="flex items-start justify-between gap-3 text-sm">
            <span className="font-mono text-xs">{c.check}</span>
            <span className="flex-1 text-muted-foreground">{c.detail}</span>
            {levelBadge(c.level)}
          </li>
        ))}
      </ul>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><Phone className="h-6 w-6" /> Telephony Pack</h1>
          <p className="text-sm text-muted-foreground">PBX and dialer health: trunks, endpoints, channels, queues, database, certificates, recordings growth and call quality (RTP) — judged from the agent on the PBX and from an external probe.</p>
        </div>
        <Button variant="outline" onClick={loadAll} disabled={loading}><RefreshCw className="h-4 w-4 mr-2" /> Refresh</Button>
      </div>

      <div className="border rounded-lg p-4 space-y-3">
        <h2 className="font-semibold">Apply a stack profile to a tag</h2>
        <p className="text-sm text-muted-foreground">One click enrolls every node carrying that tag: the profile&apos;s services are watched (monitor-only — the plain watchdog never restarts a PBX service mid-call) and the profile&apos;s checks start running.</p>
        <div className="flex flex-wrap gap-2">
          <select className="border rounded px-2 py-2 text-sm bg-background" value={applyProfile} onChange={(e) => setApplyProfile(e.target.value)}>
            {profiles.map((p: any) => (
              <option key={p.key} value={p.key}>{p.name}</option>
            ))}
          </select>
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="Tag, e.g. pbx" value={applyTag} onChange={(e) => setApplyTag(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background" placeholder="AMI username (optional, for the external probe)" value={amiUser} onChange={(e) => setAmiUser(e.target.value)} />
          <input className="border rounded px-2 py-2 text-sm bg-background" type="password" placeholder="AMI secret (optional)" value={amiSecret} onChange={(e) => setAmiSecret(e.target.value)} autoComplete="off" />
          <Button onClick={apply}>Apply to tag</Button>
        </div>
        <ul className="space-y-1">
          {profiles.map((p: any) => (
            <li key={p.key} className="text-sm"><span className="font-medium">{p.name}</span> <span className="text-muted-foreground">— {p.description}</span></li>
          ))}
        </ul>
      </div>

      <div className="border rounded-lg p-4 space-y-3">
        <h2 className="font-semibold">Enrolled nodes ({nodes.length})</h2>
        {nodes.length === 0 && <p className="text-sm text-muted-foreground">No nodes are enrolled yet. Apply a profile to a tag above.</p>}
        <ul className="space-y-2">
          {nodes.map((n: any) => (
            <li key={n.node_id} className="flex items-center justify-between gap-3 text-sm border-b pb-2">
              <span><span className="font-medium">{n.hostname}</span> <span className="text-muted-foreground">({n.profile_name}, tag {n.tag || "—"})</span></span>
              <span className="flex items-center gap-2">
                {!n.is_online && <Badge variant="destructive">Offline</Badge>}
                {n.trunk_verdicts?.some((v: any) => v.down) && <Badge variant="destructive">Trunk down</Badge>}
                <Button size="sm" variant="outline" onClick={() => loadNode(n.node_id)}>Details</Button>
              </span>
            </li>
          ))}
        </ul>
      </div>

      {selected && (
        <div className="border rounded-lg p-4 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold">Node: {selected.hostname} ({selected.profile_name})</h2>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={() => probe(selected.node_id)} disabled={probing}>Probe now</Button>
              {selected.profile !== "freeswitch" && (
                <Button size="sm" onClick={() => heal(selected.node_id, (selected.profile === "dialer" ? "asterisk" : "asterisk"))} disabled={healing}><Play className="h-4 w-4 mr-1" /> Heal (reload first)</Button>
              )}
            </div>
          </div>
          {selected.windows_limited && (
            <p className="text-sm text-muted-foreground">Windows v1: FreeSWITCH service state and ESL-port reachability only. AMI checks, trunk state, channels, queues and the call-aware restart ladder are Linux/Asterisk only.</p>
          )}
          <div>
            <h3 className="font-medium mb-2">Trunk verdicts (agent view + external view)</h3>
            {(!selected.trunk_verdicts || selected.trunk_verdicts.length === 0) && <p className="text-sm text-muted-foreground">No trunk verdict yet — no agent sample has been received.</p>}
            <ul className="space-y-2">
              {(selected.trunk_verdicts || []).map((v: any, i: number) => (
                <li key={i} className="text-sm border rounded p-3 space-y-1">
                  <div className="flex items-center gap-2"><span className="font-medium">{v.trunk || "Trunk"}</span>{v.down === true ? <Badge variant="destructive">Down</Badge> : v.down === false ? <Badge className="bg-emerald-600 text-white">Registered</Badge> : <Badge variant="secondary">Not checked</Badge>}<span className="text-muted-foreground">Restart is never attempted for a trunk problem.</span></div>
                  <div className="text-muted-foreground">Agent view: {v.evidence?.agent_view}</div>
                  <div className="text-muted-foreground">External view: {v.evidence?.external_view}</div>
                  {v.evidence?.last_successful_registration && <div className="text-muted-foreground">Last successful registration: {new Date(v.evidence.last_successful_registration * 1000).toLocaleString()}</div>}
                </li>
              ))}
            </ul>
          </div>
          <div className="grid md:grid-cols-2 gap-4">
            <div>
              <h3 className="font-medium mb-2">Agent view (from the PBX itself)</h3>
              {selected.agent_view ? checkRows(selected.agent_checks) : <p className="text-sm text-muted-foreground">No agent sample yet.</p>}
            </div>
            <div>
              <h3 className="font-medium mb-2">External view (master probe)</h3>
              {selected.external_view ? checkRows(selected.external_checks) : <p className="text-sm text-muted-foreground">No external probe yet. Use &quot;Probe now&quot; or wait for the scheduled probe.</p>}
            </div>
          </div>
          <div>
            <h3 className="font-medium mb-2">Call quality (RTP, Asterisk only)</h3>
            {selected.profile === "freeswitch" ? (
              <p className="text-sm text-muted-foreground">RTP quality is not available for FreeSWITCH: it has no AMI and a different RTCP surface. The pack shows service state and ESL reachability for this node instead.</p>
            ) : (
              <>
                {(() => {
                  const rtpChecks = (selected.external_checks || []).filter((c: any) => String(c.check || "").startsWith("rtp"));
                  if (!selected.external_view) return <p className="text-sm text-muted-foreground">No external probe yet — call quality is read from the PBX over AMI once a probe has run.</p>;
                  if (rtpChecks.length === 0) return <p className="text-sm text-muted-foreground">No RTP data in the latest probe.</p>;
                  return (
                    <>
                      <ul className="space-y-2">
                        {rtpChecks.map((c: any, i: number) => (
                          <li key={i} className="flex items-start justify-between gap-3 text-sm">
                            <span className="font-mono text-xs">{c.check}</span>
                            <span className="flex-1 text-muted-foreground">{c.detail}</span>
                            {c.evidence?.mos != null && <span className="font-medium">MOS {Number(c.evidence.mos).toFixed(2)}</span>}
                            {levelBadge(c.level)}
                          </li>
                        ))}
                      </ul>
                      <p className="text-xs text-muted-foreground mt-2">MOS is a simplified E-model estimate from loss and jitter (G.711 assumed) — an estimate, not a lab measurement. Quality exists only while calls are active; an idle PBX shows no calls and no score. Calls in direct-media bridging report no packets and are shown without a score.</p>
                    </>
                  );
                })()}
              </>
            )}
          </div>
          <div>
            <h3 className="font-medium mb-2">Heal jobs</h3>
            {(!selected.heal_jobs || selected.heal_jobs.length === 0) && <p className="text-sm text-muted-foreground">No heal jobs yet.</p>}
            <ul className="space-y-1">
              {(selected.heal_jobs || []).map((j: any) => (
                <li key={j.job_id} className="text-sm"><span className="font-mono text-xs">{j.service}</span> — {j.state} <span className="text-muted-foreground">{j.detail}</span></li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
