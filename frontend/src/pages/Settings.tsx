import { useState, useEffect } from "react";
import axios from "axios";
import { Bell, Save, Server, Mail, AlertTriangle, Plus, Trash2, Shield, Webhook, MessageSquare, Zap, MessageCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { toast } from "sonner";
import { authHeaders, API_BASE } from "@/lib/api";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger, DialogFooter } from "@/components/ui/dialog";


// Phase 2: the API masks stored secrets with this placeholder in the
// integrations response. It means "stored value hidden" — it is never a
// real secret, and it must never be sent to a provider as one.
const SECRET_MASK = "••••••••";
const SECRET_FIELDS: Record<string, string[]> = {
    telegram: ["bot_token"],
    email: ["password"],
    whatsapp: ["twilio_auth"],
    webhook: ["secret"],
};

export default function SystemConfiguration() {
  const [activeTab, setActiveTab] = useState("integrations");
  const [nodes, setNodes] = useState<any[]>([]);

  const [rules, setRules] = useState<any[]>([]);
  const [newRule, setNewRule] = useState({ target: "GLOBAL", metric: "CPU", threshold: 80, warning_threshold: 0, duration: 1, channel: "" });
  const [isRuleModalOpen, setIsRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<any>(null);

  const [openIntegrationModal, setOpenIntegrationModal] = useState<string | null>(null);
  const [isSavingIntegration, setIsSavingIntegration] = useState(false);

  const [verifiedChannels, setVerifiedChannels] = useState<Record<string, boolean>>({
      telegram: false, email: false, whatsapp: false, webhook: false
  });

  const [integrations, setIntegrations] = useState<any>({
      telegram: { bot_token: "", chat_id: "", is_active: false },
      email: { smtp_host: "", smtp_port: "587", username: "", password: "", from_email: "", to_email: "", is_active: false },
      whatsapp: { twilio_sid: "", twilio_auth: "", from_number: "", to_number: "", is_active: false },
      webhook: { url: "", secret: "", is_active: false }
  });

  const activeChannelsList = Object.entries(integrations)
      .filter(([_, data]: any) => data.is_active)
      .map(([key]) => key.toUpperCase());

  const loadSavedData = async () => {
      try {
          const res = await axios.get(`${API_BASE}/api/v1/settings/integrations`, { headers: authHeaders() });
          setIntegrations((prev: any) => {
              const next = { ...prev };
              const nextVerified = { ...verifiedChannels };

              res.data.forEach((i: any) => {
                  if (i.channel === 'telegram') {
                      next.telegram = { bot_token: i.bot_token || "", chat_id: i.chat_id || "", is_active: i.is_active };
                      if (i.bot_token && i.chat_id) nextVerified.telegram = true;
                  } else {
                      try {
                          const parsed = JSON.parse(i.webhook_url || '{}');
                          next[i.channel] = { ...next[i.channel], ...parsed, is_active: i.is_active };
                          if (i.webhook_url && i.webhook_url.length > 5) nextVerified[i.channel] = true;
                      } catch (e) {}
                  }
              });
              setVerifiedChannels(nextVerified);
              return next;
          });
      } catch (error) { console.error("Failed to load saved settings"); }
  };

  const fetchRules = async () => {
    try {
        const res = await axios.get(`${API_BASE}/api/v1/watchdog/resource-rules`, { headers: authHeaders() });
        setRules(Array.isArray(res.data) ? res.data : []);
    } catch (error) { console.error("Error fetching rules:", error); }
  };

  useEffect(() => {
    const fetchNodes = async () => {
      try { const res = await axios.get(`${API_BASE}/api/v1/nodes`, { headers: authHeaders() }); setNodes(Array.isArray(res.data) ? res.data : []); } catch (error) {}
    };
    fetchNodes();
    loadSavedData();
    fetchRules();
  }, []);

  const handleInputChange = (channel: string, field: string, value: string) => {
      setIntegrations((prev: any) => ({
          ...prev,
          [channel]: { ...prev[channel], [field]: value, is_active: false }
      }));
      setVerifiedChannels((prev: any) => ({ ...prev, [channel]: false }));
  };

  const validateConfig = (channel: string) => {
      const conf = integrations[channel];
      if (channel === 'telegram') return conf.bot_token.trim() !== "" && conf.chat_id.trim() !== "";
      if (channel === 'email') return conf.smtp_host.trim() !== "" && conf.username.trim() !== "" && conf.password.trim() !== "" && conf.to_email.trim() !== "";
      if (channel === 'whatsapp') return conf.twilio_sid.trim() !== "" && conf.twilio_auth.trim() !== "" && conf.to_number.trim() !== "";
      if (channel === 'webhook') return (conf.url || "").trim() !== "" && ((conf.url || "").startsWith("http://") || (conf.url || "").startsWith("https://"));
      return false;
  };

  const handleToggle = (channel: string, isChecked: boolean) => {
      if (isChecked) {
          if (!validateConfig(channel)) return toast.error(`Please fill all required fields for ${channel.toUpperCase()}.`);
          if (!verifiedChannels[channel]) return toast.error(`Action Denied: Please click 'Test Connection' and verify before enabling.`);
      }
      setIntegrations({ ...integrations, [channel]: { ...integrations[channel], is_active: isChecked } });
  };

  const saveIntegration = async (channelKey: string) => {
      if (integrations[channelKey].is_active && !verifiedChannels[channelKey]) {
          return toast.error(`Cannot save active state. Test connection first!`);
      }
      setIsSavingIntegration(true);
      const tid = toast.loading(`Saving ${channelKey.toUpperCase()} configuration...`);
      try {
          const conf = integrations[channelKey];
          const payload: any = { channel: channelKey, is_active: conf.is_active };
          if (channelKey === 'telegram') {
              payload.bot_token = conf.bot_token;
              payload.chat_id = conf.chat_id;
          } else {
              payload.webhook_url = JSON.stringify(conf);
          }
          await axios.post(`${API_BASE}/api/v1/settings/integrations`, payload, { headers: authHeaders() });
          toast.success(`${channelKey.toUpperCase()} Configuration Locked & Saved Permanently!`, { id: tid });
          setVerifiedChannels(prev => ({ ...prev, [channelKey]: true }));
          setTimeout(() => setOpenIntegrationModal(null), 500);
      } catch (error) {
          toast.error(`Failed to save ${channelKey.toUpperCase()} configuration.`, { id: tid });
      } finally {
          setIsSavingIntegration(false);
      }
  };

  const testIntegration = async (channelKey: string) => {
      // Phase 2: a masked secret is the placeholder, not the real value.
      // Testing with it would send the placeholder to the provider.
      // The operator must type the real secret to test the connection;
      // saving without changes keeps the stored secret.
      const maskedField = (SECRET_FIELDS[channelKey] || []).find((f) => integrations[channelKey]?.[f] === SECRET_MASK);
      if (maskedField) return toast.error(`The stored secret is hidden. Enter the new value to test the connection.`);
      if (!validateConfig(channelKey)) return toast.error(`Please fill all required fields to test ${channelKey.toUpperCase()}.`);
      const tid = toast.loading(`Testing ${channelKey.toUpperCase()} connection...`);

      try {
          const conf = integrations[channelKey];
          const res = await axios.post(`${API_BASE}/api/v1/settings/integrations/test`, {
              channel: channelKey, ...conf, is_active: true
          }, { headers: authHeaders() });

          if (res.data.status === 'success') {
              setVerifiedChannels(prev => ({ ...prev, [channelKey]: true }));
              setIntegrations(prev => ({ ...prev, [channelKey]: { ...prev[channelKey], is_active: true } }));
              toast.success(`Success! ${channelKey.toUpperCase()} is Verified. Now click SAVE.`, { id: tid });
          } else {
              setVerifiedChannels(prev => ({ ...prev, [channelKey]: false }));
              toast.error(`Verification Failed: ${res.data.message}`, { id: tid });
          }
      } catch (error) {
          setVerifiedChannels(prev => ({ ...prev, [channelKey]: false }));
          toast.error(`API Error: Could not reach Server Doctor backend.`, { id: tid });
      }
  };
  const addRule = async () => {
    if (!newRule.channel) return toast.error("Please select a notification channel.");
    if (newRule.warning_threshold >= newRule.threshold) return toast.error("Warning Threshold must be lower than Critical Threshold.");

    const tid = toast.loading("Deploying new architecture rule...");
    try {
        const payload = {
            node_id: newRule.target, metric: newRule.metric, threshold: newRule.threshold,
            warning_threshold: newRule.warning_threshold, duration: newRule.duration, channel: newRule.channel
        };
        if (editingRule) {
            const res = await axios.put(`${API_BASE}/api/v1/watchdog/resource-rule/${encodeURIComponent(editingRule.node_id)}/${encodeURIComponent(editingRule.metric)}`, payload, { headers: authHeaders() });
            if (res.data?.status !== "success") throw new Error(res.data?.message || "Update failed");
            toast.success("Alert Rule Updated", { id: tid });
        } else {
            const res = await axios.post(`${API_BASE}/api/v1/watchdog/resource-rule`, payload, { headers: authHeaders() });
            if (res.data?.status !== "success") throw new Error(res.data?.message || "Create failed");
            toast.success("New Alert Rule Activated", { id: tid });
        }
        setIsRuleModalOpen(false); setEditingRule(null); fetchRules();
    } catch (e) { toast.error("Failed to save rule.", { id: tid }); }
  };

  const deleteRule = async (rule: any) => {
    if (!rule?.node_id || !rule?.metric) return;
    try {
      const res = await axios.delete(`${API_BASE}/api/v1/watchdog/resource-rule/${encodeURIComponent(rule.node_id)}/${encodeURIComponent(rule.metric)}`, { headers: authHeaders() });
      if (res.data?.status !== "success") throw new Error(res.data?.message || "Delete failed");
      toast.success("Rule Deactivated.");
      fetchRules();
    } catch (e: any) {
      toast.error(e?.response?.data?.message || e?.message || "Failed to delete rule.");
    }
  };

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">
      {/* Slim tab row — big title removed; Backup tab removed (no backup backend exists, its snapshots were hardcoded) */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 transition-colors duration-500">
        <div className="flex bg-slate-100 dark:bg-black/40 p-1 rounded-xl border border-slate-200 dark:border-white/10 transition-colors duration-500">
           <button onClick={() => setActiveTab("alerts")} className={`px-4 py-2 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all duration-300 flex items-center gap-2 ${activeTab === 'alerts' ? 'bg-cyan-700 text-white shadow-md' : 'text-slate-600 hover:text-slate-900 dark:hover:text-white'}`}><Bell className="h-3 w-3" /> System Alerts</button>
           <button onClick={() => setActiveTab("integrations")} className={`px-4 py-2 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all duration-300 flex items-center gap-2 ${activeTab === 'integrations' ? 'bg-blue-600 text-white shadow-md' : 'text-slate-600 hover:text-slate-900 dark:hover:text-white'}`}><Webhook className="h-3 w-3" /> Integrations</button>
        </div>
      </div>

      {activeTab === "integrations" && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 animate-in fade-in slide-in-from-bottom-4 duration-300">
              <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] p-6 hover:border-blue-500/30 transition-all duration-500 flex flex-col justify-between shadow-sm hover:shadow-md dark:shadow-xl">
                 <div>
                    <div className="flex justify-between items-start mb-4">
                       <div className="p-3 bg-blue-50 dark:bg-blue-500/10 rounded-xl border border-blue-200 dark:border-blue-500/20 transition-colors duration-500"><MessageSquare className="h-6 w-6 text-blue-700 dark:text-blue-400" /></div>
                       {integrations.telegram.is_active ? <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20 text-[9px] uppercase tracking-widest transition-colors duration-500">Active</Badge> : <Badge className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-none text-[9px] uppercase tracking-widest transition-colors duration-500">Not Configured</Badge>}
                    </div>
                    <h3 className="text-slate-900 dark:text-white font-black text-xl uppercase tracking-wide transition-colors duration-500">Telegram Bot</h3>
                    <p className="text-xs text-slate-600 mt-2 font-medium transition-colors duration-500">Receive real-time crash alerts and load warnings directly on your phone.</p>
                 </div>
                 <Button onClick={() => setOpenIntegrationModal('telegram')} className="w-full mt-6 bg-blue-50 dark:bg-blue-600/10 hover:bg-blue-600 text-blue-700 dark:text-blue-400 hover:text-white font-black text-[10px] uppercase tracking-widest rounded-xl transition-all duration-300 shadow-none">Configure Connection</Button>
              </div>

              <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] p-6 hover:border-orange-500/30 transition-all duration-500 flex flex-col justify-between shadow-sm hover:shadow-md dark:shadow-xl">
                 <div>
                    <div className="flex justify-between items-start mb-4">
                       <div className="p-3 bg-orange-50 dark:bg-orange-500/10 rounded-xl border border-orange-200 dark:border-orange-500/20 transition-colors duration-500"><Mail className="h-6 w-6 text-orange-700 dark:text-orange-400" /></div>
                       {integrations.email.is_active ? <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20 text-[9px] uppercase tracking-widest transition-colors duration-500">Active</Badge> : <Badge className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-none text-[9px] uppercase tracking-widest transition-colors duration-500">Not Configured</Badge>}
                    </div>
                    <h3 className="text-slate-900 dark:text-white font-black text-xl uppercase tracking-wide transition-colors duration-500">Email (SMTP)</h3>
                    <p className="text-xs text-slate-600 mt-2 font-medium transition-colors duration-500">Send detailed outage reports and analytical summaries to the team.</p>
                 </div>
                 <Button onClick={() => setOpenIntegrationModal('email')} className="w-full mt-6 bg-orange-50 dark:bg-orange-600/10 hover:bg-orange-600 text-orange-700 dark:text-orange-400 hover:text-white font-black text-[10px] uppercase tracking-widest rounded-xl transition-all duration-300 shadow-none">Configure Connection</Button>
              </div>

              <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] p-6 hover:border-green-500/30 transition-all duration-500 flex flex-col justify-between shadow-sm hover:shadow-md dark:shadow-xl">
                 <div>
                    <div className="flex justify-between items-start mb-4">
                       <div className="p-3 bg-green-50 dark:bg-green-500/10 rounded-xl border border-green-200 dark:border-green-500/20 transition-colors duration-500"><MessageCircle className="h-6 w-6 text-green-700 dark:text-green-400" /></div>
                       {integrations.whatsapp.is_active ? <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20 text-[9px] uppercase tracking-widest transition-colors duration-500">Active</Badge> : <Badge className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-none text-[9px] uppercase tracking-widest transition-colors duration-500">Not Configured</Badge>}
                    </div>
                    <h3 className="text-slate-900 dark:text-white font-black text-xl uppercase tracking-wide transition-colors duration-500">WhatsApp</h3>
                    <p className="text-xs text-slate-600 mt-2 font-medium transition-colors duration-500">Critical system downtime notifications routed via Twilio WhatsApp API.</p>
                 </div>
                 <Button onClick={() => setOpenIntegrationModal('whatsapp')} className="w-full mt-6 bg-green-50 dark:bg-green-600/10 hover:bg-green-600 text-green-700 dark:text-green-400 hover:text-white font-black text-[10px] uppercase tracking-widest rounded-xl transition-all duration-300 shadow-none">Configure Connection</Button>
              </div>

              {/* Phase 4: generic outbound webhook (blueprint 10.6). One
                  URL covers Slack, Teams, Telegram and any pager: every
                  alert is POSTed as JSON with fire and resolve events,
                  HMAC-signed when a secret is set. */}
              <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2rem] p-6 hover:border-cyan-500/30 transition-all duration-500 flex flex-col justify-between shadow-sm hover:shadow-md dark:shadow-xl">
                 <div>
                    <div className="flex justify-between items-start mb-4">
                       <div className="p-3 bg-cyan-50 dark:bg-cyan-500/10 rounded-xl border border-cyan-200 dark:border-cyan-500/20 transition-colors duration-500"><Webhook className="h-6 w-6 text-cyan-700 dark:text-cyan-400" /></div>
                       {integrations.webhook.is_active ? <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20 text-[9px] uppercase tracking-widest transition-colors duration-500">Active</Badge> : <Badge className="bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-none text-[9px] uppercase tracking-widest transition-colors duration-500">Not Configured</Badge>}
                    </div>
                    <h3 className="text-slate-900 dark:text-white font-black text-xl uppercase tracking-wide transition-colors duration-500">Webhook</h3>
                    <p className="text-xs text-slate-600 mt-2 font-medium transition-colors duration-500">Post every alert as JSON to any URL — Slack, Teams, a pager, or your own service. Fire and resolve events included.</p>
                 </div>
                 <Button onClick={() => setOpenIntegrationModal('webhook')} className="w-full mt-6 bg-cyan-50 dark:bg-cyan-600/10 hover:bg-cyan-600 text-cyan-700 dark:text-cyan-400 hover:text-white font-black text-[10px] uppercase tracking-widest rounded-xl transition-all duration-300 shadow-none">Configure Connection</Button>
              </div>

              {/* TELEGRAM MODAL */}
              <Dialog open={openIntegrationModal === 'telegram'} onOpenChange={(open) => !open && setOpenIntegrationModal(null)}>
                  <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-blue-500/30 text-slate-900 dark:text-white sm:max-w-[500px] rounded-3xl shadow-xl dark:shadow-2xl p-0 overflow-hidden transition-colors duration-500">
                      <div className="p-8">
                          <DialogHeader className="mb-6">
                              <DialogTitle className="uppercase italic font-black text-2xl flex items-center gap-3 transition-colors duration-500"><MessageSquare className="h-6 w-6 text-blue-700 dark:text-blue-400" /> Telegram Setup</DialogTitle>
                          </DialogHeader>
                          <div className="flex items-center justify-between bg-slate-50 dark:bg-black/40 px-5 py-4 rounded-2xl border border-slate-200 dark:border-white/5 mb-6 transition-colors duration-500">
                              <span className="text-xs font-black text-slate-700 dark:text-white uppercase flex items-center gap-2 transition-colors duration-500">Enable Channel</span>
                              <Switch checked={integrations.telegram.is_active} onCheckedChange={(c) => handleToggle('telegram', c)} />
                          </div>
                          <div className="space-y-4 mb-8">
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Bot Token</label><input type="password" placeholder="Token" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-blue-500" value={integrations.telegram.bot_token} onChange={(e) => handleInputChange('telegram', 'bot_token', e.target.value)} /></div>
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Chat ID</label><input type="text" placeholder="Chat ID" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-blue-500" value={integrations.telegram.chat_id} onChange={(e) => handleInputChange('telegram', 'chat_id', e.target.value)} /></div>
                          </div>
                      </div>
                      <div className="bg-slate-50 dark:bg-black/50 p-5 flex gap-4 border-t border-slate-200 dark:border-white/10 transition-colors duration-500">
                          <Button onClick={() => testIntegration('telegram')} variant="outline" className="h-12 w-1/3 border-slate-300 dark:border-white/10 bg-white dark:bg-[#0B1120] text-slate-600 dark:text-slate-300 transition-colors duration-500 hover:bg-slate-100 dark:hover:bg-white/5"><Zap className="h-4 w-4 mr-2 text-yellow-700 dark:text-yellow-400" /> Test</Button>
                          <Button onClick={() => saveIntegration('telegram')} disabled={isSavingIntegration} className="h-12 w-2/3 bg-blue-700 hover:bg-blue-800 text-white transition-colors duration-300"><Save className="h-4 w-4 mr-2" /> Save</Button>
                      </div>
                  </DialogContent>
              </Dialog>

              {/* EMAIL MODAL */}
              <Dialog open={openIntegrationModal === 'email'} onOpenChange={(open) => !open && setOpenIntegrationModal(null)}>
                  <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-orange-500/30 text-slate-900 dark:text-white sm:max-w-[500px] rounded-3xl shadow-xl dark:shadow-2xl p-0 overflow-hidden transition-colors duration-500">
                      <div className="p-8">
                          <DialogHeader className="mb-6"><DialogTitle className="uppercase italic font-black text-2xl flex items-center gap-3 transition-colors duration-500"><Mail className="h-6 w-6 text-orange-700 dark:text-orange-400" /> Email (SMTP) Setup</DialogTitle></DialogHeader>
                          <div className="flex items-center justify-between bg-slate-50 dark:bg-black/40 px-5 py-4 rounded-2xl border border-slate-200 dark:border-white/5 mb-6 transition-colors duration-500">
                              <span className="text-xs font-black text-slate-700 dark:text-white uppercase flex items-center gap-2 transition-colors duration-500">Enable Channel</span>
                              <Switch checked={integrations.email.is_active} onCheckedChange={(c) => handleToggle('email', c)} />
                          </div>
                          <div className="grid grid-cols-2 gap-4 mb-4">
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">SMTP Host</label><input type="text" placeholder="smtp.gmail.com" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-orange-500" value={integrations.email.smtp_host} onChange={(e) => handleInputChange('email', 'smtp_host', e.target.value)} /></div>
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Port</label><input type="text" placeholder="587" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-orange-500" value={integrations.email.smtp_port} onChange={(e) => handleInputChange('email', 'smtp_port', e.target.value)} /></div>
                          </div>
                          <div className="grid grid-cols-2 gap-4 mb-4">
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">App Password</label><input type="password" placeholder="Password" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-orange-500" value={integrations.email.password} onChange={(e) => handleInputChange('email', 'password', e.target.value)} /></div>
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Auth Email</label><input type="text" placeholder="bot@gmail.com" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-orange-500" value={integrations.email.username} onChange={(e) => handleInputChange('email', 'username', e.target.value)} /></div>
                          </div>
                          <div className="space-y-4 mb-8">
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Target Email (To)</label><input type="text" placeholder="admin@company.com" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-orange-500" value={integrations.email.to_email} onChange={(e) => handleInputChange('email', 'to_email', e.target.value)} /></div>
                          </div>
                      </div>
                      <div className="bg-slate-50 dark:bg-black/50 p-5 flex gap-4 border-t border-slate-200 dark:border-white/10 transition-colors duration-500">
                          <Button onClick={() => testIntegration('email')} variant="outline" className="h-12 w-1/3 border-slate-300 dark:border-white/10 bg-white dark:bg-[#0B1120] text-slate-600 dark:text-slate-300 transition-colors duration-500 hover:bg-slate-100 dark:hover:bg-white/5"><Zap className="h-4 w-4 mr-2 text-yellow-700 dark:text-yellow-400" /> Test</Button>
                          <Button onClick={() => saveIntegration('email')} disabled={isSavingIntegration} className="h-12 w-2/3 bg-orange-700 hover:bg-orange-800 text-white transition-colors duration-300"><Save className="h-4 w-4 mr-2" /> Save</Button>
                      </div>
                  </DialogContent>
              </Dialog>

              {/* WHATSAPP MODAL */}
              <Dialog open={openIntegrationModal === 'whatsapp'} onOpenChange={(open) => !open && setOpenIntegrationModal(null)}>
                  <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-green-500/30 text-slate-900 dark:text-white sm:max-w-[500px] rounded-3xl shadow-xl dark:shadow-2xl p-0 overflow-hidden transition-colors duration-500">
                      <div className="p-8">
                          <DialogHeader className="mb-6"><DialogTitle className="uppercase italic font-black text-2xl flex items-center gap-3 transition-colors duration-500"><MessageCircle className="h-6 w-6 text-green-700 dark:text-green-400" /> WhatsApp Setup</DialogTitle></DialogHeader>
                          <div className="flex items-center justify-between bg-slate-50 dark:bg-black/40 px-5 py-4 rounded-2xl border border-slate-200 dark:border-white/5 mb-6 transition-colors duration-500">
                              <span className="text-xs font-black text-slate-700 dark:text-white uppercase flex items-center gap-2 transition-colors duration-500">Enable Channel</span>
                              <Switch checked={integrations.whatsapp.is_active} onCheckedChange={(c) => handleToggle('whatsapp', c)} />
                          </div>
                          <div className="space-y-4 mb-4">
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Twilio SID</label><input type="text" placeholder="AC12345..." className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-green-500" value={integrations.whatsapp.twilio_sid} onChange={(e) => handleInputChange('whatsapp', 'twilio_sid', e.target.value)} /></div>
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Auth Token</label><input type="password" placeholder="Token" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-green-500" value={integrations.whatsapp.twilio_auth} onChange={(e) => handleInputChange('whatsapp', 'twilio_auth', e.target.value)} /></div>
                          </div>
                          <div className="grid grid-cols-2 gap-4 mb-8">
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">From Number</label><input type="text" placeholder="+14155238886" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-green-500" value={integrations.whatsapp.from_number} onChange={(e) => handleInputChange('whatsapp', 'from_number', e.target.value)} /></div>
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">To Number</label><input type="text" placeholder="+9198765..." className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-green-500" value={integrations.whatsapp.to_number} onChange={(e) => handleInputChange('whatsapp', 'to_number', e.target.value)} /></div>
                          </div>
                      </div>
                      <div className="bg-slate-50 dark:bg-black/50 p-5 flex gap-4 border-t border-slate-200 dark:border-white/10 transition-colors duration-500">
                          <Button onClick={() => testIntegration('whatsapp')} variant="outline" className="h-12 w-1/3 border-slate-300 dark:border-white/10 bg-white dark:bg-[#0B1120] text-slate-600 dark:text-slate-300 transition-colors duration-500 hover:bg-slate-100 dark:hover:bg-white/5"><Zap className="h-4 w-4 mr-2 text-yellow-700 dark:text-yellow-400" /> Test</Button>
                          <Button onClick={() => saveIntegration('whatsapp')} disabled={isSavingIntegration} className="h-12 w-2/3 bg-green-700 hover:bg-green-800 text-white transition-colors duration-300"><Save className="h-4 w-4 mr-2" /> Save</Button>
                      </div>
                  </DialogContent>
              </Dialog>

              {/* WEBHOOK MODAL */}
              <Dialog open={openIntegrationModal === 'webhook'} onOpenChange={(open) => !open && setOpenIntegrationModal(null)}>
                  <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-cyan-500/30 text-slate-900 dark:text-white sm:max-w-[500px] rounded-3xl shadow-xl dark:shadow-2xl p-0 overflow-hidden transition-colors duration-500">
                      <div className="p-8">
                          <DialogHeader className="mb-6"><DialogTitle className="uppercase italic font-black text-2xl flex items-center gap-3 transition-colors duration-500"><Webhook className="h-6 w-6 text-cyan-700 dark:text-cyan-400" /> Webhook Setup</DialogTitle></DialogHeader>
                          <div className="flex items-center justify-between bg-slate-50 dark:bg-black/40 px-5 py-4 rounded-2xl border border-slate-200 dark:border-white/5 mb-6 transition-colors duration-500">
                              <span className="text-xs font-black text-slate-700 dark:text-white uppercase flex items-center gap-2 transition-colors duration-500">Enable Channel</span>
                              <Switch checked={integrations.webhook.is_active} onCheckedChange={(c) => handleToggle('webhook', c)} />
                          </div>
                          <div className="space-y-4 mb-4">
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Webhook URL</label><input type="text" placeholder="https://hooks.slack.com/services/..." className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-cyan-500" value={integrations.webhook.url} onChange={(e) => handleInputChange('webhook', 'url', e.target.value)} /></div>
                              <div className="space-y-2"><label className="text-[10px] font-black text-slate-600 uppercase tracking-widest transition-colors duration-500">Signing Secret (optional)</label><input type="password" placeholder="Shared secret for HMAC signature" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-xl p-3 text-sm text-slate-900 dark:text-white transition-colors duration-500 outline-none focus:border-cyan-500" value={integrations.webhook.secret} onChange={(e) => handleInputChange('webhook', 'secret', e.target.value)} /></div>
                          </div>
                          <p className="text-xs text-slate-600 leading-relaxed mb-8">Every alert is posted as JSON with event, node, metric, severity and message. Resolve events close the alert on the receiving side. When a secret is set, each request carries an HMAC-SHA256 signature header.</p>
                      </div>
                      <div className="bg-slate-50 dark:bg-black/50 p-5 flex gap-4 border-t border-slate-200 dark:border-white/10 transition-colors duration-500">
                          <Button onClick={() => testIntegration('webhook')} variant="outline" className="h-12 w-1/3 border-slate-300 dark:border-white/10 bg-white dark:bg-[#0B1120] text-slate-600 dark:text-slate-300 transition-colors duration-500 hover:bg-slate-100 dark:hover:bg-white/5"><Zap className="h-4 w-4 mr-2 text-yellow-700 dark:text-yellow-400" /> Test</Button>
                          <Button onClick={() => saveIntegration('webhook')} disabled={isSavingIntegration} className="h-12 w-2/3 bg-cyan-700 hover:bg-cyan-800 text-white transition-colors duration-300"><Save className="h-4 w-4 mr-2" /> Save</Button>
                      </div>
                  </DialogContent>
              </Dialog>
          </div>
      )}

      {activeTab === "alerts" && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 animate-in fade-in slide-in-from-left-4 duration-300">
            <div className="lg:col-span-2 space-y-6">
                <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 shadow-sm dark:shadow-none transition-colors duration-500">
                    <div className="flex justify-between items-center mb-6">
                        <h3 className="text-[10px] font-black text-slate-600 uppercase tracking-[0.3em] flex items-center gap-2 transition-colors duration-500"><Shield className="h-4 w-4" /> Server Resource Rules</h3>
                        <Dialog open={isRuleModalOpen} onOpenChange={(open) => {
                            if(!open) { setEditingRule(null); setNewRule({ target: "GLOBAL", metric: "CPU", threshold: 80, warning_threshold: 0, duration: 1, channel: "" }); }
                            setIsRuleModalOpen(open);
                        }}>
                            <DialogTrigger asChild><Button className="bg-cyan-50 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 hover:bg-cyan-100 dark:hover:bg-cyan-700 hover:text-cyan-800 dark:hover:text-white border border-cyan-200 dark:border-cyan-500/20 h-8 text-[9px] font-black uppercase tracking-widest transition-colors duration-300 shadow-none"><Plus className="h-3 w-3 mr-2" /> Create Rule</Button></DialogTrigger>
                            <DialogContent className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/10 text-slate-900 dark:text-white sm:max-w-lg rounded-3xl shadow-xl dark:shadow-2xl transition-colors duration-500">
                                <DialogHeader><DialogTitle className="text-slate-900 dark:text-white uppercase italic font-black transition-colors duration-500">{editingRule ? "Edit Resource Alert" : "Configure Resource Alert"}</DialogTitle></DialogHeader>
                                <div className="space-y-6 py-4">
                                    <div className="space-y-2"><label className="text-[9px] font-bold text-slate-600 uppercase transition-colors duration-500">Target Node</label><select className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-lg p-3 text-slate-900 dark:text-white text-xs font-bold uppercase outline-none transition-colors duration-500" value={newRule.target} onChange={(e) => setNewRule({...newRule, target: e.target.value})}><option value="GLOBAL">Global (All Nodes)</option>{nodes.map(n => <option key={n.id} value={n.hostname}>{n.hostname}</option>)}</select></div>
                                    <div className="grid grid-cols-2 gap-4">
                                        <div className="space-y-2"><label className="text-[9px] font-bold text-slate-600 uppercase transition-colors duration-500">Metric</label><select className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-lg p-3 text-slate-900 dark:text-white text-xs font-bold uppercase outline-none transition-colors duration-500" value={newRule.metric} onChange={(e) => setNewRule({...newRule, metric: e.target.value})}><option value="CPU">CPU Usage</option><option value="RAM">RAM Usage</option><option value="DISK">Disk Space</option></select></div>
                                        <div className="space-y-2"><label className="text-[9px] font-bold text-slate-600 uppercase transition-colors duration-500">Sustained Duration</label><select className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-lg p-3 text-slate-900 dark:text-white text-xs font-bold uppercase outline-none transition-colors duration-500" value={newRule.duration} onChange={(e) => setNewRule({...newRule, duration: parseInt(e.target.value)})}><option value="1">1 Minute (Spike Shield)</option><option value="3">3 Minutes (Balanced)</option><option value="5">5 Minutes (Recommended)</option><option value="15">15 Minutes (Storage)</option></select></div>
                                    </div>
                                    <div className="grid grid-cols-2 gap-4 bg-slate-50 dark:bg-black/40 p-4 rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
                                        <div className="space-y-2"><label className="text-[9px] font-bold text-yellow-700 dark:text-yellow-500 uppercase transition-colors duration-500">Warning Limit ({newRule.warning_threshold}%)</label><input type="range" className="w-full h-2 bg-slate-200 dark:bg-slate-800 rounded-lg appearance-none cursor-pointer accent-yellow-500 dark:accent-yellow-500 mt-2 transition-colors duration-500" min="0" max="99" value={newRule.warning_threshold} onChange={(e) => setNewRule({...newRule, warning_threshold: parseInt(e.target.value)})} /><p className="text-[8px] text-slate-600 mt-1 transition-colors duration-500">Set 0 to disable</p></div>
                                        <div className="space-y-2"><label className="text-[9px] font-bold text-red-700 dark:text-red-500 uppercase transition-colors duration-500">Critical Limit ({newRule.threshold}%)</label><input type="range" className="w-full h-2 bg-slate-200 dark:bg-slate-800 rounded-lg appearance-none cursor-pointer accent-red-600 dark:accent-red-500 mt-2 transition-colors duration-500" min="10" max="100" value={newRule.threshold} onChange={(e) => setNewRule({...newRule, threshold: parseInt(e.target.value)})} /><p className="text-[8px] text-slate-600 mt-1 transition-colors duration-500">Triggers Alert Channel</p></div>
                                    </div>
                                    <div className="space-y-2">
                                        <label className="text-[9px] font-bold text-slate-600 uppercase transition-colors duration-500">Notify Via</label>
                                        <select className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-lg p-3 text-slate-900 dark:text-white text-xs font-bold uppercase outline-none transition-colors duration-500" value={newRule.channel} onChange={(e) => setNewRule({...newRule, channel: e.target.value})}>
                                            {activeChannelsList.length === 0 ? (<option value="">-- Setup Integrations First --</option>) : (<><option value="">-- Select Channel --</option>{activeChannelsList.map(ch => (<option key={ch} value={ch}>{ch}</option>))}</>)}
                                        </select>
                                    </div>
                                    <Button onClick={addRule} disabled={activeChannelsList.length === 0 || !newRule.channel} className="w-full bg-cyan-700 font-black uppercase tracking-widest mt-2 disabled:bg-slate-200 dark:disabled:bg-slate-800 disabled:text-slate-600 transition-colors duration-300">{editingRule ? "Update Architecture Rule" : "Activate Architecture Rule"}</Button>
                                </div>
                            </DialogContent>
                        </Dialog>
                    </div>
                    <div className="space-y-3">
                        {rules.length === 0 ? (
                             <div className="text-center p-6 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl text-slate-600 text-xs uppercase font-bold tracking-widest transition-colors duration-500">No active rules. Create one to start monitoring.</div>
                        ) : (
                            rules.map((rule) => (
                                <div key={`${rule.node_id}:${rule.metric}`} onClick={() => { setEditingRule(rule); setNewRule({target: rule.node_id, metric: rule.metric, threshold: rule.threshold, warning_threshold: rule.warning_threshold || 0, duration: rule.duration || 1, channel: rule.channel}); setIsRuleModalOpen(true); }} className="flex cursor-pointer items-center justify-between p-4 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl group hover:border-cyan-300 dark:hover:border-cyan-500/30 transition-all duration-300">
                                    <div className="flex items-center gap-4">
                                        <div className={`p-2 rounded-xl border transition-colors duration-500 ${rule.node_id === 'GLOBAL' ? 'bg-purple-50 dark:bg-purple-500/10 text-purple-700 dark:text-purple-400 border-purple-200 dark:border-white/5' : 'bg-cyan-50 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border-cyan-200 dark:border-white/5'}`}><AlertTriangle className="h-5 w-5" /></div>
                                        <div>
                                            <div className="flex items-center gap-2">
                                                <span className="text-xs font-black text-slate-900 dark:text-white uppercase transition-colors duration-500">{rule.metric} &gt; {rule.threshold}% <span className="text-[9px] text-red-700 dark:text-red-400 font-bold transition-colors duration-500">(CRIT)</span></span>
                                                {rule.warning_threshold > 0 && <span className="text-[10px] font-black text-yellow-700 dark:text-yellow-500 uppercase transition-colors duration-500">| &gt; {rule.warning_threshold}% <span className="text-[8px] font-bold transition-colors duration-500">(WARN)</span></span>}
                                            </div>
                                            <div className="text-[9px] text-slate-600 font-bold uppercase mt-1 transition-colors duration-500">Target: <span className="text-slate-700 dark:text-slate-300 transition-colors duration-500">{rule.node_id}</span> • Mute Spikes: <span className="text-slate-700 dark:text-slate-300 transition-colors duration-500">{rule.duration || 1} Min(s)</span></div>
                                        </div>
                                    </div>
                                    <div className="flex items-center gap-3">
                                        <Badge className={`text-[8px] h-5 px-2 transition-colors duration-500 ${rule.channel === 'TELEGRAM' ? 'bg-blue-100 dark:bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-200 dark:border-blue-500/20' : rule.channel === 'WHATSAPP' ? 'bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20' : rule.channel === 'WEBHOOK' ? 'bg-cyan-100 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border-cyan-200 dark:border-cyan-500/20' : 'bg-orange-100 dark:bg-orange-500/10 text-orange-700 dark:text-orange-400 border-orange-200 dark:border-orange-500/20'}`}>{rule.channel}</Badge>
                                        <button onClick={(e) => { e.stopPropagation(); deleteRule(rule); }} className="text-slate-600 dark:text-slate-600 hover:text-red-700 dark:hover:text-red-500 p-2 transition-colors duration-300"><Trash2 className="h-4 w-4" /></button>
                                    </div>
                                </div>
                            ))
                        )}
                    </div>
                </div>
            </div>
            <div className="space-y-6">
                <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 shadow-sm dark:shadow-none transition-colors duration-500">
                     <h3 className="text-[10px] font-black text-slate-600 uppercase tracking-[0.3em] mb-4 transition-colors duration-500">Architecture Logic</h3>
                     <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed font-medium transition-colors duration-500">These rules monitor underlying <strong>Hardware Metrics</strong> (CPU, RAM, Disk) across selected nodes. Spikes are muted automatically based on your <strong>Sustained Duration</strong> settings.</p>
                </div>
            </div>
        </div>
      )}

    </div>
  );
}
