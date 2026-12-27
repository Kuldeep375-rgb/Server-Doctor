// Security page (Security Round, 2026-11-18).
// MFA enrolment for the signed-in user, IP allowlist + idle timeout
// (admin), encryption status + master-key rotation (admin), and the
// sealed vs unsealed command counts. Every state is stated honestly:
// an unconfigured allowlist says so instead of pretending to enforce.
import { useState, useEffect } from "react";
import axios from "axios";
import { Shield, ShieldCheck, ShieldAlert, KeyRound, Lock, Clock, RefreshCw, Save, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { toast } from "sonner";
import { authHeaders, API_BASE } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";

export default function Security() {
  const { user } = useAuth();
  const isAdmin = user?.role === "ADMINISTRATOR";
  const [status, setStatus] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [enrol, setEnrol] = useState<any>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [disablePassword, setDisablePassword] = useState("");
  const [allowlistText, setAllowlistText] = useState("");
  const [idleMinutes, setIdleMinutes] = useState(30);
  const [bypassToken, setBypassToken] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await axios.get(`${API_BASE}/api/v1/security/status`, { headers: authHeaders() });
      setStatus(res.data);
      setAllowlistText((res.data?.ip_allowlist?.entries || []).join("\n"));
      setIdleMinutes(res.data?.idle_timeout_minutes || 30);
    } catch (e) {
      toast.error("Could not load the security status.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const beginEnrol = async () => {
    try {
      const res = await axios.post(`${API_BASE}/api/v1/auth/mfa/enroll`, {}, { headers: authHeaders() });
      setEnrol(res.data);
      setBackupCodes(null);
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Could not start MFA enrolment.");
    }
  };

  const activateMfa = async () => {
    try {
      const res = await axios.post(`${API_BASE}/api/v1/auth/mfa/activate`, { code: verifyCode.trim() }, { headers: authHeaders() });
      setBackupCodes(res.data.backup_codes || []);
      setEnrol(null);
      setVerifyCode("");
      toast.success("Multi-factor authentication is now active.");
      load();
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Invalid verification code.");
    }
  };

  const disableMfa = async () => {
    try {
      await axios.post(`${API_BASE}/api/v1/auth/mfa/disable`, { password: disablePassword }, { headers: authHeaders() });
      setDisablePassword("");
      toast.success("Multi-factor authentication is disabled.");
      load();
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Could not disable MFA. Check the password.");
    }
  };

  const saveAllowlist = async () => {
    const entries = allowlistText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    try {
      const res = await axios.post(`${API_BASE}/api/v1/security/allowlist`, { allowlist: entries }, { headers: authHeaders() });
      if (res.data.bypass_token) setBypassToken(res.data.bypass_token);
      toast.success(res.data.message || "IP allowlist saved.");
      load();
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Could not save the IP allowlist.");
    }
  };

  const saveIdle = async () => {
    try {
      await axios.post(`${API_BASE}/api/v1/security/idle-timeout`, { idle_timeout_minutes: idleMinutes }, { headers: authHeaders() });
      toast.success(`Idle session timeout set to ${idleMinutes} minutes.`);
      load();
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Could not save the idle timeout.");
    }
  };

  const rotateKey = async () => {
    try {
      const res = await axios.post(`${API_BASE}/api/v1/security/rotate-master-key`, {}, { headers: authHeaders() });
      toast.success(res.data.message || "Master encryption key rotated.");
      load();
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Master key rotation failed.");
    }
  };

  const revokeAll = async () => {
    try {
      await axios.post(`${API_BASE}/api/v1/auth/revoke-all-sessions`, {}, { headers: authHeaders() });
      toast.success("All sessions are now invalid. Please log in again.");
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || "Could not revoke sessions.");
    }
  };

  if (loading) return <div className="p-6 text-sm text-muted-foreground">Loading security status…</div>;
  const mfa = status?.mfa || {};
  const allow = status?.ip_allowlist || {};
  const enc = status?.encryption || {};
  const sealed = status?.sealed_commands_last_24h || { sealed: 0, unsealed: 0 };

  return (
    <div className="p-6 space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><Shield className="h-6 w-6" /> Security</h1>
        <p className="text-sm text-muted-foreground mt-1">Multi-factor authentication, IP allowlist, session timeout, secrets encryption, and sealed commands.</p>
      </div>

      {/* MFA */}
      <section className="rounded-xl border p-5 space-y-4 bg-card">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold flex items-center gap-2"><KeyRound className="h-4 w-4" /> Multi-factor authentication</h2>
          {mfa.enabled
            ? <Badge className="bg-green-600 text-white">Enabled</Badge>
            : mfa.required
              ? <Badge variant="destructive">Required — not enrolled</Badge>
              : <Badge variant="secondary">Not enabled</Badge>}
        </div>
        <p className="text-sm text-muted-foreground">
          {mfa.enabled
            ? `MFA is active for your account. ${mfa.backup_codes_remaining} backup codes remain unused.`
            : mfa.required
              ? "An administrator requires MFA for your account. Enrol now — you can still sign in until you do, but the requirement stays."
              : "Add a second factor to your sign-in. A stolen password alone will no longer open the panel."}
        </p>
        {!mfa.enabled && (
          <>
            {!enrol ? (
              <Button onClick={beginEnrol}>Begin enrolment</Button>
            ) : (
              <div className="space-y-3">
                <p className="text-sm">Scan this URL in your authenticator app, or enter the secret manually:</p>
                <p className="text-xs break-all bg-muted rounded p-2 font-mono">{enrol.otpauth_url}</p>
                <p className="text-sm">Manual secret: <code className="font-mono font-bold">{enrol.manual_secret}</code></p>
                <div className="flex gap-2">
                  <Input placeholder="6-digit code from the app" value={verifyCode} onChange={(e) => setVerifyCode(e.target.value)} className="max-w-xs" />
                  <Button onClick={activateMfa}>Verify &amp; activate</Button>
                </div>
                <p className="text-xs text-muted-foreground">The secret is shown exactly once. Verifying with a live code activates MFA and gives you 8 one-time backup codes.</p>
              </div>
            )}
          </>
        )}
        {backupCodes && (
          <div className="rounded border border-amber-500/50 bg-amber-50 dark:bg-amber-950/30 p-4 space-y-2">
            <p className="text-sm font-semibold">Backup codes — save these now. Each works once, and they are never shown again.</p>
            <div className="grid grid-cols-2 gap-1 font-mono text-sm">{backupCodes.map((c) => <span key={c}>{c}</span>)}</div>
          </div>
        )}
        {mfa.enabled && (
          <div className="flex gap-2 items-center">
            <Input type="password" placeholder="Current password to disable MFA" value={disablePassword} onChange={(e) => setDisablePassword(e.target.value)} className="max-w-xs" />
            <Button variant="outline" onClick={disableMfa}>Disable MFA</Button>
          </div>
        )}
      </section>

      {/* Sessions */}
      <section className="rounded-xl border p-5 space-y-4 bg-card">
        <h2 className="font-semibold flex items-center gap-2"><Clock className="h-4 w-4" /> Sessions</h2>
        <p className="text-sm text-muted-foreground">Signing out invalidates the session immediately — it does not stay valid until expiry. A password change invalidates every session for that account.</p>
        {isAdmin && (
          <div className="flex gap-2 items-center">
            <label className="text-sm">Idle timeout (minutes, 5–120)</label>
            <Input type="number" min={5} max={120} value={idleMinutes} onChange={(e) => setIdleMinutes(parseInt(e.target.value) || 30)} className="max-w-32" />
            <Button variant="outline" onClick={saveIdle}><Save className="h-4 w-4 mr-1" /> Save</Button>
          </div>
        )}
        {!isAdmin && <p className="text-sm">Idle timeout: {status?.idle_timeout_minutes} minutes (set by an administrator).</p>}
        <Button variant="outline" onClick={revokeAll}>Sign out everywhere</Button>
      </section>

      {/* IP allowlist (admin) */}
      {isAdmin && (
        <section className="rounded-xl border p-5 space-y-4 bg-card">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold flex items-center gap-2"><ShieldCheck className="h-4 w-4" /> IP allowlist</h2>
            {allow.configured
              ? <Badge className="bg-green-600 text-white">Enforced</Badge>
              : <Badge variant="secondary">Not configured</Badge>}
          </div>
          <p className="text-sm text-muted-foreground">
            {allow.configured
              ? "Panel and API requests from outside these ranges receive a 403. Agent traffic (heartbeats, enrolment, command results) is not allowlisted — agents are not panel users."
              : "IP allowlist not configured. The admin panel is reachable from any address on the network."}
            {" "}Localhost on the master machine is always allowed. If you lock yourself out, sign in from the master machine itself, use the one-time bypass token, or create the <code>allowlist.disable</code> file in the data directory.
          </p>
          <textarea
            className="w-full min-h-24 rounded border bg-background p-2 text-sm font-mono"
            placeholder={"192.168.1.0/24\n10.0.0.5"}
            value={allowlistText}
            onChange={(e) => setAllowlistText(e.target.value)}
          />
          <div className="flex gap-2">
            <Button onClick={saveAllowlist}><Save className="h-4 w-4 mr-1" /> Save allowlist</Button>
            <Button variant="outline" onClick={() => { setAllowlistText(""); saveAllowlist(); }}><Trash2 className="h-4 w-4 mr-1" /> Clear allowlist</Button>
          </div>
          {bypassToken && (
            <div className="rounded border border-amber-500/50 bg-amber-50 dark:bg-amber-950/30 p-4 space-y-2">
              <p className="text-sm font-semibold">One-time bypass token — save it now, it is shown only once.</p>
              <p className="text-xs break-all font-mono">{bypassToken}</p>
              <p className="text-xs text-muted-foreground">Send it as the X-Allowlist-Bypass header to reach the panel from outside the allowlist. Clearing the allowlist deletes this token.</p>
            </div>
          )}
          {allow.bypass_token_exists && !bypassToken && (
            <p className="text-xs text-muted-foreground">A bypass token exists on the server (its value is never shown again).</p>
          )}
        </section>
      )}

      {/* Encryption (admin) */}
      {isAdmin && (
        <section className="rounded-xl border p-5 space-y-4 bg-card">
          <h2 className="font-semibold flex items-center gap-2"><Lock className="h-4 w-4" /> Secrets encryption</h2>
          <p className="text-sm text-muted-foreground">
            Integration secrets, the licence key, AMI credentials and MFA secrets are encrypted at rest (Fernet).
            Key source: <b>{enc.key_source}</b>; key file present: <b>{enc.key_file_exists ? "yes" : "no"}</b>;
            encrypted values stored: <b>{enc.encrypted_values_present ? "yes" : "none yet"}</b>.
            Back up the master key file with the database backup — if it is lost, the encrypted secrets cannot be recovered.
          </p>
          <Button variant="outline" onClick={rotateKey}><RefreshCw className="h-4 w-4 mr-1" /> Rotate master key</Button>
        </section>
      )}

      {/* Sealed commands */}
      <section className="rounded-xl border p-5 space-y-4 bg-card">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold flex items-center gap-2"><ShieldAlert className="h-4 w-4" /> Sealed commands</h2>
          <Badge variant="secondary">Last 24 hours</Badge>
        </div>
        <p className="text-sm text-muted-foreground">
          Commands to nodes with a sealing key travel encrypted for that node only; the rest travel on the existing channel and are labelled as such, never silently claimed sealed.
        </p>
        <p className="text-sm">Sealed: <b>{sealed.sealed}</b> &nbsp;·&nbsp; Unsealed: <b>{sealed.unsealed}</b> &nbsp;·&nbsp; Nodes with a sealing key: <b>{(status?.nodes_with_sealing_key || []).length}</b></p>
        {(status?.nodes_with_sealing_key || []).length > 0 && (
          <p className="text-xs text-muted-foreground break-all">{(status.nodes_with_sealing_key || []).join(", ")}</p>
        )}
      </section>
    </div>
  );
}
