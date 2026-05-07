import { useState } from "react";
import { Building2, Users, ShieldAlert, Save, Globe, Lock, Plus, Trash2, CheckCircle2, AlertTriangle, History, CreditCard, HardDrive, LayoutGrid, Mail, Phone } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { toast } from "sonner";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";

export default function OrganizationSettings() {
  const [activeTab, setActiveTab] = useState("general");
  const [orgName, setOrgName] = useState("SERVER DOCTOR LABS");
  const [team, setTeam] = useState([
    { id: 1, name: "Root Admin", email: "root@doctor.local", role: "OWNER", status: "ACTIVE", lastLogin: "Just now" },
    { id: 2, name: "John Doe", email: "john@doctor.local", role: "ADMIN", status: "ACTIVE", lastLogin: "2 hours ago" },
    { id: 3, name: "Sarah Smith", email: "sarah@doctor.local", role: "VIEWER", status: "INVITED", lastLogin: "-" },
  ]);

  const handleSave = () => {
    toast.success("Organization profile updated successfully.");
  };

  const handleInvite = (e: any) => {
    e.preventDefault();
    toast.success("Invitation sent to email.");
  };

  return (
    <div className="space-y-6 pb-10 transition-colors duration-500">
      {/* HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 p-6 rounded-3xl shadow-md dark:shadow-none transition-colors duration-500">
        <div className="flex items-center gap-5">
          <div className="p-3.5 bg-cyan-50 dark:bg-cyan-500/10 rounded-2xl border border-cyan-200 dark:border-cyan-500/20 text-cyan-600 dark:text-cyan-400 transition-colors duration-500">
            <Building2 className="h-8 w-8" />
          </div>
          <div>
            <h1 className="text-3xl font-black text-slate-900 dark:text-white italic uppercase tracking-tighter transition-colors duration-500">Organization Settings</h1>
            <p className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em] mt-1 italic transition-colors duration-500">Manage Identity, Access & Billing</p>
          </div>
        </div>
        <div className="flex gap-2 bg-slate-100 dark:bg-black/20 p-1 rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500">
           {['general', 'team', 'security'].map((tab) => (
             <button
               key={tab}
               onClick={() => setActiveTab(tab)}
               className={`px-6 py-2 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all duration-300 ${activeTab === tab ? 'bg-cyan-600 text-white shadow-md' : 'text-slate-500 hover:text-slate-900 dark:hover:text-white'}`}
             >
               {tab}
             </button>
           ))}
        </div>
      </div>

      {/* --- TAB: GENERAL SETTINGS --- */}
      {activeTab === 'general' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 animate-in fade-in duration-500">

          {/* LEFT COL: IDENTITY */}
          <div className="space-y-6">
              <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 space-y-6 shadow-sm dark:shadow-none transition-colors duration-500">
                <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-4 flex items-center gap-2 transition-colors duration-500">
                    <Globe className="h-4 w-4" /> Global Identity
                </h3>

                <div className="space-y-4">
                    <div className="space-y-2">
                        <label className="text-[9px] font-bold text-slate-500 dark:text-slate-400 uppercase tracking-widest transition-colors duration-500">Organization Display Name</label>
                        <input
                            value={orgName}
                            onChange={(e) => setOrgName(e.target.value)}
                            className="w-full bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-xl p-4 text-slate-900 dark:text-white font-bold outline-none focus:border-cyan-400 dark:focus:border-cyan-500 transition-colors duration-300 shadow-sm dark:shadow-none"
                        />
                    </div>
                    <div className="grid grid-cols-2 gap-4">
                        <div className="space-y-2">
                            <label className="text-[9px] font-bold text-slate-500 dark:text-slate-400 uppercase tracking-widest transition-colors duration-500">Support Email</label>
                            <div className="flex items-center bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-xl px-4 transition-colors duration-500 shadow-sm dark:shadow-none">
                                <Mail className="h-4 w-4 text-slate-400 dark:text-slate-500 mr-2 transition-colors duration-500" />
                                <input defaultValue="support@doctor.local" className="w-full bg-transparent py-4 text-slate-700 dark:text-slate-300 text-xs font-mono outline-none transition-colors duration-500" />
                            </div>
                        </div>
                        <div className="space-y-2">
                            <label className="text-[9px] font-bold text-slate-500 dark:text-slate-400 uppercase tracking-widest transition-colors duration-500">Billing Contact</label>
                            <div className="flex items-center bg-slate-50 dark:bg-black/40 border border-slate-200 dark:border-white/10 rounded-xl px-4 transition-colors duration-500 shadow-sm dark:shadow-none">
                                <Phone className="h-4 w-4 text-slate-400 dark:text-slate-500 mr-2 transition-colors duration-500" />
                                <input defaultValue="+1 (555) 019-2834" className="w-full bg-transparent py-4 text-slate-700 dark:text-slate-300 text-xs font-mono outline-none transition-colors duration-500" />
                            </div>
                        </div>
                    </div>
                </div>

                <div className="pt-6 border-t border-slate-200 dark:border-white/5 transition-colors duration-500">
                    <Button onClick={handleSave} className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase tracking-widest h-11 px-8 rounded-xl shadow-md transition-all duration-300">
                    <Save className="h-4 w-4 mr-2" /> Save Profile
                    </Button>
                </div>
              </div>

              {/* BILLING INFO (NEW) */}
              <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 shadow-sm dark:shadow-none transition-colors duration-500">
                  <div className="flex justify-between items-center mb-6">
                      <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] flex items-center gap-2 transition-colors duration-500">
                          <CreditCard className="h-4 w-4" /> Billing Method
                      </h3>
                      <Badge className="bg-green-100 dark:bg-green-500/10 text-green-700 dark:text-green-400 border-green-200 dark:border-green-500/20 transition-colors duration-500">AUTOPAY ON</Badge>
                  </div>
                  <div className="flex items-center gap-4 p-4 bg-slate-50 dark:bg-white/[0.02] rounded-xl border border-slate-200 dark:border-white/5 transition-colors duration-500 shadow-sm dark:shadow-none">
                      <div className="h-10 w-16 bg-slate-900 dark:bg-slate-800 rounded flex items-center justify-center text-white font-black italic transition-colors duration-500">VISA</div>
                      <div>
                          <div className="text-sm font-bold text-slate-900 dark:text-white transition-colors duration-500">•••• •••• •••• 4242</div>
                          <div className="text-[10px] text-slate-500 transition-colors duration-500">Expires 12/28</div>
                      </div>
                      <Button variant="ghost" className="ml-auto text-[10px] font-bold text-cyan-600 dark:text-cyan-400 hover:text-cyan-700 dark:hover:text-cyan-300 bg-white dark:bg-transparent hover:bg-slate-100 dark:hover:bg-white/10 transition-colors duration-300">EDIT</Button>
                  </div>
              </div>
          </div>

          {/* RIGHT COL: USAGE & LIMITS */}
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 space-y-8 relative overflow-hidden shadow-sm dark:shadow-none transition-colors duration-500">
             <div className="absolute top-0 right-0 p-6 opacity-[0.03] dark:opacity-5 transition-opacity duration-500"><LayoutGrid className="h-40 w-40 text-slate-900 dark:text-white" /></div>

             <div className="flex items-center justify-between relative z-10">
                <div>
                   <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-1 transition-colors duration-500">Subscription Tier</h3>
                   <div className="text-3xl font-black text-slate-900 dark:text-white italic tracking-tighter transition-colors duration-500">ENTERPRISE</div>
                </div>
                <div className="text-right">
                    <div className="text-[10px] font-bold text-slate-500 uppercase transition-colors duration-500">Renewal Date</div>
                    <div className="text-sm font-bold text-slate-900 dark:text-white transition-colors duration-500">Feb 12, 2027</div>
                </div>
             </div>

             <div className="space-y-6 relative z-10">

                {/* STORAGE BREAKDOWN */}
                <div>
                    <div className="flex justify-between text-[10px] font-bold text-slate-500 dark:text-slate-400 uppercase mb-2 transition-colors duration-500">
                        <span className="flex items-center gap-2"><HardDrive className="h-3 w-3" /> Data Footprint</span>
                        <span className="text-slate-900 dark:text-white transition-colors duration-500">45 GB / 1 TB</span>
                    </div>
                    <div className="h-2 w-full bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden flex transition-colors duration-500">
                        <div className="h-full bg-cyan-500 w-[4%]" title="Logs"></div>
                        <div className="h-full bg-purple-500 w-[2%]" title="Backups"></div>
                    </div>
                    <div className="flex gap-4 mt-2">
                        <div className="flex items-center gap-1.5">
                            <div className="h-2 w-2 rounded-full bg-cyan-500"></div>
                            <span className="text-[9px] font-bold text-slate-500 uppercase transition-colors duration-500">Live Logs (30GB)</span>
                        </div>
                        <div className="flex items-center gap-1.5">
                            <div className="h-2 w-2 rounded-full bg-purple-500"></div>
                            <span className="text-[9px] font-bold text-slate-500 uppercase transition-colors duration-500">Backups (15GB)</span>
                        </div>
                    </div>
                </div>

                {/* SEATS (USER LICENSES) */}
                <div>
                    <div className="flex justify-between text-[10px] font-bold text-slate-500 dark:text-slate-400 uppercase mb-2 transition-colors duration-500">
                        <span className="flex items-center gap-2"><Users className="h-3 w-3" /> Member Licenses</span>
                        <span className="text-slate-900 dark:text-white transition-colors duration-500">3 Active / Unlimited</span>
                    </div>
                    <div className="h-2 w-full bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden transition-colors duration-500">
                        <div className="h-full bg-green-500 w-[5%]"></div>
                    </div>
                    <p className="text-[9px] text-slate-500 mt-2 font-medium transition-colors duration-500">
                        You have unlimited seats available. Invite your DevOps team to collaborate.
                    </p>
                </div>

                <div className="p-4 bg-blue-50 dark:bg-blue-500/5 border border-blue-200 dark:border-blue-500/10 rounded-xl transition-colors duration-500 shadow-sm dark:shadow-none">
                    <h4 className="text-[10px] font-black text-blue-600 dark:text-blue-400 uppercase mb-1 transition-colors duration-500">Need more capacity?</h4>
                    <p className="text-[9px] text-slate-600 dark:text-slate-400 leading-relaxed transition-colors duration-500">
                        Your Enterprise plan includes dynamic scaling. Storage automatically expands as needed. No action required.
                    </p>
                </div>
             </div>
          </div>
        </div>
      )}

      {/* --- TAB: TEAM MANAGEMENT --- */}
      {activeTab === 'team' && (
        <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 animate-in fade-in slide-in-from-right-8 duration-300 shadow-md dark:shadow-none transition-colors duration-500">
           <div className="flex justify-between items-center mb-8">
              <div>
                  <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] flex items-center gap-2 transition-colors duration-500">
                    <Users className="h-4 w-4" /> Team Members
                  </h3>
                  <p className="text-[9px] text-slate-500 font-bold mt-1 transition-colors duration-500">Manage access roles and permissions.</p>
              </div>
              <Dialog>
                <DialogTrigger asChild>
                  <Button className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase tracking-widest h-10 px-6 rounded-xl shadow-md transition-all duration-300">
                     <Plus className="h-4 w-4 mr-2" /> Invite Member
                  </Button>
                </DialogTrigger>
                <DialogContent className="bg-white dark:bg-slate-950 border border-slate-200 dark:border-white/10 shadow-xl dark:shadow-2xl transition-colors duration-500">
                  <DialogHeader><DialogTitle className="text-slate-900 dark:text-white uppercase italic font-black transition-colors duration-500">Invite New Member</DialogTitle></DialogHeader>
                  <form onSubmit={handleInvite} className="space-y-4 mt-4">
                    <input placeholder="Email Address" className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-lg p-3 text-slate-900 dark:text-white font-mono text-xs outline-none focus:border-cyan-400 dark:focus:border-cyan-500 transition-colors duration-300" />
                    <select className="w-full bg-slate-50 dark:bg-black border border-slate-200 dark:border-white/10 rounded-lg p-3 text-slate-900 dark:text-white text-xs font-bold uppercase outline-none focus:border-cyan-400 dark:focus:border-cyan-500 transition-colors duration-300">
                       <option>Viewer (Read Only)</option>
                       <option>Operator (Manage Services)</option>
                       <option>Admin (Full Access)</option>
                    </select>
                    <Button type="submit" className="w-full bg-cyan-600 font-black uppercase tracking-widest text-white shadow-md transition-all duration-300">Send Invite</Button>
                  </form>
                </DialogContent>
              </Dialog>
           </div>

           <div className="space-y-3">
              {team.map((member) => (
                 <div key={member.id} className="grid grid-cols-12 items-center p-4 bg-slate-50 dark:bg-white/[0.02] border border-slate-200 dark:border-white/5 rounded-2xl hover:bg-slate-100 dark:hover:bg-white/[0.04] transition-colors duration-300 group shadow-sm dark:shadow-none">
                    <div className="col-span-4 flex items-center gap-4">
                       <div className="h-10 w-10 rounded-full bg-gradient-to-br from-slate-200 to-slate-100 dark:from-slate-800 dark:to-black border border-slate-300 dark:border-white/10 flex items-center justify-center font-black text-slate-500 group-hover:text-cyan-600 dark:group-hover:text-cyan-400 group-hover:border-cyan-400 dark:group-hover:border-cyan-500/50 transition-colors duration-300 shadow-inner">
                          {member.name.charAt(0)}
                       </div>
                       <div>
                          <div className="text-sm font-bold text-slate-900 dark:text-white transition-colors duration-500">{member.name}</div>
                          <div className="text-[10px] text-slate-500 font-mono transition-colors duration-500">{member.email}</div>
                       </div>
                    </div>
                    <div className="col-span-3">
                       <Badge className={`text-[8px] font-black uppercase transition-colors duration-500 ${member.role === 'OWNER' ? 'bg-purple-100 dark:bg-purple-500/20 text-purple-700 dark:text-purple-400 border-purple-300 dark:border-purple-500/30' : 'bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-400 border-transparent'}`}>
                          {member.role}
                       </Badge>
                    </div>
                    <div className="col-span-3">
                       <div className="text-[9px] font-bold text-slate-500 uppercase flex flex-col transition-colors duration-500">
                           <span className="text-slate-700 dark:text-slate-400 transition-colors duration-500">Status: {member.status}</span>
                           <span className="text-[8px] opacity-70 dark:opacity-50 transition-colors duration-500">Last Login: {member.lastLogin}</span>
                       </div>
                    </div>
                    <div className="col-span-2 text-right">
                       {member.role !== 'OWNER' && (
                          <button className="text-slate-400 dark:text-slate-600 hover:text-red-600 dark:hover:text-red-400 transition-colors duration-300 p-2"><Trash2 className="h-4 w-4" /></button>
                       )}
                    </div>
                 </div>
              ))}
           </div>
        </div>
      )}

      {/* --- TAB: SECURITY --- */}
      {activeTab === 'security' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 animate-in fade-in slide-in-from-right-8 duration-300">
           <div className="lg:col-span-2 bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-[2.5rem] p-8 space-y-8 shadow-md dark:shadow-none transition-colors duration-500">
              <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] flex items-center gap-2 transition-colors duration-500">
                 <Lock className="h-4 w-4" /> Security Policies
              </h3>

              <SecurityToggle title="Enforce 2FA" desc="Require all members to use Two-Factor Authentication." active={true} />
              <SecurityToggle title="Single Sign-On (SSO)" desc="Allow login via Google Workspace or Azure AD." active={false} />
              <SecurityToggle title="Session Timeout" desc="Auto-logout inactive users after 1 hour." active={true} />
              <SecurityToggle title="Public Dashboard Links" desc="Allow creating public read-only links for dashboards." active={false} />
           </div>

           <div className="bg-red-50 dark:bg-red-500/5 border border-red-200 dark:border-red-500/20 rounded-[2.5rem] p-8 space-y-6 shadow-sm dark:shadow-none transition-colors duration-500">
              <h3 className="text-[10px] font-black text-red-600 dark:text-red-500 uppercase tracking-[0.3em] flex items-center gap-2 transition-colors duration-500">
                 <AlertTriangle className="h-4 w-4" /> Danger Zone
              </h3>
              <p className="text-[10px] text-red-600/80 dark:text-red-400/70 font-bold leading-relaxed transition-colors duration-500">
                 Actions here can lead to data loss and cannot be undone. Please proceed with caution.
              </p>
              <Button variant="destructive" className="w-full font-black text-[10px] uppercase tracking-widest h-12 bg-red-100 dark:bg-red-950 hover:bg-red-200 dark:hover:bg-red-900 text-red-700 dark:text-red-500 border border-red-300 dark:border-red-900 transition-colors duration-300 shadow-sm dark:shadow-none">
                 Transfer Ownership
              </Button>
              <Button variant="destructive" className="w-full font-black text-[10px] uppercase tracking-widest h-12 bg-red-600 hover:bg-red-500 text-white shadow-md dark:shadow-none transition-colors duration-300">
                 Delete Organization
              </Button>
           </div>
        </div>
      )}
    </div>
  );
}

function SecurityToggle({ title, desc, active }: any) {
   const [state, setState] = useState(active);
   return (
      <div className="flex items-center justify-between p-4 bg-slate-50 dark:bg-white/[0.02] rounded-2xl border border-slate-200 dark:border-white/5 transition-colors duration-500 shadow-sm dark:shadow-none">
         <div>
            <div className="text-sm font-bold text-slate-900 dark:text-white mb-1 transition-colors duration-500">{title}</div>
            <div className="text-[10px] text-slate-500 font-medium transition-colors duration-500">{desc}</div>
         </div>
         <button
            onClick={() => { setState(!state); toast.success("Policy Updated"); }}
            className={`w-12 h-6 rounded-full p-1 transition-colors duration-300 shadow-inner ${state ? 'bg-cyan-500 dark:bg-cyan-600' : 'bg-slate-300 dark:bg-slate-800'}`}
         >
            <div className={`h-4 w-4 rounded-full bg-white transition-transform duration-300 shadow-sm ${state ? 'translate-x-6' : 'translate-x-0'}`} />
         </button>
      </div>
   )
}
