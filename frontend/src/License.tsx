import { useState } from "react";
import { ShieldCheck, Key, Calendar, Zap, CheckCircle2, Info, Download, RefreshCcw, FileText, Globe, Lock } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { toast } from "sonner";

export default function LicensePage() {
  const [licenseKey] = useState("SD-9921-XKB2-8812-LLPQ");

  return (
    <div className="space-y-6 pb-10">
      {/* HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0B1120] border border-white/5 p-6 rounded-3xl shadow-2xl">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-cyan-500/10 rounded-2xl border border-cyan-500/20">
            <ShieldCheck className="h-7 w-7 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-3xl font-black text-white italic uppercase tracking-tighter">License & Compliance</h1>
            <p className="text-[10px] font-black text-slate-500 uppercase tracking-widest mt-1">Subscription Validity & Infrastructure Compliance Audit</p>
          </div>
        </div>
        <div className="flex gap-3">
           <Button variant="outline" className="border-white/10 text-slate-300 font-bold text-xs uppercase h-10 px-6 rounded-xl">
              <RefreshCcw className="h-3.5 w-3.5 mr-2" /> Sync Status
           </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* MAIN LICENSE CARD */}
        <div className="lg:col-span-2 space-y-6">
          <div className="bg-[#0B1120] border border-white/5 rounded-[2.5rem] p-8 relative overflow-hidden group">
            <div className="absolute top-0 right-0 p-10 opacity-5 group-hover:opacity-10 transition-opacity">
               <Key className="h-40 w-40 text-cyan-400 -rotate-45" />
            </div>
            
            <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-8">Active Subscription Key</h3>
            
            <div className="flex flex-col md:flex-row items-center gap-6 mb-10">
               <div className="bg-slate-900/50 border border-white/5 px-8 py-5 rounded-2xl text-xl md:text-2xl font-black text-cyan-400 tracking-widest font-mono shadow-inner">
                  {licenseKey}
               </div>
               <Badge className="bg-green-500/10 text-green-400 border-green-500/20 px-4 py-1.5 font-black italic tracking-widest">
                  VERIFIED
               </Badge>
            </div>

            <div className="grid grid-cols-2 gap-8">
               <div className="space-y-1">
                  <div className="text-[10px] font-black text-slate-500 uppercase flex items-center gap-2">
                     <Calendar className="h-3 w-3" /> Activation Date
                  </div>
                  <div className="text-sm font-bold text-white uppercase italic">Feb 12, 2026</div>
               </div>
               <div className="space-y-1">
                  <div className="text-[10px] font-black text-slate-500 uppercase flex items-center gap-2">
                     <Zap className="h-3 w-3" /> Valid Until
                  </div>
                  <div className="text-sm font-bold text-green-400 uppercase italic">Feb 12, 2027 <span className="text-slate-500 ml-2">(365 Days Left)</span></div>
               </div>
            </div>

            <div className="flex gap-4 mt-10 pt-8 border-t border-white/5">
               <Button className="bg-cyan-600 hover:bg-cyan-500 text-white font-black text-xs uppercase px-8 rounded-xl h-11">
                  <RefreshCcw className="h-4 w-4 mr-2" /> Update License
               </Button>
               <Button variant="outline" className="border-white/10 text-slate-300 font-bold text-xs uppercase px-8 rounded-xl h-11">
                  <Download className="h-4 w-4 mr-2" /> Download Certificate
               </Button>
            </div>
          </div>

          {/* COMPLIANCE AUDIT SECTION (NEW) */}
          <div className="bg-black/20 border border-white/5 rounded-[2.5rem] p-8">
             <div className="flex justify-between items-center mb-8">
                <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] flex items-center gap-2">
                   <Lock className="h-3 w-3" /> Compliance Radar
                </h3>
                <Badge className="bg-cyan-500/10 text-cyan-400 border-cyan-500/20 font-black">98% SECURE</Badge>
             </div>
             
             <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <ComplianceItem label="GDPR Data Protection" status="Compliant" />
                <ComplianceItem label="SOC2 Type II Audit" status="Compliant" />
                <ComplianceItem label="ISO 27001 Standard" status="Compliant" />
                <ComplianceItem label="HIPAA Privacy Rules" status="N/A" isGray />
             </div>
          </div>
        </div>

        {/* SIDEBAR INFO */}
        <div className="space-y-6">
          {/* PLAN CARD */}
          <div className="bg-gradient-to-br from-cyan-900/20 to-slate-900 border border-cyan-500/10 rounded-[2.5rem] p-8 shadow-2xl relative overflow-hidden">
             <div className="p-4 bg-cyan-500/10 rounded-2xl w-fit mb-6">
                <Zap className="h-8 w-8 text-cyan-400 fill-cyan-400/20" />
             </div>
             <h2 className="text-3xl font-black text-white italic uppercase tracking-tighter mb-2">Enterprise</h2>
             <p className="text-[10px] font-black text-cyan-400 uppercase tracking-widest mb-6 italic underline underline-offset-4">Global License</p>
             <p className="text-xs text-slate-400 leading-relaxed font-medium">
                You are running the most advanced version of Server Doctor. Your fleet is protected by our neural monitoring engine.
             </p>
          </div>

          {/* USAGE BREAKDOWN */}
          <div className="bg-[#0B1120] border border-white/5 rounded-[2.5rem] p-8">
             <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-[0.3em] mb-6">Node Usage Breakdown</h3>
             <div className="space-y-6">
                <div>
                   <div className="flex justify-between text-[10px] font-black text-white uppercase mb-2">
                      <span>Total Nodes</span>
                      <span>12 / <span className="text-cyan-400 font-black">Unlimited</span></span>
                   </div>
                   <Progress value={12} className="h-1.5 bg-slate-800" />
                </div>
                
                <div className="pt-6 border-t border-white/5 space-y-4">
                   <PlanFeature label="Unlimited Nodes" active />
                   <PlanFeature label="AI Auto-Healing Engine" active />
                   <PlanFeature label="Audit Logs Retention (1 Yr)" active />
                   <PlanFeature label="SSO / LDAP Integration" active />
                   <PlanFeature label="White-Label Reports" active={false} />
                </div>

                <Button variant="ghost" className="w-full mt-4 text-[10px] font-black uppercase text-slate-500 hover:text-white hover:bg-white/5 gap-2">
                   Contact Support <Info className="h-3 w-3" />
                </Button>
             </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function ComplianceItem({ label, status, isGray }: any) {
  return (
    <div className="flex items-center justify-between p-4 bg-white/[0.02] border border-white/5 rounded-2xl">
       <span className={`text-[10px] font-black uppercase tracking-wider ${isGray ? 'text-slate-600' : 'text-slate-300'}`}>{label}</span>
       <Badge className={`text-[8px] font-black ${isGray ? 'bg-slate-800 text-slate-600' : 'bg-green-500/10 text-green-400'}`}>
          {status}
       </Badge>
    </div>
  )
}

function PlanFeature({ label, active }: any) {
  return (
    <div className="flex items-center gap-3">
       <div className={`p-1 rounded-full ${active ? 'bg-green-500/20 text-green-400' : 'bg-slate-800 text-slate-600'}`}>
          <CheckCircle2 className="h-3 w-3" />
       </div>
       <span className={`text-[10px] font-black uppercase tracking-widest ${active ? 'text-slate-300' : 'text-slate-600'}`}>{label}</span>
    </div>
  )
}
