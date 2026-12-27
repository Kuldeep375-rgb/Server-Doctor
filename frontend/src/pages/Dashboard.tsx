import { memo, useEffect, useRef, useState } from 'react';
import axios from 'axios';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, Server, WifiOff, AlertCircle, Download, Plus } from 'lucide-react';
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from 'recharts';
import { toast } from 'sonner';
import { useAuth } from '@/context/AuthContext';
import { API_BASE } from '@/lib/api';
import './dashboard.css';

type Period='24h'|'7d'|'30d';
type NodeRow={id:string;host:string;state:'online'|'unreachable'|'reporting_late'|'unknown'|'clock_error';ip?:string;location?:string};
type Incident={id:string;generation:number;node:string;host:string;problem:string;severity:'critical'|'warning';started:number;ack_by:string|null;ack_at:number|null;ip?:string;location?:string};
type Snap={at:number;checked:number|null;nodes:NodeRow[];incidents:Incident[];failed:number|null;gaps:string[];genuinely_empty?:boolean};
type Point={at:number;cpu:number|null;ram:number|null;disk:number|null};
type HistoryData={period:Period;points:Point[]};
const base=API_BASE+'/api/v1/dashboard';
const header=(token:string)=>({Authorization:'Bearer '+token});
const periodList:Period[]=['24h','7d','30d'];
const fullDate = new Intl.DateTimeFormat('en-GB', {
  year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', second:'2-digit', hour12:false
});
const date = (v:number) => fullDate.format(v * 1000);
const shortTime = new Intl.DateTimeFormat('en-GB', {hour:'2-digit', minute:'2-digit', hour12:false});
const shortDate = new Intl.DateTimeFormat('en-GB', {day:'2-digit', month:'short'});
function duration(n:number){
  if(n<0)return 'Check clock';
  if(n<60)return Math.floor(n)+' sec';
  if(n<3600)return Math.floor(n/60)+' min';
  if(n<86400)return Math.floor(n/3600)+' hr '+Math.floor(n%3600/60)+' min';
  const days=Math.floor(n/86400);
  return days+' '+(days===1?'day':'days')+' '+Math.floor(n%86400/3600)+' hr';
}
type PollResult<T> = {
  path: string;
  data?: T;
  received?: number;
  error?: string;
};

function validateResponse(path: string, payload: unknown) {
  if (!payload || typeof payload !== 'object') throw Error('Missing response');
  if (path === '/snapshot') {
    const data = payload as Snap;
    const validNodes = Array.isArray(data.nodes) && data.nodes.every(node =>
      typeof node?.id === 'string' && typeof node.host === 'string' &&
      ['online', 'unreachable', 'reporting_late', 'unknown', 'clock_error'].includes(node.state));
    const validCases = Array.isArray(data.incidents) && data.incidents.every(item =>
      typeof item?.id === 'string' && Number.isSafeInteger(item.generation) && typeof item.problem === 'string' &&
      typeof item.host === 'string' && typeof item.node === 'string' &&
      (item.ack_by === null || typeof item.ack_by === 'string') &&
      Number.isFinite(item.started) && ['critical', 'warning'].includes(item.severity));
    const validCount = data.failed === null ||
      (Number.isInteger(data.failed) && data.failed >= 0);
    if (!validNodes || !validCases || !validCount || !Number.isFinite(data.at) ||
        data.checked !== data.at || !Array.isArray(data.gaps) ||
        !data.gaps.every(message => typeof message === 'string')) {
      throw Error('Invalid snapshot');
    }
    return;
  }
  const history = payload as HistoryData;
  if (!path.endsWith('=' + history.period) || !Array.isArray(history.points) ||
      !history.points.every(point => Number.isFinite(point?.at) &&
        [point.cpu, point.ram, point.disk].every(v => v === null || Number.isFinite(v)))) {
    throw Error('Invalid history');
  }
}

function usePoll<T,>(path: string, token: string, interval: number, version = 0) {
  const [result, setResult] = useState<PollResult<T>>({path});

  useEffect(() => {
    let stopped = false;
    let blocked = false;
    let errors = 0;
    let timer: number | undefined;
    let active: AbortController | undefined;
    const live = path === '/snapshot';

    function showError(message: string) {
      setResult(old => {
        const previous = old.path === path ? old : {path};
        return {...previous, error: message};
      });
    }

    async function read() {
      if (active || stopped || blocked || document.hidden) return;
      const request = new AbortController();
      active = request;
      const sent = performance.now();
      try {
        const response = await axios.get<T>(base + path, {
          headers: header(token),
          signal: request.signal,
          timeout: live ? 8000 : 30000,
        });
        if (stopped || request.signal.aborted) return;
        validateResponse(path, response.data);
        const age = live ? Number(response.headers['x-snapshot-age-ms']) : 0;
        if (!Number.isFinite(age) || age < 0 || age >= 15000) {
          throw Error('Missing or expired snapshot age');
        }
        // Count round-trip time conservatively. No browser/server clock subtraction.
        errors = 0;
        setResult({path, data: response.data, received: sent - age});
      } catch (error) {
        if (stopped || request.signal.aborted) return;
        const status = axios.isAxiosError(error) ? error.response?.status : undefined;
        if (live && status === 503 && axios.isAxiosError(error)) {
          const phase = error.response?.data?.detail?.inventory;
          if (phase === 'loading' || phase === 'failed') {
            errors += 1;
            showError(phase === 'loading'
              ? 'Restoring monitoring state…' : 'Unable to restore monitoring state.');
            return;
          }
        }
        if (status === 401 || status === 403) {
          blocked = true;
          setResult({path, error: status === 401 ? 'Session expired. Sign in again.' : 'Access denied.'});
          return;
        }
        errors += 1;
        showError('Data unavailable. Retrying automatically.');
      } finally {
        if (active === request) {
          active = undefined;
          const retryDelays = [5000, 10000, 20000, 30000];
          const delay = errors ? retryDelays[Math.min(errors, 4) - 1] : interval;
          if (!blocked && !stopped && !document.hidden) timer = window.setTimeout(read, delay);
        }
      }
    }

    function visibilityChanged() {
      window.clearTimeout(timer);
      active?.abort();
      active = undefined;
      if (blocked) return;
      if (live) showError('Monitoring paused. Waiting for fresh data.');
      if (!document.hidden) void read();
    }

    document.addEventListener('visibilitychange', visibilityChanged);
    void read();
    return () => {
      stopped = true;
      active?.abort();
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', visibilityChanged);
    };
  }, [path, token, interval, version]);

  return result.path === path ? result : {path} as PollResult<T>;
}

export default function Dashboard(){
  const {token,user}=useAuth();
  if(!token||!user)return <p role="status">Sign in to view monitoring.</p>;
  if(user.role!=='ADMINISTRATOR')return <p role="alert">Access denied. The fleet dashboard is administrator-only.</p>;
  return <Fleet key={token} token={token} canReport={true}/>;
}

function Fleet({token,canReport}:{token:string;canReport:boolean}){
  const navigate=useNavigate();
  const [revision,refresh]=useState(0);
  const live=usePoll<Snap>('/snapshot',token,5000,revision);
  const [clock,setClock]=useState(() => performance.now());
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) setClock(performance.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);
  const [filter,select]=useState('');
  const [all,expand]=useState(false);
  const [busy,setBusy]=useState('');
  const inProgress=useRef(false);
  const s=live.data;
  const age = Math.max(0, Math.floor((Math.max(clock, performance.now()) - (live.received ?? clock)) / 1000));
  const stale=!!live.error||age>=15;
  const now=(s?.at??0)+age;
  const rows=s?.nodes??[];
  const list=s?.incidents??[];
  const showingNodes=filter==='online'||filter==='unreachable';
  const matched=showingNodes||!filter?list:list.filter(x=>x.severity===filter);
  const cards=[
    {key:'online',label:'Online nodes',value:rows.filter(n=>n.state==='online').length+'/'+rows.length,Icon:Server},
    {key:'unreachable',label:'Unreachable',value:rows.filter(n=>n.state==='unreachable').length,Icon:WifiOff},
    {key:'critical',label:'Critical incidents',value:list.filter(x=>x.severity==='critical').length,Icon:AlertCircle},
    {key:'warning',label:'Warning incidents',value:list.filter(x=>x.severity==='warning').length,Icon:AlertTriangle}
  ];
  const notices = [...(s?.gaps ?? [])];
  if (live.error) notices.unshift(live.error);
  else if (stale) notices.unshift('Live data is outdated.');
  if (s?.failed === null && !notices.includes('Notification delivery status unavailable.')) {
    notices.push('Notification delivery status unavailable.');
  }
  if(s?.failed)notices.push('Some notification deliveries failed.');
  async function ack(x:Incident){
    if(inProgress.current||stale)return;
    inProgress.current=true;setBusy(x.id);
    try{
      const r=await axios.post<{by:string}>(base+'/cases/'+encodeURIComponent(x.id)+'/ack?generation='+x.generation+'&severity='+x.severity,{}, {headers:header(token),timeout:8000});
      toast.success('Acknowledged by '+r.data.by);
    }catch{toast.error('Acknowledgement unconfirmed. Review the refreshed incident.')}
    finally{inProgress.current=false;setBusy('');refresh(v=>v+1)}
  }
  let status = live.error ? 'Live status unavailable' : 'Connecting…';
  if (s) {
    const label = stale ? 'Last evaluation' : 'Evaluated';
    status = rows.length + ' monitored nodes · ' + label + ' ' + duration(age) + ' ago';
  }
  const selectedNodes = showingNodes ? rows.filter(n => n.state === filter) : [];
  let emptyMessage = 'All monitored nodes reporting. No unresolved incidents.';
  if (notices.length || rows.some(node => node.state !== 'online')) {
    emptyMessage = 'No confirmed open incidents. Check monitoring coverage.';
  }
  if (list.length) emptyMessage = 'No matching incidents.';

  return (
    <div className="sdv">
      <header>
        <h1>Dashboard</h1>
        <p>{status}</p>
      </header>
      {notices.length > 0 && (
        <section role="alert" className="notice">
          {notices.map(message => (
            <div key={message}><AlertTriangle size={16} aria-hidden />{message}</div>
          ))}
        </section>
      )}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {cards.map(({key, label, value, Icon}) => (
          <button key={key} type="button" disabled={!s} aria-pressed={filter === key}
            className="panel kpi" onClick={() => {
              select(filter === key ? '' : key);
              expand(false);
            }}>
            <span>{label}<Icon size={18} strokeWidth={1.75} /></span>
            <strong className={s && value !== 0 ? key : ''}>{s ? value : '—'}</strong>
          </button>
        ))}
      </div>
      {showingNodes && (
        <section className="panel">
          <h2>{filter === 'online' ? 'Online' : 'Unreachable'} nodes</h2>
          {selectedNodes.map(node => (
            <button className="btn" key={node.id}
              onClick={() => navigate('/servers?search=' + encodeURIComponent(node.host))}>
              {[node.host, node.ip, node.location].filter(Boolean).join(' · ')}
            </button>
          ))}
          {!selectedNodes.length && <p>No matching nodes.</p>}
        </section>
      )}
      <section className="panel">
        <div className="bar">
          <h2>Needs attention</h2>
          {filter && (
            <button className="btn" onClick={() => { select(''); expand(false); }}>
              Clear filter · {filter}
            </button>
          )}
        </div>
        {!s && <p>{live.error ? 'Incident status unavailable' : 'Checking incidents…'}</p>}
        {s && s.genuinely_empty && !stale && (
          <div>No nodes connected. <button className="btn primary" onClick={() => navigate('/servers')}>
            <Plus size={16} />Add node via Assets
          </button></div>
        )}
        {s && rows.length === 0 && !s.genuinely_empty && !stale && (
          <div>Monitoring state is incomplete. Check the notices above before adding nodes.</div>
        )}
        {matched.slice(0, all ? matched.length : 5).map(item => (
          <article key={item.id}>
            <span className={'badge ' + item.severity}>
              {item.severity === 'critical' ? 'Critical' : 'Warning'}
            </span>
            <div>
              <b>{item.problem}</b><br />
              <button className="link"
                onClick={() => navigate('/servers?search=' + encodeURIComponent(item.host || item.node))}>
                {[item.host || item.node, item.ip, item.location].filter(Boolean).join(' · ')}
              </button>
            </div>
            <time title={date(item.started)}>{duration(now - item.started)}</time>
            {item.ack_by ? <span>Acknowledged by {item.ack_by}</span> : (
              <button className="btn small" disabled={!!busy || stale} onClick={() => void ack(item)}>
                {busy === item.id ? 'Saving…' : 'Acknowledge'}
              </button>
            )}
          </article>
        ))}
        {!matched.length && rows.length > 0 && <p>{emptyMessage}</p>}
        {matched.length > 5 && (
          <button className="btn" onClick={() => expand(!all)}>
            {all ? 'Show priority five' : 'View all ' + matched.length}
          </button>
        )}
      </section>
      {s && <HistoryPanel token={token} canReport={canReport} />}
    </div>
  );
}

function HistoryTooltip({active,payload,label}:any){
  if(!active||label===undefined)return null;
  const values=(payload??[]).filter((entry:any)=>Number.isFinite(entry.value));
  return <div style={{background:'var(--card)',border:'1px solid var(--line)',borderRadius:8,padding:'8px 12px',fontSize:12}}>
    <div>{date(Number(label))}</div>
    {values.length?values.map((entry:any)=><div key={entry.dataKey} style={{color:entry.color}}>{entry.name}: {Number(entry.value).toFixed(1)}%</div>)
      :<div>{shortTime.format(Number(label)*1000)} · No measurements available</div>}
  </div>;
}

// Live counters and elapsed time change frequently. Neither should redraw Recharts.
const HistoryPanel = memo(function HistoryPanel({token, canReport}: {
  token: string;
  canReport: boolean;
}) {
  const [period, range] = useState<Period>('24h');
  const [saving, save] = useState(false);
  const history = usePoll<HistoryData>('/history?period=' + period, token, 300000);
  async function download(){
    save(true);
    try{
      const r=await axios.get<Blob>(base+'/history.csv?period='+period,{headers:header(token),responseType:'blob',timeout:30000});
      if(!String(r.headers['content-type']).includes('text/csv'))throw Error('Invalid report');
      const link=document.createElement('a');
      link.href=URL.createObjectURL(r.data);link.download='Fleet-'+period+'.csv';link.click();
      window.setTimeout(()=>URL.revokeObjectURL(link.href),1000);
    }catch{toast.error('Unable to download the selected report.')}
    finally{save(false)}
  }
  const points=history.data?.points??[];
  const firstData=points.find(x=>[x.cpu,x.ram,x.disk].some(Number.isFinite));
  const tzShort=new Intl.DateTimeFormat('en-GB',{timeZoneName:'short'}).formatToParts(new Date()).find(p=>p.type==='timeZoneName')?.value??'local time';
  const coverageDate=new Intl.DateTimeFormat('en-GB',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',hour12:false});
  const coverageNote=firstData&&points.length&&firstData.at>points[0].at
    ? 'Data available from '+coverageDate.format(firstData.at*1000)+' '+tzShort+'. Earlier measurements are unavailable.' : '';
  return (
    <section className="panel"><div className="bar"><h2>Fleet history</h2><div className="flex flex-wrap gap-2">
      {periodList.map(p=><button className="btn small" aria-pressed={p===period} key={p} onClick={()=>range(p)}>{p.toUpperCase()}</button>)}
      {canReport&&<button className="btn" disabled={saving||!history.data||!!history.error} onClick={()=>void download()}><Download size={16}/>{saving?'Downloading…':'Download report'}</button>}</div></div>
      <p>{period==='24h'?'5-minute':period==='7d'?'30-minute':'2-hour'} averages · Local time ({tzShort})</p>
      {coverageNote && <p>{coverageNote}</p>}
      {history.error&&<p role="alert">History refresh failed. {history.error}</p>}
      {!history.data?(!history.error&&<p>Loading history…</p>):!points.some(x=>[x.cpu,x.ram,x.disk].some(Number.isFinite))?<p>No measurements for this range.</p>:
      <div className="h-[260px] mt-4"><ResponsiveContainer width="100%" height="100%"><LineChart data={points}>
        <CartesianGrid vertical={false} stroke="var(--line)"/>
        <XAxis dataKey="at" minTickGap={90} stroke="var(--muted)" fontSize={12} tickFormatter={v=>(period==='24h' ? shortTime : shortDate).format(Number(v)*1000)}/>
        <YAxis domain={[0,100]} unit="%" width={48} stroke="var(--muted)" fontSize={12}/>
        <Tooltip content={<HistoryTooltip/>} cursor={{stroke:'var(--muted)',strokeDasharray:'3 3'}}/>
        <Legend/>
        {(['cpu','ram','disk'] as const).map(k=><Line key={k} type="linear" dataKey={k} name={k.toUpperCase()} unit="%" stroke={'var(--'+k+')'} strokeWidth={2} dot={(props:any)=>{
          const i=props.index as number;
          const isolated=Number.isFinite(points[i]?.[k])&&!Number.isFinite(points[i-1]?.[k])&&!Number.isFinite(points[i+1]?.[k]);
          return isolated?<circle key={k+i} cx={props.cx} cy={props.cy} r={3} fill={'var(--'+k+')'} stroke="var(--card)" strokeWidth={1}/>:<g key={k+i}/>;
        }} activeDot={{r:5}} connectNulls={false} isAnimationActive={false}/>)}
      </LineChart></ResponsiveContainer></div>}
    </section>
  );
});
