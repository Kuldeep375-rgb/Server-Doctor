import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { LayoutDashboard, Server, AlertTriangle, Activity, Phone, Network, Database,
  ShieldCheck, Package, FileText, Settings, Users, Menu, Search, Maximize, Minimize,
  User, ChevronDown, X } from 'lucide-react';
import { toast } from 'sonner';
import { useAuth } from '@/context/AuthContext';
import { visibleGroups } from './menu';
import type { Hub } from './menu';
import './shell.css';

const icons: Record<string, typeof Server> = {
  Dashboard: LayoutDashboard, Assets: Server, Incidents: AlertTriangle,
  Services: Activity, Telephony: Phone, Network, Backups: Database,
  'SSL certificates': ShieldCheck, Patches: Package, Reports: FileText, Settings, Users
};
const storageKey = 'server-doctor-theme';
type Mode = 'dark' | 'light' | 'system';

function initialMode(): Mode {
  try {
    const saved = localStorage.getItem(storageKey);
    if (saved === 'light' || saved === 'false') return 'light';
    if (saved === 'system') return 'system';
  } catch { /* Private browsing may disable storage. */ }
  return 'dark';
}

function useAppearance() {
  const [mode, setMode] = useState<Mode>(initialMode);
  useLayoutEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const dark = mode === 'system' ? media.matches : mode === 'dark';
      document.documentElement.classList.toggle('dark', dark);
    };
    apply();
    try { localStorage.setItem(storageKey, mode); } catch { /* Session only. */ }
    media.addEventListener('change', apply);
    return () => media.removeEventListener('change', apply);
  }, [mode]);
  return { mode, setMode };
}

type ShellProps = {
  graceBanner: ReactNode;
  children?: ReactNode;
  brand?: ReactNode;
};

export default function Index({ graceBanner, children, brand }: ShellProps) {
  const { user, logout } = useAuth();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const { mode, setMode } = useAppearance();
  const [expanded, expand] = useState('');
  const [fullscreen, setFullscreen] = useState(Boolean(document.fullscreenElement));
  const [query, setQuery] = useState('');
  const search = useRef<HTMLDialogElement>(null);
  const searchInput = useRef<HTMLInputElement>(null);
  const drawer = useRef<HTMLDialogElement>(null);
  const account = useRef<HTMLDetailsElement>(null);

  function openSearch() {
    drawer.current?.close();
    if (account.current) account.current.open = false;
    setQuery('');
    search.current?.showModal();
    searchInput.current?.focus();
  }

  useEffect(() => {
    function keyboard(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (!e.repeat) openSearch();
      }
      if (e.key === 'Escape' && account.current) account.current.open = false;
    }
    function outside(e: PointerEvent) {
      if (account.current && !account.current.contains(e.target as Node)) account.current.open = false;
    }
    const sync = () => setFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('keydown', keyboard);
    document.addEventListener('pointerdown', outside);
    document.addEventListener('fullscreenchange', sync);
    return () => {
      document.removeEventListener('keydown', keyboard);
      document.removeEventListener('pointerdown', outside);
      document.removeEventListener('fullscreenchange', sync);
    };
  }, []);

  useEffect(() => {
    search.current?.close();
    drawer.current?.close();
    if (account.current) account.current.open = false;
    expand('');
  }, [pathname]);

  async function toggleFullscreen() {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await document.documentElement.requestFullscreen();
    } catch { toast.error('Fullscreen is unavailable in this browser.'); }
  }

  if (!user) return null;
  const groups = visibleGroups(user.role === 'ADMINISTRATOR', user.permissions ?? []);
  const term = query.trim().toLowerCase();
  const matches = groups.flatMap(group => group.items.flatMap(hub =>
    hub.links.filter(item => (hub.title + ' ' + item.title).toLowerCase().includes(term))));
  const results = matches.filter((item, i) => matches.findIndex(x => x.path === item.path) === i);

  function navigationItem(hub: Hub) {
    const Icon = icons[hub.title] ?? Server;
    const first = hub.links[0];
    if (!first) return null;
    const active = hub.links.some(d => d.path === pathname) &&
      !(pathname === '/alerts' && hub.title === 'Settings');
    const title = hub.links.length === 1 && ['/terminal','/healing','/logs','/network','/analytics','/license','/maintenance','/alerts'].includes(first.path) && hub.title !== 'Incidents'
      ? first.title : hub.title;
    const content = <><Icon size={18} strokeWidth={1.75} aria-hidden />{title}</>;
    if (hub.links.length === 1) {
      return <Link key={hub.title} to={first.path} className="sdNavItem"
        onClick={() => drawer.current?.close()} aria-current={active ? 'page' : undefined}>
        {content}
      </Link>;
    }
    const open = expanded === hub.title;
    return <div key={hub.title}>
      <button type="button" className="sdNavItem" data-selected={active} aria-expanded={open}
        onClick={() => expand(open ? '' : hub.title)}>
        {content}<ChevronDown size={16} aria-hidden className="ml-auto" />
      </button>
      {open && <div className="sdNavChildren">
        {hub.links.map(item => <Link key={item.path} to={item.path}
          onClick={() => drawer.current?.close()}
          aria-current={active && item.path === pathname ? 'page' : undefined}>
          {item.title}
        </Link>)}
      </div>}
    </div>;
  }

  const nav = <nav aria-label="Server Doctor">
    <div className="sdBrand">{brand ?? 'Server Doctor'}</div>
    {groups.map(group => <section key={group.heading}>
      <h2>{group.heading}</h2>
      {group.items.map(navigationItem)}
    </section>)}
  </nav>;

  return <div className="sdShell">
    <aside className="sdRail">{nav}</aside>
    <dialog ref={drawer} aria-label="Navigation" className="sdDrawer">
      <button type="button" aria-label="Close navigation" onClick={() => drawer.current?.close()}><X /></button>
      {nav}
    </dialog>
    <div className="sdBody">
      <header className="sdTop">
        <button type="button" aria-label="Open navigation" className="sdMobile"
          onClick={() => drawer.current?.showModal()}><Menu size={18}/></button>
        <button type="button" className="sdSearch" onClick={openSearch}>
          <Search size={18}/>Search pages <kbd>Ctrl K</kbd>
        </button>
        {document.fullscreenEnabled && <button type="button" onClick={toggleFullscreen}
          title={fullscreen ? 'Exit fullscreen' : 'Fullscreen'}
          aria-label={fullscreen ? 'Exit fullscreen' : 'Fullscreen'}>
          {fullscreen ? <Minimize size={18}/> : <Maximize size={18}/>}
        </button>}
        <details ref={account}>
          <summary aria-label="Account"><User size={18}/><span>{user.username}</span><ChevronDown size={16}/></summary>
          <div className="sdAccount">
            <label>Appearance
              <select value={mode} onChange={e => setMode(e.target.value as Mode)}>
                <option value="dark">Dark</option>
                <option value="light">Light</option>
                <option value="system">System</option>
              </select>
            </label>
            <button type="button" onClick={async () => {
              try { await logout(); navigate('/login', { replace: true }); }
              catch { toast.error('Sign out failed. Please retry.'); }
            }}>Sign out</button>
          </div>
        </details>
      </header>
      <main className="sdContent">
        {graceBanner}
        {children ?? <Outlet />}
      </main>
    </div>
    <dialog className="sdPicker" ref={search} aria-label="Search pages">
      <div><input ref={searchInput} aria-label="Page name" value={query}
        onChange={e => setQuery(e.target.value)} placeholder="Search pages"
        onKeyDown={e => {
          const first = results[0];
          if (e.key === 'Enter' && first) { search.current?.close(); navigate(first.path); }
        }}/>
        <button type="button" aria-label="Close search" onClick={() => search.current?.close()}><X size={18}/></button>
      </div>
      {!results.length && <p>No matching pages</p>}
      {results.map(item => <Link key={item.path} to={item.path}
        onClick={() => search.current?.close()}>{item.title}</Link>)}
    </dialog>
  </div>;
}
