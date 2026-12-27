export type Destination = { title: string; path: string; permission: string };
export type Hub = { title: string; links: Destination[] };

function link(title: string, path: string, permission: string): Destination {
  return { title, path, permission };
}

const groups = [
  { heading: 'Monitoring', items: [
    { title: 'Dashboard', links: [link('Dashboard', '/dashboard', 'dashboard')] },
    { title: 'Assets', links: [
      link('Assets', '/servers', 'servers'),
      link('Telemetry logs', '/logs', 'telemetry'),
      link('Command center', '/terminal', 'terminal'),
      link('Agent setup', '/agent-setup', 'servers')
    ] },
    { title: 'Incidents', links: [link('Incident audit logs', '/alerts', 'alerts')] },
    { title: 'Services', links: [
      link('Services', '/services', 'service_manager'),
      link('Automated remediation', '/healing', 'healing')
    ] },
    { title: 'Telephony', links: [link('Telephony', '/telephony', 'servers')] },
    { title: 'Network', links: [
      link('Network devices', '/network-devices', 'servers'),
      link('Topology', '/network', 'network')
    ] }
  ] },
  { heading: 'Management', items: [
    { title: 'Backups', links: [
      link('Backup monitoring', '/backup-monitor', 'servers'),
      link('Backup restore', '/backup-restore', 'servers')
    ] },
    { title: 'SSL certificates', links: [link('SSL certificates', '/ssl', 'servers')] },
    { title: 'Patches', links: [link('Patches and runbooks', '/patching', 'servers')] },
    { title: 'Reports', links: [
      link('Monthly report', '/monthly-report', 'report_dashboard'),
      link('Compliance report', '/compliance-report', 'report_dashboard'),
      link('Predictive analytics', '/analytics', 'analytics')
    ] }
  ] },
  { heading: 'Administration', items: [
    { title: 'Settings', links: [
      link('System configuration', '/settings', 'settings'),
      link('Licence', '/license', 'license'),
      link('Maintenance windows', '/maintenance', 'servers'),
      link('Security', '/security', 'settings'),
      link('System backups and updates', '/backups', 'settings'),
      link('Audit logs', '/audit', 'alerts'),
      link('My profile', '/profile', 'dashboard'),
      link('Help', '/help', 'dashboard')
    ] },
    { title: 'Users', links: [link('Users', '/user-management', 'user_management')] }
  ] }
];

export function visibleGroups(admin: boolean, permissions: readonly string[]) {
  const allowed = new Set(permissions);
  return groups.map(group => ({
    heading: group.heading,
    items: group.items.map(hub => ({
      ...hub,
      links: hub.links.filter(d => admin ||
        (d.path !== '/user-management' && d.path !== '/dashboard' &&
         allowed.has(d.permission)))
    })).filter(hub => hub.links.length > 0)
  })).filter(group => group.items.length > 0);
}
