/**
 * Server Doctor - Mock Data Engine
 * This file provides the initial state for the dashboard.
 * Used for testing Phase 1 UI and Auto-Healing logic visuals.
 */

export interface Service {
  name: string;
  status: 'running' | 'stopped' | 'error';
  icon: string;
}

export interface Server {
  id: string;
  name: string;
  ip: string;
  os: 'linux' | 'windows';
  status: 'online' | 'offline' | 'warning';
  cpu: number;
  ram: number;
  disk: number;
  uptime: string;
  autoHeal: boolean;
  maintenance: boolean;
  services: Service[];
}

export interface AlertItem {
  id: string;
  timestamp: string;
  server: string;
  message: string;
  type: 'info' | 'warning' | 'critical' | 'success';
}

export interface ActivityItem {
  id: string;
  timestamp: string;
  message: string;
  type: 'info' | 'warning' | 'critical' | 'success';
}

// --- MOCK DATA ---

export const servers: Server[] = [
  {
    id: '1', name: 'prod-web-01', ip: '192.168.1.10', os: 'linux', status: 'online',
    cpu: 45, ram: 62, disk: 38, uptime: '45d 12h', autoHeal: true, maintenance: false,
    services: [
      { name: 'Nginx', status: 'running', icon: 'Globe' },
      { name: 'Docker', status: 'running', icon: 'Container' },
      { name: 'PostgreSQL', status: 'running', icon: 'Database' },
      { name: 'Redis', status: 'running', icon: 'Zap' },
    ],
  },
  {
    id: '2', name: 'prod-api-01', ip: '192.168.1.11', os: 'linux', status: 'online',
    cpu: 78, ram: 85, disk: 55, uptime: '30d 8h', autoHeal: true, maintenance: false,
    services: [
      { name: 'Node.js', status: 'running', icon: 'Code' },
      { name: 'Docker', status: 'running', icon: 'Container' },
      { name: 'MongoDB', status: 'error', icon: 'Database' },
    ],
  },
  {
    id: '3', name: 'prod-db-01', ip: '192.168.1.12', os: 'linux', status: 'warning',
    cpu: 92, ram: 88, disk: 72, uptime: '60d 3h', autoHeal: false, maintenance: false,
    services: [
      { name: 'MySQL', status: 'running', icon: 'Database' },
      { name: 'Backup Agent', status: 'stopped', icon: 'HardDrive' },
    ],
  },
  {
    id: '4', name: 'staging-web-01', ip: '192.168.2.10', os: 'windows', status: 'online',
    cpu: 22, ram: 34, disk: 28, uptime: '15d 6h', autoHeal: true, maintenance: false,
    services: [
      { name: 'IIS', status: 'running', icon: 'Globe' },
      { name: 'SQL Server', status: 'running', icon: 'Database' },
    ],
  },
  {
    id: '5', name: 'dev-worker-01', ip: '192.168.3.5', os: 'linux', status: 'offline',
    cpu: 0, ram: 0, disk: 45, uptime: '0d 0h', autoHeal: false, maintenance: true,
    services: [
      { name: 'Docker', status: 'stopped', icon: 'Container' },
      { name: 'Celery', status: 'stopped', icon: 'Cog' },
    ],
  },
];

export const alerts: AlertItem[] = [
  { id: '1', timestamp: '2 min ago', server: 'prod-db-01', message: 'CPU usage exceeded 90% threshold', type: 'critical' },
  { id: '2', timestamp: '8 min ago', server: 'prod-api-01', message: 'MongoDB service crashed — auto-restart triggered', type: 'warning' },
  { id: '3', timestamp: '15 min ago', server: 'prod-web-01', message: 'SSL certificate renewal successful', type: 'success' },
  { id: '4', timestamp: '1 hour ago', server: 'dev-worker-01', message: 'Server entered maintenance mode', type: 'info' },
  { id: '5', timestamp: '2 hours ago', server: 'prod-api-01', message: 'Memory usage above 80%', type: 'warning' },
];

export const recentActivity: ActivityItem[] = [
  { id: '1', timestamp: '2 min ago', message: 'prod-db-01: CPU spike detected (92%)', type: 'critical' },
  { id: '2', timestamp: '8 min ago', message: 'prod-api-01: MongoDB auto-restarted', type: 'warning' },
  { id: '3', timestamp: '15 min ago', message: 'prod-web-01: SSL cert renewed', type: 'success' },
];

export const cpuChartData = [
  { time: '00:00', cpu: 35, ram: 52 },
  { time: '04:00', cpu: 22, ram: 48 },
  { time: '08:00', cpu: 45, ram: 55 },
  { time: '12:00', cpu: 85, ram: 82 },
  { time: '16:00', cpu: 60, ram: 65 },
  { time: '20:00', cpu: 45, ram: 58 },
  { time: '23:59', cpu: 38, ram: 54 },
];

export const serverMetricsData = [
  { time: "10:00", cpu: 45, memory: 62, diskIO: 12, network: 850 },
  { time: "10:05", cpu: 52, memory: 64, diskIO: 15, network: 920 },
  { time: "10:10", cpu: 48, memory: 63, diskIO: 11, network: 880 },
  { time: "10:15", cpu: 75, memory: 85, diskIO: 45, network: 1250 },
  { time: "10:20", cpu: 62, memory: 78, diskIO: 22, network: 1100 },
  { time: "10:25", cpu: 50, memory: 70, diskIO: 14, network: 950 },
  { time: "10:30", cpu: 46, memory: 68, diskIO: 12, network: 900 },
];
