export interface FeatureItem {
  key: string;
  label: string;
}

export interface FeatureGroup {
  label: string;
  items: FeatureItem[];
}

export const FEATURE_GROUPS: FeatureGroup[] = [
  {
    label: "Modules",
    items: [
      { key: "dashboard", label: "Executive Dashboard" },
      { key: "servers", label: "Infrastructure Assets (View)" },
      { key: "servers_control", label: "Server Control (Reboot / Poweroff / Delete)" },
      { key: "service_manager", label: "Service Manager" },
      { key: "telemetry", label: "Telemetry Streams" },
      { key: "analytics", label: "Predictive Analytics" },
      { key: "network", label: "Topology Visualizer" },
      { key: "healing", label: "Automated Remediation" },
      { key: "terminal", label: "Command Center" },
      { key: "alerts", label: "Incident Audit Logs" },
      { key: "license", label: "License & Compliance" },
      { key: "settings", label: "System Configuration" },
    ]
  },
  {
    label: "Reports",
    items: [
      { key: "report_dashboard", label: "Dashboard Report" },
      { key: "report_node", label: "Single Node Report" },
      { key: "report_telemetry", label: "Telemetry Report" },
      { key: "report_audit", label: "Audit Log Report" },
    ]
  }
];

export const ALL_FEATURE_KEYS: string[] = FEATURE_GROUPS.flatMap(g => g.items.map(i => i.key));

export const FEATURE_LABEL_MAP: Record<string, string> = FEATURE_GROUPS.reduce((acc, g) => {
  g.items.forEach(i => { acc[i.key] = i.label; });
  return acc;
}, {} as Record<string, string>);
