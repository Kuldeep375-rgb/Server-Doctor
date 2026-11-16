export const WARN_CPU = 75;
export const CRIT_CPU = 90;
export const WARN_RAM = 85;
export const CRIT_RAM = 90;
export const WARN_DISK = 85;
export const CRIT_DISK = 90;
export const LATEST_AGENT = '1.0';

export function isCritical(cpu: number, ram: number, disk: number): boolean {
  return cpu >= CRIT_CPU || ram >= CRIT_RAM || disk >= CRIT_DISK;
}

export function isWarning(cpu: number, ram: number, disk: number): boolean {
  if (isCritical(cpu, ram, disk)) return false;
  return cpu >= WARN_CPU || ram >= WARN_RAM || disk >= WARN_DISK;
}
