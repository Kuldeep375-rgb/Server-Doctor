import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/**
 * Server Doctor - Utility Logic
 * The 'cn' function merges Tailwind classes and handles conditional 
 * logic for dynamic UI states (Online/Offline/Warning).
 */

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
