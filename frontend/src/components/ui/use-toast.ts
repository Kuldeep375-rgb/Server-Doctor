/**
 * Server Doctor - UI Bridge
 * This file acts as a re-export proxy for the toast hook.
 * It allows components to import the toast logic directly 
 * from the UI directory for better architectural consistency.
 */

import { useToast, toast } from "../../hooks/use-toast";

export { useToast, toast };
