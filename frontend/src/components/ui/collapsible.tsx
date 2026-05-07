import * as CollapsiblePrimitive from "@radix-ui/react-collapsible";

/**
 * Server Doctor - UI Toolkit
 * Collapsible component to hide/show detailed server stats 
 * or secondary agent logs from Server Doctor (56.20).
 */

const Collapsible = CollapsiblePrimitive.Root;

const CollapsibleTrigger = CollapsiblePrimitive.CollapsibleTrigger;

const CollapsibleContent = CollapsiblePrimitive.CollapsibleContent;

export { Collapsible, CollapsibleTrigger, CollapsibleContent };
