import * as React from "react";
import * as ProgressPrimitive from "@radix-ui/react-progress";
import { cn } from "../../lib/utils";

/**
 * Server Doctor - UI Toolkit
 * The primary health bar for monitoring Agent (56.10) metrics.
 */

const Progress = React.forwardRef<
  React.ElementRef<typeof ProgressPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof ProgressPrimitive.Root>
>(({ className, value, ...props }, ref) => (
  <ProgressPrimitive.Root
    ref={ref}
    className={cn(
      "relative h-3 w-full overflow-hidden rounded-full bg-slate-200/80 dark:bg-slate-800/50 border border-slate-300/30 dark:border-slate-700/30 shadow-[inset_0_1px_2px_rgba(0,0,0,0.2)]",
      className
    )}
    {...props}
  >
    <ProgressPrimitive.Indicator
      className={cn(
        "h-full w-full flex-1 transition-all duration-500 ease-in-out",
        // Dynamic styling: Server Doctor logic will trigger these colors based on usage
        (value || 0) >= 90 ? "bg-red-600 shadow-[0_0_10px_rgba(220,38,38,0.4)]" : 
        (value || 0) >= 75 ? "bg-amber-500" : 
        "bg-blue-500 shadow-[0_0_10px_rgba(59,130,246,0.2)]"
      )}
      style={{ transform: `translateX(-${100 - (value || 0)}%)` }}
    />
  </ProgressPrimitive.Root>
));
Progress.displayName = ProgressPrimitive.Root.displayName;

export { Progress };
