import * as React from "react";
import * as TogglePrimitive from "@radix-ui/react-toggle";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

/**
 * Server Doctor - UI Toolkit
 * Used for binary state switches in the monitoring dashboard.
 * Example: Muting alerts, Toggling high-frequency polling.
 */

const toggleVariants = cva(
  "inline-flex items-center justify-center rounded-md text-sm font-bold ring-offset-background transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50 focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        default: "bg-transparent text-slate-600 dark:text-slate-400 hover:bg-blue-500/5 hover:text-blue-700 data-[state=on]:bg-blue-500/10 data-[state=on]:text-blue-700 data-[state=on]:shadow-[0_0_10px_rgba(59,130,246,0.15)]",
        outline: "border border-slate-200 dark:border-slate-800 bg-transparent hover:bg-blue-500/5 hover:text-blue-700 dark:hover:text-blue-400 data-[state=on]:border-blue-500/50 data-[state=on]:bg-blue-500/10 data-[state=on]:text-blue-700 dark:data-[state=on]:text-blue-400",
      },
      size: {
        default: "h-10 px-3",
        sm: "h-8 px-2.5 text-xs",
        lg: "h-12 px-5 text-base",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

const Toggle = React.forwardRef<
  React.ElementRef<typeof TogglePrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof TogglePrimitive.Root> & VariantProps<typeof toggleVariants>
>(({ className, variant, size, ...props }, ref) => (
  <TogglePrimitive.Root 
    ref={ref} 
    className={cn(toggleVariants({ variant, size, className }), "active:scale-95 transition-transform")} 
    {...props} 
  />
));

Toggle.displayName = TogglePrimitive.Root.displayName;

export { Toggle, toggleVariants };
