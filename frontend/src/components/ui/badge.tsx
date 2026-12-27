import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-full border px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider transition-colors focus:outline-none",
  {
    variants: {
      variant: {
        default: "border-transparent bg-blue-600 text-white hover:bg-blue-700",
        secondary: "border-transparent bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300",
        destructive: "border-transparent bg-red-600 text-white shadow-[0_0_10px_rgba(239,68,68,0.2)]",
        outline: "text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-800",
        success: "border-transparent bg-emerald-700 text-white shadow-[0_0_10px_rgba(16,185,129,0.2)]",
        warning: "border-transparent bg-amber-500 text-black",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export interface BadgeProps extends React.HTMLAttributes<HTMLDivElement>, VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
