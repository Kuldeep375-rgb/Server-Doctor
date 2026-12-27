import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

const alertVariants = cva(
  "relative w-full rounded-lg border p-4 [&>svg~*]:pl-7 [&>svg+div]:translate-y-[-3px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-4 [&>svg]:text-slate-900 dark:[&>svg]:text-white transition-all duration-300",
  {
    variants: {
      variant: {
        default: "bg-white dark:bg-[#020617] text-slate-800 dark:text-slate-200 border-slate-200 dark:border-slate-800",
        destructive: 
          "border-red-500/50 text-red-700 dark:text-red-500 [&>svg]:text-red-700 dark:[&>svg]:text-red-500 bg-red-500/5 shadow-[0_0_15px_rgba(239,68,68,0.1)]",
        success: 
          "border-emerald-500/50 text-emerald-700 dark:text-emerald-500 [&>svg]:text-emerald-700 dark:[&>svg]:text-emerald-500 bg-emerald-500/5",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

const Alert = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>
>(({ className, variant, ...props }, ref) => (
  <div ref={ref} role="alert" className={cn(alertVariants({ variant }), className)} {...props} />
));
Alert.displayName = "Alert";

const AlertTitle = React.forwardRef<HTMLParagraphElement, React.HTMLAttributes<HTMLHeadingElement>>(
  ({ className, ...props }, ref) => (
    <h5 ref={ref} className={cn("mb-1 font-bold leading-none tracking-tight text-sm text-slate-900 dark:text-white", className)} {...props} />
  ),
);
AlertTitle.displayName = "AlertTitle";

const AlertDescription = React.forwardRef<HTMLParagraphElement, React.HTMLAttributes<HTMLParagraphElement>>(
  ({ className, ...props }, ref) => (
    <div ref={ref} className={cn("text-xs opacity-90 [&_p]:leading-relaxed font-mono text-slate-600 dark:text-slate-400", className)} {...props} />
  ),
);
AlertDescription.displayName = "AlertDescription";

export { Alert, AlertTitle, AlertDescription };
