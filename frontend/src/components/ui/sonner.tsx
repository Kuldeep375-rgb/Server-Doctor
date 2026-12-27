import { useTheme } from "next-themes";
import { Toaster as Sonner, toast } from "sonner";

type ToasterProps = React.ComponentProps<typeof Sonner>;

/**
 * Server Doctor - Notification System
 * Triggered for critical server alerts, successful self-healing actions,
 * and Server Doctor sync status updates.
 */

const Toaster = ({ ...props }: ToasterProps) => {
  const { theme = "system" } = useTheme();

  return (
    <Sonner
      theme={theme as ToasterProps["theme"]}
      className="toaster group"
      toastOptions={{
        classNames: {
          toast:
            "group toast group-[.toaster]:bg-white/95 dark:group-[.toaster]:bg-slate-900/90 group-[.toaster]:backdrop-blur-md group-[.toaster]:text-slate-900 dark:group-[.toaster]:text-slate-100 group-[.toaster]:border-blue-500/30 group-[.toaster]:shadow-[0_0_15px_rgba(59,130,246,0.1)] group-[.toaster]:rounded-lg",
          description: "group-[.toast]:text-slate-600 font-mono text-[10px]",
          actionButton: "group-[.toast]:bg-blue-600 group-[.toast]:text-white font-bold group-[.toast]:hover:bg-blue-700 transition-all",
          cancelButton: "group-[.toast]:bg-slate-100 dark:group-[.toast]:bg-slate-800 group-[.toast]:text-slate-600 dark:group-[.toast]:text-slate-400",
        },
      }}
      {...props}
    />
  );
};

export { Toaster, toast };
