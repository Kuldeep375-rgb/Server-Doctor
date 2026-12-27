import { Navigate } from "react-router-dom";
import { useAuth } from "@/context/AuthContext";
import { ReactNode } from "react";

export default function ProtectedRoute({ children, requiredPermission }: { children: ReactNode; requiredPermission?: string }) {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-white dark:bg-slate-950">
        <p className="text-slate-600 dark:text-slate-400 font-mono text-sm uppercase tracking-widest">Verifying Session...</p>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  // Page-level permission check: when a route requires a specific
  // permission and the user does not have it (and is not an admin),
  // send them to the dashboard.
  if (requiredPermission && user.role !== "ADMINISTRATOR" && !(user.permissions || []).includes(requiredPermission)) {
    return <Navigate to="/dashboard" replace />;
  }

  return <>{children}</>;
}
