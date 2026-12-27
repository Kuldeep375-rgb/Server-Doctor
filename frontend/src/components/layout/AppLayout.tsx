import { SidebarProvider, SidebarInset } from "../ui/sidebar";
import { Sidebar } from "../ui/sidebar"; // Ensure correct relative path
import { Outlet } from "react-router-dom";
import { SidebarContent, SidebarHeader, SidebarMenu, SidebarMenuItem, SidebarMenuButton } from "../ui/sidebar";
import { LayoutDashboard, Monitor, Bell, Settings, Terminal } from "lucide-react";
import { NavLink } from "../NavLink";

export const AppLayout = () => {
  return (
    <SidebarProvider defaultOpen={true}>
      <div className="flex min-h-screen w-full bg-background bg-grid-cyan">
        {/* Main Navigation Sidebar */}
        <Sidebar className="border-r border-slate-200 dark:border-slate-800">
          <SidebarHeader className="p-6">
            <h2 className="text-xl font-black italic text-blue-700 dark:text-blue-400 tracking-tighter uppercase">Doctor OS</h2>
          </SidebarHeader>
          <SidebarContent>
            <SidebarMenu className="px-3 gap-2">
              {[
                { icon: LayoutDashboard, label: "Dashboard", to: "/dashboard" },
                { icon: Monitor, label: "Infrastructure", to: "/servers" },
                { icon: Bell, label: "Alert History", to: "/alerts" },
                { icon: Terminal, label: "Agent Setup", to: "/agent-setup" },
                { icon: Settings, label: "System Config", to: "/settings" },
              ].map((item) => (
                <SidebarMenuItem key={item.to}>
                  <SidebarMenuButton asChild>
                    <NavLink to={item.to} className="flex items-center gap-3">
                      <item.icon className="h-4 w-4" />
                      <span className="text-xs font-bold uppercase tracking-widest">{item.label}</span>
                    </NavLink>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarContent>
        </Sidebar>

        <SidebarInset className="flex-1 overflow-y-auto custom-scrollbar p-6 lg:p-10">
          {/* Main Content Area */}
          <main className="max-w-7xl mx-auto w-full">
            <Outlet />
          </main>
        </SidebarInset>
      </div>
    </SidebarProvider>
  );
};
