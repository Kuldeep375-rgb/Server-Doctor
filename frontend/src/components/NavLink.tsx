import { NavLink as RouterNavLink, NavLinkProps } from "react-router-dom";
import { forwardRef } from "react";
import { cn } from "../lib/utils";

/**
 * Server Doctor - Routing Bridge
 * Enhanced NavLink to handle active/pending states with 
 * the 'Server Doctor' neon aesthetic across all dashboard routes.
 */

interface NavLinkCompatProps extends Omit<NavLinkProps, "className"> {
  className?: string;
  activeClassName?: string;
  pendingClassName?: string;
}

const NavLink = forwardRef<HTMLAnchorElement, NavLinkCompatProps>(
  ({ className, activeClassName, pendingClassName, to, ...props }, ref) => {
    return (
      <RouterNavLink
        ref={ref}
        to={to}
        className={({ isActive, isPending }) =>
          cn(
            "transition-all duration-200 ease-in-out",
            className, 
            isActive && cn("text-blue-700 dark:text-blue-400 drop-shadow-[0_0_8px_rgba(59,130,246,0.4)]", activeClassName), 
            isPending && cn("opacity-50 grayscale", pendingClassName)
          )
        }
        {...props}
      />
    );
  },
);

NavLink.displayName = "NavLink";

export { NavLink };
