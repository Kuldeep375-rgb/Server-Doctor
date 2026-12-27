import * as React from "react"
import * as DialogPrimitive from "@radix-ui/react-dialog"
import { cn } from "@/lib/utils"

const Dialog = DialogPrimitive.Root
const DialogTrigger = DialogPrimitive.Trigger
const DialogPortal = DialogPrimitive.Portal
const DialogOverlay = React.forwardRef<any, any>(({ className, ...props }, ref) => (
  <DialogPrimitive.Overlay ref={ref} className={cn("fixed inset-0 z-[70] bg-black/80 backdrop-blur-sm", className)} {...props} />
))
const DialogContent = React.forwardRef<any, any>(({ className, children, ...props }, ref) => (
  <DialogPortal>
    <DialogOverlay />
    <DialogPrimitive.Content ref={ref} className={cn("fixed left-[50%] top-[50%] z-[70] grid w-full max-w-lg translate-x-[-50%] translate-y-[-50%] gap-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1120] p-6 shadow-lg duration-200 rounded-3xl", className)} {...props}>
      {children}
    </DialogPrimitive.Content>
  </DialogPortal>
))
const DialogHeader = ({ className, ...props }: any) => (<div className={cn("flex flex-col space-y-1.5 text-center sm:text-left", className)} {...props} />)
const DialogFooter = ({ className, ...props }: any) => (<div className={cn("flex flex-col-reverse sm:flex-row sm:justify-end sm:space-x-2", className)} {...props} />)
const DialogTitle = React.forwardRef<any, any>(({ className, ...props }, ref) => (<DialogPrimitive.Title ref={ref} className={cn("text-lg font-semibold leading-none tracking-tight text-slate-900 dark:text-white", className)} {...props} />))
const DialogDescription = React.forwardRef<any, any>(({ className, ...props }, ref) => (<DialogPrimitive.Description ref={ref} className={cn("text-sm text-slate-600", className)} {...props} />))

export { Dialog, DialogTrigger, DialogContent, DialogHeader, DialogFooter, DialogTitle, DialogDescription }
