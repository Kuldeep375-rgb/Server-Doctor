import * as React from "react";
import * as LabelPrimitive from "@radix-ui/react-label";
import { Slot } from "@radix-ui/react-slot";
import { Controller, ControllerProps, FieldPath, FieldValues, FormProvider, useFormContext } from "react-hook-form";
import { cn } from "../../lib/utils";
import { Label } from "./label";

const Form = FormProvider;

const FormFieldContext = React.createContext({} as { name: string });

const FormField = ({ ...props }) => (
  <FormFieldContext.Provider value={{ name: props.name }}>
    <Controller {...props} />
  </FormFieldContext.Provider>
);

const useFormField = () => {
  const fieldContext = React.useContext(FormFieldContext);
  const itemContext = React.useContext(FormItemContext);
  const { getFieldState, formState } = useFormContext();
  const fieldState = getFieldState(fieldContext.name, formState);
  return { id: itemContext.id, name: fieldContext.name, formItemId: `${itemContext.id}-form-item`, ...fieldState };
};

const FormItemContext = React.createContext({} as { id: string });

const FormItem = React.forwardRef(({ className, ...props }, ref) => {
  const id = React.useId();
  return (
    <FormItemContext.Provider value={{ id }}>
      <div ref={ref} className={cn("space-y-3 p-1", className)} {...props} />
    </FormItemContext.Provider>
  );
});

const FormLabel = React.forwardRef(({ className, ...props }, ref) => {
  const { error, formItemId } = useFormField();
  return (
    <Label ref={ref} className={cn("text-xs font-bold uppercase tracking-wider", error ? "text-red-700 dark:text-red-500" : "text-blue-400/80", className)} htmlFor={formItemId} {...props} />
  );
});

const FormControl = React.forwardRef(({ ...props }, ref) => {
  const { error, formItemId } = useFormField();
  return <Slot ref={ref} id={formItemId} aria-invalid={!!error} {...props} />;
});

const FormDescription = React.forwardRef(({ className, ...props }, ref) => (
  <p ref={ref} className={cn("text-[10px] text-slate-600 italic font-mono", className)} {...props} />
));

const FormMessage = React.forwardRef(({ className, children, ...props }, ref) => {
  const { error } = useFormField();
  const body = error ? String(error?.message) : children;
  if (!body) return null;
  return <p ref={ref} className={cn("text-[11px] font-bold text-red-700 dark:text-red-500 animate-in fade-in-50", className)} {...props}>⚠️ {body}</p>;
});

export { Form, FormItem, FormLabel, FormControl, FormDescription, FormMessage, FormField, useFormField };
