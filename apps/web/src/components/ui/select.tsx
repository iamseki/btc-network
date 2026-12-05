import { forwardRef, type SelectHTMLAttributes } from "react";

import { PixelIcon } from "@/components/ui/pixel-icon";
import { cn } from "@/lib/utils";

/** 8bitcn-inspired selector with native keyboard and mobile picker behavior. */
export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  ({ className, children, ...props }, ref) => (
    <div className="relative">
      <select
        ref={ref}
        data-slot="select"
        className={cn(
          "min-h-11 w-full cursor-pointer appearance-none rounded-lg border border-primary/50 bg-card py-3 pr-12 pl-3 font-display text-[10px] leading-5 text-platinum shadow-[0_3px_0_#050505,inset_0_1px_0_#ffffff0d] outline-none transition-colors hover:border-primary focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-default disabled:opacity-50",
          className,
        )}
        {...props}
      >
        {children}
      </select>
      <PixelIcon name="chevronRight" className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 rotate-90 text-primary" />
    </div>
  ),
);
Select.displayName = "Select";
