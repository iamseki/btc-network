import { useEffect, useRef, type MouseEvent } from "react";

import "./activation-shine.css";

/** Native clicks cover mouse, touch and keyboard without duplicating icon feedback. */
export function useActivationShine() {
  const active = useRef(new Map<HTMLElement, ReturnType<typeof setTimeout>>());

  function clear(control: HTMLElement) {
    clearTimeout(active.current.get(control));
    active.current.delete(control);
    control.removeAttribute("data-activation-shine");
  }

  useEffect(() => {
    const motion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
    const clearAll = () => {
      for (const control of active.current.keys()) clear(control);
    };
    motion?.addEventListener("change", clearAll);
    return () => {
      motion?.removeEventListener("change", clearAll);
      clearAll();
    };
  }, []);

  return function onClickCapture(event: MouseEvent<HTMLElement>) {
    if (!(event.target instanceof Element)) return;
    const control = event.target.closest<HTMLElement>("button, a[data-slot='button'], a[data-activation-shine-control]");
    if (!control || control.matches(":disabled, [aria-disabled='true']") || control.closest("[data-activation-shine='off']")) return;
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return;

    const running = control.getAnimations?.({ subtree: true }).find(animation =>
      "animationName" in animation && animation.animationName === "activation-shine",
    );
    clearTimeout(active.current.get(control));
    if (running) {
      running.currentTime = 0;
    } else {
      control.removeAttribute("data-activation-shine");
      // Flush a cancelled/finished pass before starting another one.
      control.getAnimations?.({ subtree: true });
      control.setAttribute("data-activation-shine", "active");
    }
    // Also cleans controls removed by navigation before their CSS animation ends.
    active.current.set(control, setTimeout(() => clear(control), 700));
  };
}
