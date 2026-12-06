import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

import { PixelIcon } from "@/components/ui/pixel-icon";

import "./combobox.css";

type ComboboxOption = { value: string; label: string };

/** Compact select-only popup adapted from 8bitcn's ComboBox treatment. */
export function Combobox({ label, options, value, onValueChange, disabled = false, variant = "default" }: {
  label: string;
  options: readonly ComboboxOption[];
  value: string;
  onValueChange: (value: string) => void;
  disabled?: boolean;
  variant?: "default" | "subtle";
}) {
  const id = useId();
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popupRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const [position, setPosition] = useState<{ top: number; left: number; width: number } | null>(null);
  const visible = open && !disabled;
  const selected = options.find((option) => option.value === value);

  function close(restoreFocus = false) {
    setOpen(false);
    if (restoreFocus) triggerRef.current?.focus();
  }

  function show() {
    setActiveIndex(Math.max(0, options.findIndex((option) => option.value === value)));
    setPosition(null);
    setOpen(true);
    triggerRef.current?.focus({ preventScroll: true });
  }

  function choose(option: ComboboxOption) {
    onValueChange(option.value);
    close(true);
  }

  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  useLayoutEffect(() => {
    if (!visible) return;
    function reposition() {
      const trigger = triggerRef.current?.getBoundingClientRect();
      const popup = popupRef.current;
      if (!trigger || !popup) return;
      const width = Math.min(variant === "subtle" ? 96 : 188, window.innerWidth - 24);
      const centeredLeft = trigger.left + (trigger.width - width) / 2;
      const left = Math.max(12, Math.min(centeredLeft, window.innerWidth - width - 12));
      const height = popup.getBoundingClientRect().height;
      const below = trigger.bottom + 8;
      const top = below + height <= window.innerHeight - 12
        ? below
        : Math.max(12, trigger.top - height - 8);
      setPosition({ top, left, width });
    }
    function dismiss(event: PointerEvent) {
      const target = event.target as Node;
      if (!triggerRef.current?.contains(target) && !popupRef.current?.contains(target)) setOpen(false);
    }
    reposition();
    window.addEventListener("resize", reposition);
    window.addEventListener("scroll", reposition, true);
    document.addEventListener("pointerdown", dismiss);
    return () => {
      window.removeEventListener("resize", reposition);
      window.removeEventListener("scroll", reposition, true);
      document.removeEventListener("pointerdown", dismiss);
    };
  }, [visible, options.length, variant]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-label={label}
        aria-expanded={visible}
        aria-controls={`${id}-list`}
        aria-haspopup="listbox"
        aria-activedescendant={visible && options[activeIndex] ? `${id}-option-${activeIndex}` : undefined}
        disabled={disabled}
        className="retro-combobox-trigger"
        data-variant={variant}
        onClick={() => visible ? close() : show()}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            if (!visible) show();
            else setActiveIndex((index) => event.key === "ArrowDown"
              ? Math.min(index + 1, options.length - 1)
              : Math.max(0, index - 1));
          } else if (visible && (event.key === "Enter" || event.key === " ")) {
            event.preventDefault();
            if (options[activeIndex]) choose(options[activeIndex]);
          } else if (visible && event.key === "Escape") {
            event.preventDefault();
            close(true);
          } else if (visible && (event.key === "Home" || event.key === "End")) {
            event.preventDefault();
            setActiveIndex(event.key === "Home" ? 0 : options.length - 1);
          } else if (event.key === "Tab") {
            close();
          }
        }}
      >
        <span>{selected?.label ?? "Choose view"}</span>
        <PixelIcon name="chevronsUpDown" className="size-4 shrink-0" />
      </button>
      {visible ? createPortal(
        <div ref={popupRef} className="retro-combobox-popup" data-variant={variant} style={{ ...position, visibility: position ? "visible" : "hidden" }}>
          <div id={`${id}-list`} role="listbox" aria-label={`${label} options`} className="retro-combobox-options">
            {options.map((option, index) => (
              <div
                id={`${id}-option-${index}`}
                key={option.value}
                role="option"
                aria-selected={option.value === value}
                data-active={index === activeIndex}
                onPointerMove={() => setActiveIndex(index)}
                onPointerDown={(event) => event.preventDefault()}
                onClick={() => choose(option)}
              >
                <PixelIcon name="check" className={`size-4 shrink-0 text-primary ${option.value === value ? "" : "invisible"}`} />
                {option.label}
              </div>
            ))}
          </div>
        </div>, document.body,
      ) : null}
    </>
  );
}
