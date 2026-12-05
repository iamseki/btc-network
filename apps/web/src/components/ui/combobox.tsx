import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

import { PixelIcon } from "@/components/ui/pixel-icon";

import "./combobox.css";

type ComboboxOption = { value: string; label: string };

/** Searchable popup adapted from 8bitcn's ComboBox example, using local primitives. */
export function Combobox({ label, options, value, onValueChange, disabled = false }: {
  label: string;
  options: readonly ComboboxOption[];
  value: string;
  onValueChange: (value: string) => void;
  disabled?: boolean;
}) {
  const id = useId();
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popupRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [position, setPosition] = useState<{ top: number; left: number; width: number } | null>(null);
  const visible = open && !disabled;
  const positioned = position !== null;
  const filtered = options.filter((option) => option.label.toLowerCase().includes(query.trim().toLowerCase()));
  const selected = options.find((option) => option.value === value);

  function close(restoreFocus = false) {
    setOpen(false);
    if (restoreFocus) triggerRef.current?.focus();
  }

  function show() {
    setQuery("");
    setActiveIndex(Math.max(0, options.findIndex((option) => option.value === value)));
    setPosition(null);
    setOpen(true);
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
      const width = Math.min(264, window.innerWidth - 24);
      const left = Math.max(12, Math.min(trigger.right - width, window.innerWidth - width - 12));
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
  }, [visible, filtered.length]);

  useLayoutEffect(() => {
    if (visible && positioned) searchRef.current?.focus();
  }, [visible, positioned]);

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
        disabled={disabled}
        className="retro-combobox-trigger"
        onClick={() => visible ? close() : show()}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            show();
          }
        }}
      >
        <span>{selected?.label ?? "Choose view"}</span>
        <PixelIcon name="chevronsUpDown" className="size-4 shrink-0 text-platinum" />
      </button>
      {visible ? createPortal(
        <div ref={popupRef} className="retro-combobox-popup" style={{ ...position, visibility: position ? "visible" : "hidden" }}>
          <div className="retro-combobox-search">
            <PixelIcon name="search" className="size-4 shrink-0 text-platinum" />
            <input
              ref={searchRef}
              role="combobox"
              aria-label={`Search ${label.toLowerCase()}s`}
              aria-autocomplete="list"
              aria-expanded="true"
              aria-controls={`${id}-list`}
              aria-activedescendant={filtered[activeIndex] ? `${id}-option-${activeIndex}` : undefined}
              placeholder="Find a view…"
              value={query}
              onChange={(event) => { setQuery(event.target.value); setActiveIndex(0); }}
              onKeyDown={(event) => {
                if (event.key === "Escape") { event.preventDefault(); close(true); }
                else if (event.key === "Tab") {
                  if (event.shiftKey) event.preventDefault();
                  close(true);
                } else if (event.key === "ArrowDown") {
                  event.preventDefault();
                  setActiveIndex((index) => Math.min(index + 1, filtered.length - 1));
                } else if (event.key === "ArrowUp") {
                  event.preventDefault();
                  setActiveIndex((index) => Math.max(0, index - 1));
                } else if (event.key === "Enter") {
                  event.preventDefault();
                  if (filtered[activeIndex]) choose(filtered[activeIndex]);
                }
              }}
            />
          </div>
          <div id={`${id}-list`} role="listbox" aria-label={`${label} options`} className="retro-combobox-options">
            {filtered.map((option, index) => (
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
          {filtered.length === 0 ? <p role="status" className="retro-combobox-empty">No matching views.</p> : null}
        </div>, document.body,
      ) : null}
    </>
  );
}
