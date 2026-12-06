import { PixelIcon } from "@/components/ui/pixel-icon";

import "./peer-request-progress.css";

export function PeerRequestProgress({ label, message }: { label: string; message: string }) {
  return (
    <div className="peer-request-progress space-y-3">
      <div role="progressbar" aria-label={label} className="flex max-w-md items-center gap-4">
        <PixelIcon name="terminal" className="size-6 shrink-0 text-platinum" />
        <div className="peer-request-progress-lane" aria-hidden="true">
          <span className="peer-request-progress-packet" />
        </div>
        <PixelIcon name="antenna" className="size-6 shrink-0 text-platinum" />
      </div>
      <p className="text-sm leading-6 text-muted-foreground">{message}</p>
    </div>
  );
}
