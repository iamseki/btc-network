import { useState } from "react";

import type { PeerAddress } from "@/lib/api/types";

import { Button } from "@/components/ui/button";
import { Combobox } from "@/components/ui/combobox";
import { PixelIcon } from "@/components/ui/pixel-icon";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;
const DEFAULT_PAGE_SIZE = 10;
const DEFAULT_SORT_COLUMN = "address";
const DEFAULT_SORT_DIRECTION = "asc";

type SortColumn = "network" | "address" | "port";
type SortDirection = "asc" | "desc";

export type PeerAddressTableProps = {
  addresses: PeerAddress[];
};

export function PeerAddressTable({ addresses }: PeerAddressTableProps) {
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [currentPage, setCurrentPage] = useState(1);
  const [sortColumn, setSortColumn] = useState<SortColumn>(DEFAULT_SORT_COLUMN);
  const [sortDirection, setSortDirection] = useState<SortDirection>(DEFAULT_SORT_DIRECTION);

  const sortedAddresses = [...addresses].sort((left, right) => {
    const comparison = comparePeerAddresses(left, right, sortColumn);
    return sortDirection === "asc" ? comparison : comparison * -1;
  });

  const totalPages = Math.max(1, Math.ceil(sortedAddresses.length / pageSize));
  const safeCurrentPage = Math.min(currentPage, totalPages);
  const startIndex = (safeCurrentPage - 1) * pageSize;
  const paginatedAddresses = sortedAddresses.slice(startIndex, startIndex + pageSize);
  const rangeStart = sortedAddresses.length === 0 ? 0 : startIndex + 1;
  const rangeEnd = sortedAddresses.length === 0 ? 0 : startIndex + paginatedAddresses.length;

  function toggleSort(column: SortColumn) {
    setSortDirection(sortColumn === column && sortDirection === "asc" ? "desc" : "asc");
    setSortColumn(column);
    setCurrentPage(1);
  }

  return (
    <div className="peer-address-directory min-w-0 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="font-mono text-xs tabular-nums text-muted-foreground">Showing {rangeStart}-{rangeEnd} of {sortedAddresses.length}</p>
        <p className="font-mono text-xs tabular-nums text-muted-foreground">Page {safeCurrentPage} of {totalPages}</p>
      </div>

      {addresses.length === 0 ? (
        <p role="status" className="text-sm text-muted-foreground">No peer addresses yet.</p>
      ) : (
        <div role="region" aria-label="Peer address directory" tabIndex={0} className="panel-scrollbar max-h-[26rem] overflow-auto">
          <Table className="table-fixed">
            <caption className="sr-only">Discovered peer addresses</caption>
            <TableHeader className="sticky top-0 z-10 bg-background/95">
              <tr>
                {(["network", "address", "port"] as const).map(column => (
                  <TableHead key={column} className={column === "network" ? "w-28" : column === "port" ? "w-20" : undefined} aria-sort={sortColumn === column ? sortDirection === "asc" ? "ascending" : "descending" : "none"}>
                    <SortHeader column={column} label={column === "network" ? "Network" : column === "address" ? "Address" : "Port"} activeColumn={sortColumn} direction={sortDirection} onToggle={toggleSort} />
                  </TableHead>
                ))}
              </tr>
            </TableHeader>
            <TableBody>
              {paginatedAddresses.map(entry => (
                <TableRow key={`${entry.network}-${entry.address}-${entry.port}`}>
                  <TableCell className="text-muted-foreground">{entry.network}</TableCell>
                  <TableCell className="break-all font-mono text-platinum">{entry.address}</TableCell>
                  <TableCell className="font-mono text-platinum">{entry.port}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <nav aria-label="Peer address pages" className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs text-muted-foreground">Rows</span>
          <Combobox variant="subtle" label="Rows per page" options={PAGE_SIZE_OPTIONS.map(option => ({ value: String(option), label: String(option) }))} value={String(pageSize)} onValueChange={value => { setPageSize(Number(value)); setCurrentPage(1); }} />
        </div>
        <div className="flex items-center gap-2">
          <Button type="button" variant="ghost" size="icon" aria-label="Previous page" onClick={() => setCurrentPage(page => Math.max(1, page - 1))} disabled={safeCurrentPage === 1}>
            <PixelIcon name="chevronLeft" className="size-4" />
          </Button>
          <Button type="button" variant="secondary" size="icon" aria-label="Next page" onClick={() => setCurrentPage(page => Math.min(totalPages, page + 1))} disabled={safeCurrentPage === totalPages}>
            <PixelIcon name="chevronRight" className="size-4" />
          </Button>
        </div>
      </nav>
    </div>
  );
}

type SortHeaderProps = {
  column: SortColumn;
  label: string;
  activeColumn: SortColumn;
  direction: SortDirection;
  onToggle: (column: SortColumn) => void;
};

function SortHeader({ column, label, activeColumn, direction, onToggle }: SortHeaderProps) {
  const isActive = activeColumn === column;

  return (
    <button
      type="button"
      className="peer-address-sort inline-flex min-h-11 cursor-pointer items-center gap-2 text-left text-inherit transition-colors hover:text-foreground"
      onClick={() => onToggle(column)}
      aria-label={`Sort by ${label}`}
    >
      <span>{label}</span>
      <PixelIcon name={isActive ? "chevronRight" : "chevronsUpDown"} className={`size-3 shrink-0 ${isActive ? direction === "asc" ? "-rotate-90 text-primary" : "rotate-90 text-primary" : "text-platinum"}`} />
    </button>
  );
}

function comparePeerAddresses(
  left: PeerAddress,
  right: PeerAddress,
  column: SortColumn,
): number {
  if (column === "port") {
    return left.port - right.port;
  }

  return left[column].localeCompare(right[column]);
}
