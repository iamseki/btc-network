export type ChartDataRow = { label: string; value: number; color?: string };

export function ChartDataTable({ title, rows }: { title: string; rows: ChartDataRow[] }) {
  return (
    <details className="mt-3 border-t border-border pt-2 text-xs">
      <summary aria-label={`View ${title} data`} className="min-h-11 cursor-pointer content-center font-mono text-muted-foreground hover:text-foreground">
        View chart data
      </summary>
      <table className="w-full text-left">
        <caption className="sr-only">{title} data</caption>
        <thead>
          <tr className="border-b border-border text-muted-foreground">
            <th scope="col" className="py-2 font-normal">Category</th>
            <th scope="col" className="py-2 text-right font-normal">Nodes</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={`${index}-${row.label}`} className="border-b border-border">
              <th scope="row" className="py-2 pr-3 font-normal [overflow-wrap:anywhere]">
                {row.color ? (
                  <span aria-hidden="true" className="mr-2 inline-block size-2" style={{ backgroundColor: row.color }} />
                ) : null}
                {row.label}
              </th>
              <td className="py-2 text-right font-mono tabular-nums">{row.value.toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}
