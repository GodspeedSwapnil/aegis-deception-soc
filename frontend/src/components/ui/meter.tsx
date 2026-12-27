/** Bar for a value from 0 to 1. */
export function Meter({ label, value, note }: { label: string; value: number; note: string }) {
  const percent = Math.round(value * 100);
  return (
    <div>
      <div className="flex items-baseline justify-between gap-4">
        <span className="font-medium">{label}</span>
        <span className="text-xl font-semibold tabular-nums">{percent}%</span>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
        className="mt-1 h-2.5 overflow-hidden rounded-r bg-raised"
      >
        <div className="h-full rounded-r bg-signal" style={{ width: `${percent}%` }} />
      </div>
      <p className="mt-1 text-sm text-mist">{note}</p>
    </div>
  );
}
