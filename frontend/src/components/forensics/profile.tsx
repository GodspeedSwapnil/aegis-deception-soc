import type { BehaviorProfile } from "@/lib/types";
import { Meter } from "../ui/meter";

export function Profile({ behavior }: { behavior: BehaviorProfile }) {
  return (
    <div className="space-y-4">
      <p className="text-2xl font-semibold">{behavior.archetype}</p>
      <div className="grid gap-6 xl:grid-cols-2">
        <Meter
          label="Confidence"
          value={behavior.confidence}
          note="Fit to synthetic behavior profiles, not measured accuracy."
        />
        <Meter
          label="Anomaly score"
          value={behavior.anomaly_score}
          note="Share of reference sessions that look more ordinary."
        />
      </div>
      <div>
        <h4 className="font-semibold">Why the model decided this</h4>
        <ul className="mt-1 list-disc space-y-1 pl-5">
          {behavior.top_signals.map((signal) => <li key={signal}>{signal}</li>)}
        </ul>
      </div>
    </div>
  );
}
