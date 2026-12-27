import type { Technique } from "@/lib/types";

export function MitreTable({ techniques }: { techniques: Technique[] }) {
  if (!techniques.length) return <p className="text-mist">No techniques: this fingerprint has no recorded trap hit.</p>;
  return (
    <table className="w-full text-left">
      <thead className="text-sm text-mist">
        <tr className="border-b border-line">
          <th className="py-1 pr-4 font-medium">ID</th>
          <th className="py-1 pr-4 font-medium">Tactic</th>
          <th className="py-1 font-medium">Technique</th>
        </tr>
      </thead>
      <tbody>
        {techniques.map((technique) => (
          <tr key={technique.id} className="border-b border-line/60 align-top">
            <td className="py-2 pr-4 font-mono text-sm">{technique.id}</td>
            <td className="py-2 pr-4">{technique.tactic}</td>
            <td className="py-2">
              <span className="font-medium">{technique.name}</span>
              <span className="block text-sm text-mist">{technique.explanation}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
