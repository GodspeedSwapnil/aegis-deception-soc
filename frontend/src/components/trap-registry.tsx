"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { TRAP_TYPES } from "@/lib/state";
import type { HoneyToken, MintTrapInput, TrapType } from "@/lib/types";
import { Button } from "./ui/button";
import { TRAP_LABEL } from "./ui/format";
import { ErrorNote } from "./ui/panel";
import { useAction } from "./ui/use-action";

const FIELD = "mt-1 w-full rounded border border-line bg-raised px-3 py-2 text-base text-ink placeholder:text-mist/80";

interface TrapRegistryProps {
  open: boolean;
  traps: HoneyToken[];
  error: string | null;
  onClose: () => void;
  onMint: (input: MintTrapInput) => Promise<HoneyToken>;
  onDeactivate: (tokenId: string) => Promise<void>;
}

function MintForm({ onMint }: Pick<TrapRegistryProps, "onMint">) {
  const { run, pending, error } = useAction();
  const [minted, setMinted] = useState<HoneyToken | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const field = (name: string) => String(new FormData(form).get(name) ?? "").trim();
    const value = field("value");
    const input: MintTrapInput = {
      type: field("type") as TrapType, label: field("label"), placement: field("placement"), ...(value && { value }),
    };
    setMinted(null);
    if (await run(async () => setMinted(await onMint(input)))) form.reset();
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <h3 className="text-lg font-semibold">Mint a trap</h3>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="text-sm text-mist">
          Type
          <select name="type" className={FIELD}>
            {TRAP_TYPES.map((type) => <option key={type} value={type}>{TRAP_LABEL[type]}</option>)}
          </select>
        </label>
        <label className="text-sm text-mist">
          Label
          <input name="label" required pattern=".*\S.*" placeholder="Legacy payout key" className={FIELD} />
        </label>
        <label className="text-sm text-mist">
          Where you will plant it
          <input name="placement" required pattern=".*\S.*" placeholder="Old CI config" className={FIELD} />
        </label>
        <label className="text-sm text-mist">
          Value (optional)
          <input name="value" autoComplete="off" placeholder="Generated if left empty" className={`${FIELD} font-mono`} />
        </label>
      </div>
      {error && <p role="alert" className="text-block">{error}</p>}
      <div className="flex flex-wrap items-center gap-4">
        <button
          type="submit"
          disabled={pending}
          className="cursor-pointer rounded bg-signal px-4 py-2 font-semibold text-abyss disabled:opacity-50"
        >
          Mint trap
        </button>
        {minted && <p role="status">Minted <span className="font-mono text-sm break-all">{minted.value}</span></p>}
      </div>
    </form>
  );
}

function TrapRow({ trap, onDeactivate }: { trap: HoneyToken } & Pick<TrapRegistryProps, "onDeactivate">) {
  const { run, pending, error } = useAction();
  const [asking, setAsking] = useState(false);
  return (
    <li className="py-3">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="font-medium">{trap.label}</p>
          <p className="font-mono text-sm break-all">{trap.value}</p>
          <p className="text-sm text-mist">{TRAP_LABEL[trap.type]}. {trap.placement}</p>
        </div>
        {!trap.active ? (
          <span className="text-sm text-mist">Inactive</span>
        ) : asking ? (
          <div className="flex shrink-0 gap-2">
            <Button autoFocus disabled={pending} className="border-block" onClick={() => run(() => onDeactivate(trap.id))}>
              Confirm
            </Button>
            <Button onClick={() => setAsking(false)}>Keep</Button>
          </div>
        ) : (
          <Button className="shrink-0" aria-label={`Deactivate ${trap.label}`} onClick={() => setAsking(true)}>
            Deactivate
          </Button>
        )}
      </div>
      {error && <p role="alert" className="mt-1 text-sm text-block">{error}</p>}
    </li>
  );
}

export function TrapRegistry({ open, traps, error, onClose, onMint, onDeactivate }: TrapRegistryProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (open) dialog.current?.showModal();
    else dialog.current?.close();
  }, [open]);

  const active = traps.filter((trap) => trap.active);
  const inactive = traps.filter((trap) => !trap.active);
  return (
    <dialog
      ref={dialog}
      onClose={onClose}
      onClick={(event) => event.target === event.currentTarget && onClose()}
      aria-label="Honey traps"
      className="my-0 mr-0 ml-auto h-dvh max-h-none w-full max-w-2xl bg-hull text-ink backdrop:bg-abyss/70"
    >
      <div className="min-h-full space-y-6 p-6">
        <div className="flex items-center justify-between">
          <h2 className="text-2xl font-bold">Honey traps</h2>
          <Button onClick={onClose}>Close</Button>
        </div>
        <MintForm onMint={onMint} />
        <ErrorNote>{error}</ErrorNote>
        <section>
          <h3 className="text-lg font-semibold">Active traps ({active.length})</h3>
          <ul className="divide-y divide-line">
            {active.map((trap) => <TrapRow key={trap.id} trap={trap} onDeactivate={onDeactivate} />)}
          </ul>
        </section>
        {inactive.length > 0 && (
          <section>
            <h3 className="text-lg font-semibold">Inactive traps ({inactive.length})</h3>
            <ul className="divide-y divide-line">
              {inactive.map((trap) => <TrapRow key={trap.id} trap={trap} onDeactivate={onDeactivate} />)}
            </ul>
          </section>
        )}
      </div>
    </dialog>
  );
}
