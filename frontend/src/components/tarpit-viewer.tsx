"use client";

import { useEffect, useRef, useState } from "react";
import { displayText, transcriptOrigin } from "@/lib/state";
import type { ContainmentMode, TarpitTranscript, TarpitTurn, TrapHitEvent } from "@/lib/types";
import { TRAP_LABEL, clockTime } from "./ui/format";
import { Empty, ErrorNote, Panel } from "./ui/panel";

function originText(transcript: TarpitTranscript, events: TrapHitEvent[]): string {
  const origin = transcriptOrigin(transcript, events);
  switch (origin.kind) {
    case "hit": return `Opened after: ${TRAP_LABEL[origin.event.trap_type]}, ${clockTime(origin.event.occurred_at)}`;
    case "hit_unloaded": return "Opened by a trap hit that is no longer in the alert history";
    case "manual": return "Manual tarpit, no trap hit";
    case "unknown": return `Opened by ${displayText(transcript.event_id)}`;
  }
}

/** Decoy replies are usually JSON on one line. */
function readable({ role, content }: TarpitTurn): string {
  if (role === "tarpit") {
    try {
      return displayText(JSON.stringify(JSON.parse(content), null, 2));
    } catch {
      // not JSON: show it as it is
    }
  }
  return displayText(content);
}

function Turn({ turn }: { turn: TarpitTurn }) {
  const attacker = turn.role === "attacker";
  return (
    <li className={`flex max-w-[88%] flex-col ${attacker ? "self-start" : "items-end self-end"}`}>
      <p className="mb-1 text-sm text-mist">
        <span className="font-semibold text-ink">{attacker ? "Attacker" : "Decoy reply"}</span>
        {turn.source && ` from ${turn.source === "llm" ? "AI model" : "offline cache"}`}
        <time dateTime={turn.at} className="ml-2 tabular-nums">{clockTime(turn.at)}</time>
      </p>
      <pre
        tabIndex={0}
        className={`max-h-52 max-w-full overflow-auto rounded-lg px-3 py-2 font-mono text-sm break-words whitespace-pre-wrap ${attacker ? "rounded-tl-none bg-raised" : "rounded-tr-none border border-tarpit/60 bg-tarpit/10"}`}
      >
        {readable(turn)}
      </pre>
    </li>
  );
}

interface TarpitViewerProps {
  transcripts: TarpitTranscript[];
  events: TrapHitEvent[];
  error: string | null;
  selected: string | null;
  mode: ContainmentMode;
}

export function TarpitViewer({ transcripts, events, error, selected, mode }: TarpitViewerProps) {
  const sessions = transcripts.filter((transcript) => transcript.fingerprint_id === selected);
  const [picked, setPicked] = useState<string | null>(null);
  const transcript = sessions.find((session) => session.id === picked) ?? sessions[0];
  // An expired policy closes the session at the attacker's next request, or at the next reload.
  const open = transcript && transcript.ended_at === null && mode === "TARPIT";

  const list = useRef<HTMLOListElement>(null);
  const following = useRef(true);
  const lastTurn = transcript?.turns.at(-1)?.at;
  useEffect(() => {
    following.current = true;
  }, [transcript?.id]);
  useEffect(() => {
    if (following.current && list.current) list.current.scrollTop = list.current.scrollHeight;
  }, [transcript?.id, lastTurn]);

  return (
    <Panel
      title="Tarpit conversation"
      className="h-[520px] lg:h-auto"
      actions={sessions.length > 1 && (
        <select
          aria-label="Tarpit session"
          value={transcript.id}
          onChange={(event) => setPicked(event.target.value)}
          className="rounded border border-line bg-raised px-2 py-1 text-sm"
        >
          {sessions.map((session) => (
            <option key={session.id} value={session.id}>
              {clockTime(session.started_at)}, {session.turns.length} turns
            </option>
          ))}
        </select>
      )}
    >
      <ErrorNote>{error}</ErrorNote>
      {transcript ? (
        <>
          <p className="flex flex-wrap justify-between gap-x-4 border-b border-line px-4 pb-2 text-sm text-mist">
            <span>{originText(transcript, events)}</span>
            <span className={open ? "font-semibold text-tarpit" : ""}>
              {open ? "Session open" : transcript.ended_at ? `Closed ${clockTime(transcript.ended_at)}` : "Session closed"}
            </span>
          </p>
          <ol
            ref={list}
            onScroll={({ currentTarget: box }) => {
              following.current = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
            }}
            className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4"
          >
            {transcript.turns.map((turn, index) => <Turn key={`${turn.at}-${index}`} turn={turn} />)}
          </ol>
        </>
      ) : (
        <Empty>
          {selected
            ? "This attacker has no tarpit session. Set Tarpit in the containment panel, and their next request appears here."
            : "Select an attacker to read their exchange with the decoys."}
        </Empty>
      )}
    </Panel>
  );
}
