"use client";

/** All live data and actions. Console views subscribe via useSoc(). */
import {
  createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode,
} from "react";
import { ApiError, api } from "./api.ts";
import { coalesce } from "./coalesce.ts";
import {
  activePolicies, addEvent, addTranscript, edgesForEvent, edgesForTranscript, nextExpiry,
  policiesByFingerprint, setPolicy, type Policies,
} from "./state.ts";
import type {
  ContainmentMode, Health, HoneyToken, IncidentDossier, IncidentSummary, MintTrapInput,
  TarpitTranscript, TrapHitEvent,
} from "./types.ts";
import { useContainmentSocket, useEventsSocket, useTarpitSocket } from "./ws.ts";

const HEALTH_MS = 5_000;
const PULSE_MS = 3_000;
const INCIDENT_GAP_MS = 1_000;
const MAX_TIMEOUT_MS = 2 ** 31 - 1;

const text = (error: unknown) => (error instanceof Error ? error.message : String(error));

/** State that loads over REST and then follows a socket. */
function useFeed<Item, State>(
  load: () => Promise<Item[]>,
  build: (items: Item[]) => State,
  apply: (state: State, item: Item) => State,
) {
  const [state, setState] = useState<State>(() => build([]));
  const [error, setError] = useState<string | null>(null);
  const latest = useRef(0);
  const arrived = useRef<Item[] | null>(null); // messages received during a reload

  const push = useCallback((item: Item) => {
    arrived.current?.push(item);
    setState((current) => apply(current, item));
  }, [apply]);

  const sync = useCallback(async () => {
    const run = ++latest.current;
    const messages: Item[] = [];
    arrived.current = messages;
    try {
      const items = await load();
      if (run !== latest.current) return;
      setState(messages.reduce(apply, build(items)));
      setError(null);
    } catch (reason) {
      if (run === latest.current) setError(text(reason));
    } finally {
      if (run === latest.current) arrived.current = null;
    }
  }, [load, build, apply]);

  return { state, setState, error, push, sync };
}

const asIs = <T,>(items: T[]) => items;
const livePolicies = (items: Parameters<typeof policiesByFingerprint>[0]) =>
  activePolicies(policiesByFingerprint(items), Date.now());

/** Why the forensics panel may lag behind the backend. */
export type StaleReason = "reconnect" | "tarpit";

export interface DossierState {
  data: IncidentDossier | null;
  loading: boolean;
  /** The backend has no evidence for this fingerprint. */
  missing: boolean;
  error: string | null;
}
export const NO_DOSSIER: DossierState = { data: null, loading: false, missing: false, error: null };

function useSocData() {
  const events = useFeed(api.events, asIs<TrapHitEvent>, addEvent);
  const policies = useFeed(api.policies, livePolicies, setPolicy);
  const transcripts = useFeed(api.transcripts, asIs<TarpitTranscript>, addTranscript);

  const [health, setHealth] = useState<Health | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [traps, setTraps] = useState<HoneyToken[]>([]);
  const [trapsError, setTrapsError] = useState<string | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[] | null>(null);
  const [incidentsError, setIncidentsError] = useState<string | null>(null);
  const [forensicsStale, setForensicsStale] = useState<StaleReason | null>(null);
  const [reconnects, setReconnects] = useState(0);
  const [dossier, setDossier] = useState<DossierState>(NO_DOSSIER);
  const [chosen, select] = useState<string | null>(null);
  const [pulses, setPulses] = useState<Record<string, number>>({}); // edge ID: end time

  // Pick a default only from the current inventory, avoiding stale event snapshots.
  const firstSeen = incidents?.[0]?.fingerprint_id ?? null;
  useEffect(() => { if (!chosen && firstSeen) select(firstSeen); }, [chosen, firstSeen]);

  const selected = useRef<string | null>(null);
  const dossierRun = useRef(0);

  // --- Health: the only request that repeats on a timer. A reconnect checks again at once.
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    let stopped = false;
    async function check() {
      try {
        const result = await api.health();
        if (stopped) return;
        setHealth(result);
        setHealthError(null);
      } catch (reason) {
        if (stopped) return;
        setHealth(null);
        setHealthError(text(reason));
      }
      timer = setTimeout(check, HEALTH_MS);
    }
    void check();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [reconnects]);

  // --- Forensics: loads on mount, on request, and after an alert or containment message.
  const loadIncidents = useCallback(async () => {
    try {
      const items = await api.incidents();
      setIncidents(items);
      // An authoritative inventory after a restart may have lost the old selection.
      select(old => old && !items.some(i => i.fingerprint_id === old) ? null : old);
      setIncidentsError(null);
      setForensicsStale(null);
    } catch (reason) {
      setIncidentsError(text(reason));
    }
  }, []);

  const loadDossier = useCallback(async () => {
    const wanted = selected.current;
    const run = ++dossierRun.current;
    if (wanted === null) return;
    setDossier((current) => ({ ...current, loading: true }));
    let next: DossierState;
    try {
      next = { ...NO_DOSSIER, data: await api.incident(wanted) };
    } catch (reason) {
      const missing = reason instanceof ApiError && reason.status === 404;
      next = { ...NO_DOSSIER, missing, error: missing ? null : text(reason) };
    }
    if (run !== dossierRun.current) return; // a newer load has started
    setDossier((current) => (next.error && current.data?.fingerprint_id === wanted ? { ...next, data: current.data } : next));
  }, []);

  const [incidentTask] = useState(() => coalesce(loadIncidents, INCIDENT_GAP_MS));
  const [dossierTask] = useState(() => coalesce(loadDossier, INCIDENT_GAP_MS));
  useEffect(() => {
    incidentTask.trigger();
    return () => {
      incidentTask.cancel();
      dossierTask.cancel();
    };
  }, [incidentTask, dossierTask]);

  useEffect(() => {
    selected.current = chosen;
    setDossier(NO_DOSSIER);
    void loadDossier();
  }, [chosen, loadDossier]);

  const evidenceChanged = (fingerprintId: string) => {
    incidentTask.trigger();
    if (fingerprintId === selected.current) dossierTask.trigger();
  };

  // --- Traps
  const loadTraps = useCallback(async () => {
    try {
      setTraps(await api.traps());
      setTrapsError(null);
    } catch (reason) {
      setTrapsError(text(reason));
    }
  }, []);

  // --- Topology highlights
  const pulse = (edges: string[]) => {
    if (!edges.length) return;
    const until = Date.now() + PULSE_MS;
    setPulses((current) => ({ ...current, ...Object.fromEntries(edges.map((edge) => [edge, until])) }));
  };
  useEffect(() => {
    const ends = Object.values(pulses);
    if (!ends.length) return;
    const timer = setTimeout(() => {
      const now = Date.now();
      setPulses((current) => Object.fromEntries(Object.entries(current).filter(([, until]) => until > now)));
    }, Math.max(0, Math.min(...ends) - Date.now()) + 20);
    return () => clearTimeout(timer);
  }, [pulses]);

  // --- Live sockets. Each (re)connection reloads its feed, so nothing is missed.
  const opened = useRef(new Set<string>());
  const markOpen = (name: string) => {
    if (opened.current.has(name)) {
      setForensicsStale("reconnect");
      incidentTask.trigger();
      dossierTask.trigger();
      setReconnects((count) => count + 1);
    }
    opened.current.add(name);
  };
  const eventsStatus = useEventsSocket({
    onOpen: () => {
      markOpen("events");
      void events.sync();
      void loadTraps();
    },
    onMessage: (event) => {
      events.push(event);
      pulse(edgesForEvent(event));
      evidenceChanged(event.attacker.fingerprint_id);
    },
  });
  const tarpitStatus = useTarpitSocket({
    onOpen: () => { markOpen("tarpit"); void transcripts.sync(); },
    onMessage: (transcript) => {
      transcripts.push(transcript);
      pulse(edgesForTranscript(transcript, events.state));
      evidenceChanged(transcript.fingerprint_id);
      if (transcript.fingerprint_id === selected.current) setForensicsStale((now) => now ?? "tarpit");
    },
  });
  const containmentStatus = useContainmentSocket({
    onOpen: () => {
      markOpen("containment");
      void policies.sync();
    },
    onMessage: (policy) => {
      policies.push(policy);
      evidenceChanged(policy.fingerprint_id);
    },
  });

  // --- Expiry: the backend sends no message, so drop the policy here and reload once.
  const { setState: setPolicies, sync: syncPolicies } = policies;
  const { sync: syncTranscripts } = transcripts;
  const expiry = nextExpiry(policies.state);
  useEffect(() => {
    if (expiry === null) return;
    const wait = Math.min(Math.max(0, expiry - Date.now()) + 50, MAX_TIMEOUT_MS);
    const timer = setTimeout(async () => {
      setPolicies((current) => activePolicies(current, Date.now()));
      if (Date.now() < expiry) return;
      await syncPolicies(); // also makes the backend close the transcript
      await syncTranscripts();
      incidentTask.trigger();
      dossierTask.trigger();
    }, wait);
    return () => clearTimeout(timer);
  }, [expiry, setPolicies, syncPolicies, syncTranscripts, incidentTask, dossierTask]);

  // --- Actions. They reject with a readable message.
  const afterPolicyChange = async () => {
    if (containmentStatus !== "open") await syncPolicies(); // no message will arrive
  };
  const contain = async (fingerprintId: string, mode: ContainmentMode, durationMs: number | null) => {
    const confirmed = await api.setPolicy({
      fingerprint_id: fingerprintId,
      mode,
      reason: `Set to ${mode} from the SOC dashboard`,
      expires_at: durationMs === null ? null : new Date(Date.now() + durationMs).toISOString(),
    });
    policies.push(confirmed);
    evidenceChanged(fingerprintId);
    await afterPolicyChange();
  };
  const release = async (fingerprintId: string) => {
    try {
      policies.push(await api.releasePolicy(fingerprintId));
    } catch (reason) {
      if (!(reason instanceof ApiError && reason.status === 404)) throw reason;
      await syncPolicies(); // already released or expired
    }
    evidenceChanged(fingerprintId);
    await afterPolicyChange();
  };
  const mintTrap = async (input: MintTrapInput) => {
    const token = await api.mintTrap(input);
    await loadTraps();
    return token;
  };
  const deactivateTrap = async (tokenId: string) => {
    await api.deactivateTrap(tokenId);
    await loadTraps();
  };
  const refreshForensics = () => {
    incidentTask.trigger();
    void loadDossier();
  };

  return {
    health, healthError,
    sockets: { events: eventsStatus, tarpit: tarpitStatus, containment: containmentStatus },
    events: events.state, eventsError: events.error,
    policies: policies.state as Policies, policiesError: policies.error,
    transcripts: transcripts.state, transcriptsError: transcripts.error,
    traps, trapsError,
    incidents, incidentsError, forensicsStale, dossier,
    selected: chosen, select, pulses,
    contain, release, mintTrap, deactivateTrap, refreshForensics, getDossier: api.incident,
    reload: () => {
      void events.sync(); void policies.sync(); void transcripts.sync();
      void loadTraps(); refreshForensics();
    },
  };
}

export type Soc = ReturnType<typeof useSocData>;
export const SocContext = createContext<Soc | null>(null);

export function SocProvider({ children }: { children: ReactNode }) {
  return <SocContext value={useSocData()}>{children}</SocContext>;
}

export function useSoc() {
  const soc = useContext(SocContext);
  if (!soc) throw new Error("useSoc needs a SocProvider above it");
  return soc;
}
