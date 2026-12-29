import type { ContainmentMode, TrapType, TrapHitEvent, IncidentSummary, TarpitTranscript } from "../lib/types.ts";
import { modeOf, type Policies } from "../lib/state.ts";
export const pages = [
  ["Overview","LayoutGrid"], ["Topology","Network"], ["Incidents","ShieldAlert"], ["Intelligence","ChartSpline"],
  ["Honey traps","Hexagon"], ["Tarpit sessions","MessagesSquare"], ["Forensics","FileText"],
] as const;
export const themes = [
  ["Ultraviolet","#b895ff","#8759ff"],["Midnight","#74caff","#397aff"],["Spectre","#70efcd","#10a789"],
  ["Solar Flare","#ffbf69","#ff712c"],["Crimson","#ff8caa","#ea3967"],["Obsidian","#f2f2f6","#9493a3"],
] as const;
export const defaults = { theme: 0, pixel: true, motion: "Full", density: "Comfortable", follow: true, name:"Aegis Team", seconds:true, grid:true };
export type Prefs = typeof defaults;
export const trapInfo: Record<TrapType,[string,string,string]> = {
  api_key: ["Honey API key","KeyRound","violet"],
  breadcrumb_file:["Breadcrumb file","FileLock2","sky"],
  decoy_endpoint:["Decoy endpoint","Waypoints","amber"],
  canary_record:["Canary record","Database","mint"],
};
export const modes: Record<ContainmentMode,[string,string,string]> = {
  MONITOR:["Monitor","Eye","sky"],TARPIT:["Tarpit","Orbit","violet"],HARD_BLOCK:["Blocked","ShieldBan","red"],
};
export const fmtTime=(s:string)=>new Date(s).toLocaleTimeString("en-GB",{hour12:false});
export function elapsed(s:number) {
  if(s<10)return s.toFixed(1)+"s";
  const rounded=Math.round(s);
  return rounded<60?rounded+"s":Math.floor(rounded/60)+"m "+rounded%60+"s";
}
export function history(events:TrapHitEvent[], slots=18, minutes=60, now=Date.now()) {
  const counts = Array<number>(slots).fill(0);
  const start=now-minutes*60000;
  for(const e of events){
    const t=Date.parse(e.occurred_at);
    if(t>=start && t<=now) counts[Math.min(slots-1,Math.floor((t-start)*slots/(now-start)))]++;
  }
  return counts;
}
export function incidentRows(items:IncidentSummary[],events:TrapHitEvent[],policies:Policies,transcripts:TarpitTranscript[]){
  const latest = new Map<string,TrapHitEvent>();
  for (const e of events) if(!latest.has(e.attacker.fingerprint_id))latest.set(e.attacker.fingerprint_id,e);
  const ids = new Set([...items.map(i=>i.fingerprint_id),...latest.keys(),...Object.keys(policies),...transcripts.map(t=>t.fingerprint_id)]);
  const summary=new Map(items.map(i=>[i.fingerprint_id,i]));
  const lastTurn=new Map<string,string>();
  for(const t of transcripts) {
    const time=t.turns.at(-1)?.at??t.started_at;
    if(!lastTurn.has(t.fingerprint_id)||Date.parse(lastTurn.get(t.fingerprint_id)!)<Date.parse(time))lastTurn.set(t.fingerprint_id,time);
  }
  return Array.from(ids,id=>{
    const item=summary.get(id), e=latest.get(id);
    const at=[item?.last_seen,e?.occurred_at,lastTurn.get(id),policies[id]?.created_at].filter((v):v is string=>!!v).sort((a,b)=>Date.parse(b)-Date.parse(a))[0];
    return {id,at,ip:e?.attacker.ip??item?.attacker_ip??"Unknown IP",mode:modeOf(policies,id),score:Math.max(item?.metrics.peak_threat_score??0,e?.threat_score??0),type:e?.trap_type??item?.metrics.trap_types[0],item,e};
  }).sort((a,b)=>Date.parse(b.at)-Date.parse(a.at));
}
export type Row=ReturnType<typeof incidentRows>[number];
