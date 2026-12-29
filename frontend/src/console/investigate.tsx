"use client";
import { useState, useEffect, useRef } from "react";
import { Countdown } from "../components/ui/countdown";
import { useSoc } from "../lib/soc-data";
import { displayText, modeOf, transcriptOrigin } from "../lib/state";
import type { ContainmentMode, IncidentDossier, TarpitTranscript, TimelineEntry } from "../lib/types";
import { I, Status, Score, Empty, Dialog, IconButton, useAction } from "./ui";
import { fmtTime, elapsed, modes, trapInfo, type Row } from "./model";

export const tabs=["Profile","Transcript","Timeline","MITRE","Response"] as const;
export type Tab=typeof tabs[number];
export function Transcript({t}:{t:TarpitTranscript}){
  const {events,policies}=useSoc();
  const ref=useRef<HTMLDivElement>(null),follow=useRef(true);
  useEffect(()=>{follow.current=true},[t.id]);
  useEffect(()=>{if(follow.current&&ref.current)ref.current.scrollTop=ref.current.scrollHeight},[t.id,t.turns.at(-1)?.at]);
  const origin=transcriptOrigin(t,events);
  const active=!t.ended_at&&modeOf(policies,t.fingerprint_id)==="TARPIT";
  return <div className="conversation">
    <div className="between"><strong>{origin.kind==="hit"?trapInfo[origin.event.trap_type][0]:origin.kind==="manual"?"Manual diversion":"Session record"}</strong>
    <small>{fmtTime(t.started_at)} · {active?"Open":"Closed"} · {t.turns.length} turns</small></div>
    <div className="turns" tabIndex={0} ref={ref} onScroll={e=>{const n=e.currentTarget;follow.current=n.scrollHeight-n.clientHeight-n.scrollTop<45}}>
    {!t.turns.length&&<Empty>Waiting for the first request.</Empty>}
    {t.turns.map((turn,i)=>{
      const human=turn.role==="attacker";
      let body=turn.content;
      if(!human)try{body=JSON.stringify(JSON.parse(turn.content),null,2)}catch{}
      return <div key={turn.at+i} className={human?"request":"reply"}>
        <div className="rowtext"><I n={human?"Fingerprint":"Bot"} s={15}/>{human?"Client request":turn.source==="llm"?"AI reply":turn.source==="cache"?"Cached reply":"Decoy"}<time>{fmtTime(turn.at)}</time></div>
        <pre tabIndex={0}>{displayText(body)}</pre></div>
    })}</div>
  </div>
}
export function Sessions({rows,open}:{rows:Row[];open:(id:string)=>void}){
  const soc=useSoc();
  const [id,set]=useState("");
  const sorted=[...soc.transcripts].sort((a,b)=>Date.parse(b.turns.at(-1)?.at??b.started_at)-Date.parse(a.turns.at(-1)?.at??a.started_at));
  const t=sorted.find(x=>x.id===id)??sorted[0];
  return <div className="split">
    <section className="card"><header><h2>Sessions <span className="counter">{sorted.length}</span></h2></header>
    {sorted.map(x=><button key={x.id} onClick={()=>set(x.id)} className={"event "+(x.id===t?.id?"selected":"")}>
      <span className="iconbox violet"><I n="MessagesSquare"/></span>
      <span className="itemText"><strong>{displayText(rows.find(r=>r.id===x.fingerprint_id)?.ip??x.fingerprint_id)}</strong><small>{fmtTime(x.started_at)} · {x.turns.length} turns</small></span>
      <span className="rightText">{x.ended_at?"Closed":"Open"}</span></button>)}
      {!t&&<Empty>No sessions recorded.</Empty>}
    </section>
    <section className="card"><header><h2>{t?.fingerprint_id??"Conversation"}</h2>{t&&<button className="link" onClick={()=>open(t.fingerprint_id)}>Investigate <I n="ArrowUpRight" s={15}/></button>}</header>
      {t?<div className="inside"><Transcript t={t}/></div>:<Empty icon="MessagesSquare">Requests and decoy replies will appear here.</Empty>}
    </section>
  </div>
}
export function Profile({d}:{d:IncidentDossier}){
  const b=d.behavior;
  const {events,traps}=useSoc();
  const trigger=events.find(e=>e.attacker.fingerprint_id===d.fingerprint_id);
  const trap=traps.find(t=>t.id===trigger?.token_id);
  return <>
    <div className="profileCard">
      <div className="rowtext violet"><I n="BrainCircuit"/>Behavioral profile</div><h2>{b.archetype}</h2>
      {([["Profile fit",b.confidence],["Anomaly score",b.anomaly_score]] as const).map(([label,n])=><div key={label} className="meter"><div className="between">{label}<b>{Math.round(n*100)}%</b></div><div><i style={{width:100*n+"%"}}/></div></div>)}
      <small>Confidence measures fit to synthetic training profiles. Real-world accuracy is unmeasured.</small>
    </div>
    <h3>Signals</h3>
    {!b.top_signals.length&&<p>No behavioral signals recorded yet.</p>}
    {b.top_signals.map((s,i)=><p className="signal" key={i}><I n="Activity" s={15}/>{s}</p>)}
    {trigger&&<>
      <h3>Latest trigger</h3>
      <dl className="details">
        <div><dt>Trap</dt><dd>{trap?displayText(trap.label):trapInfo[trigger.trap_type][0]}</dd></div>
        <div><dt>Request</dt><dd><code>{displayText(trigger.request.method+" "+trigger.request.path)}</code></dd></div>
        <div><dt>Action at detection</dt><dd>{modes[trigger.action_taken][0]}</dd></div>
        <div><dt>Detection time</dt><dd>{trigger.detection_latency_ms.toFixed(3)} ms</dd></div>
      </dl>
    </>}
    <h3>Session evidence</h3>
    <dl className="details">{[["First seen",new Date(d.first_seen).toLocaleString()],["Last seen",new Date(d.last_seen).toLocaleString()],["User agent",d.user_agent||"Unknown"],["Tarpit dwell",elapsed(d.metrics.tarpit_dwell_seconds)],["Trap hits",d.metrics.trap_hits],["Tarpit turns",d.metrics.tarpit_turns],["Source",d.attacker_ip??"Unknown"]].map(([label,v])=><div key={label}><dt>{label}</dt><dd>{v}</dd></div>)}</dl>
  </>;
}
function Timeline({d}:{d:IncidentDossier}) {
  const [snapshot,snap]=useState<TimelineEntry[]|null>(null);
  const [at,seek]=useState(0), [running,play]=useState(false);
  const [pace,speed]=useState(1);
  const list=snapshot??d.timeline, done=at>=list.length-1;
  const current=list[at];
  useEffect(()=>{
    if(!running)return;
    if(done){play(false);return}
    const id=setTimeout(()=>seek(n=>n+1),1700/pace);
    return ()=>clearTimeout(id);
  },[at,running,done,pace]);
  return <>
    <div className="between"><h3>{snapshot?"Recorded replay":"Incident timeline"}</h3>
      {snapshot?<button className="link" onClick={()=>{play(false);snap(null);seek(0)}}>Return to timeline</button>:
      <button className="button mini" disabled={!list.length} onClick={()=>{snap(d.timeline);seek(0);play(true)}}><I n="Play" s={15}/>Replay</button>}</div>
    <p>Only retained evidence is shown. Older policy changes may be absent. {d.timeline_omitted>0&&d.timeline_omitted+" entries omitted."}</p>
    {snapshot&&current&&<div className="replay">
      <div className="between"><small>READ ONLY · {at+1} / {list.length}</small><time>{fmtTime(current.at)}</time></div>
      <h2>{current.summary}</h2><pre>{current.excerpt}</pre>
      <input type="range" min={0} max={list.length-1} value={at} aria-label="Replay position" onChange={e=>{play(false);seek(Number(e.target.value))}}/>
      <div className="align"><IconButton icon={done?"RotateCcw":running?"Pause":"Play"} label={done?"Restart":running?"Pause":"Play"} click={()=>{if(done)seek(0);play(done||!running)}}/>
        <select value={pace} onChange={e=>speed(Number(e.target.value))} aria-label="Replay speed">{[.5,1,2,4].map(n=><option key={n} value={n}>{n}×</option>)}</select><small>Fixed step timing</small></div>
    </div>}
    <div className="timeline">{(snapshot?list.slice(0,at+1).reverse():list).map((e,i)=><div key={e.at+i}><time>{fmtTime(e.at)}</time><strong>{e.summary}</strong>{e.excerpt&&<pre>{e.excerpt}</pre>}</div>)}</div>
  </>;
}
export function Contain({id,disabled=false,notify}:{id:string;disabled?:boolean;notify:(s:string)=>void}){
  const soc=useSoc(),{pending,error,run}=useAction();
  const [minutes,set]=useState(0),current=modeOf(soc.policies,id);
  function change(m:ContainmentMode){
    void run(async()=>{
      if(m==="MONITOR")await soc.release(id);
      else await soc.contain(id,m,minutes?minutes*60000:null);
      notify(m==="MONITOR"?"Released to monitoring":m==="TARPIT"?"Diverted to tarpit":"Hard block applied");
    })
  }
  return <div className="contain">
    <div className="between"><strong>Containment</strong>
      <select aria-label="Policy duration" value={minutes} onChange={e=>set(Number(e.target.value))}>
        <option value="0">No expiry</option><option value="5">5 min</option><option value="15">15 min</option><option value="60">1 hour</option>
      </select></div>
    <div className="actions">{(Object.keys(modes) as ContainmentMode[]).map(m=><button className={"button "+modes[m][2]+(m===current?" current":"")} aria-pressed={m===current} disabled={disabled||pending||m===current} key={m} onClick={()=>change(m)}><I n={modes[m][1]} s={16}/>{m==="HARD_BLOCK"?"Hard block":m==="MONITOR"&&current!=="MONITOR"?"Release":modes[m][0]}</button>)}</div>
    {error&&<div className="error" role="alert">{error}</div>}
  </div>
}
export function Inspector({id,close,start,notify,pdf,available,feedback}:{feedback:string;id:string;close:()=>void;start:Tab;notify:(s:string)=>void;pdf:(id:string)=>void;available:boolean}){
  const soc=useSoc();
  const [tab,set]=useState<Tab>(start),[session,pick]=useState("");
  const d=soc.dossier.data?.fingerprint_id===id?soc.dossier.data:null;
  const sessions=soc.transcripts.filter(t=>t.fingerprint_id===id),t=sessions.find(t=>t.id===session)??sessions[0];
  const event=soc.events.find(e=>e.attacker.fingerprint_id===id);
  const policy=soc.policies[id];
  const invalid=soc.dossier.missing&&!event&&!policy&&!t;
  return <Dialog onClose={close} label="Incident details">
    <div className="identity"><div className="between"><h2>{displayText(d?.attacker_ip??event?.attacker.ip??"Unknown IP")}</h2>
    <Status mode={modeOf(soc.policies,id)}/></div>
    <div className="between"><code>{id}</code><Score score={d?.metrics.peak_threat_score??event?.threat_score??0}/></div>
    <div className="align"><button className="button primary" disabled={!available||invalid} onClick={()=>pdf(id)}><I n="FileDown" s={16}/>Download PDF</button>
      <button className="button" onClick={soc.refreshForensics}><I n="RefreshCw" s={15}/>Refresh</button>
      {policy?.expires_at&&<small><Countdown until={policy.expires_at}/> · until {fmtTime(policy.expires_at)}</small>}</div>
    </div>
    <div className="tabs">{tabs.map(n=><button key={n} onClick={()=>set(n)} aria-pressed={tab===n}>{n}</button>)}</div>
    <div key={tab} className="tabBody">
      {soc.dossier.error&&<div className="error">{soc.dossier.error}</div>}
      {!available&&<div className="warning">Disconnected · Showing the last known evidence.</div>}
      {d&&!d.evidence_complete&&<div className="warning">Some evidence may have aged out of memory.</div>}
      {tab==="Transcript"?<>
        {sessions.length>1&&<select value={t?.id} aria-label="Select session" onChange={e=>pick(e.target.value)}>{sessions.map(x=><option key={x.id} value={x.id}>{fmtTime(x.started_at)} · {x.turns.length} turns</option>)}</select>}
        {t?<Transcript t={t}/>:<Empty>No recorded exchange for this fingerprint.</Empty>}
      </>:!d?<Empty>{soc.dossier.missing?"No retained evidence. Select a current incident.":"Loading incident evidence…"}</Empty>:
      tab==="Profile"?<Profile d={d}/>:tab==="Timeline"?<Timeline d={d}/>:tab==="MITRE"?<>
        <h3>MITRE ATT&amp;CK mappings</h3><p>Technique matches are indicative. They do not establish a successful compromise.</p>
        {d.mitre_techniques.map(m=><div className="profileCard" key={m.id}><small className="violet">{m.id} · {m.tactic}</small><h3>{m.name}</h3><p>{m.explanation}</p></div>)}
        {!d.mitre_techniques.length&&<Empty>No mapping for this incident.</Empty>}
      </>:<><h3>Recommended actions</h3>
        {d.containment.mode!==modeOf(soc.policies,id)?<p>Policy changed. Refresh to see the latest recommendations.</p>:d.recommended_actions.map((s,i)=><p className="signal" key={i}><I n="CircleCheck" s={17}/>{s}</p>)}
        <h3>Current policy</h3><p>{displayText(policy?.reason??"Monitoring. No restrictive policy is active.")}</p></>}
    </div>
    {feedback&&<div className="noticeBar" role="status">{feedback}</div>}
    <Contain id={id} disabled={!available||invalid} notify={notify}/>
  </Dialog>
}
