"use client";
import {useContext,useEffect,useState,useRef,type CSSProperties,type ReactNode} from "react";
import {useSoc} from "../lib/soc-data";
import {displayText,TRAP_TYPES} from "../lib/state";
import {fmtTime,history,trapInfo,modes,elapsed,type Row} from "./model";
import {PixelMode,Sprite,I,IconButton,Status,Trap,Score,Empty} from "./ui";

function Spark({values,id}:{values:number[];id:number}){
  const max=Math.max(.001,...values);
  const points=values.map((n,i)=>[i*100/Math.max(1,values.length-1),35-32*n/max]);
  let d="M0 "+(points[0]?.[1]??35);
  for(let i=1;i<points.length;i++){
    const [x,y]=points[i],[a,b]=points[i-1],m=(a+x)/2;
    d+=` C${m} ${b} ${m} ${y} ${x} ${y}`;
  }
  return <svg className="spark" viewBox="0 0 102 42" preserveAspectRatio="none" aria-hidden>
    <defs><linearGradient id={"s"+id} x2="0" y2="1"><stop stopColor="currentColor" stopOpacity=".32"/><stop offset="1" stopColor="currentColor" stopOpacity="0"/></linearGradient></defs>
    <path d={d+" L100 42H0Z"} fill={"url(#s"+id+")"}/><path d={d} fill="none" stroke="currentColor" strokeWidth="1.8" vectorEffect="non-scaling-stroke"/>
  </svg>
}
function PixelMeter({values,ratio}:{values:number[];ratio:number|null}){
  const high=Math.max(...values,.001);
  const count=ratio===null&&values.length?values.length:20;
  return <span aria-hidden="true" className="pixelMeter">{Array.from({length:count},(_,i)=>{
    const dim=ratio===null?!values[i]:i>=Math.round(ratio*count);
    return <i key={i} style={{height:ratio===null?2+Math.round(4*(values[i]??0)/high)*2:5,opacity:dim ? .18 : 1}}/>;
  })}</span>
}
export function Metrics({rows,go}:{rows:Row[];go:(n:number)=>void}){
  const {policies,events,traps}=useSoc();
  const pixel=useContext(PixelMode);
  const held=Object.values(policies).filter(p=>p.mode==="TARPIT").length;
  const blocked=Object.values(policies).filter(p=>p.mode==="HARD_BLOCK").length;
  const active=traps.filter(t=>t.active),types=new Set(active.map(t=>t.type)).size;
  const ms=events.reduce((a,b)=>a+b.detection_latency_ms,0)/Math.max(1,events.length);
  const metrics:[string,string,string,string,string,ReactNode,number][]=[
    ["Trap hits","Radio","violet",events.length+(events.length>=500?"+":""),rows.length+" fingerprints",<Spark key={0} values={history(events,20)} id={0}/>,2],
    ["Contained","ShieldCheck","mint",String(held+blocked),held+" tarpit · "+blocked+" blocked",<div key={1} className="rings" style={{"--ratio":(held+blocked)/Math.max(rows.length,1)*360+"deg"} as CSSProperties}><I n="ShieldCheck" s={18}/></div>,5],
    ["Active traps","Hexagon","amber",String(active.length),types+" of 4 trap types",<div key={2} className="honey">{[0,1,2,3,4,5,6].map(i=><I key={i} n="Hexagon" s={22}/>)}</div>,4],
    ["Avg. detection","Zap","sky",events.length?ms.toFixed(2):"—","30 ms target",<Spark key={3} values={events.slice(0,16).map(e=>e.detection_latency_ms).reverse()} id={3}/>,3],
  ];
  return <div className="metrics">{metrics.map(([name,icon,color,value,hint,graph,to],i)=>
    <button key={name} className={"metric card "+color} onClick={()=>go(to)} title={["Hits in retained history • sparkline covers 60 minutes","Current policy count","Enabled entries across four categories","Mean of retained hits • trend for last 16 detections"][i]}>
      <div className="rowtext">{!pixel&&<span className="iconbox"><I n={icon} s={17}/></span>}<span>{name}</span></div>
      <strong>{value}{i===3&&<em>ms</em>}</strong><span className="hint">{hint}</span>
      {pixel?<><Sprite className="metricArt" name={(["radar","padlock","chest","bolt"] as const)[i]} size={47}/>
        <PixelMeter values={i===0?history(events,20):i===3?events.slice(0,16).map(e=>e.detection_latency_ms).reverse():[]}
          ratio={i===1?(held+blocked)/Math.max(1,rows.length):i===2?types/4:null}/></>:graph}
    </button>)}</div>
}
export function Stream({open,sample}:{open:(id:string)=>void;sample:boolean}){
  const {events,eventsError,sockets}=useSoc();
  const [frozen,freeze]=useState<typeof events|null>(null);
  const source=frozen??events;
  const [filter,set]=useState("");
  const list=source.filter(e=>!filter||filter===e.trap_type).slice(0,100);
  const newCount=frozen?events.filter(e=>!frozen.some(f=>f.id===e.id)).length:0;
  return <section className="stream card"><header><h2><I n="Activity" s={19}/>Alert stream</h2>
    <div className="align"><label className={"iconbtn choose "+(filter?"chosen":"")}><I n="ListFilter"/><select value={filter} aria-label="Filter alerts" onChange={e=>set(e.target.value)}><option value="">All trap types</option>{TRAP_TYPES.map(t=><option key={t} value={t}>{trapInfo[t][0]}</option>)}</select></label>
    <IconButton icon={frozen?"Play":"Pause"} label={frozen?"Resume alerts":"Pause alerts"} active={!!frozen} click={()=>freeze(frozen?null:events)}/></div>
    </header>
    {(frozen||filter)&&<button className="noticeBar" onClick={()=>{freeze(null);set("")}}>{frozen?"Paused · "+newCount+" new  ":""}{filter&&trapInfo[filter as keyof typeof trapInfo][0]} · Clear</button>}
    <div className="streamItems" tabIndex={0}>
      {eventsError&&<div className="error">{eventsError}</div>}
      {list.map(e=>{
        const [name,icon,col]=trapInfo[e.trap_type];
        return <button className="event" key={e.id} onClick={()=>open(e.attacker.fingerprint_id)}>
          <span className={"iconbox "+col}><I n={icon}/></span>
          <span className="itemText"><strong>{name}</strong><small>{displayText(e.attacker.ip)}</small></span>
          <span className="rightText"><b className={e.threat_score>=95?"red":"amber"}>{e.threat_score}</b><time>{fmtTime(e.occurred_at)}</time></span>
        </button>
      })}
      {!list.length&&<Empty>{filter?"No matching alerts":!sample&&sockets.events!=="open"?"Waiting for the alert feed":"Listening for trap hits"}</Empty>}
    </div>
  </section>
}
export function Queue({rows,open,go,full=false,reports=false,initial="",pdf}:{rows:Row[];open:(id:string)=>void;go:(n:number)=>void;full?:boolean;reports?:boolean;initial?:string;pdf?:(id:string)=>void}){
  const [query,set]=useState(""), [mode,filter]=useState(initial),[sort,order]=useState("time"),[count,more]=useState(25);
  const shown=rows.filter(r=>(!mode||r.mode===mode)&&[r.id,r.ip,r.type?trapInfo[r.type][0]:"",r.item?.user_agent||""].join(" ").toLowerCase().includes(query.toLowerCase()));
  if(sort==="score")shown.sort((a,b)=>b.score-a.score);
  return <section className={"card queue "+(full?"full":"")}>
    <header><h2><I n={reports?"FileText":"Layers"} s={18}/>{reports?"Incident reports":full?"Incident queue":"Recent incidents"} <span className="counter">{shown.length}</span></h2>
      {full?<div className="align"><select aria-label="Filter by policy" value={mode} onChange={e=>filter(e.target.value)}><option value="">All policies</option>{Object.entries(modes).map(([k,[label]])=><option key={k} value={k}>{label}</option>)}</select>
      <select aria-label="Sort incidents" value={sort} onChange={e=>order(e.target.value)}><option value="time">Most recent</option><option value="score">Highest score</option></select></div>:<button className="link" onClick={()=>go(2)}>View all <I n="ArrowRight" s={15}/></button>}</header>
    {full&&<label className="searchBox"><I n="Search"/><input placeholder="Search IP, fingerprint, client or trap" aria-label="Search incidents" value={query} onChange={e=>set(e.target.value)}/></label>}
    <div className="tableWrap"><table><thead><tr><th>Source IP</th><th>Latest trigger</th><th>Peak score</th><th>Policy</th><th>Last update</th><th><span className="sr">Action</span></th></tr></thead>
      <tbody>{shown.slice(0,full?count:5).map(r=><tr key={r.id} onClick={()=>open(r.id)}>
        <td><button className="sourcecell"><I n="Fingerprint" s={17}/><span>{displayText(r.ip)}{full&&<small>{r.id}</small>}</span></button></td>
        <td><Trap type={r.type}/></td><td><Score score={r.score}/></td><td><Status mode={r.mode}/></td><td><time title={new Date(r.at).toLocaleString()}>{fmtTime(r.at)}</time></td>
        <td>{reports?<button className="button mini" onClick={e=>{e.stopPropagation();pdf?.(r.id)}}><I n="Download" s={14}/>PDF</button>:<I n="ChevronRight" s={16}/>}</td>
      </tr>)}</tbody></table></div>
    {!shown.length&&<Empty icon="ShieldCheck">{query||mode?"No incidents match these filters.":"No incidents in the current history."}</Empty>}
    {full&&count<shown.length&&<button className="button more" onClick={()=>more(count+25)}>Show more</button>}
  </section>
}
export function Intelligence({rows,open}:{rows:Row[];open:(id:string)=>void}){
  const {events,transcripts}=useSoc();
  const [windowMin,set]=useState(60);
  const [now,tick]=useState(Date.now);
  useEffect(()=>{const timer=setInterval(()=>tick(Date.now()),15000);return ()=>clearInterval(timer)},[]);
  const hits=events.filter(e=>Date.parse(e.occurred_at)>=Math.max(now,Date.now())-windowMin*6e4);
  const bars=history(hits,30,windowMin,Date.now());
  const peak=Math.max(1,...bars), total=Math.max(1,hits.length);
  const times=transcripts.filter(t=>t.turns.length).map(t=>Math.max(0,(Date.parse(t.turns.at(-1)!.at)-Date.parse(t.started_at))/1000));
  const barsFor=(sets:[string,number,string][])=>sets.map(([name,value,color])=><div className="barLine" key={name}><span>{name}</span><div><i className={color} style={{width:100*value/total+"%"}}/></div><b>{value}</b></div>);
  return <div className="analytic">
    <section className="card wide"><header><h2>Trap activity</h2><select aria-label="Time window" value={windowMin} onChange={e=>set(Number(e.target.value))}>{[15,60,360,1440].map((v,i)=><option key={v} value={v}>{["15 minutes","Last hour","6 hours","24 hours"][i]}</option>)}</select></header>
    <div className="inside"><strong className="big">{hits.length} hits</strong><p>Retained events grouped into 30 equal intervals. The backend keeps up to 500 hits.</p>
    <div className="histogram">{bars.map((n,i)=><div key={i} style={{height:Math.max(.7,n/peak*100)+"%"}} title={`${n} hits, ${(30-i)*windowMin/30}–${(29-i)*windowMin/30} minutes ago`}><small>{n||""}</small></div>)}</div>
    <div className="between"><small>{windowMin} min ago</small><small>Now</small></div></div></section>
    <section className="card"><header><h2>Hits by trap type</h2></header><div className="inside">{barsFor(TRAP_TYPES.map(t=>[trapInfo[t][0],hits.filter(e=>e.trap_type===t).length,trapInfo[t][2]]))}</div></section>
    <section className="card"><header><h2>Threat score distribution</h2></header><div className="inside">{barsFor([[0,69],[70,84],[85,94],[95,100]].map(([a,b],i)=>[a+" – "+b,hits.filter(e=>e.threat_score>=a&&e.threat_score<=b).length,["mint","sky","amber","red"][i]]))}</div></section>
    <BehaviorMix rows={rows} open={open}/>
    <section className="card wide"><header><h2>Session intelligence</h2><small>All retained sessions</small></header>
      <div className="inside"><strong className="big">{times.length?elapsed(times.reduce((a,b)=>a+b,0)/times.length):"—"}</strong>
      <p>Mean tarpit dwell from session start to the last recorded turn. Select a fingerprint for its behavioral profile.</p>
      <div className="chips">{rows.map(r=><button className="button" key={r.id} onClick={()=>open(r.id)}><I n="Fingerprint" s={16}/>{displayText(r.ip)}<I n="ArrowUpRight" s={14}/></button>)}</div></div></section>
  </div>
}

/** Summaries have no model fields. Fetch a bounded snapshot on demand. */
function BehaviorMix({rows,open}:{rows:Row[];open:(id:string)=>void}){
  const {getDossier}=useSoc();
  const [busy,setBusy]=useState(false);
  const [snapshot,save]=useState<{at:string;groups:Map<string,Row[]>;total:number;failed:number}|null>(null);
  const mounted=useRef(false);
  useEffect(()=>{mounted.current=true;return()=>{mounted.current=false}},[]);
  async function analyze(){
    if(busy)return;
    const sources=rows.slice(0,8),groups=new Map<string,Row[]>();
    let failed=0;
    setBusy(true);
    for(const row of sources){
      if(!mounted.current)return;
      try{
        const d=await getDossier(row.id);
        if(d.fingerprint_id!==row.id)throw Error("Incident changed");
        const name=d.behavior.archetype;
        groups.set(name,[...(groups.get(name)??[]),row]);
      }catch{failed++}
    }
    if(mounted.current){
      save({at:fmtTime(new Date().toISOString()),groups,total:sources.length,failed});
      setBusy(false);
    }
  }
  return <section className="card wide profiles">
    <header><h2>Behavioral profiles</h2>
      <button className="button mini" onClick={analyze} disabled={busy||!rows.length}>
        <I n="BrainCircuit" s={16}/>{busy?"Analyzing…":snapshot?"Refresh profiles":"Analyze profiles"}
      </button>
    </header>
    <div className="inside">
      <p aria-live="polite">{snapshot?
        "Snapshot at "+snapshot.at+" · "+(snapshot.total-snapshot.failed)+" of "+snapshot.total+" profiles available.":
        "Group up to eight recent fingerprints by the model’s assessment. Select a source to inspect its signals."}</p>
      {snapshot&&[...snapshot.groups].sort((a,b)=>b[1].length-a[1].length).map(([name,group])=>
        <div className="profileGroup" key={name}>
          <div className="between"><strong>{name}</strong><small>{group.length} of {snapshot.total}</small></div>
          <div className="chips">{group.map(row=><button key={row.id} className="button mini" disabled={!rows.some(r=>r.id===row.id)} onClick={()=>open(row.id)}>
            <I n="Fingerprint" s={15}/>{displayText(row.ip)} · {row.id.slice(-6)}
          </button>)}</div>
        </div>)}
    </div>
  </section>;
}
