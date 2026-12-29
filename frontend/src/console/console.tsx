"use client";
import {useState,useEffect,useRef,useMemo,lazy,Suspense, type CSSProperties} from "react";
import {SocProvider,useSoc} from "../lib/soc-data";
import {recentAttackers,displayText} from "../lib/state";
import {saveReport} from "../lib/pdf";
import {Rehearsal} from "./sample";
import {PixelMode,Logo,I,IconButton,Clock,Dialog,Status,Empty} from "./ui";
import {defaults,themes,pages,incidentRows,trapInfo,type Prefs} from "./model";
import {MapView} from "./map";
import {Metrics,Stream,Queue,Intelligence} from "./overview";
import {Sessions,Inspector,Contain,type Tab} from "./investigate";
import {Settings,Search,Traps} from "./panels";

const Canvas=lazy(()=>import("../components/topology/topology").then(m=>({default:m.Topology})));
const KEY="aegis.console.v2";
type Overlay="settings"|"info"|"search"|"case"|null;
export default function Console({standalone=false}:{standalone?:boolean}){
  const [sample,switchSource]=useState(standalone);
  const Provider=sample?Rehearsal:SocProvider;
  return <Provider><Workspace sample={sample} standalone={standalone} change={()=>switchSource(v=>!v)}/></Provider>;
}
function Workspace({sample,standalone,change}:{sample:boolean;standalone:boolean;change:()=>void}){
  const soc=useSoc();
  const [prefs,save]=useState<Prefs>(defaults);
  const [ready,load]=useState(false);
  useEffect(()=>{
    try{
      const stored=JSON.parse(localStorage.getItem(KEY)??"null");
      if(stored&&Number.isInteger(stored.theme)&&themes[stored.theme]&&typeof stored.name==="string")save({...defaults,...stored});
    }catch{}
    load(true);
  },[]);
  useEffect(()=>{if(ready)try{localStorage.setItem(KEY,JSON.stringify(prefs))}catch{}},[prefs,ready]);
  const [page,setPage]=useState(0), [overlay,show]=useState<Overlay>(null),[focus,stage]=useState(false);
  const [menu,toggle]=useState(false), [layout,arrange]=useState(false), [initial,filter]=useState("");
  const [which,inspect]=useState(""),[tab,start]=useState<Tab>("Profile");
  const [note,tell]=useState("");
  const [reportError,fail]=useState("");
  const [summary,summarize]=useState("");
  const [exporting,busy]=useState("");
  const [held,hold]=useState(false);
  const rows=useMemo(()=>incidentRows(soc.incidents??[],soc.events,soc.policies,soc.transcripts),[soc.incidents,soc.events,soc.policies,soc.transcripts]);
  const linked=Object.values(soc.sockets).filter(s=>s==="open").length;
  const live=!!soc.health&&!soc.healthError&&linked===3;
  const available=sample||(live&&!soc.policiesError);
  const latest=rows.find(r=>r.id===soc.selected)??rows[0];
  const lastHit=useRef<string|undefined>(undefined);
  const root=useRef<HTMLDivElement>(null);
  useEffect(()=>{if(!note)return;const t=setTimeout(()=>tell(""),3200);return()=>clearTimeout(t)},[note]);
  useEffect(()=>{
    if(!focus&&!sample&&!rows.some(r=>r.id===which)&&soc.incidents&&overlay==="case"&&live&&(soc.dossier.missing||soc.selected!==which)){
      show(null);tell("That incident is no longer retained.");
    }
  },[rows,which,overlay,soc.incidents,live,soc.dossier.missing,soc.selected,focus,sample]);
  useEffect(()=>{
    const e=soc.events[0];
    if(!e){lastHit.current=undefined;return}
    if(e.id===lastHit.current)return;
    if(focus&&prefs.follow&&!held&&!overlay){
      soc.select(e.attacker.fingerprint_id);
      summarize(trapInfo[e.trap_type][0]+" triggered · "+displayText(e.attacker.ip));
    }
    lastHit.current=e.id;
  },[soc.events,focus,held,prefs.follow,overlay,soc.select]);
  const close=()=>{show(null);fail("");tell("")};
  const open=(id:string,part:Tab="Profile")=>{soc.select(id);inspect(id);start(part);show("case");toggle(false);fail("");tell("")};
  function leave(){
    if(document.fullscreenElement===root.current&&document.fullscreenElement)void document.exitFullscreen().catch(()=>{});
    stage(false);hold(false);summarize("");
  }
  function present(){
    if(focus){leave();return}
    toggle(false);show(null);stage(true);summarize("");hold(false);
    if(soc.events[0])soc.select(soc.events[0].attacker.fingerprint_id);
    if(root.current?.requestFullscreen)void root.current.requestFullscreen().catch(()=>tell("Presentation view · fullscreen unavailable"));
  }
  function go(n:number,policy=""){
    if(focus)leave();
    close();setPage(n);toggle(false);arrange(false);filter(policy);
    document.querySelector(".workspace")?.scrollTo(0,0);
  }
  const ids=rows.map(r=>r.id);
  async function pdf(id:string){
    if(exporting)return;
    busy(id);fail("");
    try {
      const d=await soc.getDossier(id);
      if(d.fingerprint_id!==id)throw Error("Incident changed. Refresh and try again.");
      saveReport(d,sample);tell("PDF ready · "+id);
    }catch(e){fail(e instanceof Error?e.message:"PDF download failed.")}
    finally{busy("")}
  }
  useEffect(()=>{
    function shortcut(e:KeyboardEvent){
      if(e.defaultPrevented||e.repeat)return;
      if(e.key==="Escape"&&!overlay){if(menu)toggle(false);else if(focus)leave();return}
      if(overlay||e.target instanceof HTMLElement&&e.target.closest("input,select,textarea,[contenteditable=true]"))return;
      if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==="k"){e.preventDefault();show("search");return}
      if(e.ctrlKey||e.altKey||e.metaKey)return;
      if(e.key.toLowerCase()==="p")present();
      if(e.key===",")show("settings");
      if(/^[1-7]$/.test(e.key))go(Number(e.key)-1);
    }
    function onFullscreen(){if(!document.fullscreenElement)stage(false)}
    document.addEventListener("fullscreenchange",onFullscreen);window.addEventListener("keydown",shortcut);
    return()=>{document.removeEventListener("fullscreenchange",onFullscreen);window.removeEventListener("keydown",shortcut)};
  });
  const info=()=>show("info");
  const analyst=prefs.name.trim()||"Analyst";
  const color=themes[prefs.theme];
  const mode=sample?"Rehearsal":live?"Live":soc.healthError?"Offline":soc.health?"Syncing":"Connecting";
  const banner=[soc.incidentsError,soc.policiesError,soc.transcriptsError,soc.trapsError,soc.eventsError].find(Boolean);
  const connection=<button className={"connection "+(sample?"amber":live?"mint":"red")} onClick={info}><b/>{mode}</button>;
  const focusRow=focus&&latest?[latest,...rows.filter(r=>r.id!==latest.id)]:rows;
  const map=<section className="card mapcard">
    <header><h2><I n="Network" s={19}/>{focus?"Live investigation":"Deception map"}</h2>
      <div className="align">{page===1&&!standalone&&!focus&&<button className="link" onClick={()=>arrange(!layout)}><I n={layout?"Layers":"Move"} s={15}/>{layout?"Overview":"Arrange"}</button>}
        <button className="envName" onClick={info}><span className="miniHex"><I n="Box" s={14}/></span>NovaPay<I n="ChevronDown" s={13}/></button>
        {!focus&&<IconButton icon={page===1?"Minimize2":"Maximize2"} label={page===1?"Return to overview":"Expand map"} click={()=>go(page===1?0:1)}/>}</div>
    </header>
    {layout&&!focus?<div className="arrange"><Suspense fallback={<Empty>Loading canvas…</Empty>}><Canvas attackers={recentAttackers(soc.events,soc.policies,6)} events={soc.events} policies={soc.policies} traps={soc.traps} pulses={soc.pulses} selected={soc.selected} onSelect={id=>open(id)}/></Suspense></div>:
      <MapView soc={soc} rows={focusRow} sample={sample} stage={focus} open={id=>open(id)} showInfo={info} go={n=>go(n,n===2?"HARD_BLOCK":"")}/>}
    <footer className="legend">{[["red","Source"],["violet","Deception"],["amber","Trap"],["mint","Protected"]].map(([c,n])=><span className={c} key={c}><b/>{n}</span>)}<small>{sample?"Sample routes":rows.length>3?"3 recent sources":"Topology"}</small></footer>
  </section>;
  return <PixelMode value={prefs.pixel}><div data-skin={prefs.pixel?"pixel":"classic"} ref={root} className={"aegis"+(focus?" presenting":"")+(menu?" menuOpen":"")} data-motion={prefs.motion} data-density={prefs.density} data-grid={prefs.grid?"on":"off"} style={{"--accent":color[1],"--deep":color[2]} as CSSProperties}>
    {menu&&<button aria-label="Close menu" className="shade" onClick={()=>toggle(false)}/>}
    {!focus&&<aside>
      <div className="brand"><Logo/>Aegis <span>SOC</span></div>
      <nav>{pages.map(([name,icon],i)=><div key={name}>
        {(i===0||i===4)&&<small>{i===0?"Workspace":"Operations"}</small>}
        <button onClick={()=>go(i)} aria-current={i===page?"page":undefined} title={name}><I n={icon} s={19}/><span>{name}</span>{i===2&&rows.length>0&&<em>{rows.length}</em>}</button>
      </div>)}</nav>
      <div className="asideBottom">
        <button className="modeBox" aria-label={standalone?"About rehearsal":sample?"Return to live data":"Open rehearsal mode"} onClick={standalone?info:change} title={standalone?"About rehearsal":sample?"Return to live data":"Open rehearsal mode"}>
          <I n={sample?"FlaskConical":"RadioTower"}/><span><strong>{sample?"Sample data":"Live workspace"}</strong><small>{standalone?"Isolated preview":sample?"Return to live":"Try rehearsal"}</small></span><I n="ChevronsUpDown" s={14}/></button>
        <button className="navExtra" title="Settings" onClick={()=>{toggle(false);show("settings")}}><I n="Settings"/><span>Settings</span><kbd>,</kbd></button>
        <button className="analyst" title="Analyst settings" onClick={()=>{toggle(false);show("settings")}}><span className="avatar">{analyst.split(/\s+/).slice(0,2).map(n=>n[0]).join("").toUpperCase()}</span><span className="itemText"><strong>{analyst}</strong><small>SOC analyst</small></span></button>
      </div>
    </aside>}
    <main className="workspace">
      <div className="top">
        <div className="align left"><div className="hamburger"><IconButton icon="Menu" label="Navigation" click={()=>toggle(!menu)}/></div>
          {focus&&<Logo/>}<h1>{focus?"Aegis SOC":page===0?"Command center":pages[page][0]}</h1>{connection}</div>
        <div className="align tools"><Clock seconds={prefs.seconds}/>
          {!focus&&<button className="searchButton" aria-label="Search" onClick={()=>show("search")}><I n="Search" s={17}/><kbd>Ctrl K</kbd></button>}
          <IconButton icon="SlidersHorizontal" label="Customize workspace" click={()=>show("settings")}/>
          <button className="button present" title={focus?"Exit presentation":"Present (P)"} aria-label={focus?"Exit presentation":"Present (P)"} onClick={present}><I n={focus?"Minimize":"Presentation"} s={17}/><span>{focus?"Exit":"Present"}</span></button>
        </div>
      </div>
      {!sample&&(soc.healthError||banner||(!live&&soc.health))&&<div className="warning between" role="status"><span>{soc.healthError?"Live backend unavailable. Check the service and open localhost:3000.":banner||"Reconnecting live feeds…"} Live actions require all three feeds.</span><button className="link" onClick={info}>Details</button></div>}
      {reportError&&overlay!=="case"&&<div className="error">{reportError}</div>}
      {focus?<div className="presentationGrid">{map}<div className="card stageInfo">
        <header><h2>Selected source</h2><IconButton label={held?"Follow alerts":"Pin this source"} icon={held?"PinOff":"Pin"} click={()=>hold(!held)} active={held}/></header>
        {latest?<><div className="inside">
          <div className="between"><strong className="big">{displayText(latest.ip)}</strong><Status mode={latest.mode}/></div><p>{latest.id}</p>
          <select aria-label="Presentation source" value={latest.id} onChange={e=>{soc.select(e.target.value);hold(true)}}>{rows.map(r=><option value={r.id} key={r.id}>{r.ip} · {r.id.slice(-6)}</option>)}</select>
          <h3>{latest.type?trapInfo[latest.type][0]:"Manual policy"} · {latest.score}/100</h3>
          <p>{soc.dossier.data?.fingerprint_id===latest.id?soc.dossier.data.behavior.archetype:"Loading profile…"}</p>
          {soc.transcripts.find(t=>t.fingerprint_id===latest.id)?.turns.slice(-2).map(t=><pre key={t.at+t.role}><b>{t.role==="attacker"?"Request":t.source==="llm"?"AI reply":"Decoy reply"}</b>{"\n"}{displayText(t.content)}</pre>)}
          <button className="link" onClick={()=>open(latest.id,"Timeline")}>View incident &amp; replay <I n="ArrowRight" s={16}/></button>
        </div><Contain key={latest.id} id={latest.id} notify={tell} disabled={!available}/></>:<Empty>Waiting for an incident</Empty>}</div>
        <div className="stageCaption">{held?"Pinned to selected source":summary|| (sample?"Rehearsal · Synthetic data":prefs.follow?"Following the latest trap hits":"Select a source on the map")}</div></div>:
      <>
        {page===0&&<><Metrics rows={rows} go={go}/><div className="overview">{map}<Stream sample={sample} open={id=>open(id)}/></div>
          <Queue rows={rows} open={id=>open(id)} go={go}/></>}
        {page===1&&<div className="fullmap">{map}<div className="chips">{rows.map(r=><button key={r.id} className="button" onClick={()=>open(r.id)}><I n="Fingerprint" s={16}/>{displayText(r.ip)}<Status mode={r.mode}/></button>)}</div></div>}
        {(page===2||page===6)&&<Queue key={page+initial} initial={initial} rows={rows} full go={go} reports={page===6} open={id=>open(id,page===6?"Timeline":"Profile")} pdf={id=>void pdf(id)}/>}
        {page===3&&<Intelligence rows={rows} open={id=>open(id)}/>}
        {page===4&&<Traps available={available} notify={tell}/>}
        {page===5&&<Sessions rows={rows} open={id=>open(id,"Transcript")}/>}
      </>}
    </main>
    {overlay==="case"&&<Inspector key={which} id={which} start={tab} notify={tell} close={close} available={available&&ids.includes(which)} pdf={id=>void pdf(id)} feedback={reportError||note||(exporting?"Creating PDF…":"")}/>}
    {overlay==="settings"&&<Settings prefs={prefs} update={save} sample={sample} standalone={standalone} change={change} close={close}/>}
    {overlay==="search"&&<Search rows={rows} close={close} go={go} open={id=>open(id)}/>}
    {overlay==="info"&&<Dialog small label="System status" onClose={close}>
      <div className="inside">{sample?<><h3>Rehearsal workspace</h3><p>Synthetic incidents only. Actions stay in memory and reset when you leave. No backend requests are sent.</p></>:
        <><div className="between"><h3>Aegis backend</h3><StatusLight ok={!!soc.health} text={soc.health?.status??"Disconnected"}/></div>
        <p>Event bus · {soc.health?.bus_mode??"Unknown"}</p>
        {Object.entries(soc.sockets).map(([name,status])=><div key={name} className="between statusRow">{name}<StatusLight ok={status==="open"} text={status}/></div>)}
        {(soc.healthError||banner)&&<div className="error">{soc.healthError||banner}</div>}
        <button className="button" onClick={()=>{soc.reload();close();tell("Sync requested")}}><I n="RefreshCw"/>Resync feeds</button></>}
        <h3>NovaPay route</h3><p>The green line marks the protected application. Ordinary traffic has no event stream, so the line shows the route only.</p>
        {!standalone&&<button className="link" onClick={change}>{sample?"Return to live data":"Enter rehearsal"}</button>}</div>
    </Dialog>}
    {(note||exporting)&&!overlay&&<div role="status" className="toast">{exporting?"Creating PDF…":note}</div>}
  </div></PixelMode>;
}
function StatusLight({ok,text}:{ok:boolean;text:string}){return <span className={ok?"mint":"red"}>{text}</span>}
