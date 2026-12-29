"use client";
import { useState } from "react";
import { useSoc } from "../lib/soc-data";
import { displayText, TRAP_TYPES } from "../lib/state";
import type { TrapType } from "../lib/types";
import { Sprite, I, Dialog, Empty, useAction, IconButton } from "./ui";
import {defaults,pages,themes,trapInfo,type Prefs,type Row} from "./model";

export function Traps({notify,available}:{notify:(s:string)=>void;available:boolean}){
  const soc=useSoc(), [form,show]=useState(false),[inactive,toggle]=useState(false),[ask,set]=useState("");
  const {pending,error,run}=useAction();
  const [type,choose]=useState<TrapType>("api_key");
  const list=soc.traps.filter(t=>t.active!==inactive);
  return <>
    <div className="between traptools"><div className="tabs"><button aria-pressed={!inactive} onClick={()=>toggle(false)}>Active ({soc.traps.filter(t=>t.active).length})</button><button aria-pressed={inactive} onClick={()=>toggle(true)}>Inactive ({soc.traps.filter(t=>!t.active).length})</button></div>
      <button className="button primary" disabled={!available} onClick={()=>show(true)}><I n="Plus"/>Mint trap</button></div>
    {error&&!form&&<div className="error">{error}</div>}
    {soc.trapsError&&<div className="error">{soc.trapsError}</div>}
    <div className="trapGrid">{list.map(t=>{
      const [name,icon,color]=trapInfo[t.type];
      return <div className="card trapCard" key={t.id}>
        <div className="between"><span className={"iconbox "+color}><I n={icon} s={22}/></span><small>{name}</small></div>
        <h2>{displayText(t.label)}</h2><p>{displayText(t.placement)}</p>
        <div className="secret"><code>{displayText(t.value)}</code><IconButton label="Copy trap value" icon="Copy" click={()=>void run(async()=>{await navigator.clipboard.writeText(t.value);notify("Trap value copied")})}/></div>
        <div className="between"><small>{soc.events.filter(e=>e.token_id===t.id).length} retained hits</small>
        {t.active&&(ask===t.id?<div className="align"><button className="link red" disabled={pending||!available} onClick={()=>run(async()=>{await soc.deactivateTrap(t.id);set("");notify("Trap deactivated")})}>Confirm deactivation</button><button className="link" onClick={()=>set("")}>Cancel</button></div>:<button className="link" disabled={!available} onClick={()=>set(t.id)}>Deactivate</button>)}</div>
      </div>
    })}</div>
    {!list.length&&<div className="card"><Empty>No {inactive?"inactive":"active"} traps in the registry.</Empty></div>}
    {form&&<Dialog small label="Mint a honey trap" onClose={()=>show(false)}>
    <form className="form" onSubmit={e=>{
      e.preventDefault();
      const data=new FormData(e.currentTarget),v=(k:string)=>String(data.get(k)??"").trim();
      void run(async()=>{
        if(!v("label")||!v("placement"))throw Error("Enter a name and a placement.");
        await soc.mintTrap({type,label:v("label"),placement:v("placement"),...(v("value")?{value:v("value")}:{})});
        show(false);toggle(false);notify("Trap registered");
      })
    }}>
      <p>Register the decoy with Aegis. Placement records where your team intends to put the bait.</p>
      <label>Type<select value={type} onChange={e=>choose(e.target.value as TrapType)}>{TRAP_TYPES.map(t=><option key={t} value={t}>{trapInfo[t][0]}</option>)}</select></label>
      <label>Label<input name="label" placeholder="e.g. Archive key" required maxLength={100}/></label>
      <label>Placement<input name="placement" placeholder="e.g. Demo archive" required maxLength={180}/></label>
      <label>Value (optional)<input name="value" placeholder="Generate automatically" autoComplete="off"/></label>
      {error&&<div className="error">{error}</div>}
      <button disabled={pending||!available} className="button primary">Mint trap</button>
    </form></Dialog>}
  </>
}
export function Settings({prefs,update,sample,standalone,change,close}:{prefs:Prefs;update:(v:Prefs)=>void;sample:boolean;standalone:boolean;change:()=>void;close:()=>void}){
  const set=(v:Partial<Prefs>)=>update({...prefs,...v});
  return <Dialog label="Settings" onClose={close}><div className="settings">
    <h3>Interface style</h3>
    <div className="skinPicker" role="group" aria-label="Interface style">
      <button aria-pressed={prefs.pixel} onClick={()=>set({pixel:true})}><Sprite name="terminal" size={36}/>Pixel</button>
      <button aria-pressed={!prefs.pixel} onClick={()=>set({pixel:false})}>
        <svg width="32" height="32" viewBox="0 0 32 32" aria-hidden="true" stroke="currentColor" fill="none" strokeWidth="2">
          <rect x="2" y="4" width="28" height="19" rx="5"/><path d="M9 28h14M16 23v5M8 10h10m-10 5h16"/>
        </svg>Classic
      </button>
    </div>
    <h3>Color theme</h3>
    <div className="themes">{themes.map(([n,a,b],i)=><button key={n} aria-pressed={prefs.theme===i} onClick={()=>set({theme:i})}>
      <span style={{background:`linear-gradient(125deg, ${a},${b} 55%, #100f1b)`}}>{prefs.theme===i&&<I n="Check" s={20}/>}</span>{n}
    </button>)}</div>
    <h3>Workspace</h3>
    <label>Analyst name<input value={prefs.name} maxLength={32} onChange={e=>set({name:e.target.value})}/></label>
    <label>Motion<select value={prefs.motion} onChange={e=>set({motion:e.target.value})}>{["Full","Subtle","Off"].map(s=><option key={s}>{s}</option>)}</select></label>
    <label>Density<select value={prefs.density} onChange={e=>set({density:e.target.value})}><option>Comfortable</option><option>Compact</option></select></label>
    {([["grid","Map grid"],["seconds","Show seconds on clock"],["follow","Follow new alerts in presentation mode"]] as const).map(([key,label])=><label key={key}>{label}<input type="checkbox" role="switch" checked={prefs[key]} onChange={e=>set({[key]:e.target.checked})}/></label>)}
    <h3>Data source</h3>
    <p>{sample?"Rehearsal uses synthetic records. Controls affect this preview only.":"Live mode connects to the Aegis backend. Rehearsal is a separate set of synthetic incidents."}</p>
    {!standalone&&<button className="button" onClick={change}><I n="Shuffle"/>{sample?"Return to live data":"Enter rehearsal"}</button>}
    <h3>Shortcuts</h3><p>Ctrl / ⌘ K &nbsp; Search &nbsp; · &nbsp; P &nbsp; Present &nbsp; · &nbsp; 1–7 &nbsp; Navigate &nbsp; · &nbsp; , &nbsp; Settings &nbsp; · &nbsp; Esc &nbsp; Close</p>
    <button className="link" onClick={()=>update(defaults)}>Restore defaults</button>
  </div></Dialog>
}
export function Search({rows,close,go,open}:{rows:Row[];close:()=>void;go:(n:number)=>void;open:(id:string)=>void}){
  const [q,set]=useState("");
  const match=(s:string)=>s.toLowerCase().includes(q.trim().toLowerCase());
  const options=[
    ...pages.map(([name,icon],i)=>({name,icon,action:()=>go(i),detail:"Go to page"})),
    ...rows.map(r=>({name:displayText(r.ip),icon:"Fingerprint",detail:r.id+(r.type?" · "+trapInfo[r.type][0]:""),action:()=>open(r.id)}))
  ].filter(o=>match(o.name+" "+o.detail)).slice(0,40);
  return <Dialog small label="Search workspace" onClose={close}>
    <div className="inside"><label className="searchBox"><I n="Search"/><input autoFocus placeholder="Page, IP, trap or fingerprint" value={q} onKeyDown={e=>{if(e.key==="Enter")options[0]?.action()}} onChange={e=>set(e.target.value)}/></label>
    {options.map(o=><button className="event" key={o.name+o.detail} onClick={o.action}><I n={o.icon}/><span className="itemText"><strong>{o.name}</strong><small>{o.detail}</small></span><I n="ArrowUpRight"/></button>)}
    {!options.length&&<Empty>No matches</Empty>}</div>
  </Dialog>
}
