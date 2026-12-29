"use client";
import {createContext,useContext,createElement,useEffect,useRef,useState, type ReactNode} from "react";
import {glyphs} from "./pixels";
import {sprites,type SpriteName} from "./sprites";
import {icons} from "./icons";
import {modes,trapInfo} from "./model";
import type {ContainmentMode,TrapType} from "../lib/types";
export const PixelMode=createContext(false);
export function Sprite({name,size,className=""}:{name:SpriteName;size:number;className?:string}){
  const {width,height,paths}=sprites[name];
  return <svg aria-hidden="true" className={"sprite "+className} width={size} height={size} viewBox={`0 0 ${width} ${height}`} shapeRendering="crispEdges">
    {paths.map(([color,d])=><path key={color} d={d} fill={color}/>)}
  </svg>;
}
export function I({n,s=18}:{n:string;s?:number}){
  if(useContext(PixelMode))return <svg aria-hidden="true" className="pixelGlyph" viewBox="0 0 12 12" width={s} height={s} shapeRendering="crispEdges" fill="currentColor"><path d={glyphs[n]??glyphs.CircleDot}/></svg>;
  return <svg width={s} height={s} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{(icons[n]??icons.CircleDot).map(([el,attrs],i)=>createElement(el,{...attrs,key:i}))}</svg>;
}
export function Logo(){
  if(useContext(PixelMode))return <Sprite name="terminal" className="logo" size={40}/>;
  return <svg viewBox="0 0 48 48" width="39" height="39" aria-hidden="true" className="logo"><defs><linearGradient id="brandink" x2="0.7" y2="1"><stop stopColor="#fff"/><stop offset=".45" stopColor="var(--accent)"/><stop offset="1" stopColor="var(--deep)"/></linearGradient></defs><path fill="url(#brandink)" d="M24 2c1 0 1.5.5 2 1.5l20 35-13-5.6L24 15l-9 18L2 38.5l20-35C22.5 2.5 23 2 24 2Z"/><path d="M24 22 30 35 24 45 18 35Z" fill="var(--accent)"/><path d="M24 22v23l-6-10Z" fill="var(--deep)"/></svg>
}
export function IconButton({icon,label,click,active=false,disabled=false}:{icon:string;label:string;click:()=>void;active?:boolean;disabled?:boolean}){
  return <button className={"iconbtn "+(active?"chosen":"")} title={label} aria-label={label} disabled={disabled} onClick={click}><I n={icon}/></button>;
}
export function Status({mode}:{mode:ContainmentMode}){
  const [name,,color]=modes[mode];
  return <span className={"pill "+color}><b/>{name}</span>;
}
export function Trap({type}:{type?:TrapType}){
  const [label,icon,tint]=type?trapInfo[type]:["Manual policy","UserRound","sky"];
  return <span className="rowtext"><span className={tint}><I n={icon} s={16}/></span>{label}</span>;
}
export function Score({score}:{score:number}){
  return <span className={"risk "+(score>=95?"red":score>=85?"amber":"sky")}>{score||"–"}<span><i style={{width:score+"%"}}/></span></span>;
}
export function Empty({children,icon="Radio"}:{children:ReactNode;icon?:string}){
  return <div className="empty"><I n={icon} s={25}/><div>{children}</div></div>;
}
export function Dialog({children,label,onClose,small=false}:{children:ReactNode;label:string;onClose:()=>void;small?:boolean}){
  const ref=useRef<HTMLDialogElement>(null);
  useEffect(()=>{const d=ref.current!;d.showModal();return ()=>d.close();},[]);
  return <dialog className={small?"modal":"drawer"} aria-label={label} ref={ref} onCancel={onClose} onClick={e=>{if(e.target===e.currentTarget)onClose()}}>
    <div className="dialog-body"><div className="dialogHead"><h2>{label}</h2><IconButton icon="X" label="Close" click={onClose}/></div>{children}</div></dialog>;
}
export function Clock({seconds}:{seconds:boolean}) {
  const [now,set]=useState<Date|null>(null);
  useEffect(()=>{set(new Date());const t=setInterval(()=>set(new Date()),1000);return ()=>clearInterval(t)},[]);
  return <time className="clock"><I n="Clock3" s={15}/>{now?.toLocaleTimeString("en-GB",{hour12:false,hour:"2-digit",minute:"2-digit",second:seconds?"2-digit":undefined})??"—"} <small>LOCAL</small></time>;
}
export function useAction(){
  const [pending,set]=useState(false),[error,fail]=useState("");
  async function run(f:()=>Promise<unknown>){
    if(pending)return;
    set(true);fail("");
    try{await f()}catch(e){fail(e instanceof Error?e.message:String(e))}finally{set(false)}
  }
  return {run,pending,error};
}
