"use client";
import { useContext,useEffect,useState, useRef, type ReactNode } from "react";
import type { Soc } from "../lib/soc-data";
import { type Row, trapInfo } from "./model";
import { displayText } from "../lib/state";
import { PixelMap } from "./pixel-map";
import { PixelMode, I, IconButton } from "./ui";

function Point({x,y,label,click,children,tone}:{x:number;y:number;label:string;click:()=>void;children:ReactNode;tone:string}){
  return <g transform={`translate(${x} ${y})`} className={"point "+tone} tabIndex={0} role="button" aria-label={label} onClick={click} onKeyDown={e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();click()}}}>
    <title>{label}</title><rect x="-63" y="-52" width="126" height="121" fill="transparent"/><g className="node">{children}</g>
  </g>;
}
function Cable({d,tone,on,id}:{d:string;tone:string;on:boolean;id:string}){
  return <g className={"wire "+tone+(on?" pulsing":"")}>
    <path d={d} stroke="currentColor" strokeOpacity=".09" strokeWidth="7" fill="none"/>
    <path d={d} stroke="currentColor" strokeOpacity=".61" strokeWidth="1.6" fill="none"/>
    {on&&<><path d={d} className="trace" pathLength="100" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeDasharray="8 92"/>
    <circle key={id} r="3.4" fill="white" className="dot"><animateMotion dur="2s" repeatCount="indefinite" path={d}/></circle></>}
  </g>;
}
function Base({size=1}:{size?:number}){
  return <g transform={`scale(${size})`}>
    <ellipse rx="68" ry="32" cy="12" fill="currentColor" opacity=".20" filter="url(#bloom)"/>
    {[15,7,0].map((level,i)=><g key={level} transform={`translate(0,${level})`}>
      <path d="M-48 0 0-22 48 0v5Q48 8 43 10L5 28Q0 30-5 28L-44 10Q-48 8-48 5Z" fill="#141225" stroke="currentColor" strokeOpacity={i===2?.9:.45}/>
      <path d="M-44-3-5-22Q0-24 5-22L44-3Q52 0 44 4L5 23Q0 25-5 23L-44 4Q-52 0-44-3" fill="#161327" stroke="currentColor" strokeWidth="1.3"/>
      <path d="M-44-3-5-22Q0-24 5-22L44-3Q52 0 44 4L5 23Q0 25-5 23L-44 4Q-52 0-44-3" fill="currentColor" opacity=".21"/>
      <path d="m-35 12 20 10M9 25l7-3" stroke="currentColor" strokeWidth="2" className="lit"/>
    </g>)}
    <path d="M-35 0 0-17 35 0 0 18Z" fill="none" stroke="currentColor" opacity=".65"/>
  </g>
}
function Core(){
  return <>
    <ellipse rx="137" ry="121" fill="url(#aura)" cy="-18"/>
    <g stroke="currentColor" fill="none">
      <ellipse rx="105" ry="52" opacity=".28" strokeDasharray="2 5"/>
      <ellipse rx="87" ry="42" opacity=".5"/>
      <ellipse rx="87" ry="42" strokeDasharray="50 94" className="orbit lit" strokeWidth="1.7"/>
      <path d="M-67 30v-84M67 30v-84M-58 21v-112M58 21v-112" opacity=".2" strokeDasharray="2 6"/>
    </g>
    <Base size={1.38}/>
    <path d="M-58 1V-90H58V1L0 28Z" fill="url(#beam)"/>
    <g className="float">
      <path d="M0-108C16-96 30-94 48-91V-53Q48-15 0 9Q-48-15-48-53V-91Q-21-93 0-108Z" stroke="#fff" fill="url(#shield)" strokeWidth="1.3" className="lit"/>
      <path d="M0-100Q15-89 41-85V-53Q41-20 0 1Q-41-20-41-53V-85Q-15-89 0-100Z" stroke="#fff" strokeOpacity=".86" strokeWidth="1.7" fill="url(#inner)"/>
      <path d="M0-100V1Q-41-20-41-53V-85Q-15-89 0-100" fill="white" opacity=".13"/>
      <path d="M0-108-8-94-41-85-48-91Q-23-93 0-108M41-85 48-91V-51Q48-16 0 9V1Q41-20 41-53Z" fill="white" opacity=".32"/>
      <path fill="#fff" d="M0-79 23-38 10-44 0-63-10-44-23-38ZM0-56 6-43 0-33-6-43Z"/>
      <path stroke="#fff" strokeWidth="2" d="M-48-85v17M48-83v14M-29-95l13-5" className="lit"/>
    </g>
    <text className="map-label" y="86">Aegis proxy</text>
    <text className="map-sub" y="105">Gateway</text>
  </>;
}
function Stack(){
  return <>
    <Base size={.88}/>
    {[-12,-25,-38].map((y,i)=><g key={y} transform={`translate(0 ${y})`}>
      <path d="M-32 0 0-15 32 0V10L0 26-32 10Z" fill="#0c2628" stroke="currentColor" strokeWidth="1.4"/>
      <path d="M-32 0 0 16 32 0 0-15Z" fill="#14504c" stroke="currentColor"/>
      <path d="M0 16V26M6 18l13-6M-25 7l2 1M-19 10l2 1" stroke="currentColor" strokeWidth="2"/>
      {i===2&&<path d="M-20 0 0-9 20 0 0 10Z" className="lit" fill="currentColor" opacity=".76"/>}
    </g>)}
  </>
}
function Cube(){
  return <><Base size={.9}/><g className="float delay">
    <path d="M-31-43 0-60 31-43V-10L0 7-31-10Z" fill="#67380d" stroke="currentColor" strokeWidth="2" className="lit"/>
    <path d="M0 7V-25L31-43V-10Z" fill="#ab5917" fillOpacity=".68" stroke="currentColor"/>
    <path d="M-31-43 0-60 31-43 0-25Z" fill="#ffb34c" stroke="#fff2b0" strokeWidth="1.5"/>
    <path d="M-26-35 0-20 26-35 M-26-19 0-4 26-19M-13-50 14-34 14-3M13-50-14-34-14-3" fill="none" stroke="#ffde97" strokeWidth="1.6"/>
    <path d="m0-51 14 8-14 8-14-8Z" fill="#fff7c0"/>
  </g></>
}
function Well(){
  return <><Base size={.96}/><ellipse cy="-23" rx="47" ry="39" fill="currentColor" opacity=".17" filter="url(#bloom)"/>
    {Array.from({length:8},(_,i)=><ellipse key={i} rx={8+i*5.5} ry={4+i*2.55} cy={-i*6.4} fill="currentColor" fillOpacity=".07" stroke="currentColor" className="lit" opacity={.32+i*.09} strokeWidth={1+i*.18}/>)}
    <ellipse cy="-45" rx="46" ry="21" fill="none" stroke="white" className="orbit lit" strokeDasharray="30 70" strokeWidth="2"/>
    <ellipse cy="-45" rx="24" ry="10" fill="#141124" stroke="currentColor" strokeWidth="1.4"/>
  </>
}
export function MapView({soc,rows,sample,open,go,showInfo,stage=false,flash=false}:{soc:Soc;rows:Row[];sample:boolean;open:(id:string)=>void;go:(page:number)=>void;showInfo:()=>void;stage?:boolean;flash?:boolean}){
  const [zoom,scale]=useState(1), [pan,move]=useState({x:0,y:0});
  const drag=useRef<{x:number;y:number}|null>(null);
  const shown=rows.slice(0,3);
  const blocked=rows.filter(r=>r.mode==="HARD_BLOCK").length, trapped=rows.filter(r=>r.mode==="TARPIT").length;
  const pulses=Object.keys(soc.pulses);
  const pulse=(target:string)=>pulses.some(k=>k.endsWith(">"+target));
  const hit=pulses.length>0 || (sample&&rows.length>0) || flash;
  const pixel=useContext(PixelMode);
  const [narrow,setNarrow]=useState(false);
  useEffect(()=>{
    if(!pixel||!window.matchMedia)return;
    const query=window.matchMedia("(max-width: 600px)");
    const resize=()=>{setNarrow(query.matches);scale(1);move({x:0,y:0})};
    resize();
    query.addEventListener("change",resize);
    return ()=>query.removeEventListener("change",resize);
  },[pixel]);
  const pool=hit&&(sample||flash||pulses.some(k=>k.startsWith("proxy>")&&k!=="proxy>tarpit"));
  const sink=sample?!!trapped:pulse("tarpit")&&pulses.some(k=>!k.startsWith("proxy")&&k.endsWith(">tarpit"));
  return <div className={"art "+(stage?"stage":"")}>
    <svg viewBox={pixel&&narrow?"0 0 440 400":"0 0 840 340"} className="diagram" role="group" aria-label="Interactive deception topology" style={{cursor:zoom>1?"grab":undefined,transform:`translate(${pan.x}px,${pan.y}px) scale(${zoom})`}}
      onPointerDown={e=>{if(zoom>1&&!(e.target as Element).closest(".point,.pixelTarget")){e.currentTarget.setPointerCapture(e.pointerId);drag.current={x:e.clientX-pan.x,y:e.clientY-pan.y}}}}
      onPointerUp={()=>drag.current=null} onPointerCancel={()=>drag.current=null}
      onPointerMove={e=>{if(drag.current)move({x:Math.max(-300,Math.min(300,e.clientX-drag.current.x)),y:Math.max(-220,Math.min(220,e.clientY-drag.current.y))})}}>
      {pixel?<PixelMap narrow={narrow} soc={soc} shown={shown} sample={sample} blocked={blocked} trapped={trapped}
        open={open} go={go} showInfo={showInfo} pool={pool} sink={sink} direct={pulses.includes("proxy>tarpit")} denied={pulse("block")}/>:<>
      <defs>
        <filter id="bloom" x="-90%" y="-90%" width="280%" height="280%"><feGaussianBlur stdDeviation="11"/></filter>
        <radialGradient id="aura"><stop stopColor="var(--deep)" stopOpacity=".51"/><stop offset="1" stopColor="var(--deep)" stopOpacity="0"/></radialGradient>
        <linearGradient id="beam" x2="0" y2="1"><stop stopColor="var(--deep)" stopOpacity="0"/><stop offset="1" stopColor="var(--accent)" stopOpacity=".48"/></linearGradient>
        <linearGradient id="shield" x2=".55" y2="1"><stop stopColor="#fff"/><stop offset=".2" stopColor="var(--accent)"/><stop offset=".68" stopColor="var(--deep)"/><stop offset="1" stopColor="var(--accent)"/></linearGradient>
        <linearGradient id="inner" x1="0" x2="1" y2=".62"><stop stopColor="var(--accent)"/><stop offset=".42" stopColor="var(--deep)"/><stop offset="1" stopColor="#21183d"/></linearGradient>
      </defs>
      {Array.from({length:115},(_,i)=><circle key={i} cx={i*149%830} cy={i*i*29%319+7} r={i%4===0?1.4:.75} fill="var(--accent)" opacity={.12+i%6*.065}/>)}
      <Cable id="protected" tone="mint" d="M298 195H358C425 195 391 22 493 22H548C593 22 579 79 638 79H654" on={false}/>
      <Cable id="pool" tone="amber" d="M302 195H350C427 195 416 230 472 230H521" on={pool}/>
      <Cable id="sink" tone="violet" d="M524 230H738" on={sink}/>
      {pulses.includes("proxy>tarpit")&&<Cable id="direct" tone="violet" d="M294 195C425 195 376 163 476 163H656Q726 163 734 228" on/>}
      <Cable id="deny" tone="red" d="M299 195C402 195 384 78 470 78" on={pulse("block")}/>
      {(shown.length?shown:[null]).map((row,i,list)=>{
        const y=186+(i-(list.length-1)/2)*93;
        const tone=row?.mode==="MONITOR"?"sky":row?"red":"muted";
        return <g key={row?.id??"idle"}>
          <Cable tone={tone} id={"source"+i} d={`M157 ${y}C220 ${y} 214 195 299 195`} on={!!row && ((sample&&i===0)||pulses.includes(row.id+">proxy"))}/>
          <g transform={`translate(17 ${y-27})`} className={"source "+tone+(row?" point":"")} role={row?"button":undefined} tabIndex={row?0:undefined} aria-label={row?"Inspect "+row.ip:undefined} onClick={()=>row&&open(row.id)} onKeyDown={e=>{if(row&&(e.key==="Enter"||e.key===" ")){e.preventDefault();open(row.id)}}}>
            <rect width="146" height="54" rx="12" fill="var(--panel)" stroke="currentColor" strokeOpacity={row&&row.id===soc.selected?1:.42}/>
            <rect width="146" height="54" rx="12" fill="currentColor" opacity=".055"/>
            <g transform="translate(10 15)"><I n={row?"Fingerprint":"Globe"} s={23}/></g>
            <text x="40" y="23" className="ip">{row?row.ip.includes(":")||row.ip.length>14?row.id.slice(0,12):displayText(row.ip):"Ingress"}</text>
            <text x="40" y="40" className="subip">{row?.type?trapInfo[row.type][0]:row?"Manual":"No hits yet"}</text>
          </g>
        </g>;
      })}
      <Point x={295} y={195} label="Aegis system status" click={showInfo} tone="violet"><Core/></Point>
      <Point x={474} y={78} label="View blocked sessions" click={()=>go(2)} tone="red">
        <circle r="25" fill="var(--panel)" stroke="currentColor" strokeOpacity=".7"/><circle r="21" fill="currentColor" opacity=".09"/>
        <g transform="translate(-12 -12)"><I n="ShieldBan" s={24}/></g>
        <text y="49" className="map-label">Blocked · {blocked}</text>
      </Point>
      <Point x={660} y={78} label="NovaPay route details" click={showInfo} tone="mint">
        <Stack/><text y="64" className="map-label">NovaPay</text>
        <text y="82" className="map-sub">Protected app</text>
      </Point>
      <Point x={518} y={230} label="Manage traps" click={()=>go(4)} tone="amber"><Cube/><text y="65" className="map-label">Honey traps</text><text y="84" className="map-sub">{soc.traps.filter(t=>t.active).length} active</text></Point>
      <Point x={733} y={230} label="Open tarpit sessions" click={()=>go(5)} tone="violet"><Well/><text y="65" className="map-label">Tarpit</text><text y="84" className="map-sub">{trapped} contained</text></Point>
    </>}
    </svg>
    <div className="zoom">
      <IconButton icon="Minus" label="Zoom out" disabled={zoom<=.75} click={()=>{scale(Math.max(.75,zoom-.25));move({x:0,y:0})}}/>
      <IconButton icon="Plus" label="Zoom in" disabled={zoom>=2.5} click={()=>scale(Math.min(2.5,zoom+.25))}/>
      <IconButton icon="Scan" label="Fit map" click={()=>{move({x:0,y:0});scale(1)}}/>
    </div>
  </div>;
}
