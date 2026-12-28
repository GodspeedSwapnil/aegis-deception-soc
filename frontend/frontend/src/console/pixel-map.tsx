"use client";
import { memo, type ReactNode } from "react";
import { displayText } from "../lib/state";
import type { Soc } from "../lib/soc-data";
import { trapInfo, type Row } from "./model";
import { sprites,type SpriteName } from "./sprites";
import { I } from "./ui";

// Shrink the station art only. Its label and hit area keep their original size.
const stationScale = 7 / 8;

/** A deterministic skyline keeps server and client markup identical. */
const skyline=Array.from({length:49},(_,n)=>{
  const height=14+(n*37+n*n*17)%73;
  const x=n*18-16;
  return {
    tower:`M${x} 340v-${height}h4v-5h10v5h6v${height}Z`,
    windows:Array.from({length:4},(_,i)=>`M${x+4+6*(i%2)} ${344-height+Math.floor(i/2)*6}h3v2h-3Z`).join(""),
  };
});
const Night=memo(function Night(){
  return <g aria-hidden="true" pointerEvents="none" className="pixelNight" shapeRendering="crispEdges">
    <path fill="var(--px-shadow)" opacity=".23" d={skyline.map(t=>t.tower).join("")}/>
    <path fill="var(--accent)" opacity=".14" d={skyline.filter((_,i)=>i%3!==0).map(t=>t.windows).join("")}/>
    <path fill="#0a0916" opacity=".65" transform="translate(10 29)" d={skyline.filter((_,i)=>i%3!==0).map(t=>t.tower).join("")}/>
    {Array.from({length:85},(_,i)=><rect key={i} x={i*149%822+9} y={(i*i*29+i*43)%285+8}
      width={i%5?2:3} height={i%5?2:3} fill="var(--px-light)" opacity={.13+i%5*.075}/>)}
    {[[59,29],[225,115],[371,58],[124,219],[261,292],[419,273],[574,69],[624,209],[794,166],[769,307]].map(([x,y],i)=>
      <path key={i} className={i%2?"twinkle":"stillStar"} fill={i%3?"var(--accent)":"#ffdaa4"} opacity=".7"
        d={`M${x} ${y}h2v4h4v2h-4v4h-2v-4h-4v-2h4Z`}/>)}
  </g>;
});

function Route({path,tone,on=false}:{path:string;tone:string;on?:boolean}){
  return <g className={"pixelRoute "+tone} shapeRendering="crispEdges" fill="none" stroke="currentColor">
    <path d={path} strokeWidth="9" opacity=".09"/>
    <path d={path} strokeWidth="3" opacity={on ? .75 : .42} strokeDasharray={on?undefined:"7 4"}/>
    {on&&<rect className="dot" x="-4" y="-4" width="8" height="8" fill="#fff" strokeWidth="2">
      <animateMotion dur="2.3s" repeatCount="indefinite" path={path}/>
    </rect>}
  </g>;
}
type PointProps={x:number;y:number;title:string;click:()=>void;children:ReactNode};
function Target({x,y,title,click,children}:PointProps){
  return <g className="pixelTarget" transform={`translate(${x} ${y})`} tabIndex={0} role="button" aria-label={title}
    onClick={click} onKeyDown={e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();click()}}}>
    <title>{title}</title>{children}
  </g>
}
function Station({name,unit,x,y,caption,detail,label,click,offset}:{
  name:SpriteName;unit:number;x:number;y:number;caption:string;detail?:string;label:string;click:()=>void;offset:number;
}){
  const {width,height,paths}=sprites[name], w=width*unit,h=height*unit;
  return <Target x={x} y={y} title={label} click={click}>
    <rect x={-w/2-8} y={-h/2-6} width={w+16} height={h/2+offset+30} fill="transparent"/>
    <g className={"equipment "+name} shapeRendering="crispEdges">
      <g transform={`scale(${stationScale}) translate(${-w/2} ${-h/2}) scale(${unit})`}>
        {paths.map(([color,d])=><path key={color} fill={color} d={d}/>)}
        {name==="terminal"&&<rect className="cursorBlock" x="21" y="16" width="6" height="2" fill="#132e3a"/>}
        {name==="bank"&&<path className="twinkle" fill="#14394c" d="M19 9h2v1h-2z M17 16h1v1h-1z"/>}
        {name==="chest"&&<path className="twinkle" fill="#fffadb" d="M2 2h1v2h2v1H3v2H2V5H0V4h2z"/>}
      </g>
    </g>
    <text y={offset} className="stationTitle">{caption}</text>
    {detail&&<text y={offset+19} className="map-sub">{detail}</text>}
  </Target>
}

export type RoutesProps={
  narrow:boolean;soc:Soc;shown:Row[];trapped:number;blocked:number;sample:boolean;open:(id:string)=>void;go:(n:number)=>void;showInfo:()=>void;
  pool:boolean;sink:boolean;direct:boolean;denied:boolean;
};
export function PixelMap({narrow,soc,shown,trapped,blocked,sample,open,go,showInfo,pool,sink,direct,denied}:RoutesProps){
  const slots:(Row|null)[]=shown.length?shown:[null];
  return <>
    <g transform={narrow?"translate(0 60)":undefined}><Night/></g>
    <Route tone="mint" path={narrow?"M335 118H388V228H55V302":"M320 108V50H336V31H361V20H596V31H616V50H631V77H669"}/>
    <Route tone="red" path={narrow?"M335 136H373V242H161V302":"M360 121H408V107H420V93H461"} on={denied}/>
    <Route tone="amber" path={narrow?"M305 140H358V256H271V302":"M367 174H402V193H418V210H434V231H491"} on={pool}/>
    <Route tone="violet" path={narrow?"M280 302H382":"M531 231H705"} on={sink}/>
    {direct&&<Route tone="violet" path={narrow?"M339 102H405V260H382V302":"M362 160H597V175H694V188H706"} on/>}
    {slots.map((row,i)=>{
      const center=narrow?117:165,spacing=narrow?74:99;
      const y=center+(i-(slots.length-1)/2)*spacing;
      const tone=row?.mode==="MONITOR"?"sky":row?"red":"muted";
      const path=narrow?`M184 ${y}H212V117H273`:
        y===165?"M190 165H299":`M190 ${y}H211V${y+Math.sign(165-y)*28}H227V${y+Math.sign(165-y)*57}H241V165H299`;
      const chosen=row?.id===soc.selected;
      const badge=<g className={tone}>
        <path d="M5 0H163V5H168V57H163V62H5V57H0V5H5Z" fill="#151426" stroke="currentColor" strokeWidth="2" strokeOpacity={chosen?1:.47}/>
        <path d="M7 2H161V7H166V55H161V60H7V55H2V7H7Z" opacity={chosen ? .10 : .025} fill="currentColor"/>
        <path fill="currentColor" opacity={chosen?1:.45} d="M1 9h3v44H1Z"/>
        <g transform="translate(12 18)"><I n={row?"Fingerprint":"Globe"} s={24}/></g>
        <text x="44" y="26" className="ip">{row?row.ip.length>14?row.id.slice(0,12):displayText(row.ip):"Ingress"}</text>
        <text x="44" y="45" className="subip">{row?.type?trapInfo[row.type][0]:row?"Manual policy":"No hits yet"}</text>
      </g>;
      return <g key={row?.id??"empty"}>
        <Route tone={tone} path={path} on={!!row&&((sample&&i===0)||!!soc.pulses[row.id+">proxy"])}/>
        {row?<Target x={22} y={y-31} title={"Inspect "+row.ip} click={()=>open(row.id)}>{badge}</Target>:
          <g transform={`translate(22 ${y-31})`}>{badge}</g>}
      </g>;
    })}
    <Station name="terminal" unit={narrow?3:4} x={narrow?296:319} y={narrow?94:148} offset={narrow?84:104} caption="Aegis proxy" detail="Gateway" label="Aegis system status" click={showInfo}/>
    <Station name="barricade" unit={narrow?2:3} x={narrow?161:500} y={narrow?302:82} offset={narrow?58:57} caption={narrow?"Blocked":"Blocked · "+blocked} detail={narrow?blocked+" active":undefined} label="View blocked sessions" click={()=>go(2)}/>
    <Station name="bank" unit={narrow?2:3} x={narrow?55:677} y={narrow?302:72} offset={narrow?58:65} caption="NovaPay" detail={narrow?"Protected":"Protected app"} label="NovaPay route details" click={showInfo}/>
    <Station name="chest" unit={narrow?3:4} x={narrow?271:510} y={narrow?302:228} offset={narrow?58:70} caption={narrow?"Traps":"Honey traps"} detail={soc.traps.filter(t=>t.active).length+" active"} label="Manage traps" click={()=>go(4)}/>
    <Station name="portal" unit={narrow?2:3} x={narrow?382:703} y={narrow?302:228} offset={narrow?58:70} caption="Tarpit" detail={trapped+(narrow?" held":" contained")} label="Open tarpit sessions" click={()=>go(5)}/>
  </>
}
