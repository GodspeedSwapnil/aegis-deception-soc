"use client";
import { useEffect, useState, type ReactNode } from "react";
import { SocContext, NO_DOSSIER, type Soc } from "../lib/soc-data";
import { activePolicies, modeOf, setPolicy, TRAP_TYPES, type Policies } from "../lib/state";
import type { HoneyToken, ContainmentMode, IncidentDossier, TarpitTranscript, TrapHitEvent, TrapType, TimelineEntry } from "../lib/types";
import { trapInfo } from "./model";
const clients=["192.0.2.148","198.51.100.42","203.0.113.17","192.0.2.91","203.0.113.8","198.51.100.6","192.0.2.203","198.51.100.78"];
const fp=(i:number)=>"fp_"+["c82abe7ef61171da","9c3efea1237284b2","2491cd39e283abab","673cfd87677ae983","fd9747339ab023ce","17aa39bf0346c197","13a8b267544fae36","abaa75ed00fb45f6"][i];
const labels=["Admin directory","Backup manifest","Payments key","Dormant account"];
const iso=(n:number)=>new Date(n).toISOString();
const names=["Admin route","Backup file","API key","Canary record"];
const mitre=["T1190","T1552.001","T1078","T1213"];
const values=["/sample/admin","/sample/archive.txt","sample_08fdcf6320","DEMO-00412"];
const scores=[85,90,95,98];
const types=[2,0,3,1,2,3,0,1];
function seed(now:number) {
  const traps:HoneyToken[]=TRAP_TYPES.map((type,i)=>({id:"sample_"+i,type,label:labels[i],value:values[i],placement:["Demo service","Demo archive","Sample config","Sample ledger"][i],created_at:iso(now-7e6),active:true,schema_version:"1"}));
  const intervals=[12,43,66,134,169,248,318,436,454,492,623,944,1176,1312,1382,1594,1712,1734,1778,1900,1980,2241,2387,2710,2840,2900,3024,3401];
  const events:TrapHitEvent[]=intervals.map((seconds,index)=>{
    const i=index%8,k=types[i];
    return {schema_version:"1",id:"evt_sample"+index,token_id:traps[k].id,trap_type:TRAP_TYPES[k],occurred_at:iso(now-seconds*1000),
      attacker:{ip:clients[i],user_agent:"Sample client "+(i+1),fingerprint_id:fp(i),headers_hash:"sample"},
      request:{method:"GET",path:["/sample/admin","/sample/archive.txt","/sample/payments","/sample/ledger"][k],query:"",body_excerpt:""},
      action_taken:"TARPIT",threat_score:scores[k],detection_latency_ms:[.24,.32,.19,.39,.15,.24,.29,.4,.19,.27,.25][index%11],mitre_techniques:[mitre[k]]};
  });
  const policies:Policies={};
  const transcripts:TarpitTranscript[]=clients.map((_,i)=>{
    const e=events[i], start=Date.parse(e.occurred_at), id=fp(i);
    const mode=i===2||i===5?"HARD_BLOCK":i===3||i===6?"MONITOR":"TARPIT";
    if(mode!=="MONITOR")policies[id]={schema_version:"1",id:"pol_sample"+i,fingerprint_id:id,created_at:iso(start+10),set_by:mode==="HARD_BLOCK"?"analyst":"auto",mode,reason:"Sample policy",expires_at:null};
    return {schema_version:"1",id:"tar_"+i,event_id:e.id,fingerprint_id:id,started_at:iso(start),ended_at:mode==="TARPIT"?null:iso(start+6800),turns:[
      {role:"attacker",at:iso(start),content:"GET "+e.request.path,source:null},
      {role:"tarpit",at:iso(start+530),source:"cache",content:'{"status":"ok","dataset":"sample","records":2}'},
      {role:"attacker",at:iso(start+5100),content:"GET /sample/summary",source:null},
      {role:"tarpit",at:iso(start+5700),source:"cache",content:'{"status":"ok","region":"demo","total":2}'}]};
  });
  return {events,policies,traps,transcripts};
}
// Rehearsal is a separate context. It never opens a socket or calls a control endpoint.
export function Rehearsal({children}:{children:ReactNode}){
  const [data,set]=useState(()=>seed(Date.now()));
  const {events,traps,policies,transcripts}=data;
  const [selected,select]=useState<string|null>(fp(0));
  useEffect(()=>{
    const t=setInterval(()=>set(old=>{
      const active=activePolicies(old.policies,Date.now());
      if(Object.keys(old.policies).length===Object.keys(active).length)return old;
      return {...old, policies:active,transcripts:old.transcripts.map(tr=>tr.ended_at||active[tr.fingerprint_id]?tr:{...tr,ended_at:iso(Date.now())})};
    }),1000);
    return ()=>clearInterval(t);
  },[]);
  function dossier(id:string):IncidentDossier {
    const hits=events.filter(e=>e.attacker.fingerprint_id===id);
    const hit=hits[0],t=transcripts.find(tr=>tr.fingerprint_id===id)!,p=policies[id],k=TRAP_TYPES.indexOf(hit.trap_type);
    const timeline: TimelineEntry[]=hits.map(e=>({kind:"trap_hit",summary:trapInfo[e.trap_type][0]+" triggered",excerpt:e.request.method+" "+e.request.path,at:e.occurred_at,trap_type:e.trap_type,threat_score:e.threat_score}));
    for(const turn of t.turns)timeline.push({kind:turn.role==="attacker"?"attacker_request":"tarpit_reply",at:turn.at,summary:turn.role==="attacker"?"Request in tarpit":"Decoy replied from cache",excerpt:turn.content,trap_type:null,threat_score:null});
    if(p) timeline.push({at:p.created_at,kind:"containment",summary:p.mode+" policy applied",excerpt:p.reason,trap_type:null,threat_score:null});
    timeline.sort((a,b)=>Date.parse(a.at)-Date.parse(b.at));
    return {fingerprint_id:id,attacker_ip:hit.attacker.ip,user_agent:hit.attacker.user_agent,first_seen:hits.at(-1)!.occurred_at,last_seen:t.turns.at(-1)!.at,
      containment:{mode:modeOf(policies,id),set_by:p?.set_by??null,reason:p?.reason??null,since:p?.created_at??null,expires_at:p?.expires_at??null},
      metrics:{trap_hits:hits.length,peak_threat_score:hit.threat_score,trap_types:[hit.trap_type],tarpit_turns:t.turns.length,tarpit_dwell_seconds:5.7,transcript_status:t.ended_at?"closed":"active"},
      behavior:{archetype:["Automated Recon Scanner","Automated Recon Scanner","Credential / Key Abuser","Canary Data Exfiltrator"][k],confidence:[.82,.89,.96,.91][k],anomaly_score:[.71,.69,.87,.93][k],top_signals:[hits.length+" recorded trap hits",names[k]+" accessed","Two requests in the sample session"]},
      timeline,timeline_omitted:0,evidence_complete:true,generated_at:iso(Date.now()),
      mitre_techniques:[{id:mitre[k],tactic:["Initial Access","Credential Access","Initial Access","Collection"][k],name:["Exploit Public-Facing Application","Credentials In Files","Valid Accounts","Data from Information Repositories"][k],explanation:"Illustrative mapping for the "+names[k].toLowerCase()+" fixture."}],
      recommended_actions:["Review the sample request sequence.","Verify the current policy before closing the incident."]};
  }
  async function contain(id:string,mode:ContainmentMode,duration:number|null){
    const time=Date.now();
    set(old=>({...old,policies:setPolicy(old.policies,{schema_version:"1",id:"pol_"+time,mode,fingerprint_id:id,created_at:iso(time),set_by:"analyst",expires_at:duration?iso(time+duration):null,reason:"Rehearsal action"}),
      transcripts:old.transcripts.map(t=>t.fingerprint_id===id&&mode!=="TARPIT"&&!t.ended_at?{...t,ended_at:iso(time)}:t)}));
  }
  const value:Soc={...data,health:null,healthError:null,sockets:{events:"closed",containment:"closed",tarpit:"closed"},
    policiesError:null,eventsError:null,transcriptsError:null,trapsError:null,incidentsError:null,forensicsStale:null,
    selected,select,pulses:{},incidents:clients.map((_,i)=>dossier(fp(i))),dossier:{...NO_DOSSIER,data:selected?dossier(selected):null},getDossier:async id=>dossier(id),
    contain,release:id=>contain(id,"MONITOR",null),refreshForensics:()=>{},reload:()=>{},
    mintTrap:async input=>{
      const value=input.value||"sample_"+Date.now();
      if(traps.some(t=>t.active&&t.value===value))throw new Error("That value is already registered.");
      const token:HoneyToken={...input,id:"sample_"+Date.now(),schema_version:"1",active:true,created_at:iso(Date.now()),value};
      set(old=>({...old,traps:[token,...old.traps]}));return token;
    },deactivateTrap:async id=>set(old=>({...old,traps:old.traps.map(t=>t.id===id?{...t,active:false}:t)}))};
  return <SocContext value={value}>{children}</SocContext>;
}
