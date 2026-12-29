/**
 * Offline, selectable-text A4 report. Accepts the masked forensic dossier only.
 * All evidence is hexadecimal PDF string data. Unrepresentable code points are
 * rendered as explicit Unicode escapes so hostile input cannot alter the document.
 */
import type { IncidentDossier } from "./types.ts";

const navy="0.073 0.071 0.16", purple="0.36 0.20 0.76", grey="0.31 0.34 0.44", pale="0.95 0.94 1";
function printable(value:string):string {
  return value.replace(/[\u2013\u2014]/g,"-").replace(/\u2026/g,"...").replace(/\u2022/g,"*")
    .replace(/\t/g,"    ").replace(/\r\n?/g,"\n").replace(/[^\x20-\x7E\xA1-\xFF\n]/gu,c=>"\\u{"+c.codePointAt(0)!.toString(16)+"}");
}
function hex(s:string) {return Array.from(printable(s),c=>c.charCodeAt(0).toString(16).padStart(2,"0")).join("")}
const stamp=(s:string)=>new Date(s).toISOString().replace("T"," ").replace("Z"," UTC");
const pct=(v:number)=>Math.round(v*100)+"%";

export function reportBytes(d:IncidentDossier,sample=false):Uint8Array {
  const pages:string[][]=[];
  let y=0,page:string[]=[];
  function text(x:number,top:number,s:string,size=10,font=1,color=navy) {
    page.push(`BT ${color} rg /F${font} ${size} Tf 1 0 0 1 ${x} ${842-top} Tm <${hex(s)}> Tj ET`);
  }
  function rect(x:number,top:number,w:number,h:number,color:string){
    page.push(`${color} rg ${x} ${842-top-h} ${w} ${h} re f`);
  }
  function newPage(){
    pages.push(page=[]);
    rect(0,0,595,62,navy);rect(0,62,595,3,"0.63 0.45 1");
    text(38,38,"AEGIS",19,2,"1 1 1");text(114,37,"/   DECEPTION SOC",10,2,"0.77 0.71 1");
    text(401,37,sample?"REHEARSAL / SAMPLE DATA":"INCIDENT  /  FORENSICS",10,2,"1 1 1");
    y=98;
  }
  function room(h:number) { if(y+h>782)newPage() }
  function title(s:string){
    room(65);rect(38,y-15,519,25,pale);rect(38,y-15,3,25,purple);text(49,y+1,s,11,2,purple);y+=29;
  }
  function line(label:string,value:string) {
    room(16);
    if(label)text(39,y,label,9.2,2,grey);
    const max=label?73:92;
    for (let part of printable(value).split("\n")){
      do {
        room(14);
        let take=max;
        if(part.length>max && part.lastIndexOf(" ",max)>max/2)take=part.lastIndexOf(" ",max)+1;
        text(label?155:39,y,part.slice(0,take),9.2,3);y+=13;part=part.slice(take);
      }while(part);
    }
    y+=5;
  }
  const m=d.metrics, b=d.behavior, c=d.containment;
  newPage();
  text(38,y+5,"Incident report",25,2);y+=28;
  line("Fingerprint",d.fingerprint_id);line("Generated",stamp(d.generated_at));
  if(sample)line("Rehearsal","Synthetic evidence. For demonstration only.");
  if(!d.evidence_complete||d.timeline_omitted)line("Coverage","Partial evidence. Omitted timeline entries: "+d.timeline_omitted);
  y+=10;title("01     Incident summary");
  line("Source IP",d.attacker_ip??"Unknown");line("User agent",d.user_agent??"Unknown");
  line("First seen",stamp(d.first_seen));line("Last seen",stamp(d.last_seen));
  line("Peak score",m.peak_threat_score+"/100");line("Trap hits",m.trap_hits+"   "+(m.trap_types.join(", ")||"No recorded trap"));
  line("Tarpit",m.tarpit_turns+" turns   "+m.tarpit_dwell_seconds+"s dwell   "+(m.transcript_status??"No transcript"));
  line("Current policy",c.mode+"   "+(c.set_by??"No active policy"));
  if(c.reason)line("Reason",c.reason);
  if(c.since)line("Set at",stamp(c.since));
  if(c.expires_at)line("Expires",stamp(c.expires_at));
  y+=10;title("02     Behavioral profile");
  line("Classification",b.archetype);line("Profile fit",pct(b.confidence)+"   Anomaly score "+pct(b.anomaly_score));
  for(const s of b.top_signals)line("Signal",s);
  line("Model note","Confidence measures fit to synthetic training profiles. Real-world accuracy has not been measured.");
  y+=10;title("03     MITRE ATT&CK");
  if(!d.mitre_techniques.length)line("","No technique mapped.");
  for(const t of d.mitre_techniques)line(t.id,t.tactic+" / "+t.name+"\n"+t.explanation);
  y+=10;title("04     Recommended actions");
  d.recommended_actions.forEach((s,i)=>line("Step "+(i+1),s));
  y+=10;room(142);title("05     Timeline in UTC");
  line("Coverage","Snapshot of retained evidence and the current policy only. Earlier policy changes may be absent. Masked excerpts can be truncated.");
  if(!d.timeline.length)line("","No timeline entries retained.");
  for(const t of d.timeline){
    room(48);
    text(39,y,stamp(t.at),9,3,purple);
    if(t.threat_score!==null)text(444,y,"Score "+t.threat_score,9,2);
    y+=15;line("",t.summary+(t.excerpt?"\n"+t.excerpt:""));y+=5;
  }
  const objects=[
    "<< /Type /Catalog /Pages 2 0 R >>",
    `<< /Type /Pages /Kids [${pages.map((_,i)=>6+2*i+" 0 R").join(" ")}] /Count ${pages.length} >>`,
    ...["Helvetica","Helvetica-Bold","Courier"].map(f=>`<< /Type /Font /Subtype /Type1 /BaseFont /${f} /Encoding /WinAnsiEncoding >>`),
  ];
  pages.forEach((lines,i)=>{
    page=lines;rect(38,798,519,1,pale);
    text(38,816,"AEGIS   /   "+d.fingerprint_id+(sample?"    SAMPLE":""),8,3,grey);
    text(475,816,`Page ${i+1} of ${pages.length}`,8,2,grey);
    const stream=page.join("\n")+"\n";
    objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${7+2*i} 0 R >>`,`<< /Length ${stream.length} >>\nstream\n${stream}endstream`);
  });
  let pdf="%PDF-1.4\n";
  const offsets=objects.map((o,i)=>{const start=pdf.length;pdf+=`${i+1} 0 obj\n${o}\nendobj\n`;return String(start).padStart(10,"0")+" 00000 n \n"});
  const xref=pdf.length;
  pdf+="xref\n0 "+(objects.length+1)+"\n0000000000 65535 f \n"+offsets.join("")+`trailer\n<< /Root 1 0 R /Size ${objects.length+1} >>\nstartxref\n${xref}\n%%EOF\n`;
  return new TextEncoder().encode(pdf);
}
export function saveReport(d:IncidentDossier,sample:boolean){
  const data=reportBytes(d,sample);
  const link=document.createElement("a");
  link.href=URL.createObjectURL(new Blob([new Uint8Array(data)],{type:"application/pdf"}));
  link.download="Aegis-"+(sample?"SAMPLE-":"")+d.fingerprint_id.replace(/[^a-z0-9_-]/gi,"")+".pdf";
  document.body.appendChild(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
}
