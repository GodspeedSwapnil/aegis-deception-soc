/**
 * Aegis's compact, one-bit glyphs. One hexadecimal triplet per 12-pixel
 * scanline. Blank top and bottom margins are added by the renderer.
 */
const masks: Record<string, string> = {
  LayoutGrid: "f9f f9f f9f f9f f9f 000 000 f9f f9f f9f f9f f9f",
  Network: "0f0 090 090 0f0 060 060 7fe 204 f0f 909 909 f0f",
  ShieldAlert:"060 1f8 7fe 606 666 666 606 366 306 18c 0f0 060",
  ChartSpline:"000 003 007 067 066 066 666 666 666 666 000 fff",
  Hexagon: "3fc 7fe c03 c03 fff e07 dfb e07 606 7fe 3fc",
  MessagesSquare:"7f8 c0c c0c dac c0f 7f9 301 601 0ff 00c 006",
  FileText: "ff0 c18 c0c c7e c06 df6 c06 df6 c06 df6 c06 ffe",
  Settings: "0f0 6f6 7fe 39c f0f e07 e07 f0f 39c 7fe 6f6 0f0",
  Activity: "040 0c0 0c0 1e0 1a8 3ac f3f 036 030 030 020",
  ArrowRight:"020 030 018 00c ffe ffe 00c 018 030 020",
  ArrowUpRight:"0fe 0fe 00e 01e 036 066 0c6 180 300 600 400",
  Bot:"060 060 7fe c03 c03 d9b d9b c03 fff 3fc 30c",
  Box:"060 198 606 c63 a65 969 969 969 969 666 198 060",
  BrainCircuit:"198 3bc 72e 667 3ec e67 76e 667 3fc 199 018",
  Check: "003 006 00c 018 830 c60 6c0 380 100",
  ChevronDown:"c03 606 30c 198 0f0 060",
  ChevronRight:"300 180 0c0 060 030 030 060 0c0 180 300",
  ChevronsUpDown:"060 0f0 198 30c 000 000 30c 198 0f0 060",
  CircleCheck:"0f0 3fc 60e 403 c0b c1b db3 ce3 446 606 3fc 0f0",
  Clock3: "0f0 3fc 606 462 c63 c63 c7b c0b 402 606 3fc 0f0",
  Copy:"7f8 408 408 4ff 481 481 481 781 081 081 081 0ff",
  Database: "3fc 7fe c03 7fe 3fc c03 7fe 3fc c03 7fe 3fc",
  Download:"060 060 060 060 666 36c 1f8 0f0 060 c03 c03 fff",
  Eye: "0f0 3fc 606 c63 8f1 8f1 c63 606 3fc 0f0",
  FileDown:"7f0 418 40c 41e 462 462 56a 4f2 462 402 402 7fe",
  FileLock2:"7f0 418 40c 41e 402 472 48a 4fa 4da 4fa 402 7fe",
  Fingerprint:"0f0 306 4f9 901 a75 a95 ab5 ab5 a55 455 494 108",
  FlaskConical:"1f8 090 090 090 108 204 7fe 77e dff fef fff 7fe",
  Globe: "0f0 198 324 624 c23 fff fff c23 624 324 198 0f0",
  KeyRound:"078 0fc 18e 186 186 1fc 3f8 700 e00 fc0 cc0 c00",
  Layers: "060 1f8 7fe fff 7fe 1f8 c63 606 b99 c63 306 0f0",
  ListFilter:"fff fff 000 000 3fc 3fc 000 000 0f0 0f0",
  Maximize2: "03f 03f 007 00f 01b 030 0c0 d80 f00 e00 fc0 fc0",
  Menu:"fff fff 000 000 fff fff 000 000 fff fff",
  Move:"060 0f0 1f8 060 264 7fe 7fe 264 060 1f8 0f0 060",
  Minimize:"002 026 02c 038 03e 000 000 7c0 1c0 340 640 400",
  Minimize2:"002 026 02c 038 03e 000 000 7c0 1c0 340 640 400",
  Minus:"7fe 7fe",
  Monitor:"fff c03 c03 c03 c03 c03 c03 fff 060 060 3fc",
  Orbit:"0f0 306 403 81f 87f 9e9 bf1 fe1 c02 406 30c 0f0",
  Pause:"38e 38e 38e 38e 38e 38e 38e 38e 38e 38e",
  Pin:"3fc 3fc 108 108 108 30c 7fe 7fe 060 060 060 060",
  PinOff:"bfc 508 308 108 188 34c 7fe 7fe 068 064 062 061",
  Play:"600 780 7e0 7f8 7fe 7fe 7f8 7e0 780 600",
  Plus:"060 060 060 060 fff fff 060 060 060 060",
  Presentation:"fff fff 402 482 4e2 4f2 4e2 482 7fe 060 0f0 198",
  Radio:"204 402 891 909 969 969 909 891 402 204",
  RadioTower:"204 402 999 a65 999 402 0f0 090 198 108 30c 204",
  RefreshCw:"0f0 31b 407 81f 800 000 001 f81 e02 d8c 0f0",
  RotateCcw:"0f0 b18 e04 f82 003 003 003 406 60c 318 0f0",
  Scan:"f0f c03 c03 000 000 000 000 000 000 c03 c03 f0f",
  Search:"1e0 3f0 618 408 408 618 3f0 1f8 01c 00e 007 003",
  Shuffle:"004 c3e 664 360 1c0 1c0 360 664 c3e 004",
  ShieldBan:"060 1f8 7fe 706 786 6c6 666 336 31e 18c 0f0 060",
  ShieldCheck:"060 1f8 7fe 606 60e 61e 6b6 376 326 18c 0f0 060",
  SlidersHorizontal:"180 3c0 e7f 3c0 180 000 018 03c fe7 03c 018",
  UserRound:"0f0 198 198 198 0f0 000 3fc 606 c03 c03 c03",
  Waypoints:"00f 00f 00f 006 406 7fe 7fc 400 f00 f00 f00",
  X:"c03 606 30c 198 0f0 060 0f0 198 30c 606 c03",
  Zap:"03c 078 0f0 1e0 3c0 7fe 3fc 078 0f0 1c0 180 100",
  CircleDot:"0f0 3fc 606 402 c63 c63 402 606 3fc 0f0",
};

function maskPath(mask: string) {
  const rows=mask.split(" ");
  const top=Math.floor((12-rows.length)/2);
  let path="";
  rows.forEach((bits,i)=>{
    const row=parseInt(bits,16).toString(2).padStart(12,"0");
    for(const run of row.matchAll(/1+/g)){
      const w=run[0].length;
      path+="M"+run.index+" "+(top+i)+"h"+w+"v1h-"+w+"Z";
    }
  });
  return path;
}
export const glyphs: Record<string,string> = Object.fromEntries(
  Object.entries(masks).map(([name,mask])=>[name,maskPath(mask)])
);
