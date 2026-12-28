/**
 * Hand-plotted sprites. Coordinates are on an integer grid. Commands paint
 * over earlier pixels. Each color becomes one SVG path with no raster assets.
 */
type Stamp = ReturnType<typeof sprite>;
type Paint = {
  box: (x:number,y:number,w:number,h:number,color:string)=>void;
  cut: (x:number,y:number,w:number,h:number,r:number,color:string)=>void;
  line: (x:number,y:number,endX:number,endY:number,color:string,weight?:number)=>void;
};
const ink="#0b0918", steel="#34314f", white="#fff6ee", light="#e6ddff";
const lime="#6dffd6", blue="#239bac", red="#ff657b", gold="#ffb33b";
const hi="var(--px-light)", mid="var(--accent)", lo="var(--deep)", shade="var(--px-shadow)";
function sprite(width:number,height:number,draw:(tools:Paint)=>void){
  const pixels=Array.from({length:height},()=>Array<string>(width).fill(""));
  const box:Paint["box"]=(x,y,w,h,c)=>{
    for(let r=y;r<y+h;r++)for(let s=x;s<x+w;s++){
      if(r>=0&&r<height&&s>=0&&s<width)pixels[r][s]=c;
    }
  };
  const cut:Paint["cut"]=(x,y,w,h,r,c)=>{
    for(let i=0;i<h;i++){
      const gap=Math.max(0,r-i,r-h+1+i);
      box(x+gap,y+i,w-2*gap,1,c);
    }
  };
  const line:Paint["line"]=(x,y,X,Y,c,b=1)=>{
    const steps=Math.max(Math.abs(X-x),Math.abs(Y-y),1);
    for(let i=0;i<=steps;i++)box(Math.round(x+(X-x)*i/steps),Math.round(y+(Y-y)*i/steps),b,b,c);
  };
  draw({box,cut,line});
  const colors=new Map<string,string>();
  pixels.forEach((row,y)=>{
    for(let x=0;x<width;){
      const c=row[x];let end=x+1;
      while(end<width&&row[end]===c)end++;
      if(c)colors.set(c,(colors.get(c)??"")+"M"+x+" "+y+"h"+(end-x)+"v1h-"+(end-x)+"Z");
      x=end;
    }
  });
  return {width,height,paths:[...colors]};
}

// The terminal has a dark glass display, a floppy drive and a low stepped keyboard.
const terminal=sprite(44,42,({box:b,cut:c,line:l})=>{
  c(5,1,34,27,3,ink); c(6,2,32,25,2,shade);
  c(6,2,30,24,2,mid);c(7,2,27,23,2,hi);
  b(9,2,22,1,white);b(7,4,1,17,white);b(8,3,3,1,white);
  b(34,4,1,20,lo);b(36,4,1,19,lo);
  for(let i=0;i<4;i++)b(36,7+i*2,2,1,ink);
  c(9,4,23,18,2,lo);c(10,5,22,17,2,steel);
  c(10,6,22,16,2,ink);c(11,7,20,14,2,"#143346");
  c(12,8,18,12,1,"#102936");
  for(let i=0;i<5;i++)b(13,9+2*i,16,1,"#113242");
  l(12,9,13,8,"#458492");b(14,8,4,1,"#458492");b(12,10,1,3,"#285361");
  l(15,11,18,14,blue,2);l(18,14,15,17,blue,2);
  l(15,10,18,13,lime,2);l(18,13,15,16,lime,2);b(15,10,2,1,"#ceffef");
  b(21,16,6,2,lime);b(21,17,6,1,blue);
  b(9,23,5,1,lo);b(29,23,2,1,blue);b(29,23,1,1,lime);
  b(8,25,24,1,lo);b(11,26,20,2,ink);b(13,26,16,1,shade);
  c(4,28,36,7,1,ink);b(5,29,34,5,shade);b(5,29,30,4,mid);b(5,29,30,1,hi);
  b(6,30,2,2,ink);b(6,30,1,1,gold);b(9,30,5,1,lo);
  b(22,30,11,2,ink);b(24,31,6,1,steel);
  for(let i=0;i<3;i++)b(36,29+i*2,2,1,lo);
  c(4,34,30,3,1,ink);c(3,35,32,3,1,ink);c(2,36,34,5,1,ink);
  b(4,36,30,3,hi);b(5,35,28,1,mid);b(3,38,32,2,lo);
  for(let i=0;i<9;i++){b(6+i*3,35,2,1,shade);b(5+i*3,37,2,1,lo)}
  b(13,37,11,1,mid);b(4,38,30,1,mid);
  c(36,36,7,5,1,ink);c(37,37,5,3,1,mid);b(38,37,2,1,hi);b(38,39,3,1,lo);
});
const bank=sprite(30,30,({box:b,cut:c})=>{
  const pale="#b8fee6", mint="#54d9ba", low="#198787", dark="#195165";
  c(3,26,25,4,1,ink);b(5,27,21,2,dark);
  for(let i=0;i<3;i++){
    const y=6+i*7;
    c(3,y,25,8,1,ink);b(4,y+1,23,5,dark);b(4,y+1,20,5,mint);
    b(5,y+1,18,1,pale);b(6,y+2,16,3,ink);
    b(7,y+3,5,1,low);b(13,y+3,1,1,low);
    b(17,y+3,1,1,i===2?gold:lime);b(19,y+3,2,1,lime);
    b(4,y+5,20,1,low);b(6,y+6,18,1,dark);b(25,y+2,1,3,low);
  }
  c(4,4,23,4,1,ink);b(5,5,20,2,mint);b(6,5,15,1,pale);
  c(10,0,11,10,2,ink);c(11,1,9,8,2,low);c(11,1,8,7,2,mint);
  b(13,1,4,1,pale);b(14,3,3,1,ink);b(13,4,2,1,ink);b(14,5,2,1,ink);b(13,6,3,1,ink);
});
const chest=sprite(30,26,({box:b,cut:c})=>{
  const copper="#ae481c", wood="#6a2420", honey="#ffcb53", pale="#fff29d";
  c(1,4,28,20,3,ink);c(2,5,26,17,2,copper);
  b(3,7,22,13,"#da6518");b(4,6,20,4,"#f6971d");
  b(4,5,21,1,honey);b(6,6,15,1,pale);b(4,9,18,1,copper);
  b(2,11,26,3,ink);b(3,10,22,1,gold);b(3,13,22,1,honey);
  b(3,16,22,1,copper);b(3,19,22,1,copper);b(3,20,22,1,wood);b(25,7,2,13,wood);
  for(const x of [4,20]){
    b(x-1,6,5,5,wood);b(x,6,3,5,honey);b(x+1,6,2,2,pale);b(x,9,1,2,gold);
    b(x-1,13,5,9,wood);b(x,13,3,8,gold);b(x,13,2,6,honey);b(x,14,1,3,pale);
    b(x+1,18,1,1,copper);
  }
  c(10,9,9,10,2,ink);c(11,10,7,8,1,honey);b(12,10,5,1,pale);b(11,11,1,5,pale);
  b(12,16,5,2,"#ef861c");b(13,12,3,2,ink);b(14,14,1,2,ink);
  b(5,21,4,1,copper);b(20,21,4,1,copper);
  b(0,5,3,1,pale);b(1,4,1,3,pale);b(22,1,5,1,pale);b(24,0,1,4,pale);
});
const barricade=sprite(30,21,({box:b,cut:c})=>{
  for(const x of [5,21]){
    b(x,3,4,16,ink);b(x+1,4,2,14,steel);b(x+1,12,1,6,"#817d97");
    b(x-2,18,8,3,ink);b(x-1,18,6,1,"#9c91ac");
    c(x-1,0,6,6,1,ink);c(x,1,4,5,1,red);b(x+1,1,1,2,"#ffe0bc");
  }
  c(0,4,30,10,1,ink);b(1,5,28,7,"#902344");b(1,5,28,6,red);
  for(let y=0;y<6;y++)for(let x=1;x<29;x++)if((x+y+1)%9<4)b(x,5+y,1,1,y===5?"#e5bdc0":white);
  b(2,6,1,1,ink);b(27,6,1,1,ink);
});
const portal=sprite(34,32,({box:b,cut:c})=>{
  c(1,25,32,6,2,ink);b(4,26,26,3,shade);b(5,26,24,1,lo);b(8,29,18,1,lo);
  c(4,24,26,5,2,ink);b(6,25,22,2,mid);
  for(const [r,color] of [ [0,ink],[1,shade],[2,lo],[3,mid],[4,hi],[5,lo],[6,shade],[7,ink] ] as const)
    c(4+r,1+r,26-r*2,26-r*2,Math.max(1,8-r),color);
  b(12,4,7,1,white);b(7,11,2,5,hi);b(10,8,2,2,white);
  b(23,18,2,2,hi);b(14,24,8,1,hi);b(20,23,2,1,white);
  b(16,9,1,10,lo);b(12,13,10,1,lo);c(14,11,5,5,2,mid);c(15,12,3,3,1,white);
  for(const [x,y] of [[3,3],[0,13],[7,25],[30,8],[32,21],[27,2]])b(x,y,2,2,mid);
  b(30,18,3,1,hi);b(31,17,1,3,hi);b(2,20,3,1,hi);b(3,19,1,3,hi);
});

// Small four-color inventory items, for the dashboard counters.
const radar=sprite(20,20,({cut:c,box:b,line:l})=>{
  c(1,1,18,18,5,ink);c(2,2,16,16,4,lo);c(2,2,15,15,4,mid);
  c(3,3,13,13,4,ink);c(5,5,9,9,2,shade);c(6,6,7,7,2,ink);
  b(9,4,1,11,shade);b(4,9,11,1,shade);
  c(8,8,3,3,1,hi);l(10,8,15,3,mid);b(14,4,2,2,white);
  b(5,11,2,2,lime);b(10,5,1,1,lime);b(12,10,2,2,lo);b(5,3,3,1,hi);
});
const padlock=sprite(20,20,({cut:c,box:b})=>{
  c(4,0,12,13,3,ink);c(5,1,10,11,2,"#8497bf");c(5,1,9,11,2,light);c(7,3,6,9,1,ink);b(7,1,4,1,white);
  c(1,7,18,13,2,ink);c(2,8,16,11,1,"#227286");c(2,8,14,10,1,"#36d2b7");b(3,8,12,1,"#a6ffda");b(2,9,1,7,"#a6ffda");
  b(3,16,13,2,"#2baca2");b(7,11,4,3,ink);b(8,14,2,2,ink);
});
const bolt=sprite(20,20,({box:b})=>{
  const silhouette=[
    [9,17],[8,17],[8,16],[7,15],[6,14],[5,13],[5,12],[4,12],[3,17],[2,17],
    [2,16],[2,15],[7,14],[7,13],[6,12],[6,11],[5,10],[5,9],[4,8],[4,6]
  ];
  silhouette.forEach(([left,right],y)=>b(left,y,right-left+1,1,ink));
  silhouette.slice(1,-1).forEach(([left,right],i)=>{
    const y=i+1;
    const start=y===11?8:left+1;
    const end=y===8?10:right-1;
    b(start,y,Math.max(1,end-start+1),1,"#459cf0");
    b(start,y,Math.max(1,end-start-1),1,"#83ddff");
    b(start,y,1,1,"#cdfaff");
  });
  b(5,9,10,1,"#c5f9ff");b(3,11,5,1,ink);
});
export const sprites={terminal,bank,chest,barricade,portal,radar,padlock,bolt} satisfies Record<string,Stamp>;
export type SpriteName=keyof typeof sprites;
