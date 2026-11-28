// cat-generator.mjs — Quelle (Source of Truth) für das Voxel-Kätzchen (Modell 2.0, Feinauflösung)
//
// ⚠️ NORMALER WETTER-FLOW: DIESEN GENERATOR NICHT AUSFÜHREN!
//    Das fertige Asset skills/weather-visualizer/cat-widget.js wird nur GELADEN und in das
//    Dashboard injiziert (siehe SKILL.md, Schritt 1&2 Punkt 5).
//
// Nur bei bewusster Modell-/Designänderung ausführen:
//    node cat-generator.mjs
// → regeneriert: skills/weather-visualizer/cat-widget.js  (statisches Widget für Dashboards)
//                <temp-oder-zielordner>/voxel-cat.html    (Standalone-Demo-Seite)

import { writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SKILL      = dirname(fileURLToPath(import.meta.url));
const OUT_WIDGET = join(SKILL, 'cat-widget.js');
const OUT_CAT    = process.argv[2] || join(tmpdir(), 'voxel-cat.html');

// ---------- 1) Basis-Modell (Feingitter: 2x Auflösung, Blickrichtung +Z) ----------
const cells = new Map(); // "x,y,z" -> Farb-Key
function set(x,y,z,c){ cells.set(Math.round(x)+','+Math.round(y)+','+Math.round(z), c); }

// Körper: Ellipsoid (sitzend, Birnenform) — Zentrum (0,6,-0.5), Halbachsen (8.5, 6, 5.5)
for(let x=-9;x<=9;x++)for(let y=0;y<=12;y++)for(let z=-7;z<=6;z++){
 if(((x/8.5)**2)+(((y-6)/6)**2)+(((z+0.5)/5.5)**2)<=1) set(x,y,z,'base'); }

// Hals: Zylinder r<=5, y 9..16 (brückt Körper->Kopf)
for(let x=-5;x<=5;x++)for(let z=-5;z<=5;z++)for(let y=9;y<=16;y++){ if(x*x+z*z<=25) set(x,y,z,'base'); }

// Kopf: Ellipsoid — Zentrum (0,20,0), Halbachsen (8, 6.5, 6)
for(let x=-8;x<=8;x++)for(let y=13;y<=27;y++)for(let z=-6;z<=6;z++){
 if(((x/8)**2)+(((y-20)/6.5)**2)+((z/6)**2)<=1) set(x,y,z,'base'); }

// Ohren: kegelig zulaufende Prismen (Basis y=24 im Kopf, Spitze y=31)
function ear(sx){ // sx = -1 links / +1 rechts
 for(let y=24;y<=31;y++){ const t=(y-24)/7;
  const cx=sx*(-6+t*1.5), cz=-1;
  const w=3*(1-t)+0.5, d=2.5*(1-t)+0.5;
  for(let x=Math.round(cx-w);x<=Math.round(cx+w);x++)for(let z=Math.round(cz-d);z<=Math.round(cz+d);z++){
   if((x-cx)**2/(w*w)+(z-cz)**2/(d*d)<=1) set(x,y,z,'base'); }
  if(y<=28){ const cxp=sx*(-5+t*0.6), wp=w*0.45, dp=d*0.5; // Innenohr pink
   for(let x=Math.round(cxp-wp);x<=Math.round(cxp+wp);x++)for(let z=Math.round(-1-dp);z<=Math.round(-1+dp);z++){
    if((x-cxp)**2/(wp*wp)+(z+1)**2/(dp*dp)<=1) set(x,y,z,'pink'); } } } }
ear(-1); ear(1);

// Schnauze: cremefarbene Frontfläche des Kopfes (Überwrite)
for(let x=-4;x<=4;x++)for(let y=14;y<=20;y++)for(let z=3;z<=6;z++){
 if(((x/8)**2)+(((y-20)/6.5)**2)+((z/6)**2)<=1 && cells.has(x+','+y+','+(z-1))) set(x,y,z,'cream'); }

// Nase: pink, mittig unten auf der Schnauze (Oberfläche)
for(let x=-1;x<=1;x++)for(let y=15;y<=16;y++){ let zs=null;
 for(let z=6;z>=0;z--) if(((x/8)**2)+(((y-20)/6.5)**2)+((z/6)**2)<=1){zs=z;break;}
 if(zs!=null) set(x,y,zs,'pink'); }

// Augen: runde Ellipsen auf der Stirnfront + Glanzlicht
for(const sx of [-1,1]){ for(let x=Math.round(sx*5.5-2);x<=Math.round(sx*5.5+2);x++)for(let y=18;y<=23;y++)for(let z=3;z<=6;z++){
  if(((x-sx*5.5)/1.8)**2+((y-20)/2.3)**2<=1 && ((x/8)**2)+(((y-20)/6.5)**2)+((z/6)**2)<=1) set(x,y,z,'eye'); }
 if(cells.has(Math.round(sx*4)+',21,5')) set(sx*4,21,5,'cream'); } // Glanzlicht

// Stirnstreifen + gewellte Seitenstreifen (Überwrite auf Oberfläche)
for(let x=-1;x<=1;x++)for(let y=23;y<=26;y++)for(let z=-4;z<=4;z++){
 if(((x/8)**2)+(((y-20)/6.5)**2)+((z/6)**2)<=1 && cells.has(x+','+(y-1)+','+z)) set(x,y,z,'dark'); }
for(const sx of [-1,1]) for(let x=sx*7;x<=sx*9;x++)for(let y=2;y<=10;y++)for(let z=-4;z<=1;z++){
 if(((x/8.5)**2)+(((y-6)/6)**2)+(((z+0.5)/5.5)**2)<=1 && ((y-2)%4)<2) set(x,y,z,'dark'); }

// Bauch: cremefarbene Brustfront (Überwrite)
for(let x=-4;x<=4;x++)for(let y=2;y<=9;y++)for(let z=3;z<=5;z++){
 if(((x/8.5)**2)+(((y-6)/6)**2)+(((z+0.5)/5.5)**2)<=1 && cells.has(x+','+y+','+(z-1))) set(x,y,z,'cream'); }

// Pfoten: runde Ellipsoide vorne unten (Hinterseite = Basis; Vorderseite z>=5 wird Handschuh)
for(const sx of [-1,1]) for(let x=Math.round(sx*3-3);x<=Math.round(sx*3+3);x++)for(let y=0;y<=2;y++)for(let z=1;z<=7;z++){
 if(((x-sx*3)/2.5)**2+(y/1.8)**2+((z-4)/2.5)**2<=1 && z<=4) set(x,y,z,'cream'); }

// Schwanz: gekrümmter Bogen (quadratische Bézier), Radius läuft aus, Spitze dunkel
{ const P0=[2,2,-3],P1=[14,0,-5],P2=[13,16,-5];
 for(let i=0;i<=40;i++){ const t=i/40,u=1-t;
  const px=u*u*P0[0]+2*t*u*P1[0]+t*t*P2[0], py=u*u*P0[1]+2*t*u*P1[1]+t*t*P2[1], pz=P0[2];
  const r=2.3-t*1.1, col=t>0.85?'dark':'base';
  for(let x=Math.round(px-r);x<=Math.round(px+r);x++)for(let y=Math.round(py-r);y<=Math.round(py+r);y++){
   if((x-px)**2+(y-py)**2<=r*r) set(x,y,Math.round(pz),col); } } }

// Schnurrhaare: je 3 pro Seite, fächern von der Gesichtsfläche ab (Start AUF der Fläche = verbunden)
for(const sx of [-1,1]) for(let i=-1;i<=1;i++){ const ya=16+i*2; let zs=null;
 for(let z=6;z>=0;z--) if(((sx*5/8)**2)+(((ya-20)/6.5)**2)+((z/6)**2)<=1){zs=z;break;}
 if(zs==null) continue; let ax=sx*5, ay=ya, az=zs;
 for(let s=0;s<4;s++){ set(ax,ay,az,'whisker'); ax+=sx*1.2; az+=0.8; ay-=i*0.3; } }

const VOXELS=[...cells.entries()].map(([k,c])=>{const p=k.split(',').map(Number);return {x:p[0],y:p[1],z:p[2],c};});

// ---------- 2) Accessoires (eigene Gruppen, strikt getrennt voneinander & von der Basis) ----------
const groups = { rain:new Map(), cold:new Map(), sun:new Map() };
function gset(g,x,y,z,c){ const k=Math.round(x)+','+Math.round(y)+','+Math.round(z); if(cells.has(k))return; groups[g].set(k,c); }

// RAIN: dicker gelber Mantel (Hülle ~2 Zellen, vorne Brustfenster offen) + GROSSER roter Schirm
for(let x=-12;x<=12;x++)for(let y=0;y<=12;y++)for(let z=-8;z<=7;z++){
 const inOut=((x/8.5)**2)+(((y-6)/6)**2)+(((z+0.5)/5.5)**2)<=1;
 const inShell=((x/10.8)**2)+(((y-6)/8.2)**2)+(((z+0.5)/7.6)**2)<=1;
 if(inShell && !inOut && !(Math.abs(x)<=4 && z>=3)) gset('rain',x,y,z,'#facc15'); }
for(let y=0;y<=34;y++) for(let x=13;x<=14;x++) for(let z=7;z<=8;z++) gset('rain',x,y,z,'#926b4e'); // Stange (steht am Boden)
for(const yy of [34,35]) for(let x=-2;x<=18;x++)for(let z=-8;z<=12;z++){ if((x-8)**2+(z-2)**2<=100) gset('rain',x,yy,z,'#ef4444'); } // Kappe R=10

// COLD: Mütze (Kappe auf dem Kopf + Pompon) + dicker Schal (Ring am Hals + Ende auf der Brust) + rosa Handschuhe
for(let x=-9;x<=9;x++)for(let y=24;y<=28;y++)for(let z=-7;z<=7;z++){
 const inHead=((x/8)**2)+(((y-20)/6.5)**2)+((z/6)**2)<=1;
 const inCap=((x/9.2)**2)+(((y-20)/7.7)**2)+((z/7.2)**2)<=1;
 if(inCap && !inHead) gset('cold',x,y,z,'#14b8a6'); } // Kappe (Hülle über Kopf-Oberseite, Ohren stecken raus)
for(let x=-1;x<=1;x++)for(let y=28;y<=30;y++)for(let z=-2;z<=0;z++){ if((x/1.6)**2+((y-29)/1.6)**2+((z+1)/1.6)**2<=1) gset('cold',x,y,z,'#f8fafc'); } // Pompon
for(let x=-7;x<=7;x++)for(let z=-7;z<=7;z++){ const r2=x*x+z*z;
 if(r2>=30.25 && r2<=64) for(let y=13;y<=17;y++) gset('cold',x,y,z,'#14b8a6'); } // Schal-Ring (dick, am Hals über dem Mantel)
for(let x=0;x<=3;x++)for(let y=4;y<=9;y++){ let zs=null;
 for(let z=7;z>=-7;z--) if(((x/8.5)**2)+(((y-6)/6)**2)+(((z+0.5)/5.5)**2)<=1){zs=z;break;}
 if(zs!=null) gset('cold',x,y,zs+1,'#14b8a6'); } // Schal-Ende (in der Mantelöffnung)
for(const sx of [-1,1]) for(let x=Math.round(sx*3-3);x<=Math.round(sx*3+3);x++)for(let y=0;y<=2;y++)for(let z=5;z<=7;z++){
 if(((x-sx*3)/2.5)**2+(y/1.8)**2+((z-4)/2.5)**2<=1) gset('cold',x,y,z,'#f472b6'); } // Handschuhe (Pfotenfront)

// SUN: dicke Sonnenbrille (2 Zellen, folgt der Stirnfront; Schnurrhaare stechen hindurch)
for(let y=18;y<=23;y++)for(let x=-8;x<=8;x++){ let zs=null;
 for(let z=6;z>=-6;z--) if(((x/8)**2)+(((y-20)/6.5)**2)+((z/6)**2)<=1){zs=z;break;}
 if(zs!=null){ gset('sun',x,y,zs+1,'#0f172a'); gset('sun',x,y,zs+2,'#0f172a'); } }

// ---------- 3) Faces ----------
const DIRS=[[1,0,0],[-1,0,0],[0,1,0],[0,-1,0],[0,0,1],[0,0,-1]];
function corners(x,y,z,d){
 switch(d){
  case 0: return [[x+1,y,z],[x+1,y+1,z],[x+1,y+1,z+1],[x+1,y,z+1]];
  case 1: return [[x,y,z],[x,y+1,z],[x,y+1,z+1],[x,y,z+1]];
  case 2: return [[x,y+1,z],[x+1,y+1,z],[x+1,y+1,z+1],[x,y+1,z+1]];
  case 3: return [[x,y,z],[x+1,y,z],[x+1,y,z+1],[x,y,z+1]];
  case 4: return [[x,y,z+1],[x+1,y,z+1],[x+1,y+1,z+1],[x,y+1,z+1]];
  case 5: return [[x,y,z],[x+1,y,z],[x+1,y+1,z],[x,y+1,z]];
 }
}

const FACES=[];
for(const v of VOXELS) for(let i=0;i<6;i++){ const d=DIRS[i]; const n=(v.x+d[0])+','+(v.y+d[1])+','+(v.z+d[2]);
 if(!cells.has(n)){ const acc=[]; for(const g in groups) if(groups[g].has(n)) acc.push(g); FACES.push({n:d,c:v.c,pts:corners(v.x,v.y,v.z,i),acc}); } }

const ACC={};
for(const g of Object.keys(groups)){ const occl=new Set(cells.keys()); for(const k of groups[g].keys())occl.add(k); const arr=[];
 for(const [k,c] of groups[g]){ const p=k.split(',').map(Number);
  for(let i=0;i<6;i++){const d=DIRS[i]; if(!occl.has((p[0]+d[0])+','+(p[1]+d[1])+','+(p[2]+d[2]))) arr.push({n:d,col:c,pts:corners(p[0],p[1],p[2],i)});} }
 ACC[g]=arr; }

// ---------- 4) WIDGET (statisches Asset für Dashboards): IIFE, self-contained ----------
const CSS = `  .catcard{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:20px;margin-bottom:18px;text-align:center}
  .catcard h2{font-size:1.05rem;margin-bottom:4px}
  .catcard .sub{color:var(--muted);font-size:.85rem;margin-bottom:12px}
  .catcard canvas{max-width:430px;height:auto;cursor:grab;border-radius:12px;background:radial-gradient(360px 260px at 50% 30%,rgba(77,163,255,.12),transparent 70%),#0d1526}
  .catcard canvas:active{cursor:grabbing}
  .catcard .ctrls{display:flex;gap:8px;justify-content:center;margin-bottom:12px;flex-wrap:wrap}
  .catcard button{background:var(--card);border:1px solid var(--line);color:var(--muted);padding:7px 14px;border-radius:999px;cursor:pointer;font-size:.85rem;display:inline-flex;align-items:center;gap:7px}
  .catcard button:hover{color:var(--txt)}
  .catcard .th.active,.catcard .ac.on{background:var(--accent);border-color:var(--accent);color:#04121f;font-weight:600}
  #vc-auto.on{background:rgba(77,163,255,.18);border-color:var(--accent);color:var(--txt)}
  .catcard .dot{width:10px;height:10px;border-radius:3px;display:inline-block}`;

const CARD = `<h2>\u{1F431} Unser Wetter-K\u00e4tzchen</h2>
<div class="sub" id="vc-dress">tr\u00e4gt: \u2026 (Tag anklicken = Umziehen)</div>
<div class="ctrls">
 <button type="button" class="th active" data-t="orange"><span class="dot" style="background:#fb923c"></span>Orange</button>
 <button type="button" class="th" data-t="grau"><span class="dot" style="background:#a8b0bd"></span>Grau</button>
 <button type="button" class="th" data-t="schwarz"><span class="dot" style="background:#3a4150"></span>Schwarz</button>
 <button type="button" class="th" data-t="weiss"><span class="dot" style="background:#eef0f4"></span>Wei\u00df</button>
 <button type="button" class="ac on" data-a="rain">\u2614 Regen</button>
 <button type="button" class="ac" data-a="cold">\uD83E\uDDE3 K\u00e4lte</button>
 <button type="button" class="ac" data-a="sun">\uD83D\uDD76\uFE0F Sonne</button>
 <button type="button" id="vc-auto" class="on">\u27F3 Auto-Drehung: an</button>
</div>
<canvas id="vc-canvas" width="640" height="540"></canvas>`;

const WIDGET = `// cat-widget.js — Voxel-Kätzchen-Mascot (statisches Asset, Modell 2.0)
// Einbau: als inline-Script direkt vor dem Body-Schluss des Wetter-Dashboards injizieren (siehe SKILL.md).
// Self-contained IIFE: injiziert eigenes CSS, baut die Karte nach #hero, patcht selectDay
// (Tag anklicken = Umziehen), kleidet beim Laden für den Zieltag um. Benötigt nur #hero + HOURS/DAYS.
(function(){
"use strict";
var FACES=@@FACES@@;
var ACC={rain:@@RAIN@@,cold:@@COLD@@,sun:@@SUN@@};
var THEMES={orange:{base:'#fb923c',dark:'#b45309',cream:'#ffe8cc',pink:'#f472b6',eye:'#1f2937',whisker:'#f1f5f9'},grau:{base:'#a8b0bd',dark:'#5b6472',cream:'#eef1f5',pink:'#f9a8d4',eye:'#111827',whisker:'#f8fafc'},schwarz:{base:'#3a4150',dark:'#1c2230',cream:'#8b93a3',pink:'#f472b6',eye:'#fbbf24',whisker:'#cbd5e1'},weiss:{base:'#eef0f4',dark:'#c3c9d4',cream:'#ffffff',pink:'#f9a8d4',eye:'#0ea5e9',whisker:'#94a3b8'}};
var theme='orange';
var ACC_ON=['rain'];
function active(g){return ACC_ON.indexOf(g)>=0;}

var CSS=@@CSS@@;
var CARD_HTML=@@CARD@@;

// --- DOM-Bootstrap: Widget baut sich selbst (braucht nur #hero) ---
var hero=document.getElementById('hero');
if(!hero)return;
var styleEl=document.createElement('style');
styleEl.textContent=CSS;
document.head.appendChild(styleEl);
var card=document.createElement('div');
card.className='catcard';
card.innerHTML=CARD_HTML;
hero.insertAdjacentElement('afterend',card);

function setAcc(on){ACC_ON=on.slice();card.querySelectorAll('.ac').forEach(function(b){b.classList.toggle('on',ACC_ON.indexOf(b.dataset.a)>=0);});}

var cv=document.getElementById('vc-canvas');
if(!cv)return;
var ctx=cv.getContext('2d');
var W=640,H=540,cx=W/2,cy=H/2+18,S=11,CX=6,CY=20;
var theta=-0.6,phi=0.49,auto=true,dragging=false,lx=0,ly=0,bob=0,lastT=performance.now(),vel=0,lt=0;

function rot(p){var X=p[0]-CX,Y=p[1]+bob-CY,Z=p[2];var x=X*Math.cos(theta)-Z*Math.sin(theta),zr=X*Math.sin(theta)+Z*Math.cos(theta);var y=Y*Math.cos(phi)-zr*Math.sin(phi),zr2=Y*Math.sin(phi)+zr*Math.cos(phi);return [cx+x*S,cy-y*S,zr2];}
function rnorm(n){var x=n[0]*Math.cos(theta)-n[2]*Math.sin(theta),zr=n[0]*Math.sin(theta)+n[2]*Math.cos(theta);var y=n[1]*Math.cos(phi)-zr*Math.sin(phi);return [x,y,n[1]*Math.sin(phi)+zr*Math.cos(phi)];}
function hexRGB(h){var n=parseInt(h.slice(1),16);return [(n>>16)&255,(n>>8)&255,n&255];}

// Licht von oben-links-vorne + Halvektor für Specular (Blick = +Z)
var Lx=-0.38,Ly=0.72,Lz=0.58;
var Hx=Lx,Hy=Ly,Hz=Lz+1;
(function(){var l=Math.sqrt(Lx*Lx+Ly*Ly+Lz*Lz);Lx/=l;Ly/=l;Lz/=l;var h=Math.sqrt(Hx*Hx+Hy*Hy+Hz*Hz);Hx/=h;Hy/=h;Hz/=h;})();

function frame(t){var dt=Math.min(.05,(t-lastT)/1000);lastT=t;
 if(!dragging){if(auto){theta+=dt*.45;}else{theta+=vel*dt;vel*=Math.pow(.1,dt);}}
 bob=Math.sin(t/700)*.25;
 ctx.clearRect(0,0,W,H);
 var sh=rot([CX,-.3,0]);
 var gsh=ctx.createRadialGradient(sh[0],sh[1]+6,4,sh[0],sh[1]+6,9*S);
 gsh.addColorStop(0,'rgba(0,0,0,.5)');gsh.addColorStop(.7,'rgba(0,0,0,.22)');gsh.addColorStop(1,'rgba(0,0,0,0)');
 ctx.save();ctx.translate(sh[0],sh[1]+6);ctx.scale(1,.3);ctx.translate(-sh[0],-(sh[1]+6));
 ctx.fillStyle=gsh;ctx.beginPath();ctx.arc(sh[0],sh[1]+6,9*S,0,Math.PI*2);ctx.fill();ctx.restore();
 var th=THEMES[theme],list=[];
 function pushFace(f,colHex){var rn=rnorm(f.n);if(rn[2]<=0)return;var pts=[],d=0;for(var k=0;k<4;k++){var p=rot(f.pts[k]);pts.push(p);d+=p[2];}list.push({d:d/4,col:hexRGB(colHex),n:rn,pts:pts});}
 for(var i=0;i<FACES.length;i++){var f=FACES[i];
  if(f.acc&&f.acc.length){var skip=false;for(var k2=0;k2<f.acc.length;k2++)if(active(f.acc[k2])){skip=true;break;}if(skip)continue;}
  pushFace(f,th[f.c]);}
 for(var g in ACC){if(!active(g))continue;for(var i2=0;i2<ACC[g].length;i2++){var f2=ACC[g][i2];pushFace(f2,f2.col);}}
 var dmin=1e9,dmax=-1e9;
 if(list.length){for(var q=0;q<list.length;q++){if(list[q].d<dmin)dmin=list[q].d;if(list[q].d>dmax)dmax=list[q].d;}}
 var span=Math.max(1e-6,dmax-dmin);
 list.sort(function(a,b){return a.d-b.d;});
 var lw=Math.max(1,S/24);
 for(var i=0;i<list.length;i++){var F=list[i];
  var diff=Math.max(0,F.n[0]*Lx+F.n[1]*Ly+F.n[2]*Lz);
  var spec=Math.pow(Math.max(0,F.n[0]*Hx+F.n[1]*Hy+F.n[2]*Hz),48)*.5;
  var br=.3+.72*diff+spec;
  var fog=list.length?Math.min(.4,Math.max(0,(dmax-F.d)/span*.4)):0;
  var r=Math.min(255,F.col[0]*br),gg=Math.min(255,F.col[1]*br),b=Math.min(255,F.col[2]*br);
  r+=(13-r)*fog;gg+=(21-gg)*fog;b+=(38-b)*fog;
  ctx.beginPath();ctx.moveTo(F.pts[0][0],F.pts[0][1]);for(var k=1;k<4;k++)ctx.lineTo(F.pts[k][0],F.pts[k][1]);ctx.closePath();
  ctx.fillStyle='rgb('+(r|0)+','+(gg|0)+','+(b|0)+')';ctx.fill();
  ctx.strokeStyle='rgba(0,0,0,'+Math.max(.12,.5-fog*.38).toFixed(2)+')';ctx.lineWidth=lw;ctx.stroke();}
 requestAnimationFrame(frame);}

cv.addEventListener('pointerdown',function(e){dragging=true;vel=0;lx=e.clientX;ly=e.clientY;lt=performance.now();cv.setPointerCapture(e.pointerId);});
cv.addEventListener('pointermove',function(e){if(!dragging)return;var now=performance.now(),dts=Math.max(1e-3,(now-lt)/1000);var dx=(e.clientX-lx)*.01,dy=(e.clientY-ly)*.006;theta+=dx;phi=Math.min(1.35,Math.max(.08,phi+dy));vel=dx/dts;lx=e.clientX;ly=e.clientY;lt=now;});
['pointerup','pointercancel'].forEach(function(ev){cv.addEventListener(ev,function(){dragging=false;});});

card.querySelectorAll('.th').forEach(function(b){b.addEventListener('click',function(){theme=b.dataset.t;card.querySelectorAll('.th').forEach(function(x2){x2.classList.toggle('active',x2===b);});});});
card.querySelectorAll('.ac').forEach(function(b){b.addEventListener('click',function(){var a=b.dataset.a,i=ACC_ON.indexOf(a),on=ACC_ON.slice();if(i>=0)on.splice(i,1);else on.push(a);setAcc(on);});});
var ab=document.getElementById('vc-auto');
ab.addEventListener('click',function(){auto=!auto;ab.textContent=auto?'\u27F3 Auto-Drehung: an':'\u27F3 Auto-Drehung: aus';ab.classList.toggle('on',auto);});

// --- Auto-Umziehen (liest HOURS/DAYS des Dashboards) ---
var dressLabel=document.getElementById('vc-dress');
function dressFor(j){
 if(typeof HOURS==='undefined'||typeof DAYS==='undefined'){if(dressLabel)dressLabel.textContent='tr\u00e4gt: \u2013 (keine Wetterdaten)';return;}
 var d=DAYS[j],on=[],parts=[];
 var risk=0,psum=d.p||0,note=d.note||'';
 if(j===0){for(var i=0;i<HOURS.length;i++){var r=HOURS[i].risk||0;if(r>risk)risk=r;}}
 else{risk=psum>=5?80:(psum>=1?60:(psum>0?30:0));}
 var tmin=d.tmin,tmax=d.tmax;
 if(risk>=50||psum>=2){on.push('rain');parts.push('Regenmantel & Schirm');}
 if(tmin!=null&&tmin<=3){on.push('cold');parts.push('M\u00fctze, Schal & Handschuhe');}
 if(on.length===0&&risk<40&&/Klar|Weitgehend klar/.test(note)){on.push('sun');parts.push('Sonnenbrille');}
 setAcc(on);
 if(dressLabel)dressLabel.textContent='tr\u00e4gt: '+(parts.length?parts.join(' + '):'nichts \u2013 angenehmes Wetter')+' ('+d.dow+', '+d.date+')';
}
if(typeof window.selectDay==='function'){var origSelect=window.selectDay;window.selectDay=function(i){origSelect(i);dressFor(i);};}

requestAnimationFrame(frame);
dressFor(0);
})();`;

// ---------- 5) Standalone-Demo-Seite (wie bisher, volle Größe) ----------
const TEMPLATE = `<!DOCTYPE html>
<html lang="de"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Voxel-Kätzchen HD</title>
<style>
 :root{--bg:#0b1220;--card:rgba(255,255,255,.06);--txt:#e8eef7;--muted:#93a4bd;--accent:#fb923c;--line:rgba(255,255,255,.12)}
 *{box-sizing:border-box;margin:0;padding:0}
 body{font-family:'Segoe UI',system-ui,sans-serif;background:radial-gradient(1200px 600px at 70% -10%,#3a2b18 0%,var(--bg) 55%);color:var(--txt);min-height:100vh;padding:24px}
 .wrap{max-width:980px;margin:0 auto}
 header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-bottom:16px}
 h1{font-size:1.5rem;font-weight:600}
 h1 small{color:var(--muted);font-weight:400;display:block;font-size:.85rem;margin-top:2px}
 .ctrls{display:flex;gap:8px;flex-wrap:wrap}
 button{background:var(--card);border:1px solid var(--line);color:var(--muted);padding:7px 14px;border-radius:999px;cursor:pointer;font-size:.85rem;display:inline-flex;align-items:center;gap:7px}
 button:hover{color:var(--txt)}
 .th.active,.ac.on{background:var(--accent);border-color:var(--accent);color:#231a02;font-weight:600}
 #autoBtn.on{background:rgba(251,146,60,.18);border-color:var(--accent);color:var(--txt)}
 .dot{width:10px;height:10px;border-radius:3px;display:inline-block}
 .stage{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px;text-align:center}
 canvas{max-width:100%;height:auto;cursor:grab;border-radius:12px;background:radial-gradient(700px 480px at 50% 30%,rgba(77,163,255,.12),transparent 70%),#0d1526}
 canvas:active{cursor:grabbing}
 .hint{color:var(--muted);font-size:.8rem;margin-top:10px}
 footer{margin-top:16px;color:var(--muted);font-size:.75rem;text-align:center;line-height:1.6}
</style></head>
<body><div class="wrap">
<header>
 <h1>Voxel-Kätzchen HD 🐱<small>Node.js generiertes 3D-Voxel-Modell (Feinauflösung) · zieht sich nach dem Wetter um</small></h1>
 <div class="ctrls">
  <button class="th active" data-t="orange"><span class="dot" style="background:#fb923c"></span>Orange</button>
  <button class="th" data-t="grau"><span class="dot" style="background:#a8b0bd"></span>Grau</button>
  <button class="th" data-t="schwarz"><span class="dot" style="background:#3a4150"></span>Schwarz</button>
  <button class="th" data-t="weiss"><span class="dot" style="background:#eef0f4"></span>Weiß</button>
  <button class="ac on" data-a="rain">☔ Regen</button>
  <button class="ac" data-a="cold">🧣 Kälte</button>
  <button class="ac" data-a="sun">🕶️ Sonne</button>
  <button id="autoBtn" class="on">⟳ Auto-Drehung: an</button>
 </div>
</header>
<div class="stage"><canvas id="cv" width="1200" height="960"></canvas>
<div class="hint">🖱️ Ziehen = drehen &amp; kippen (mit Trägheit) · ☔ Mantel+Schirm / 🧣 Mütze+Schal+Handschuhe / 🕶️ Sonnenbrille</div></div>
<footer>Generiert mit Node.js @@NODEVER@@ · @@NVOX@@ Voxels / @@NFACES@@ Faces + @@NACC@@ Accessoire-Faces · Modell 2.0: Ellipsoid-Körper/-Kopf, kegelförmige Ohren, runde Pfoten, gekrümmter Schwanz, Schnurrhaare</footer>
<script>
var FACES=@@FACES@@;
var ACC={rain:@@RAIN@@,cold:@@COLD@@,sun:@@SUN@@};
var THEMES={orange:{base:'#fb923c',dark:'#b45309',cream:'#ffe8cc',pink:'#f472b6',eye:'#1f2937',whisker:'#f1f5f9'},grau:{base:'#a8b0bd',dark:'#5b6472',cream:'#eef1f5',pink:'#f9a8d4',eye:'#111827',whisker:'#f8fafc'},schwarz:{base:'#3a4150',dark:'#1c2230',cream:'#8b93a3',pink:'#f472b6',eye:'#fbbf24',whisker:'#cbd5e1'},weiss:{base:'#eef0f4',dark:'#c3c9d4',cream:'#ffffff',pink:'#f9a8d4',eye:'#0ea5e9',whisker:'#94a3b8'}};
var theme='orange';
var ACC_ON=['rain'];
function active(g){return ACC_ON.indexOf(g)>=0;}
function setAcc(on){ACC_ON=on.slice();document.querySelectorAll('.ac').forEach(function(b){b.classList.toggle('on',ACC_ON.indexOf(b.dataset.a)>=0);});}
var cv=document.getElementById('cv'),ctx=cv.getContext('2d');
var W=1200,H=960,cx=W/2,cy=H/2+24,S=21,CX=6,CY=20;
var theta=-0.6,phi=0.49,auto=true,dragging=false,lx=0,ly=0,bob=0,lastT=performance.now(),vel=0,lt=0;
function rot(p){var X=p[0]-CX,Y=p[1]+bob-CY,Z=p[2];var x=X*Math.cos(theta)-Z*Math.sin(theta),zr=X*Math.sin(theta)+Z*Math.cos(theta);var y=Y*Math.cos(phi)-zr*Math.sin(phi),zr2=Y*Math.sin(phi)+zr*Math.cos(phi);return [cx+x*S,cy-y*S,zr2];}
function rnorm(n){var x=n[0]*Math.cos(theta)-n[2]*Math.sin(theta),zr=n[0]*Math.sin(theta)+n[2]*Math.cos(theta);var y=n[1]*Math.cos(phi)-zr*Math.sin(phi);return [x,y,n[1]*Math.sin(phi)+zr*Math.cos(phi)];}
function hexRGB(h){var n=parseInt(h.slice(1),16);return [(n>>16)&255,(n>>8)&255,n&255];}
var Lx=-0.38,Ly=0.72,Lz=0.58;
var Hx=Lx,Hy=Ly,Hz=Lz+1;
(function(){var l=Math.sqrt(Lx*Lx+Ly*Ly+Lz*Lz);Lx/=l;Ly/=l;Lz/=l;var h=Math.sqrt(Hx*Hx+Hy*Hy+Hz*Hz);Hx/=h;Hy/=h;Hz/=h;})();
function frame(t){var dt=Math.min(.05,(t-lastT)/1000);lastT=t;
 if(!dragging){if(auto){theta+=dt*.45;}else{theta+=vel*dt;vel*=Math.pow(.1,dt);}}
 bob=Math.sin(t/700)*.25;
 ctx.clearRect(0,0,W,H);
 var sh=rot([CX,-.3,0]);
 var gsh=ctx.createRadialGradient(sh[0],sh[1]+6,4,sh[0],sh[1]+6,9*S);
 gsh.addColorStop(0,'rgba(0,0,0,.5)');gsh.addColorStop(.7,'rgba(0,0,0,.22)');gsh.addColorStop(1,'rgba(0,0,0,0)');
 ctx.save();ctx.translate(sh[0],sh[1]+6);ctx.scale(1,.3);ctx.translate(-sh[0],-(sh[1]+6));
 ctx.fillStyle=gsh;ctx.beginPath();ctx.arc(sh[0],sh[1]+6,9*S,0,Math.PI*2);ctx.fill();ctx.restore();
 var th=THEMES[theme],list=[];
 function pushFace(f,colHex){var rn=rnorm(f.n);if(rn[2]<=0)return;var pts=[],d=0;for(var k=0;k<4;k++){var p=rot(f.pts[k]);pts.push(p);d+=p[2];}list.push({d:d/4,col:hexRGB(colHex),n:rn,pts:pts});}
 for(var i=0;i<FACES.length;i++){var f=FACES[i];
  if(f.acc&&f.acc.length){var skip=false;for(var k2=0;k2<f.acc.length;k2++)if(active(f.acc[k2])){skip=true;break;}if(skip)continue;}
  pushFace(f,th[f.c]);}
 for(var g in ACC){if(!active(g))continue;for(var i2=0;i2<ACC[g].length;i2++){var f2=ACC[g][i2];pushFace(f2,f2.col);}}
 var dmin=1e9,dmax=-1e9;
 if(list.length){for(var q=0;q<list.length;q++){if(list[q].d<dmin)dmin=list[q].d;if(list[q].d>dmax)dmax=list[q].d;}}
 var span=Math.max(1e-6,dmax-dmin);
 list.sort(function(a,b){return a.d-b.d;});
 var lw=Math.max(1,S/24);
 for(var i=0;i<list.length;i++){var F=list[i];
  var diff=Math.max(0,F.n[0]*Lx+F.n[1]*Ly+F.n[2]*Lz);
  var spec=Math.pow(Math.max(0,F.n[0]*Hx+F.n[1]*Hy+F.n[2]*Hz),48)*.5;
  var br=.3+.72*diff+spec;
  var fog=list.length?Math.min(.4,Math.max(0,(dmax-F.d)/span*.4)):0;
  var r=Math.min(255,F.col[0]*br),gg=Math.min(255,F.col[1]*br),b=Math.min(255,F.col[2]*br);
  r+=(13-r)*fog;gg+=(21-gg)*fog;b+=(38-b)*fog;
  ctx.beginPath();ctx.moveTo(F.pts[0][0],F.pts[0][1]);for(var k=1;k<4;k++)ctx.lineTo(F.pts[k][0],F.pts[k][1]);ctx.closePath();
  ctx.fillStyle='rgb('+(r|0)+','+(gg|0)+','+(b|0)+')';ctx.fill();
  ctx.strokeStyle='rgba(0,0,0,'+Math.max(.12,.5-fog*.38).toFixed(2)+')';ctx.lineWidth=lw;ctx.stroke();}
 requestAnimationFrame(frame);}
requestAnimationFrame(frame);
cv.addEventListener('pointerdown',function(e){dragging=true;vel=0;lx=e.clientX;ly=e.clientY;lt=performance.now();cv.setPointerCapture(e.pointerId);});
cv.addEventListener('pointermove',function(e){if(!dragging)return;var now=performance.now(),dts=Math.max(1e-3,(now-lt)/1000);var dx=(e.clientX-lx)*.01,dy=(e.clientY-ly)*.006;theta+=dx;phi=Math.min(1.35,Math.max(.08,phi+dy));vel=dx/dts;lx=e.clientX;ly=e.clientY;lt=now;});
['pointerup','pointercancel'].forEach(function(ev){cv.addEventListener(ev,function(){dragging=false;});});
document.querySelectorAll('.th').forEach(function(b){b.addEventListener('click',function(){theme=b.dataset.t;document.querySelectorAll('.th').forEach(function(x2){x2.classList.toggle('active',x2===b);});});});
document.querySelectorAll('.ac').forEach(function(b){b.addEventListener('click',function(){var a=b.dataset.a,i=ACC_ON.indexOf(a),on=ACC_ON.slice();if(i>=0)on.splice(i,1);else on.push(a);setAcc(on);});});
var ab=document.getElementById('autoBtn');
ab.addEventListener('click',function(){auto=!auto;ab.textContent=auto?'⟳ Auto-Drehung: an':'⟳ Auto-Drehung: aus';ab.classList.toggle('on',auto);});
</script>
</div></body></html>`;

// ---------- 6) Schreiben + Verifikation ----------
let widget = WIDGET
 .replace('@@FACES@@', () => JSON.stringify(FACES))
 .replace('@@RAIN@@',  () => JSON.stringify(ACC.rain))
 .replace('@@COLD@@',  () => JSON.stringify(ACC.cold))
 .replace('@@SUN@@',   () => JSON.stringify(ACC.sun))
 .replace('@@CSS@@',   () => JSON.stringify(CSS))
 .replace('@@CARD@@',  () => JSON.stringify(CARD));

let catHtml = TEMPLATE
 .replace('@@FACES@@', () => JSON.stringify(FACES))
 .replace('@@RAIN@@',  () => JSON.stringify(ACC.rain))
 .replace('@@COLD@@',  () => JSON.stringify(ACC.cold))
 .replace('@@SUN@@',   () => JSON.stringify(ACC.sun))
 .replace('@@NODEVER@@', () => process.version)
 .replace('@@NVOX@@',  () => String(VOXELS.length))
 .replace('@@NFACES@@',() => String(FACES.length))
 .replace('@@NACC@@',  () => String(ACC.rain.length + ACC.cold.length + ACC.sun.length));

for (const needle of ['var FACES=','function dressFor','vc-canvas','})();']) if (!widget.includes(needle)) throw new Error('Widget defekt, fehlt: '+needle);
if (/\<\/script\>/i.test(widget)) throw new Error('Widget enthält </script>-Sequenz — würde inline injiziert abgeschnitten');
if (widget.includes('@@')) throw new Error('Platzhalter im Widget verblieben');
writeFileSync(OUT_WIDGET, widget, 'utf8');
writeFileSync(OUT_CAT, catHtml, 'utf8');

console.log(`OK cat-widget.js -> ${OUT_WIDGET} | ${Buffer.byteLength(widget)} Bytes (statisches Asset)`);
console.log(`OK VoxelCat     -> ${OUT_CAT} | ${Buffer.byteLength(catHtml)} Bytes | ${VOXELS.length} Voxels / ${FACES.length} Faces + rain:${ACC.rain.length} cold:${ACC.cold.length} sun:${ACC.sun.length}`);
