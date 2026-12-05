/* Composite evidence-based score. Unavailable checks reduce coverage, never risk. */
(function(){
"use strict";
var root=document.getElementById("results");
var saved={};try{saved=JSON.parse(localStorage.getItem("tip-current-evidence-v1")||"{}");}catch(e){}
var state={lookup:saved.lookup||null,dns:saved.dns||null,enrichmentError:saved.enrichmentError||null};
if(!root)return;
var weights={1:1.25,2:.65,3:1.2,4:1,5:1.25,6:1,7:.8,8:.8,9:.65,10:1.25,11:.9,12:.55,13:.65,14:.9,17:.85,18:1,19:.5};
var severity={Critical:96,Warning:76,Moderate:48,Informational:0,Secure:0};
function el(tag,cls,txt){var n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined&&txt!==null)n.textContent=String(txt);return n;}
function cap(n){return Math.max(0,Math.min(100,n));}
function providerScore(s){
 if(!s||s.error||s.status==="not_configured")return null;
 var m=s.metrics||{},v=null,detail="";
 if(s.name==="VirusTotal"&&Number(m.total)>0){v=cap((Number(m.malicious||0)+Number(m.suspicious||0)*.5)/Number(m.total)*100);detail=(m.malicious||0)+" malicious, "+(m.suspicious||0)+" suspicious of "+m.total+" engines";}
 else if(s.name==="AbuseIPDB"&&Number.isFinite(Number(m.abuseConfidenceScore))){v=cap(Number(m.abuseConfidenceScore));detail="Abuse confidence "+v+"/100";}
 else if(s.name==="AlienVault OTX"&&Number.isFinite(Number(m.pulseCount))){v=cap(Number(m.pulseCount)*20);detail=m.pulseCount+" related OTX pulse(s)";}
 else if(Array.isArray(s.results)&&s.results.length){var bad=s.results.filter(function(x){return x&&(x.malicious===true||/malware|phish|malicious/i.test([x.threat,x.verdict,x.status].join(" ")));}).length;v=bad?cap(60+bad*10):0;detail=bad+" flagged result(s) among "+s.results.length+" returned";}
 if(v===null)return null;return{name:s.name||"Provider",score:v,weight:1,detail:detail};
}
function render(){
 if(root.hidden)return;
 var box=document.getElementById("evidence-risk-report");
 if(!box){box=el("section","evidence-risk-report");box.id="evidence-risk-report";box.setAttribute("aria-live","polite");var risk=root.querySelector(":scope > .risk-panel");root.insertBefore(box,risk||root.firstChild);}
 var modules=state.dns&&Array.isArray(state.dns.modules)?state.dns.modules:[];
 var assessed=modules.filter(function(m){return m&&!["Not assessed","Error"].includes(m.risk_level);});
 var moduleScores=assessed.filter(function(m){return m.id!==15&&m.id!==16&&severity[m.risk_level]!==undefined;}).map(function(m){return{name:m.name||("Module "+m.id),score:severity[m.risk_level],weight:weights[m.id]||.75,level:m.risk_level,findings:Array.isArray(m.findings)?m.findings:[],summary:m.summary||"",source:"Inspection module"};});
 var providers=(state.lookup&&Array.isArray(state.lookup.sources)?state.lookup.sources:[]).map(providerScore).filter(Boolean);
 var all=moduleScores.concat(providers.map(function(p){return{name:p.name,score:p.score,weight:p.weight,level:p.score>=85?"Critical":p.score>=65?"Warning":p.score>=35?"Moderate":p.score>0?"Informational":"Secure",findings:[p.detail],summary:p.detail,source:"Reputation provider"};}));
 var weight=all.reduce(function(a,x){return a+x.weight;},0),mean=weight?all.reduce(function(a,x){return a+x.score*x.weight;},0)/weight:null;
 var peak=all.reduce(function(a,x){return Math.max(a,x.score);},0);
 var score=mean===null?null:Math.round(Math.max(mean,peak>=90?85:peak>=70?62:peak>=40?32:0));
 var level=score===null?"Insufficient evidence":score>=85?"Critical":score>=65?"High":score>=40?"Moderate":score>=15?"Low":"Minimal";
 var counts={"Critical":0,"Warning":0,"Moderate":0,"Informational":0,"Secure":0,"Error":0,"Not assessed":0};
 modules.forEach(function(m){var k=m.risk_level||"Not assessed";if(counts[k]!==undefined)counts[k]++;});
 var evidence=[];
 moduleScores.forEach(function(m){if(m.findings.length)m.findings.forEach(function(x){evidence.push({level:m.level,title:m.name,detail:String(x),source:m.source});});else if(m.summary)evidence.push({level:m.level,title:m.name,detail:m.summary,source:m.source});});
 providers.forEach(function(p){if(p.score>=35)evidence.push({level:p.score>=85?"Critical":p.score>=65?"Warning":"Moderate",title:p.name,detail:p.detail,source:"Reputation provider"});});
 evidence.sort(function(a,b){return(severity[b.level]||0)-(severity[a.level]||0);});
 var head=el("div","ers-head"),intro=el("div","");
 intro.append(el("p","eyebrow","EVIDENCE-BASED ASSESSMENT"),el("h3","","Composite security risk"),el("p","ers-subtitle",modules.length ? "Weighted risk estimate from inspection-module classifications and usable reputation-provider evidence." : "Provisional provider-based estimate. Module findings and severity totals populate after the first Evidence inspection."));
 var badge=el("div","ers-score");badge.append(el("span","ers-score-label","RISK SCORE"),el("strong","",score===null?"—":score+"/100"),el("span","ers-level ers-"+level.toLowerCase().replace(/\s+/g,"-"),level));head.append(intro,badge);
 var metrics=el("div","ers-metrics"),coverage=modules.length?Math.round(assessed.length/modules.length*100):null;
 [[coverage===null?"—":coverage+"%","Module coverage"],[assessed.length+" / "+(modules.length||"—"),"Modules assessed"],[providers.length,"Providers with usable scores"],[evidence.length,"Risk evidence items"]].forEach(function(p){var c=el("div","ers-metric");c.append(el("strong","",p[0]),el("span","",p[1]));metrics.append(c);});
 var meter=el("div","ers-meter"),fill=el("span","");fill.style.width=score===null?"0%":score+"%";fill.dataset.level=level.toLowerCase();meter.append(fill);
 var note=el("p","ers-note",score===null?"No usable scoring evidence returned yet. Run applicable inspections and configure supported providers.":"A weighted estimate of returned evidence, not a certification. A severity floor prevents a serious finding being hidden by unrelated passing checks.");
 var countBox=el("div","ers-counts");Object.keys(counts).forEach(function(k){var b=el("button","ers-count ers-count-"+k.toLowerCase().replace(/\s+/g,"-"),k+": "+(modules.length?counts[k]:"—"));b.type="button";b.setAttribute("aria-pressed","false");b.addEventListener("click",function(){if(k==="Error"||k==="Not assessed")return;var section=document.getElementById("scope-dns-evidence");var cards=section?section.querySelectorAll(".inspection-area-card"):[];if(!section||!cards.length){var pending=root.querySelector(".severity-filter-note");if(!pending){pending=el("p","severity-filter-note");box.append(pending);}pending.textContent="Inspection areas are still loading. Wait for DNS discovery and validation to finish, then select "+k+" again.";return;}var shown=0;Array.prototype.forEach.call(cards,function(card){var risk=card.getAttribute("data-risk-card");if(!risk){var label=card.querySelector(".inspection-area-risk");risk=label?label.textContent.trim().toLowerCase():"not assessed";}var match=risk===k.toLowerCase();card.hidden=!match;if(match)shown++;});if(section){section.scrollIntoView({behavior:"smooth",block:"start"});var filterNote=section.querySelector(".severity-filter-note");if(!filterNote){filterNote=el("p","severity-filter-note");section.insertBefore(filterNote,section.children[1]||null);}filterNote.textContent="Showing "+shown+" inspection area(s) classified as "+k+". Use the All filter below to restore every area.";var allButton=section.querySelector(".area-filter button");if(allButton)allButton.setAttribute("aria-pressed","false");}else{var results=document.getElementById("results");if(results)results.scrollIntoView({behavior:"smooth",block:"start"});}});countBox.append(b);});
 if(!modules.length)countBox.append(el("p","ers-note","Inspection severity totals appear here after the DNS and module inspection completes on this page."));
 var evidenceBox=el("div","ers-evidence");evidenceBox.append(el("h4","","Severity findings"),el("p","ers-note","Select a severity count to filter the inspection areas below on this same Analysis page."));
  var limits=el("div","ers-limitations");limits.append(el("strong","","Coverage & limitations"),el("p","","Error, unavailable, not assessed and not applicable checks are excluded from the score. They reduce coverage and confidence; they are never counted as passing."));
 var excluded=modules.filter(function(m){return !m||["Not assessed","Error"].includes(m.risk_level);}).length;
 if(excluded)limits.append(el("p","",excluded+" module(s) are unavailable, errored or not assessed. Some checks require an authorised active scanner or additional asset inventory."));
 if(state.enrichmentError)limits.append(el("p","","Infrastructure enrichment: "+state.enrichmentError));
 box.replaceChildren(head,metrics,meter,note,countBox,evidenceBox,limits);
}
window.addEventListener("tip:lookup-complete",function(e){state.lookup=e.detail||null;state.dns=null;state.enrichmentError=null;render();});
window.addEventListener("tip:dns-inspection-complete",function(e){state.dns=e.detail||null;render();});
window.addEventListener("tip:enrichment-error",function(e){state.enrichmentError=e.detail&&e.detail.message||"Not available";render();});
window.addEventListener("tip:enrichment-complete",function(){state.enrichmentError=null;render();});
new MutationObserver(function(){if(!root.hidden)render();}).observe(root,{attributes:true,attributeFilter:["hidden"]});
})();
