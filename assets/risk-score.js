/* Composite evidence-based score. Unavailable checks reduce coverage, never risk. */
(function(){
"use strict";
var root=document.getElementById("results");
var saved={};try{saved=JSON.parse(localStorage.getItem("tip-current-evidence-v1")||"{}");}catch(e){}
var state={lookup:saved.lookup||null,dns:saved.dns||null,related:[],enrichmentError:saved.enrichmentError||null};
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
 if(state.lookup&&String(state.lookup.type||"").toLowerCase()==="hash"){
  var stale=document.getElementById("evidence-risk-report");
  if(stale)stale.remove();
  return;
 }
 var box=document.getElementById("evidence-risk-report");
 if(!box){box=el("section","evidence-risk-report");box.id="evidence-risk-report";box.setAttribute("aria-live","polite");var risk=root.querySelector(":scope > .risk-panel");root.insertBefore(box,risk||root.firstChild);}
 var primaryModules=state.dns&&Array.isArray(state.dns.modules)?state.dns.modules.map(function(m){return Object.assign({},m,{_domain:state.dns.domain||state.lookup&&state.lookup.canonicalDomain||state.lookup&&state.lookup.indicator||"Primary indicator"});}):[];
 var relatedModules=[];
 (state.related||[]).forEach(function(candidate){
  var list=candidate&&candidate.infrastructure&&Array.isArray(candidate.infrastructure.modules)?candidate.infrastructure.modules:[];
  list.forEach(function(m){relatedModules.push(Object.assign({},m,{_domain:candidate.domain||"Discovered asset"}));});
 });
 var groupedModules=new Map();
 primaryModules.concat(relatedModules).forEach(function(m){
  var key=String(m.id??"")+"|"+String(m.name||"Module "+m.id);
  if(!groupedModules.has(key))groupedModules.set(key,{id:m.id,name:m.name||"Inspection area",risk_level:m.risk_level||"Not assessed",findings:[],summary:"",domains:[],_levels:[]});
  var group=groupedModules.get(key);
  group._levels.push(m.risk_level||"Not assessed");
  if(group._levels.some(function(level){return severity[level]!==undefined;})){
   group.risk_level=group._levels.reduce(function(best,level){return (severity[level]??-1)>(severity[best]??-1)?level:best;},group.risk_level);
  } else if(group._levels.includes("Error")) group.risk_level="Error";
  (Array.isArray(m.findings)&&m.findings.length?m.findings:[m.summary||m.status||"No detailed evidence returned."]).forEach(function(finding){group.findings.push(String(m._domain)+" — "+String(finding));});
  if(!group.domains.includes(m._domain))group.domains.push(m._domain);
 });
 var modules=Array.from(groupedModules.values());
 var assessed=modules.filter(function(m){return m&&!["Not assessed","Error"].includes(m.risk_level);});
 var moduleScores=assessed.filter(function(m){return m.id!==15&&m.id!==16&&severity[m.risk_level]!==undefined;}).map(function(m){return{name:m.name||("Module "+m.id),score:severity[m.risk_level],weight:weights[m.id]||.75,level:m.risk_level,findings:Array.isArray(m.findings)?m.findings:[],summary:m.summary||"",source:"Consolidated inspection evidence",domains:m.domains||[]};});
 var primaryProviders=(state.lookup&&Array.isArray(state.lookup.sources)?state.lookup.sources:[]);
 var allProviderRows=primaryProviders.map(function(p){return{domain:state.lookup&&state.lookup.canonicalDomain||state.lookup&&state.lookup.indicator||"Primary indicator",source:p};});
 (state.related||[]).forEach(function(candidate){(candidate.sources||[]).forEach(function(p){allProviderRows.push({domain:candidate.domain||"Discovered asset",source:p});});});
 var providers=allProviderRows.filter(function(row){var p=row.source;return p&&!p.error&&p.status!=="not_configured";});
 var riskAssessment=state.lookup&&state.lookup.riskAssessment?state.lookup.riskAssessment:null;
 // Aggregate root and discovered-asset reputation; each provider counts once at its strongest hostname signal.
 var signalsByProvider=new Map();
 function collectAssetSignals(host,assessment){
  if(!assessment)return;
  var list=Array.isArray(assessment.contributingSources)?assessment.contributingSources:(Array.isArray(assessment.signals)?assessment.signals:[]);
  list.forEach(function(item){
   if(!item||!Number.isFinite(Number(item.score)))return;
   var name=String(item.source||item.name||"Provider");
   var row={source:name,score:cap(Number(item.score)),evidence:String(item.evidence||item.detail||"Threat signal returned."),domain:host};
   var previous=signalsByProvider.get(name);
   if(!previous||row.score>previous.score)signalsByProvider.set(name,row);
  });
 }
 var primaryHost=state.lookup&&(state.lookup.canonicalDomain||state.lookup.hostname||state.lookup.indicator)||"Primary indicator";
 collectAssetSignals(primaryHost,riskAssessment);
 (state.related||[]).forEach(function(candidate){collectAssetSignals(candidate.domain||"Discovered asset",candidate.riskAssessment);});
 var sourceSignals=Array.from(signalsByProvider.values()).sort(function(a,b){return b.score-a.score;});
 var strongestProviderSignal=sourceSignals.length?sourceSignals[0].score:null;
 var providerCorroborationBonus=sourceSignals.length?Math.min(15,(sourceSignals.length-1)*5):0;
 var providerRisk=strongestProviderSignal===null?(providers.length?0:null):Math.min(100,Math.round(strongestProviderSignal+providerCorroborationBonus));
 var assessedRelatedHosts=(state.related||[]).filter(function(candidate){return candidate&&candidate.riskAssessment&&candidate.riskAssessment.status!=="insufficient_data";}).length;
 var moduleWeight=moduleScores.reduce(function(sum,m){return sum+m.weight;},0);
 var infrastructureRisk=moduleWeight?moduleScores.reduce(function(sum,m){return sum+m.score*m.weight;},0)/moduleWeight:null;
 var components=[];
 if(providerRisk!==null)components.push({name:"Provider reputation",score:providerRisk,weight:.60});
 if(infrastructureRisk!==null)components.push({name:"Infrastructure risk",score:infrastructureRisk,weight:.40});
 var activeWeight=components.reduce(function(sum,c){return sum+c.weight;},0);
 var combined=activeWeight?components.reduce(function(sum,c){return sum+c.score*c.weight;},0)/activeWeight:null;
 var criticalFinding=moduleScores.some(function(m){return m.level==="Critical";});
 var score=combined===null?null:Math.round(criticalFinding?Math.max(combined,85):combined);
 var level=score===null?"Insufficient evidence":score>=85?"Critical":score>=65?"High":score>=40?"Moderate":score>=15?"Low":"Minimal";
 var appliedWeights=components.map(function(c){return{name:c.name,score:Math.round(c.score),weight:Math.round(c.weight/activeWeight*100),contribution:c.score*c.weight/activeWeight};});
 var counts={"Critical":0,"Warning":0,"Moderate":0,"Informational":0,"Secure":0,"Error":0,"Not assessed":0};
 modules.forEach(function(m){var k=m.risk_level||"Not assessed";if(counts[k]!==undefined)counts[k]++;});
 var evidence=[];
 moduleScores.forEach(function(m){if(m.findings.length)m.findings.forEach(function(x){evidence.push({level:m.level,title:m.name,detail:String(x),source:m.source});});else if(m.summary)evidence.push({level:m.level,title:m.name,detail:m.summary,source:m.source});});
 sourceSignals.forEach(function(p){evidence.push({level:p.score>=70?"Critical":p.score>=40?"High":p.score>=20?"Moderate":"Low",title:p.source+" · "+p.domain,detail:p.evidence,source:"Threat intelligence provider"});});
 evidence.sort(function(a,b){return(severity[b.level]||0)-(severity[a.level]||0);});
 var head=el("div","ers-head"),intro=el("div","");
 intro.append(el("p","eyebrow","EVIDENCE-BASED ASSESSMENT"),el("h3","","Composite security risk"),el("p","ers-subtitle","Combined assessment across the primary indicator and DNS-active discovered assets. Provider reputation aggregates the strongest signal from each unique provider across all assessed hostnames; inspection areas use the highest assessed severity across assets, with host-specific evidence retained. A Critical finding applies a minimum overall score of 85/100."));
 var badge=el("div","ers-score");badge.append(el("span","ers-score-label","RISK SCORE"),el("strong","",score===null?"—":score+"/100"),el("span","ers-level ers-"+level.toLowerCase().replace(/\s+/g,"-"),level));head.append(intro,badge);
 var metrics=el("div","ers-metrics"),coverage=modules.length?Math.round(assessed.length/modules.length*100):null;
 [[coverage===null?"—":coverage+"%","Module coverage"],[assessed.length+" / "+(modules.length||"—"),"Unique inspection areas assessed"],[new Set(providers.map(function(row){return row.source.name||"Provider";})).size,"Provider types responding"],[sourceSignals.length,"Unique provider signals"],[assessedRelatedHosts,"Discovered assets included"]].forEach(function(p){var c=el("div","ers-metric");c.append(el("strong","",p[0]),el("span","",p[1]));metrics.append(c);});
 var meter=el("div","ers-meter"),fill=el("span","");fill.style.width=score===null?"0%":score+"%";fill.dataset.level=level.toLowerCase();meter.append(fill);
 var note=el("p","ers-note",score===null?"No usable provider or inspection evidence is available to calculate an overall score.": "Overall risk combines the primary domain and discovered DNS-active assets. Reputation uses the strongest signal per unique provider across all hostnames, with up to 15 points for independent-provider corroboration; repeated findings from the same provider on multiple subdomains are not double-counted. Each inspection title uses its highest assessed severity across assets. "+(criticalFinding?"Critical inspection override applied: overall score cannot fall below 85/100.":"Unavailable and not-assessed checks are excluded, not treated as secure."));
 var countBox=el("div","ers-counts");Object.keys(counts).forEach(function(k){var b=el("button","ers-count ers-count-"+k.toLowerCase().replace(/\s+/g,"-"),k+": "+(modules.length?counts[k]:"—"));b.type="button";b.setAttribute("aria-pressed","false");b.addEventListener("click",function(){if(k==="Error"||k==="Not assessed")return;var section=document.getElementById("scope-dns-evidence");var cards=section?section.querySelectorAll(".inspection-area-card"):[];if(!section||!cards.length){var pending=root.querySelector(".severity-filter-note");if(!pending){pending=el("p","severity-filter-note");box.append(pending);}pending.textContent="Inspection areas are still loading. Wait for DNS discovery and validation to finish, then select "+k+" again.";return;}var shown=0;Array.prototype.forEach.call(cards,function(card){var risk=card.getAttribute("data-risk-card");if(!risk){var label=card.querySelector(".inspection-area-risk");risk=label?label.textContent.trim().toLowerCase():"not assessed";}var match=risk===k.toLowerCase();card.hidden=!match;if(match)shown++;});if(section){section.scrollIntoView({behavior:"smooth",block:"start"});var filterNote=section.querySelector(".severity-filter-note");if(!filterNote){filterNote=el("p","severity-filter-note");section.insertBefore(filterNote,section.children[1]||null);}filterNote.textContent="Showing "+shown+" inspection area(s) classified as "+k+". Use the All filter below to restore every area.";var allButton=section.querySelector(".area-filter button");if(allButton)allButton.setAttribute("aria-pressed","false");}else{var results=document.getElementById("results");if(results)results.scrollIntoView({behavior:"smooth",block:"start"});}});countBox.append(b);});
 if(!modules.length)countBox.append(el("p","ers-note","Inspection severity totals appear here after DNS and module inspection completes on this page."));
 var overallBox=el("div","ers-source-breakdown");
 overallBox.append(el("h4","","Overall risk calculation"),el("p","ers-note","Provider reputation contributes 60% and infrastructure risk contributes 40% when both are available. Reputation aggregates each unique provider once across the root domain and discovered hostnames, adding up to 15 points for independent-provider corroboration. If one component is unavailable, the available component is shown with its weight rebalanced to 100%."));
 appliedWeights.forEach(function(c){var row=el("div","ers-source-row");row.append(el("strong","",c.name),el("span","",Math.round(c.score)+"/100"));row.append(el("p","",c.weight+"% effective weight · "+c.contribution.toFixed(1)+" points contributed"));overallBox.append(row);});
 if(criticalFinding)overallBox.append(el("p","ers-score-override","Critical inspection finding detected: severity override enforces a minimum overall score of 85/100."));
 var breakdown=el("div","ers-source-breakdown");
 breakdown.append(el("h4","","Provider reputation breakdown"),el("p","ers-note","Source signals supporting the provider reputation component."));
 if(sourceSignals.length){sourceSignals.forEach(function(p){var row=el("div","ers-source-row");row.append(el("div","ers-source-row-head"),el("strong","",p.source),el("span","",Math.round(p.score)+"/100"));row.append(el("p","",p.evidence));breakdown.append(row);});}
 else breakdown.append(el("p","ers-note",riskAssessment&&riskAssessment.status==="no_positive_malicious_match"?"No positive malicious matches were returned by usable providers. This does not prove the indicator is safe.":"No contributing malicious signals were returned, or provider data is insufficient."));
 var moduleBox=el("div","ers-module-breakdown");moduleBox.append(el("h4","","Infrastructure risk breakdown"),el("p","ers-note","Weighted risk from assessed inspection modules. Critical 96, Warning 76, Moderate 48, Informational 0, Secure 0. Error and Not assessed modules are excluded."));
 moduleScores.forEach(function(m){var row=el("div","ers-module-row");row.append(el("strong","",m.name),el("span","",m.level));var detail=m.findings.length?m.findings.join(" · "):m.summary;if(detail)row.append(el("p","",detail));if(m.domains&&m.domains.length)row.append(el("p","ers-note","Observed on: "+m.domains.join(", ")));moduleBox.append(row);});
 var evidenceBox=el("div","ers-evidence");evidenceBox.append(el("h4","","Severity findings"),el("p","ers-note","Select a severity count to filter the inspection areas below on this same Analysis page."));
  var limits=el("div","ers-limitations");limits.append(el("strong","","Coverage & limitations"),el("p","","Error, unavailable, not assessed and not applicable checks are excluded from the score. They reduce coverage and confidence; they are never counted as passing."));
 var excluded=modules.filter(function(m){return !m||["Not assessed","Error"].includes(m.risk_level);}).length;
 if(excluded)limits.append(el("p","",excluded+" module(s) are unavailable, errored or not assessed. Some checks require an authorised active scanner or additional asset inventory."));
 if(state.enrichmentError)limits.append(el("p","","Infrastructure enrichment: "+state.enrichmentError));
 box.replaceChildren(head,metrics,meter,note,overallBox,breakdown,moduleBox,countBox,evidenceBox,limits);
 if(state.lookup&&state.lookup.indicator){
  window.dispatchEvent(new CustomEvent("tip:composite-risk-updated",{detail:{
   indicator:state.lookup.indicator,
   score:score,
   level:level,
   checkedAt:state.lookup.checkedAt||null
  }}));
 }
}
window.addEventListener("tip:lookup-complete",function(e){state.lookup=e.detail||null;state.dns=null;state.related=[];state.enrichmentError=null;render();});
window.addEventListener("tip:related-assessments-complete",function(e){state.related=e.detail&&Array.isArray(e.detail.assessments)?e.detail.assessments:[];render();});
window.addEventListener("tip:dns-inspection-complete",function(e){state.dns=e.detail||null;render();});
window.addEventListener("tip:enrichment-error",function(e){state.enrichmentError=e.detail&&e.detail.message||"Not available";render();});
window.addEventListener("tip:enrichment-complete",function(){state.enrichmentError=null;render();});
new MutationObserver(function(){if(!root.hidden)render();}).observe(root,{attributes:true,attributeFilter:["hidden"]});
})();
