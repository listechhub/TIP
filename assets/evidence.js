(function(){
"use strict";
var KEY="tip-current-evidence-v1",root=document.getElementById("evidence-content"),context=document.getElementById("evidence-context");
function el(tag,cls,text){var n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined&&text!==null)n.textContent=String(text);return n;}
function section(title,sub){var s=el("section","evidence-section"),h=el("div","evidence-section-head");h.append(el("div","",title),el("span","",sub||""));s.append(h);return s;}
function pre(parent,obj){var d=el("details","evidence-raw"),s=el("summary","","View complete structured response");d.append(s,el("pre","",JSON.stringify(obj,null,2)));parent.append(d);}
function table(parent,headers,rows){var wrap=el("div","evidence-table-wrap"),t=el("table","evidence-table"),thead=el("thead"),tr=el("tr");headers.forEach(x=>tr.append(el("th","",x)));thead.append(tr);var body=el("tbody");rows.forEach(row=>{var r=el("tr");row.forEach(v=>r.append(el("td","",v===undefined||v===null||v===""?"—":Array.isArray(v)?v.join(", "):typeof v==="object"?JSON.stringify(v):String(v))));body.append(r);});t.append(thead,body);wrap.append(t);parent.append(wrap);}
function moduleSection(data){
 var modules=Array.isArray(data.modules)?data.modules:[],s=section("Security inspection coverage",modules.length+" module records"),grid=el("div","evidence-module-grid");
 modules.forEach(m=>{var card=el("article","evidence-module-card");card.dataset.severity=String(m.risk_level||"Not assessed").toLowerCase();var top=el("div","evidence-module-top");top.append(el("span","evidence-module-id","AREA "+String(m.id??"—").padStart(2,"0")),el("span","evidence-severity",m.risk_level||"Not assessed"));card.append(top,el("h3","",""+(m.name||"Inspection area")),el("p","evidence-module-summary",m.summary||"No summary returned."));var meta=el("div","evidence-module-meta");meta.append(el("span","","Status: "+(m.status||"Not returned")),el("span","","Validation: "+(m.validation_status||"Not available")));card.append(meta);var findings=Array.isArray(m.findings)?m.findings:[];if(findings.length){var ul=el("ul","evidence-findings");findings.forEach(f=>ul.append(el("li","",f)));card.append(ul);}else card.append(el("p","evidence-muted","No specific findings returned for this area."));grid.append(card);});
 s.append(grid);pre(s,modules);root.append(s);
}
function providerSection(lookup){var rows=Array.isArray(lookup.sources)?lookup.sources:[],s=section("Threat intelligence providers",rows.length+" source results");rows.forEach(src=>{var c=el("article","evidence-provider-card"),h=el("div","evidence-provider-head");h.append(el("h3","",src.name||"Provider"),el("span","",src.status||(src.error?"Error":"Returned")));c.append(h,el("p","",src.summary||src.error||"No summary returned."));if(src.metrics)table(c,["Metric","Value"],Object.entries(src.metrics));if(src.details)table(c,["Detail","Value"],Object.entries(src.details));if(Array.isArray(src.results)&&src.results.length)table(c,["Result"],src.results.map(x=>[JSON.stringify(x)]));if(Array.isArray(src.reports)&&src.reports.length)table(c,["Community report"],src.reports.map(x=>[JSON.stringify(x)]));pre(c,src);s.append(c);});root.append(s);}
function dnsSection(dns){var s=section("DNS discovery & validation","Cloudflare and Render results"),engines=dns.engines||{};["cloudflare","render"].forEach(name=>{var e=engines[name]||{},c=el("article","evidence-provider-card");c.append(el("h3","",name==="cloudflare"?"Cloudflare DNS":"RiskRadar · Render"),el("p","",e.status||e.error||"No engine status returned."));if(e.data){var d=e.data,records=d.records||[];if(Array.isArray(records)&&records.length)table(c,["Record","Resolver","Status","TTL","Values"],records.map(r=>[r.record_type||r.type,r.resolver,r.rcode||r.status,r.ttl,(r.values||[]).join(" · ")]));if(Array.isArray(d.validations)&&d.validations.length)table(c,["Validation","Status","Details"],d.validations.map(v=>[v.check,v.status,v.message]));if(Array.isArray(d.findings)&&d.findings.length)table(c,["Severity","Finding","Evidence","Remediation"],d.findings.map(f=>[f.severity,f.title,f.description,f.remediation]));pre(c,d);}s.append(c);});if(Array.isArray(dns.modules))moduleSection(dns);pre(s,dns);root.append(s);}
function load(){for(var i=0;i<2;i++){try{var store=i===0?sessionStorage:localStorage,raw=JSON.parse(store.getItem(KEY)||"null");if(raw&&(raw.lookup||raw.dns||raw.enrichment||raw.enrichmentError))return raw;}catch(e){}}return null;}
function render(){var raw=load();if(!raw){context.replaceChildren(el("strong","","No saved investigation found"),el("span","","Return to Analysis Console, run a lookup, then open Evidence in the same browser. If you already did this, storage may have been blocked or exceeded."));root.replaceChildren(el("p","evidence-muted","The Evidence page is available, but no investigation payload could be loaded. Run a fresh lookup from Analysis Console and use its Open full Evidence link."));return;}
 var lookup=raw.lookup,dns=raw.dns,enrich=raw.enrichment;context.replaceChildren();
 if(lookup)context.append(el("strong","",lookup.indicator||"Current indicator"),el("span","",(lookup.type||"indicator").toUpperCase()+" · "+(lookup.checkedAt?new Date(lookup.checkedAt).toLocaleString():"Investigation")));
 else context.append(el("strong","","Investigation evidence"),el("span","","Some report sections were not returned."));
 root.replaceChildren();
 if(lookup){var intro=section("Investigation summary","Provider lookup");intro.append(el("p","","Indicator: "+(lookup.indicator||"—")+" · Type: "+(lookup.type||"—")));root.append(intro);providerSection(lookup);}
 if(enrich){var s=section("DNS & registration enrichment","Public records and RDAP");pre(s,enrich);root.append(s);}else if(raw.enrichmentError)root.append(el("p","evidence-muted","Enrichment unavailable: "+raw.enrichmentError));
 if(dns)dnsSection(dns);else root.append(el("p","evidence-muted","No DNS inspection payload was returned for this indicator. DNS checks are applicable to domain and URL indicators."));
}
async function runEvidenceInspection(){
 var raw=load();
 if(!raw||!raw.lookup){render();return;}
 var api=(window.TIP_CONFIG&&window.TIP_CONFIG.API_BASE||'').replace(/\\/$/,'');
 if(!api){render();context.append(el('span','','API configuration is missing; inspection could not start.'));return;}
 var indicator=raw.lookup.indicator||'',type=String(raw.lookup.type||'').toLowerCase(),host=null;
 try{host=type==='domain'?indicator:type==='url'?new URL(indicator).hostname:null;}catch(e){}
 context.replaceChildren(el('strong','',indicator),el('span','','Running detailed inspection · this page owns the evidence workflow'));
 root.replaceChildren(el('p','evidence-muted','Running DNS discovery, validation and registration enrichment. Results will appear here as each service responds.'));
 var jobs=[];
 if(host){jobs.push(fetch(api+'/api/dns/inspect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({domain:host,dkim_selectors:[]})}).then(async r=>{var d=await r.json();if(!r.ok)throw new Error(d.error||'DNS inspection failed');raw.dns=d;try{sessionStorage.setItem(KEY,JSON.stringify(raw));localStorage.setItem(KEY,JSON.stringify(raw));}catch(e){};}).catch(err=>{raw.dns={error:err.message,engines:{}};try{localStorage.setItem(KEY,JSON.stringify(raw));}catch(e){}}));}
 else{raw.dns={notApplicable:true,reason:'DNS inspection applies to domain and URL indicators.'};}
 jobs.push(fetch(api+'/api/enrich',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({indicator:indicator})}).then(async r=>{var d=await r.json();if(!r.ok)throw new Error(d.error||'Enrichment failed');raw.enrichment=d;raw.enrichmentError=null;try{sessionStorage.setItem(KEY,JSON.stringify(raw));localStorage.setItem(KEY,JSON.stringify(raw));}catch(e){}}).catch(err=>{raw.enrichmentError=err.message;try{localStorage.setItem(KEY,JSON.stringify(raw));}catch(e){}}));
 await Promise.all(jobs);
 try{sessionStorage.setItem(KEY,JSON.stringify(raw));localStorage.setItem(KEY,JSON.stringify(raw));}catch(e){}
 render();
 var filter=new URLSearchParams(location.search).get('severity');
 if(filter){var wanted=filter.toLowerCase();root.querySelectorAll('[data-severity]').forEach(function(card){card.hidden=String(card.dataset.severity||'').toLowerCase()!==wanted;});var shown=root.querySelectorAll('[data-severity]:not([hidden])').length;context.append(el('span','','Severity filter: '+filter+' · '+shown+' matching module(s)'));}
}
runEvidenceInspection();
})();