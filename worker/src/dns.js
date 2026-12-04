const RESOLVERS = {
  google: "https://dns.google/resolve",
  cloudflare: "https://cloudflare-dns.com/dns-query",
  quad9: "https://dns.quad9.net/dns-query"
};
const TYPES = ["A","AAAA","CNAME","MX","NS","TXT","SOA","CAA","SRV","PTR","DS","DNSKEY","TLSA","NAPTR","HTTPS","SVCB","RRSIG"];
const TYPE_CODE = {A:1,NS:2,CNAME:5,SOA:6,PTR:12,MX:15,TXT:16,AAAA:28,SRV:33,NAPTR:35,DS:43,RRSIG:46,DNSKEY:48,TLSA:52,CAA:257,HTTPS:65,SVCB:64};

function normalizeDomain(input) {
  const raw = String(input || "").trim().replace(/\.$/, "");
  if (!raw || raw.length > 253 || /:\/\/|[\/@]/.test(raw)) throw new Error("Enter a valid domain name without a URL, path, or email address.");
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw) || raw.includes(":")) throw new Error("This DNS inspection endpoint expects a domain name, not an IP address.");
  let domain;
  try { domain = new URL("http://" + raw).hostname.toLowerCase(); } catch { throw new Error("Enter a valid fully qualified domain name."); }
  const labels = domain.split(".");
  if (labels.length < 2 || labels.some(x => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))) throw new Error("Enter a fully qualified domain name, such as example.com.");
  return domain;
}
async function queryOne(domain, kind, resolverName, url) {
  const queriedAt = new Date().toISOString();
  try {
    const response = await fetch(url + "?name=" + encodeURIComponent(domain) + "&type=" + encodeURIComponent(kind) + "&do=true", {headers:{accept:"application/dns-json"}, signal:AbortSignal.timeout(5000)});
    if (!response.ok) throw new Error("HTTP " + response.status);
    const data = await response.json();
    const answers = (data.Answer || []).filter(a => a.type === TYPE_CODE[kind]).slice(0,20);
    return {record_type:kind,values:answers.map(a=>String(a.data || "").slice(0,1000)),ttl:answers.length?Math.min(...answers.map(a=>Number(a.TTL)||0)):null,rcode:data.Status===0?"NOERROR":data.Status===3?"NXDOMAIN":"RCODE_"+data.Status,resolver:resolverName,queried_at:queriedAt,authoritative:false,authenticated_data:Boolean(data.AD),error:null};
  } catch(e) {
    return {record_type:kind,values:[],ttl:null,rcode:"ERROR",resolver:resolverName,queried_at:queriedAt,authoritative:false,authenticated_data:false,error:String(e.message || "DNS query failed").slice(0,180)};
  }
}
function vals(records, type) { return records.filter(r=>r.record_type===type).flatMap(r=>r.values); }
function validation(check,status,message,evidence={}) { return {check,status,message,evidence}; }
function validateSpf(policies) {
  const p=[...new Set(policies.map(x=>x.replace(/^"|"$/g,"").trim()).filter(x=>/^v=spf1\b/i.test(x)))];
  if(!p.length)return validation("spf","warning","No SPF policy was found at the domain apex.");
  if(p.length>1)return validation("spf","error","Multiple SPF policies were published. A domain must have only one SPF policy.",{policies:p});
  const terms=p[0].split(/\s+/).slice(1), alls=terms.filter(x=>/^[-+~?]?all$/i.test(x));
  if(alls.length>1)return validation("spf","error","SPF contains more than one all mechanism.",{policy:p[0]});
  if(alls.length && terms[terms.length-1].toLowerCase()!==alls[0].toLowerCase())return validation("spf","error","The SPF all mechanism should be the final term.",{policy:p[0]});
  if(!alls.length)return validation("spf","warning","SPF has no terminal all mechanism.",{policy:p[0]});
  if(alls[0].toLowerCase()==="-all")return validation("spf","pass","SPF ends with -all.",{policy:p[0]});
  return validation("spf","warning","SPF uses "+alls[0]+" rather than -all.",{policy:p[0]});
}
function validateDmarc(policies) {
  const p=[...new Set(policies.map(x=>x.replace(/^"|"$/g,"").trim()).filter(x=>/^v=dmarc1\b/i.test(x)))];
  if(!p.length)return validation("dmarc","warning","No DMARC record was found at _dmarc.");
  if(p.length!==1)return validation("dmarc","error","Multiple DMARC TXT records were returned.",{policies:p});
  const tags={}; let malformed=[];
  for(const part of p[0].split(";")){if(!part.trim())continue;const i=part.indexOf("=");if(i<1){malformed.push(part);continue;}const k=part.slice(0,i).trim().toLowerCase(),v=part.slice(i+1).trim();if(tags[k]!==undefined)malformed.push(part);else tags[k]=v;}
  const valid=tags.v?.toUpperCase()==="DMARC1" && ["none","quarantine","reject"].includes((tags.p||"").toLowerCase());
  const unknown=Object.keys(tags).filter(k=>!["v","p","sp","pct","rua","ruf","fo","ri","aspf","adkim","rf"].includes(k));
  if(!valid||malformed.length)return validation("dmarc","error","DMARC record is malformed or is missing a valid v=DMARC1 and p= tag.",{policy:p[0],tags,malformed_parts:malformed});
  if(unknown.length)return validation("dmarc","warning","DMARC contains unrecognized tags; review the published policy.",{policy:p[0],tags,unknown_tags:unknown});
  if(tags.p.toLowerCase()==="none")return validation("dmarc","warning","DMARC is present with p=none; it monitors but does not request quarantine or rejection.",{policy:p[0],tags});
  return validation("dmarc","pass","DMARC enforcement policy p="+tags.p.toLowerCase()+" is published.",{policy:p[0],tags});
}
function summarizeDnssec(records) {
  const relevant=records.filter(r=>["DS","DNSKEY","RRSIG"].includes(r.record_type));
  const by={DS:vals(relevant,"DS"),DNSKEY:vals(relevant,"DNSKEY"),RRSIG:vals(relevant,"RRSIG")};
  const authenticated=new Set(relevant.filter(r=>r.record_type==="DNSKEY"&&r.authenticated_data&&r.values.length).map(r=>r.resolver));
  const ds=by.DS.length>0, key=by.DNSKEY.length>0, sig=by.RRSIG.length>0;
  let status,validated,message;
  if(authenticated.size>=2){status="validated_by_recursive_resolver";validated=true;message="DNSSEC-aware recursive resolvers set the AD bit on DNSKEY answers, indicating successful validation by those resolvers.";}
  else if(ds&&!authenticated.size){status="validation_failed_or_inconsistent";validated=false;message="A DS record was observed, but no recursive DNSKEY answer was authenticated. Check delegation, rollover and resolver disagreement.";}
  else if(!ds&&!key&&!sig){status="not_observed";validated=null;message="No DNSSEC records were observed. This does not prove every delegation is unsigned.";}
  else{status="indeterminate";validated=null;message="DNSSEC records were observed, but available resolver evidence does not establish a validated chain.";}
  return {configured:ds||key||sig,dnskey_present:key,ds_present:ds,rrsig_present:sig,validated,validation_status:status,validation_method:"Recursive resolver AD-bit signal; local DNSSEC cryptographic chain verification is not implemented.",authenticated_resolvers:[...authenticated].sort(),message,evidence:by};
}
function buildScore(validations,dnssec,comparison) {
  const weights={dns_configuration:25,email_security:30,dnssec:25,resolver_consistency:15,dns_reliability:5}, components=[];let earned=0,possible=0;
  const award=(category,weight,status)=>{if(!["pass","warning","error"].includes(status))return;possible+=weight;const points=status==="pass"?weight:status==="warning"?weight*.4:0;earned+=points;components.push({category,status,weight,earned:points});};
  const by=Object.fromEntries(validations.map(v=>[v.check,v.status]));
  const config=["A_presence","AAAA_presence","MX_presence","NS_presence","SOA_presence"];
  award("dns_configuration",25,config.some(k=>by[k]==="pass")?"pass":config.every(k=>by[k]==="unknown")?"unknown":"warning");
  award("email_security",30,by.spf==="error"||by.dmarc==="error"?"error":by.spf==="pass"&&by.dmarc==="pass"?"pass":"warning");
  award("dnssec",25,dnssec.validated===true?"pass":dnssec.validated===false?"error":dnssec.configured?"warning":"unknown");
  const names=["google","cloudflare","quad9"], fingerprints=names.map(n=>JSON.stringify(comparison[n]||{}));
  award("resolver_consistency",15,fingerprints.every(x=>x===fingerprints[0])?"pass":"warning");
  const failed=validations.filter(v=>v.check.startsWith("query_"));
  award("dns_reliability",5,failed.some(v=>v.status==="error")?"error":failed.length?"warning":"pass");
  return {value:possible?Math.round(earned/possible*100):null,label:"DNS health score",known_weight:possible,total_weight:100,coverage_percent:Math.round(possible/100*100),weights,components,methodology:"Weighted observed-evidence score. Unknown evidence is excluded and never treated as secure. This is a DNS health indicator, not an overall cyber-risk score."};
}
export async function inspectDomain(rawDomain, selectors=[]) {
  const domain=normalizeDomain(rawDomain);
  const jobs=[];
  for(const [name,url] of Object.entries(RESOLVERS)) for(const kind of TYPES) jobs.push(queryOne(domain,kind,name,url));
  const records=await Promise.all(jobs);
  const txt=vals(records,"TXT").map(x=>x.replace(/^"|"$/g,""));
  const dmarcJobs=await Promise.all(Object.entries(RESOLVERS).map(async ([name,url])=>queryOne("_dmarc."+domain,"TXT",name,url)));
  records.push(...dmarcJobs);
  const validations=[];
  for(const kind of ["A","AAAA","MX","NS","SOA","CAA","HTTPS","SVCB"]){const found=vals(records,kind);validations.push(validation(kind+"_presence",found.length?"pass":"unknown",found.length?kind+" records were returned.":"No "+kind+" answer was observed; this may be valid for this domain.",{answers:found}));}
  validations.push(validateSpf(txt),validateDmarc(vals(dmarcJobs,"TXT")));
  const ns=vals(records,"NS");
  if(ns.length&&new Set(ns.map(x=>x.toLowerCase().replace(/\.$/,""))).size<2)validations.push(validation("ns_diversity","warning","Only one distinct NS target was observed.",{nameservers:ns}));
  const addressErrors=[];
  for(const v of [...vals(records,"A"),...vals(records,"AAAA")])if(!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)&&!v.includes(":"))addressErrors.push(v);
  if(addressErrors.length)validations.push(validation("address_record_format","error","One or more address records contain invalid address values.",{values:addressErrors}));
  const queryKinds=["A","AAAA","CNAME","TXT","CAA","MX","NS","SOA","DNSKEY","DS","TLSA","NAPTR","HTTPS","SVCB","SRV","PTR","RRSIG"];
  for(const kind of queryKinds){const errors=records.filter(r=>r.record_type===kind&&r.error&&["google","cloudflare","quad9"].includes(r.resolver));if(errors.length)validations.push(validation("query_"+kind.toLowerCase(),errors.length===3?"error":"warning",kind+" query failures were observed on "+errors.length+" resolver(s).",{errors:errors.map(r=>({resolver:r.resolver,error:r.error}))}));}
  for(const selectorRaw of (Array.isArray(selectors)?selectors.slice(0,10):[])){
    const selector=String(selectorRaw).trim(), owner=selector+"._domainkey."+domain;
    if(!/^[a-zA-Z0-9_-]{1,63}$/.test(selector)){validations.push(validation("dkim:"+selector,"error","A supplied DKIM selector contains invalid characters.",{selector,status:"invalid_selector"}));continue;}
    const answers=await Promise.all(Object.entries(RESOLVERS).map(([n,u])=>queryOne(owner,"TXT",n,u)));
    const values=answers.flatMap(x=>x.values).map(x=>x.replace(/^"|"$/g,""));
    const keys=values.filter(v=>/(?:^|;)\s*p\s*=\s*\S+/i.test(v)&&/(?:^|;)\s*v\s*=\s*DKIM1/i.test(v)||/(?:^|;)\s*p\s*=\s*\S+/i.test(v));
    validations.push(validation("dkim:"+selector,keys.length?"pass":"warning",keys.length?"A DKIM public-key TXT record was found.":"No usable DKIM public-key TXT answer was returned.",{selector,owner,records:values}));
  }
  const dnssec=summarizeDnssec(records);
  const findings=validations.filter(v=>["warning","error"].includes(v.status)).map(v=>({id:"dns-"+v.check+"-"+domain,domain,record_type:v.check.toUpperCase(),title:v.check.toUpperCase()+" configuration needs review",description:v.message,severity:v.status==="error"?"high":"medium",evidence:v.evidence,observed_at:new Date().toISOString(),remediation:"Review the DNS response and confirm the intended configuration with the domain owner.",documentation:"https://www.rfc-editor.org/"}));
  if(dnssec.validated===false)findings.push({id:"dns-dnssec-validation-"+domain,domain,record_type:"DNSSEC",title:"DNSSEC validation failed or disagreed",description:dnssec.message,severity:"high",evidence:dnssec.evidence,observed_at:new Date().toISOString(),remediation:"Check the DS record, DNSKEY set, signatures and rollover state.",documentation:"https://www.rfc-editor.org/rfc/rfc4033"});
  const comparison={google:{},cloudflare:{},quad9:{}};
  for(const r of records)if(comparison[r.resolver])comparison[r.resolver][r.record_type]=(r.values||[]).join("|")||r.rcode;
  const score=buildScore(validations,dnssec,comparison);
  return {domain,inspected_at:new Date().toISOString(),records,validations,findings,dnssec,resolver_comparison:comparison,score};
}
