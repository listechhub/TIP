/* Persist investigation evidence for the Evidence page with session + local fallback. */
(function(){
  "use strict";
  var KEY="tip-current-evidence-v1";
  var state={lookup:null,dns:null,enrichment:null,enrichmentError:null};
  function save(){
    var payload;
    try { payload=JSON.stringify({savedAt:new Date().toISOString(),...state}); }
    catch(e){ return; }
    var saved=false;
    try { sessionStorage.setItem(KEY,payload); saved=true; } catch(e) {}
    try { localStorage.setItem(KEY,payload); saved=true; } catch(e) {}
    window.__TIP_EVIDENCE_SAVED__=saved;
  }
  window.addEventListener("tip:lookup-complete",function(e){state.lookup=e.detail||null;save();});
  window.addEventListener("tip:dns-inspection-complete",function(e){state.dns=e.detail||null;save();});
  window.addEventListener("tip:enrichment-complete",function(e){state.enrichment=e.detail||null;state.enrichmentError=null;save();});
  window.addEventListener("tip:enrichment-error",function(e){state.enrichmentError=e.detail&&e.detail.message||"Unavailable";save();});
  var results=document.getElementById("results");
  if(results){
    var heading=results.querySelector(".results-heading");
    if(heading&&!heading.querySelector(".evidence-page-link")){
      var link=document.createElement("a");
      link.className="evidence-page-link";
      link.href="evidence.html";
      link.textContent="Open full Evidence →";
      heading.append(link);
    }
  }
})();