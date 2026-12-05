/* Keep the current investigation payload available to the Evidence page in this tab. */
(function(){
  "use strict";
  var KEY="tip-current-evidence-v1", state={lookup:null,dns:null,enrichment:null,enrichmentError:null};
  function save(){try{sessionStorage.setItem(KEY,JSON.stringify({savedAt:new Date().toISOString(),...state}));}catch(e){}}
  window.addEventListener("tip:lookup-complete",function(e){state.lookup=e.detail||null;save();});
  window.addEventListener("tip:dns-inspection-complete",function(e){state.dns=e.detail||null;save();});
  window.addEventListener("tip:enrichment-complete",function(e){state.enrichment=e.detail||null;state.enrichmentError=null;save();});
  window.addEventListener("tip:enrichment-error",function(e){state.enrichmentError=e.detail&&e.detail.message||"Unavailable";save();});
  var results=document.getElementById("results");
  if(results){
    var link=document.createElement("a");link.className="evidence-page-link";link.href="evidence.html";link.textContent="Open full Evidence →";
    var heading=results.querySelector(".results-heading");
    if(heading)heading.append(link);
  }
})();
