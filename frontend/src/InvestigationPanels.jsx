import React,{useEffect,useState} from "react";

async function jsonRequest(request,api,path,body) {
  const response=await request(`${api}/api/${path}`,body===undefined ? {} : {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const data=await response.json(); if(!response.ok) throw new Error(typeof data.detail==="string" ? data.detail : "Check the submitted values."); return data;
}

function StaticResult({result}) {
  const details=result.inspection;
  return <article><h3>{result.filename}</h3><p><strong>{result.threat_score}/100 static review score</strong> · {result.risk_level} priority</p><p>{result.analysis.summary}</p><code className="hash">SHA-256: {result.sha256}</code>
    {!details ? <p>Legacy metadata result. Re-upload to run the extended checks.</p> : <><p>{details.file_type.description} · {result.file_size} bytes · entropy {result.entropy}</p><p>PE inspection: {details.pe.status} · YARA: {details.yara.status}</p>{details.yara.detail && <p role="status">{details.yara.detail}</p>}
    <ul className="compact">{details.score_contributions.map(s=><li key={s.code}>+{s.points} — {s.explanation}</li>)}</ul>
    <details><summary>PE headers, imports and section entropy</summary><pre>{JSON.stringify(details.pe,null,2)}</pre></details><details><summary>String and YARA matches</summary><pre>{JSON.stringify({strings:details.strings,yara:details.yara},null,2)}</pre></details>
    <ul className="compact">{details.limitations.map(s=><li key={s}>{s}</li>)}</ul></>}
  </article>;
}

export function FilePanel({api,request,canOperate}) {
  const [files,setFiles]=useState([]),[message,setMessage]=useState(""),[busy,setBusy]=useState(false),[selected,setSelected]=useState(null),[reputation,setReputation]=useState(null);
  async function load() {setFiles(await jsonRequest(request,api,"files?limit=20"));}
  useEffect(()=>{load().catch(e=>setMessage(e.message));},[]);
  async function upload(e) {
    const file=e.target.files[0]; if(!file) return; setBusy(true); setMessage("");
    try {const body=new FormData();body.append("file",file);const response=await request(`${api}/api/files/analyze`,{method:"POST",body});const result=await response.json();if(!response.ok) throw new Error(typeof result.detail==="string" ? result.detail : "File analysis failed.");setSelected(result);setReputation(null);await load();} catch(e) {setMessage(e.message);} finally {setBusy(false);}
  }
  async function hashLookup() {
    try {setReputation(await jsonRequest(request,api,`files/${selected.id}/reputation`,{providers:["local","virustotal"]}));} catch(e) {setMessage(e.message);}
  }
  return <section><h2>Advanced static file inspection</h2><p>File signatures, PE headers/imports, ASCII and UTF-16 strings, section entropy and local YARA matches. Uploaded files are never executed or sent to a provider.</p>{canOperate && <label>Inspect a file (up to 20 MB)<input type="file" onChange={upload} disabled={busy}/></label>}{busy && <p role="status">Inspecting static bytes...</p>}{message && <p role="alert">{message}</p>}
    <label>Recent analyses<select value={selected?.id || ""} onChange={e=>{setSelected(files.find(f=>f.id===Number(e.target.value)));setReputation(null);}}><option value="">Select a saved result</option>{files.map(f=><option value={f.id} key={f.id}>#{f.id} {f.filename}</option>)}</select></label><button onClick={()=>load().catch(e=>setMessage(e.message))}>Refresh results</button>
    {selected && <><StaticResult result={selected}/>{canOperate && <><p>Optional reputation lookup sends only the stored SHA-256 to enabled VirusTotal and checks local IOCs.</p><button onClick={hashLookup}>Look up hash reputation</button></>}{reputation && <IntelligenceResults result={reputation}/>}</>}
  </section>;
}

function IntelligenceResults({result}) {
  return <div className="result"><p>{result.indicator} · {result.type}</p><p>{result.note}</p>{result.results.map((r,index)=><article key={r.id || `${r.source}-${index}`}><h3>{r.source} · {r.status}{r.cached ? " (cached)" : ""}</h3><p>Confidence: {r.confidence ?? "not supplied"}</p>{r.retrieved_at && <small>Retrieved {r.retrieved_at} · expires {r.expires_at} · incident {r.incident_id ?? "unassigned"}</small>}<pre>{JSON.stringify(r.context,null,2)}</pre></article>)}</div>;
}

export function ThreatIntelligencePanel({api,request,user,incidents}) {
  const canOperate=user.role!=="viewer",admin=user.role==="administrator";
  const [value,setValue]=useState(""),[providers,setProviders]=useState([]),[chosen,setChosen]=useState(["local"]),[incident,setIncident]=useState("");
  const [result,setResult]=useState(null),[history,setHistory]=useState([]),[iocs,setIocs]=useState([]),[message,setMessage]=useState(""),[busy,setBusy]=useState(false);
  const call=(path,body)=>jsonRequest(request,api,path,body);
  async function load() {const [p,h,i]=await Promise.all([call("threat-intelligence/providers"),call(`threat-intelligence/history${incident ? `?incident_id=${incident}` : ""}`),call("threat-intelligence/iocs")]);setProviders(p);setHistory(h);setIocs(i);}
  useEffect(()=>{load().catch(e=>setMessage(e.message));},[incident]);
  async function lookup(e,external=false) {
    e.preventDefault();setBusy(true);setMessage("");
    try {setResult(external ? await call("threat-intelligence/enrich",{value,providers:chosen,incident_id:incident ? Number(incident) : null}) : await call(`threat-intelligence/lookup?value=${encodeURIComponent(value)}`));if(external) await load();} catch(e){setMessage(e.message);} finally {setBusy(false);}
  }
  async function createIOC(e) {
    e.preventDefault();const form=e.currentTarget,data=Object.fromEntries(new FormData(form));
    try {data.confidence=data.confidence==="" ? null : Number(data.confidence);data.expires_at=new Date(data.expires_at).toISOString();await call("threat-intelligence/iocs",data);form.reset();await load();setMessage("Local IOC saved.");} catch(e){setMessage(e.message);}
  }
  async function disable(id) {try {await call(`threat-intelligence/iocs/${id}/disable`,{});await load();}catch(e){setMessage(e.message);}}
  return <section><h2>Source-attributed threat intelligence</h2><p>Local and cached lookup is offline. Explicit enrichment sends the indicator to your selected, enabled providers. Use approved non-confidential indicators; no lookup triggers a block or malicious verdict.</p>{message && <p role="alert">{message}</p>}
    <form onSubmit={lookup}><label>IP, domain, URL or file hash<input value={value} maxLength={2048} required onChange={e=>setValue(e.target.value)}/></label><button disabled={busy}>Search local and cached context</button></form>
    <label>Associated incident / history filter<select value={incident} onChange={e=>setIncident(e.target.value)}><option value="">No incident</option>{incidents.map(i=><option key={i.id} value={i.id}>#{i.id} {i.title}</option>)}</select></label>
    <div className="provider-options">{providers.map(p=><label key={p.source}><input type="checkbox" checked={chosen.includes(p.source)} disabled={!canOperate || !p.enabled || !p.configured} onChange={e=>setChosen(e.target.checked ? [...chosen,p.source] : chosen.filter(x=>x!==p.source))}/>{p.source} ({!p.enabled ? "disabled" : !p.configured ? "key missing" : "ready"})</label>)}</div>
    {canOperate && <button disabled={busy || !value.trim() || !chosen.length} onClick={e=>lookup(e,true)}>{busy ? "Looking up..." : "Enrich with selected sources"}</button>}{result && <IntelligenceResults result={result}/>}
    <details><summary>Intelligence history ({history.length})</summary>{history.map(r=><article key={r.id}><p>#{r.id} {r.source} · {r.indicator} · {r.status} · incident {r.incident_id ?? "unassigned"}{r.expired ? " · expired" : ""}</p><small>Retrieved {r.retrieved_at} · expires {r.expires_at} · confidence {r.confidence ?? "not supplied"}</small><pre>{JSON.stringify(r.context,null,2)}</pre></article>)}</details>
    <details><summary>Local IOC database ({iocs.length})</summary>{iocs.map(i=><p key={i.id}>{i.indicator} · {i.source} · confidence {i.confidence ?? "not supplied"} · expires {i.expires_at} · {i.active ? "active" : "disabled"} {admin && i.active && <button onClick={()=>disable(i.id)}>Disable</button>}</p>)}</details>
    {admin && <details><summary>Add local IOC</summary><form onSubmit={createIOC}><label>Indicator<input name="value" required maxLength={2048}/></label><label>Source / provenance<input name="source" required maxLength={180}/></label><label>Context<input name="description" required minLength={3} maxLength={2000}/></label><label>Analyst confidence (optional, 0–100)<input name="confidence" type="number" min="0" max="100"/></label><label>Expiry (local time)<input name="expires_at" type="datetime-local" required/></label><button>Add IOC</button></form></details>}
  </section>;
}
