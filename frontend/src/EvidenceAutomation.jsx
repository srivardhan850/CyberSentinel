import React,{useEffect,useState,useRef} from "react";

async function json(request,api,path,body) {
  const response=await request(`${api}/api/${path}`,body===undefined ? {} : {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const data=await response.json();if(!response.ok)throw new Error(typeof data.detail==="string" ? data.detail : "Check the request values.");return data;
}

function CaseSelect({incidents,value,onChange}) {
  return <label>Incident<select value={value} onChange={e=>onChange(e.target.value)}><option value="">Select an incident</option>{incidents.map(i=><option value={i.id} key={i.id}>{i.case_id} · {i.title} · {i.status}</option>)}</select></label>;
}

export function EvidenceVaultPanel({api,request,incidents,onChanged}) {
  const [incident,setIncident]=useState(""),[items,setItems]=useState([]),[selected,setSelected]=useState(null),[message,setMessage]=useState(""),[busy,setBusy]=useState(false),[analysts,setAnalysts]=useState([]);
  const call=(path,body)=>json(request,api,path,body);
  async function refresh(id=selected?.id) {setItems(await call(`evidence-vault${incident ? `?incident_id=${incident}` : ""}`));if(id)setSelected(await call(`evidence-vault/${id}`));}
  useEffect(()=>{setSelected(null);refresh(null).catch(e=>setMessage(e.message));},[incident]);
  useEffect(()=>{call("analysts").then(setAnalysts).catch(e=>setMessage(e.message));},[]);
  async function collect(e) {
    e.preventDefault();if(busy)return;const form=e.currentTarget,body=new FormData(form);setBusy(true);setMessage("");
    try {const caseData=await call(`incidents/${incident}`);body.set("expected_case_version",caseData.version);body.set("collected_at",new Date(body.get("collected_at")).toISOString());if(!body.get("expected_sha256"))body.delete("expected_sha256");
      const response=await request(`${api}/api/incidents/${incident}/evidence/upload`,{method:"POST",body});const data=await response.json();if(!response.ok)throw new Error(typeof data.detail==="string" ? data.detail : "Evidence upload failed.");await refresh(data.id);await onChanged();form.reset();setMessage("Original evidence preserved and verified.");
    }catch(e){setMessage(e.message);}finally{setBusy(false);}
  }
  async function action(action,extra={}) {
    if(busy || !selected)return;setBusy(true);setMessage("");
    try {await call(`evidence-vault/${selected.id}/${action}`,{expected_version:selected.version,...extra});await refresh();await onChanged();setMessage("Evidence action recorded.");}
    catch(e){setMessage(e.message);await refresh().catch(()=>{});}finally{setBusy(false);}
  }
  async function download(suffix) {
    if(busy || !selected)return;setBusy(true);
    try {const response=await request(`${api}/api/evidence-vault/${selected.id}/${suffix}`);if(!response.ok)throw new Error((await response.json()).detail);const url=URL.createObjectURL(await response.blob());const a=document.createElement("a");a.href=url;a.download=suffix==="manifest" ? `${selected.id}-manifest.json` : selected.original_filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);await refresh();}
    catch(e){setMessage(e.message);await refresh().catch(()=>{});}finally{setBusy(false);}
  }
  const closed=selected && incidents.find(i=>i.id===selected.incident_id)?.status==="closed";
  return <section><h2>Evidence vault</h2><p>Preserve originals, verify SHA-256 and analyze separate working copies. Custody entries form an application hash chain; source authenticity and off-platform handovers require independent validation.</p>{message && <p role="status" className="notice">{message}</p>}
    <CaseSelect incidents={incidents} value={incident} onChange={setIncident}/>
    {incident && incidents.find(i=>i.id===Number(incident))?.status!=="closed" && <details><summary>Collect original evidence (20 MB maximum)</summary><form onSubmit={collect}><label>Original evidence file<input name="file" type="file" required disabled={busy}/></label><label>Acquisition source / location<input name="source" required minLength={3} maxLength={1000}/></label><label>Collection date and time (local)<input name="collected_at" type="datetime-local" required/></label><label>Known SHA-256 (optional)<input name="expected_sha256" pattern="[a-fA-F0-9]{64}"/></label><button disabled={busy}>Preserve and verify original</button></form></details>}
    <label>Evidence records<select value={selected?.id || ""} disabled={busy} onChange={e=>{const id=e.target.value;if(id)call(`evidence-vault/${id}`).then(setSelected).catch(e=>setMessage(e.message));else setSelected(null);}}><option value="">Select evidence</option>{items.map(r=><option key={r.id} value={r.id}>{r.original_filename} · {r.id.slice(0,8)} · incident {r.incident_id}</option>)}</select></label><button disabled={busy} onClick={()=>refresh().catch(e=>setMessage(e.message))}>Refresh vault</button>
    {selected && <article><h3>{selected.original_filename}</h3><p>Source: {selected.source}</p><p>Collected {selected.collected_at} UTC by {selected.collector_name} (user {selected.collector_id}); custodian user {selected.custodian_id}</p><code className="hash">SHA-256: {selected.sha256}</code><p>{selected.storage_reference} · {selected.file_size} bytes · revision {selected.version}</p><p>Latest integrity result: {selected.integrity_verifications[0]?.status || "not checked"}</p><p>Custody chain: {selected.chain_validation.valid ? "internally validated" : "INCONSISTENT — review diagnostic manifest"}</p>
      <div className="action-buttons"><button disabled={busy} onClick={()=>action("verify")}>Verify original</button><button disabled={busy} onClick={()=>download("original")}>Download verified original</button><button disabled={busy} onClick={()=>download("manifest")}>Export evidence manifest</button><button disabled={busy || closed} onClick={()=>action("analyze")}>Analyze new working copy</button></div>
      {!closed && <div className="grid"><form onSubmit={e=>{e.preventDefault();action("notes",{content:new FormData(e.currentTarget).get("content")});}}><label>Analyst evidence note<textarea name="content" minLength={3} maxLength={10000} required/></label><button disabled={busy}>Append evidence note</button></form><form onSubmit={e=>{e.preventDefault();const data=new FormData(e.currentTarget);action("transfer",{recipient_id:Number(data.get("recipient_id")),reason:data.get("reason")});}}><label>Record custody handover<select name="recipient_id">{analysts.map(a=><option key={a.id} value={a.id}>{a.username}</option>)}</select></label><label>Handover reason<input name="reason" minLength={3} maxLength={2000} required/></label><button disabled={busy}>Record transfer</button><p className="muted">Only the recorded custodian or an administrator can transfer custody. Recipient acknowledgement is not inferred.</p></form></div>}
      <details><summary>Custody history ({selected.custody.length})</summary><pre>{JSON.stringify(selected.custody,null,2)}</pre></details><details><summary>Integrity verification history</summary><pre>{JSON.stringify(selected.integrity_verifications,null,2)}</pre></details><details><summary>Evidence notes</summary>{selected.notes.map(n=><p key={n.id} className="case-text">User {n.actor_id} · {n.created_at} UTC<br/>{n.content}</p>)}</details><details><summary>Working copies and static analysis ({selected.working_copies.length})</summary><pre>{JSON.stringify(selected.working_copies,null,2)}</pre></details>
    </article>}
  </section>;
}

export function AutomationPanel({api,request,user,incidents,onChanged}) {
  const pendingRequest=useRef(null);
  const [incident,setIncident]=useState(""),[versions,setVersions]=useState([]),[runs,setRuns]=useState([]),[selected,setSelected]=useState(null),[message,setMessage]=useState(""),[busy,setBusy]=useState(false),[dry,setDry]=useState(true);
  const call=(path,body)=>json(request,api,path,body);
  async function refresh(id=selected?.id) {const [v,r]=await Promise.all([call("soar/playbooks"),call(`soar/runs${incident ? `?incident_id=${incident}` : ""}`)]);setVersions(v);setRuns(r);if(id)setSelected(await call(`soar/runs/${id}`));}
  useEffect(()=>{setSelected(null);refresh(null).catch(e=>setMessage(e.message));},[incident]);
  async function create(e) {
    e.preventDefault();if(busy)return;setBusy(true);const data=Object.fromEntries(new FormData(e.currentTarget));
    try {const body={incident_id:Number(incident),playbook_id:Number(data.playbook_id),dry_run:dry,reason:data.reason};if(data.evidence_id)body.evidence_id=data.evidence_id;
      const fingerprint=JSON.stringify(body);if(pendingRequest.current?.fingerprint!==fingerprint)pendingRequest.current={fingerprint,key:crypto.randomUUID()};body.idempotency_key=pendingRequest.current.key;
      const run=await call("soar/runs",body);pendingRequest.current=null;setSelected(run);await refresh(run.id);await onChanged();setMessage(dry ? "Dry run ready; execution records plans only." : "Workflow queued for administrator approval.");}catch(e){setMessage(e.message);}finally{setBusy(false);}
  }
  async function mutate(action,extra={}) {
    if(busy || !selected)return;setBusy(true);setMessage("");
    try {await call(`soar/runs/${selected.id}/${action}`,{expected_revision:selected.revision,...extra});await refresh();await onChanged();setMessage("Workflow action recorded. Inspect step outcomes and logs below.");}catch(e){setMessage(e.message);await refresh().catch(()=>{});}finally{setBusy(false);}
  }
  async function publish(e) {
    e.preventDefault();if(busy)return;setBusy(true);
    try {const definition=JSON.parse(new FormData(e.currentTarget).get("definition"));await call("soar/playbooks",definition);await refresh();setMessage("Immutable playbook version published.");}catch(e){setMessage(e.message);}finally{setBusy(false);}
  }
  return <section><h2>Versioned SOAR automation</h2><p>Only predefined safe actions are available. Dry runs record plans without performing checks. Approved executions still simulate host containment, isolation, notification and preservation recommendations; evidence verification can perform a real SHA-256 check.</p>{message && <p className="notice" role="status">{message}</p>}
    <CaseSelect incidents={incidents} value={incident} onChange={setIncident}/>{incident && incidents.find(i=>i.id===Number(incident))?.status!=="closed" && <form onSubmit={create}><label>Playbook version<select name="playbook_id" required>{versions.map(p=><option value={p.id} key={p.id}>{p.name} v{p.version} · {p.sha256.slice(0,12)}</option>)}</select></label><label className="check-label"><input type="checkbox" checked={dry} onChange={e=>setDry(e.target.checked)}/>Dry run (default)</label><label>Reason<input name="reason" minLength={3} maxLength={2000} required/></label><label>Evidence ID (required for verify_evidence steps)<input name="evidence_id" pattern="[a-f0-9]{32}"/></label><button disabled={busy}>Create versioned run</button></form>}
    <label>Run history<select value={selected?.id || ""} disabled={busy} onChange={e=>{if(e.target.value)call(`soar/runs/${e.target.value}`).then(setSelected).catch(e=>setMessage(e.message));else setSelected(null);}}><option value="">Select a run</option>{runs.map(r=><option value={r.id} key={r.id}>{r.id.slice(0,8)} · incident {r.incident_id} · {r.status} · {r.dry_run ? "dry run" : "simulation workflow"}</option>)}</select></label><button disabled={busy} onClick={()=>refresh().catch(e=>setMessage(e.message))}>Refresh runs</button>
    {selected && <article><h3>{selected.snapshot.name} v{selected.snapshot.version} · {selected.status}</h3><p>{selected.reason}</p><p>Mode: {selected.dry_run ? "dry run" : "safe/simulated execution; administrator approval required"} · revision {selected.revision}</p><code className="hash">Immutable snapshot SHA-256: {selected.snapshot_sha256}</code>
      {user.role==="administrator" && selected.status==="pending_approval" && <form onSubmit={e=>{e.preventDefault();const d=new FormData(e.currentTarget);mutate("decision",{decision:d.get("decision"),reason:d.get("reason")});}}><label>Decision<select name="decision"><option value="approve">Approve exact snapshot</option><option value="reject">Reject and cancel</option></select></label><label>Review rationale<input name="reason" required minLength={3} maxLength={2000}/></label><button disabled={busy}>Record administrator decision</button></form>}
      <div className="action-buttons">{(selected.status==="ready" || selected.retryable) && <button disabled={busy} onClick={()=>mutate("execute")}>{selected.status==="failed" ? "Retry remaining steps" : "Execute safe workflow"}</button>}{user.role==="administrator" && selected.status==="running" && <button disabled={busy} onClick={()=>mutate("recover")}>Recover expired execution lease</button>}</div>
      {["pending_approval","ready","failed"].includes(selected.status) && (selected.requested_by===user.id || user.role==="administrator") && <form onSubmit={e=>{e.preventDefault();mutate("cancel",{reason:new FormData(e.currentTarget).get("reason")});}}><label>Cancellation reason<input name="reason" minLength={3} maxLength={2000} required/></label><button disabled={busy}>Cancel uncompleted run</button></form>}
      {selected.steps.map(s=><details key={s.id} open={s.status==="failed" || s.status==="waiting_retry"}><summary>{s.position+1}. {s.action} · {s.status} · attempts {s.attempts}/{s.max_attempts}</summary><p>{s.target}</p>{s.next_retry_at && <p>Next retry (UTC): {s.next_retry_at}</p>}<pre>{JSON.stringify(s.attempt_log,null,2)}</pre></details>)}<details><summary>Approval history</summary><pre>{JSON.stringify(selected.approval_history,null,2)}</pre></details><details><summary>Execution logs</summary><pre>{JSON.stringify(selected.execution_log,null,2)}</pre></details><details><summary>Immutable run snapshot</summary><pre>{JSON.stringify(selected.snapshot,null,2)}</pre></details>
    </article>}
    {user.role==="administrator" && <details><summary>Publish a new playbook version</summary><p>Existing versions cannot be edited. Allowed actions: escalate, preserve_evidence, contain_indicator, isolate_host, notify_analyst, verify_evidence. No arbitrary commands or URLs are executed.</p><form onSubmit={publish}><textarea name="definition" required aria-label="Playbook definition JSON" defaultValue={JSON.stringify({name:"evidence_review",version:1,steps:[{action:"verify_evidence",max_attempts:2,retry_delay_seconds:5},{action:"escalate"}]},null,2)}/><button disabled={busy}>Publish immutable version</button></form></details>}
  </section>;
}
