import React, {useEffect, useState} from "react";

export function MLResult({result}) {
  if (!result) return null;
  if (!result.available) return <p className="muted">{result.detail}</p>;
  return <div className="result"><h3>Experimental ML assessment</h3><p>Isolation Forest: {result.isolation_forest.anomalous ? "unusual window" : "within learned range"} (decision score {result.isolation_forest.decision_score.toFixed(3)})</p><p>TF-IDF / Logistic Regression: {result.logistic_regression.flagged ? "flagged for review" : "below threshold"} (class score {result.logistic_regression.positive_class_score.toFixed(3)})</p><p className="muted">{result.limitations}</p><details><summary>Window features</summary><pre>{JSON.stringify(result.features,null,2)}</pre></details></div>;
}

export default function TelemetryPanel({api, request, canOperate,mode="full"}) {
  const [events,setEvents]=useState([]), [status,setStatus]=useState(null), [message,setMessage]=useState("");
  const [eventId,setEventId]=useState(""), [host,setHost]=useState(""), [content,setContent]=useState(""), [result,setResult]=useState(null), [busy,setBusy]=useState(false);
  async function json(path,options) {
    const response=await request(`${api}/api/${path}`,options);
    const data=await response.json(); if(!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Check the submitted values."); return data;
  }
  useEffect(()=>{
    let active=true;
    async function refresh() {
      try {
        const params=new URLSearchParams({limit:"50"}); if(eventId) params.set("event_id",eventId); if(host) params.set("host",host);
        const [rows,model]=await Promise.all([json(`events?${params}`),json("ml/status")]);
        if(active) {setEvents(rows);setStatus(model);setMessage("");}
      } catch(e) {if(active) setMessage(e.message);}
    }
    refresh(); const timer=setInterval(refresh,5000);
    return ()=>{active=false;clearInterval(timer);};
  },[eventId,host]);
  async function analyze(e) {
    e.preventDefault(); setBusy(true);
    try {setResult(await json("ml/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({content})}));}
    catch(e) {setMessage(e.message);} finally {setBusy(false);}
  }
  const evaluation=status?.evaluation;
  return <section>{mode!=="models" && <><h2>Windows Security event collection</h2><p className="muted">Latest 50 matching records; refreshes every five seconds. No records appear until an authorized collector forwards them.</p>{message && <p role="alert">{message}</p>}
    <div className="grid"><label>Event type<select value={eventId} onChange={e=>setEventId(e.target.value)}><option value="">All supported events</option>{[[4624,"Successful logon"],[4625,"Failed logon"],[4688,"Process creation"],[4720,"Account creation"],[4698,"Scheduled task"],[1102,"Audit log cleared"]].map(([id,name])=><option key={id} value={id}>{id} - {name}</option>)}</select></label><label>Exact host<input value={host} maxLength={255} placeholder="lab-host" onChange={e=>setHost(e.target.value)}/></label></div>
    {events.length ? <div className="table"><div className="row head"><span>UTC event time</span><span>Host / event</span><span>User / source</span><span>Action</span></div>{events.map(e=><div className="row" key={e.id}><span>{e.timestamp}</span><span>{e.host}<small>{e.event_id} / record {e.record_id}</small></span><span>{e.user || "Unknown"}<small>{e.source_ip || "No source IP"}</small></span><span>{e.action}</span></div>)}</div> : <p>No collected events match this filter.</p>}
    </>}<h2>Machine learning baselines</h2><p>{status?.trained ? "Trained local models available." : status?.detail || "Loading model status..."}</p><p className="muted">Experimental analyst aids. The scores below describe held-out synthetic scenarios and do not measure live detection accuracy.</p>
    {evaluation && <><p>{evaluation.train_size} training windows / {evaluation.test_size} held-out windows; scenario families stay in one partition.</p><div className="table"><table className="evaluation"><thead><tr><th>Detector</th><th>Precision</th><th>Recall</th><th>F1</th><th>False positive rate</th></tr></thead><tbody>{Object.entries(evaluation.results).map(([name,m])=><tr key={name}><td>{name.replaceAll("_"," ")}</td>{[m.precision,m.recall,m.f1,m.false_positive_rate].map((value,i)=><td key={i}>{value == null ? "N/A" : `${(value*100).toFixed(1)}%`}</td>)}</tr>)}</tbody></table></div><details><summary>Evaluation limits</summary><ul className="compact">{evaluation.limitations.map(s=><li key={s}>{s}</li>)}</ul></details></>}
    {canOperate && <form onSubmit={analyze}><label>Log window for model assessment<textarea value={content} maxLength={200000} required onChange={e=>setContent(e.target.value)} placeholder="Paste a bounded log window, or load records for one host below."/></label><button disabled={busy || !status?.trained}>{busy ? "Assessing..." : "Assess with trained models"}</button> {mode!=="models" && <button type="button" disabled={!events.length || !host} onClick={()=>{const text=events.slice().reverse().map(({id,received_at,action,user,source_ip,...wire})=>JSON.stringify(wire)).join("\n"); if(text.length>200000) setMessage("Filtered records exceed 200 KB; paste a smaller window."); else setContent(text);}}>Load filtered host records</button>}</form>}
    <MLResult result={result}/>
  </section>;
}
