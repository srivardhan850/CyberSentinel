import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

function App() {
  const [overview, setOverview] = useState(null), [findings, setFindings] = useState([]), [incidents, setIncidents] = useState([]), [coverage, setCoverage] = useState([]), [actions, setActions] = useState([]);
  const [logText, setLogText] = useState(""), [message, setMessage] = useState(""), [chain, setChain] = useState(null);
  const [indicator, setIndicator] = useState(""), [intel, setIntel] = useState(null), [fileResult, setFileResult] = useState(null);
  const refresh = async () => {
    const [a, b, c, d, e] = await Promise.all(["dashboard/overview", "findings", "incidents", "mitre/coverage", "response-actions"].map(path => fetch(`${API}/api/${path}`)));
    setOverview(await a.json()); setFindings(await b.json()); setIncidents(await c.json()); setCoverage(await d.json()); setActions(await e.json());
  };
  useEffect(() => {
    refresh().catch(() => setMessage("API is unavailable. Start the backend on port 8000."));
    const ws = new WebSocket(API.replace("http", "ws") + "/ws/dashboard");
    ws.onmessage = () => refresh(); return () => ws.close();
  }, []);
  const analyze = async event => {
    event.preventDefault(); const response = await fetch(`${API}/api/logs/analyze`, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({content:logText})});
    const data = await response.json(); setMessage(response.ok ? `Processed ${data.events_processed} events, normalized ${data.events_normalized}; created ${data.findings_created} findings.` : data.detail);
    if (response.ok) { setChain(data.correlation_preview); setLogText(""); refresh(); }
  };
  const uploadLogs = async event => { const file = event.target.files[0]; if (!file) return; const body = new FormData(); body.append("file", file); const response = await fetch(`${API}/api/logs/upload`, {method:"POST", body}); const data = await response.json(); setMessage(response.ok ? `Uploaded ${file.name}: normalized ${data.events_normalized} events and created ${data.findings_created} findings.` : data.detail); if (response.ok) { setChain(data.correlation_preview); refresh(); } };
  const correlate = async () => { const r = await fetch(`${API}/api/incidents/correlate`, {method:"POST", headers:{"Content-Type":"application/json"}, body:"{}"}); const d = await r.json(); setChain(d.attack_chain); setMessage(d.incident ? `Attack chain correlated. ${d.response_actions?.length || 0} approval-gated playbooks prepared.` : "Correlation completed; gather more evidence before declaring an incident."); refresh(); };
  const executePlaybooks = async incidentId => { const r = await fetch(`${API}/api/incidents/${incidentId}/execute-playbooks`, {method:"POST"}); const d = await r.json(); setMessage(r.ok ? `Prepared ${d.actions.length} simulated response actions. ${d.notification.status}.` : d.detail); refresh(); };
  const lookup = async e => { e.preventDefault(); const r = await fetch(`${API}/api/threat-intelligence/lookup?value=${encodeURIComponent(indicator)}`); setIntel(await r.json()); };
  const triage = async e => { const file = e.target.files[0]; if (!file) return; const body = new FormData(); body.append("file", file); const r = await fetch(`${API}/api/files/analyze`, {method:"POST", body}); setFileResult(await r.json()); };
  return <main>
    <header><div><p className="eyebrow">EXPLAINABLE DEFENSIVE SECURITY LAB</p><h1>CyberSentinel AI</h1><p className="muted">A cohesive workflow for students, researchers, and small security teams.</p></div><span className="badge">Safe static analysis</span></header>
    {message && <p className="notice">{message}</p>}
    <section className="metrics"><Metric name="Findings" value={overview?.finding_count ?? "—"}/><Metric name="Open incidents" value={overview?.open_incidents ?? "—"}/><Metric name="Files triaged" value={overview?.analyzed_files ?? "—"}/></section>
    <section className="grid"><article><h2>1. Ingest and analyze logs</h2><p>Paste events or upload Apache, Linux auth, firewall, Suricata, Sysmon, DNS, or JSON logs.</p><form onSubmit={analyze}><textarea value={logText} onChange={e=>setLogText(e.target.value)} required placeholder="Paste security logs…"/><button>Analyze & explain</button></form><label className="file-action">Upload log file<input type="file" accept=".log,.txt,.json" onChange={uploadLogs}/></label></article><article><h2>2. Correlate attack chain</h2><p>Link related findings into a transparent incident timeline and MITRE mapping.</p><button onClick={correlate}>Correlate findings</button>{overview?.top_source_ips?.length ? <ul>{overview.top_source_ips.map(x=><li key={x.ip}><code>{x.ip}</code><span>{x.count} findings</span></li>)}</ul> : <p className="muted">No source indicators yet.</p>}</article></section>
    {chain && <AttackChain chain={chain}/>} 
    <section className="grid"><article><h2>3. Safe file triage</h2><p>Metadata and heuristic checks only. Uploaded files are never executed.</p><input type="file" onChange={triage}/>{fileResult && <div className="result"><strong>{fileResult.threat_score}/100 risk score</strong><p>{fileResult.analysis.summary}</p><SmallList title="Evidence" values={fileResult.analysis.evidence}/><SmallList title="Recommended actions" values={fileResult.analysis.recommended_actions}/></div>}</article><article><h2>4. Local indicator context</h2><p>Privacy-preserving heuristic enrichment, ready to connect to approved TI feeds.</p><form onSubmit={lookup}><input value={indicator} onChange={e=>setIndicator(e.target.value)} placeholder="IP, domain, or hash" required/><button>Check indicator</button></form>{intel && <div className="result"><strong className={`severity ${intel.reputation === "suspicious" ? "high" : "low"}`}>{intel.reputation}</strong><p>Risk score: {intel.risk_score}/100</p><p className="muted">{intel.note}</p></div>}</article></section>
    <section><h2>Explainable findings</h2><div className="table"><div className="row head"><span>Risk</span><span>Finding & plain-English explanation</span><span>Source</span><span>MITRE</span></div>{findings.map(f=><div className="row" key={f.id}><span className={`severity ${f.severity}`}>{f.severity}</span><span><strong>{f.title}</strong><small>{f.explanation?.plain_english}</small></span><code>{f.source_ip || "—"}</code><span>{f.mitre_id || "—"}<small>{f.mitre_name}</small></span></div>)}</div></section>
    <section><h2>MITRE ATT&CK coverage</h2><div className="coverage">{coverage.length ? coverage.map(item=><div className="coverage-row" key={item.technique_id}><code>{item.technique_id}</code><span>{item.technique_name}</span><strong>{item.finding_count} findings</strong></div>) : <p className="muted">Mapped techniques will appear after analysis.</p>}</div></section>
    <section><h2>Incident workspace</h2>{incidents.length ? <div className="cards">{incidents.map(i=><article key={i.id}><span className={`severity ${i.severity}`}>{i.severity}</span><h3>{i.title}</h3><p>{i.description}</p><small>{i.response_action}</small><p><button onClick={()=>executePlaybooks(i.id)}>Prepare playbooks</button> <a className="report-link" href={`${API}/api/incidents/${i.id}/report.pdf`} target="_blank">Download PDF report</a></p></article>)}</div> : <p className="muted">Correlate two or more findings to open a simulated incident.</p>}</section>
    <section><h2>Response activity</h2>{actions.length ? <div className="table"><div className="row head"><span>Action</span><span>Target</span><span>Status</span><span>Detail</span></div>{actions.map(action=><div className="row" key={action.id}><code>{action.action_type}</code><span>{action.target}</span><span className={`severity ${action.status === "awaiting_approval" ? "medium" : "low"}`}>{action.status}</span><small>{action.detail}</small></div>)}</div> : <p className="muted">No response playbooks have been prepared.</p>}</section>
  </main>;
}
const Metric=({name,value})=><article className="metric"><p>{name}</p><strong>{value}</strong></article>;
const SmallList=({title,values=[]})=><><h4>{title}</h4><ul className="compact">{values.map(x=><li key={x}>{x}</li>)}</ul></>;
function AttackChain({chain}) { return <section className="chain"><div><p className="eyebrow">ATTACK CHAIN</p><h2>{chain.correlation_status === "attack_chain_detected" ? "Potential incident detected" : "More evidence required"}</h2><p>{chain.summary}</p><SmallList title="Correlation signals" values={(chain.correlation_signals || []).map(x=>x.signal || `${x.value}: ${x.finding_count} findings`)}/></div><div className="timeline">{chain.timeline.map((x,i)=><div className="event" key={i}><span>{new Date(x.time).toLocaleTimeString()}</span><strong>{x.event}</strong><small>{x.source} · {x.severity}</small></div>)}</div><div><h3>MITRE ATT&CK</h3>{chain.mitre_techniques.map(t=><p className="mitre" key={t.id}><code>{t.id}</code> {t.name}</p>)}<SmallList title="Recommended actions" values={chain.recommended_actions}/></div></section> }
createRoot(document.getElementById("root")).render(<App/>);
