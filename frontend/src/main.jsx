import React,{useState,useEffect,useCallback} from "react";
import {createRoot} from "react-dom/client";
import "./styles.css";
import "./soc/soc.css";
import Overview from "./soc/Overview";
import EventsPage from "./soc/Events";
import AlertsPage from "./soc/Alerts";
import SettingsPage from "./soc/Settings";
import {MitrePage,IncidentsPage,ReportsPage,AuditPage} from "./soc/OtherPages";
import {FilePanel,ThreatIntelligencePanel} from "./InvestigationPanels";
import {EvidenceVaultPanel,AutomationPanel} from "./EvidenceAutomation";
import {Icon,Notice,formatTime} from "./soc/ui";

const API=import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";
const PAGES=[
  ["overview","Overview","Security metrics and recent activity","read"],
  ["events","Events","Search normalized telemetry and import authorized exports","read"],
  ["alerts","Alerts","Prioritize, validate and triage security findings","read"],
  ["incidents","Incidents","Investigations, analyst ownership and response lifecycle","read"],
  ["mitre","MITRE ATT&CK","Observed technique mappings and supporting findings","read"],
  ["intelligence","Threat intelligence","Source-attributed IOC and reputation context","read"],
  ["files","File analysis","Safe static inspection and saved analysis results","read"],
  ["evidence","Evidence vault","Preserved evidence, integrity checks and custody history","operate"],
  ["automation","Automation","Versioned workflows, approvals and execution history","operate"],
  ["reports","Reports","Investigation reports and management snapshots","read"],
  ["settings","Settings","Users, local detection controls and integrations","admin"],
  ["audit","Audit logs","Security-relevant application activity","operate"]
];
const currentRoute=()=>window.location.hash.replace(/^#\/?/,"") || "overview";

function App() {
  const [session,setSession]=useState(null),[error,setError]=useState(""),[busy,setBusy]=useState(false);
  const request=useCallback(async(url,options={})=>{
    const response=await fetch(url,{...options,headers:{...options.headers,Authorization:`Bearer ${session?.access_token || ""}`}});
    if(response.status===401){setSession(null);throw new Error("Session expired. Sign in again.");}return response;
  },[session?.access_token]);
  async function login(e){e.preventDefault();if(busy)return;setBusy(true);setError("");try{const r=await fetch(`${API}/api/auth/login`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(Object.fromEntries(new FormData(e.currentTarget)))});const data=await r.json();if(!r.ok)throw new Error(typeof data.detail==="string" ? data.detail : "Check your credentials.");setSession(data);}catch(e){setError(e.message);}finally{setBusy(false);}}
  async function logout(){try{await request(`${API}/api/auth/logout`,{method:"POST"});}catch{}finally{setSession(null);}}
  if(!session)return <main className="login-screen"><div className="login-brand"><span className="brand-symbol">CS</span><p>CYBERSENTINEL AI 2.0</p></div><article className="login"><p className="eyebrow">SECURITY OPERATIONS CENTER</p><h1>Welcome back.</h1><p className="muted">Sign in to your defensive security workspace.</p><form onSubmit={login}><label>Username<input name="username" required autoComplete="username"/></label><label>Password<input name="password" type="password" required autoComplete="current-password"/></label><button disabled={busy}>{busy ? "Signing in..." : "Sign in to workspace"}</button></form><Notice error={error}/><p className="login-note">Authorized lab use ? Static analysis ? Simulated host response</p></article></main>;
  return <Dashboard session={session} request={request} logout={logout}/>;
}

function Dashboard({session,request,logout}) {
  const [route,setRoute]=useState(currentRoute),[tick,setTick]=useState(0),[data,setData]=useState(null),[incidents,setIncidents]=useState([]),[findings,setFindings]=useState([]),[heatmap,setHeatmap]=useState([]),[message,setMessage]=useState(""),[connection,setConnection]=useState("connecting"),[menuOpen,setMenuOpen]=useState(false);
  const operate=session.user.role!=="viewer",admin=session.user.role==="administrator";
  const [pageId,queryString=""]=route.split("?");const config=PAGES.find(p=>p[0]===pageId) || PAGES[0];const page=config[0],params=new URLSearchParams(queryString);
  const allowed=config[3]==="read" || config[3]==="operate" && operate || config[3]==="admin" && admin;
  const navigate=useCallback(path=>{window.location.hash=`/${path}`;setMenuOpen(false);},[]);
  const refresh=useCallback(async()=>{
    try {const paths=["dashboard/overview","incidents?limit=200","findings?limit=200","mitre/heatmap"],responses=await Promise.all(paths.map(p=>request(`${API}/api/${p}`)));if(responses.some(r=>!r.ok))throw new Error("Unable to refresh workspace data.");const [a,b,c,d]=await Promise.all(responses.map(r=>r.json()));setData(a);setIncidents(b);setFindings(c);setHeatmap(d);setTick(t=>t+1);setMessage("");}catch(e){setMessage(e.message);}
  },[request]);
  useEffect(()=>{const change=()=>setRoute(currentRoute());window.addEventListener("hashchange",change);return()=>window.removeEventListener("hashchange",change);},[]);
  useEffect(()=>{refresh();const poll=setInterval(refresh,30000);let ws,heartbeat,reconnect,stopped=false;
    function connect(){setConnection("connecting");ws=new WebSocket(API.replace(/^http/,"ws")+"/ws/dashboard");ws.onopen=()=>{ws.send(session.access_token);setConnection("connected");heartbeat=setInterval(()=>{if(ws.readyState===WebSocket.OPEN)ws.send("ping");},20000);};ws.onmessage=refresh;ws.onclose=()=>{clearInterval(heartbeat);if(!stopped){setConnection("polling");reconnect=setTimeout(connect,5000);}};ws.onerror=()=>setConnection("polling");}connect();
    return()=>{stopped=true;clearInterval(poll);clearInterval(heartbeat);clearTimeout(reconnect);ws?.close();};
  },[refresh,session.access_token]);
  const common={api:API,request,tick,onChanged:refresh,user:session.user,incidents,findings,navigate,operate};
  let content;
  if(!allowed)content=<section className="empty-state"><h2>Access restricted</h2><p>Your role does not permit this workspace. API permissions are enforced independently.</p><button onClick={()=>navigate("overview")}>Return to overview</button></section>;
  else switch(page){
    case "overview":content=<Overview data={data} navigate={navigate}/>;break;
    case "events":content=<EventsPage {...common}/>;break;
    case "alerts":content=<AlertsPage {...common} key={route} technique={params.get("technique") || ""} initialAlertId={params.get("alert") || null}/>;break;
    case "incidents":content=<IncidentsPage {...common} key={route} initialCaseId={params.get("case") || ""}/>;break;
    case "mitre":content=<MitrePage heatmap={heatmap} navigate={navigate}/>;break;
    case "intelligence":content=<ThreatIntelligencePanel {...common}/>;break;
    case "files":content=<FilePanel {...common} canOperate={operate}/>;break;
    case "evidence":content=<EvidenceVaultPanel {...common}/>;break;
    case "automation":content=<AutomationPanel {...common}/>;break;
    case "reports":content=<ReportsPage {...common}/>;break;
    case "settings":content=<SettingsPage {...common}/>;break;
    case "audit":content=<AuditPage {...common}/>;break;
  }
  return <div className={`soc-shell ${menuOpen ? "menu-open" : ""}`}><a className="skip-link" href="#workspace-content" onClick={e=>{e.preventDefault();document.getElementById("workspace-content")?.focus();}}>Skip to content</a><aside className="soc-sidebar"><a className="soc-brand" href="#/overview"><span className="brand-symbol">CS</span><span><strong>CyberSentinel<span className="brand-ai"> AI</span></strong><small>SECURITY OPERATIONS</small></span></a><p className="nav-group-title">WORKSPACE</p><nav aria-label="SOC pages">{PAGES.map(([id,title,desc,access])=>{const permitted=access==="read" || access==="operate" && operate || access==="admin" && admin;return <a key={id} href={`#/${id}`} aria-current={page===id ? "page" : undefined} aria-disabled={!permitted} className={`nav-link ${page===id ? "selected" : ""} ${!permitted ? "restricted" : ""}`} onClick={e=>{if(!permitted){e.preventDefault();setMessage("Your role cannot access this workspace.");}setMenuOpen(false);}}><Icon name={id}/><span>{title}</span>{!permitted ? <small>Restricted</small> : id==="alerts" && data?.open_alerts>0 ? <small className="nav-count">{data.open_alerts}</small> : null}</a>;})}</nav><div className="sidebar-bottom"><span className="safe-mark">SIMULATION-FIRST LAB</span><p>Local evidence. Explainable findings.<br/>Human-reviewed response.</p><small>CyberSentinel AI 2.0</small></div></aside>
    <div className="soc-body"><header className="soc-topbar"><div><button className="menu-toggle secondary" aria-label="Toggle navigation" aria-expanded={menuOpen} onClick={()=>setMenuOpen(!menuOpen)}>Menu</button><span className="breadcrumb">Workspace <span>/</span> <strong>{config[1]}</strong></span></div><div className="topbar-account"><span className={`connection-label ${connection}`}>{connection==="connected" ? "Live updates" : connection==="polling" ? "Polling fallback" : "Connecting"}</span><span className="user-avatar">{session.user.username.slice(0,2).toUpperCase()}</span><span><strong>{session.user.username}</strong><small>{session.user.role.replaceAll("_"," ")}</small></span><button className="secondary" onClick={logout}>Sign out</button></div></header><main id="workspace-content" tabIndex={-1} className="soc-main"><div className="soc-page-heading"><div><h1>{config[1]}</h1><p>{config[2]}</p></div><div><small>{data ? `Updated ${formatTime(data.generated_at)}` : "Awaiting backend data"}</small><button className="secondary" onClick={refresh}>Refresh</button></div></div><Notice error={message}/><div className="page-content" key={page}>{content}</div></main></div>
  </div>;
}
createRoot(document.getElementById("root")).render(<App/>);
