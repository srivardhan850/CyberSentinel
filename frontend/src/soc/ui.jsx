import React,{useEffect,useState} from "react";

export async function apiJSON(request,api,path,body) {
  const response=await request(`${api}/api/${path}`,body===undefined ? {} : {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const data=await response.json();if(!response.ok)throw new Error(typeof data.detail==="string" ? data.detail : "Check the submitted values.");return data;
}
export function useQuery(request,api,path,tick=0) {
  const [state,setState]=useState({data:null,error:"",loading:true});
  useEffect(()=>{let active=true;const controller=new AbortController();setState(s=>({...s,loading:true,error:""}));
    if(!path){setState({data:null,error:"",loading:false});return()=>controller.abort();}
    request(`${api}/api/${path}`,{signal:controller.signal}).then(async r=>{const data=await r.json();if(!r.ok)throw new Error(typeof data.detail==="string" ? data.detail : "Unable to load records.");if(active)setState({data,error:"",loading:false});})
      .catch(e=>{if(active)setState(s=>({...s,error:e.message,loading:false}));});
    return()=>{active=false;controller.abort();};
  },[request,api,path,tick]);return state;
}
export function formatTime(value) {
  if(!value)return "Not recorded";
  const normalized=/(Z|[+-]\d{2}:?\d{2})$/.test(value) ? value : `${value}Z`;
  const date=new Date(normalized);return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined,{timeZone:"UTC",timeZoneName:"short"});
}
export function Badge({value}) {return <span className={`status-badge status-${value}`}>{value?.replaceAll("_"," ") || "unknown"}</span>;}
export function Notice({error}) {return error ? <p className="notice error-notice" role="alert">{error}</p> : null;}
export function Pagination({offset,limit,total,count,onChange}) {return <div className="pagination"><span>{total===0 || count===0 ? "No records" : `${offset+1}–${offset+(count ?? Math.min(limit,total-offset))}${total==null ? "" : ` of ${total.toLocaleString()}`}`}</span><div><button className="secondary" disabled={offset===0} onClick={()=>onChange(Math.max(0,offset-limit))}>Previous</button><button className="secondary" disabled={total==null ? count<limit : offset+limit>=total} onClick={()=>onChange(offset+limit)}>Next</button></div></div>;}
export async function download(request,api,path,filename) {
  const response=await request(`${api}/api/${path}`);if(!response.ok){const d=await response.json();throw new Error(d.detail || "Download failed.");}
  const url=URL.createObjectURL(await response.blob()),anchor=document.createElement("a");anchor.href=url;anchor.download=filename;anchor.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
export function Icon({name}) {
  const paths={overview:"M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",events:"M4 5h16M4 12h16M4 19h16M8 3v4M16 10v4M10 17v4",alerts:"M12 3 2 21h20L12 3z M12 9v5M12 17v1",incidents:"M3 6h7l2 3h9v11H3z M3 6V4h7l2 2",mitre:"M12 3v18M3 12h18 M5 5h14v14H5z M8 8h8v8H8z",intelligence:"M9 4a6 6 0 1 0 0 12 6 6 0 0 0 0-12z M14 14l7 7 M6 10h6M9 7v6",files:"M6 3h8l4 4v14H6z M14 3v5h5 M9 12h6M9 16h6",evidence:"M4 8h16v13H4z M7 8V5h10v3 M9 13h6v4H9z",automation:"M5 3v6h6M5 6h10a4 4 0 0 1 4 4v2 M19 21v-6h-6 M19 18H9a4 4 0 0 1-4-4v-2",reports:"M5 3h14v18H5z M8 16v-3M12 16V8M16 16v-6",settings:"M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2",audit:"M5 3h14v18H5z M8 7h8M8 12h8M8 17h5"};
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name] || paths.overview}/></svg>;
}
