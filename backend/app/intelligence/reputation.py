"""Explicit, bounded indicator-only provider queries. Never visits an indicator URL."""
import base64
import ipaddress
import json
import os
import re
import time
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

PROVIDERS = {
    "virustotal":("VIRUSTOTAL_API_KEY", {"hash","ip","domain","url"}),
    "abuseipdb":("ABUSEIPDB_API_KEY", {"ip"}),
    "otx":("OTX_API_KEY", {"hash","ip","domain","url"}),
    "urlhaus":("URLHAUS_AUTH_KEY", {"hash","ip","domain","url"}),
}


def normalize_indicator(value,kind="auto"):
    value = value.strip()
    if not value or len(value)>2048 or any(ord(c)<32 or ord(c)==127 for c in value):
        raise ValueError("Provide an indicator between 1 and 2,048 characters without control characters.")
    inferred = None
    try:
        normalized = str(ipaddress.ip_address(value))
        inferred = "ip"
    except ValueError:
        if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}",value):
            inferred, normalized = "hash", value.lower()
        elif value.lower().startswith(("http://","https://")):
            parsed = urlsplit(value)
            if parsed.username or parsed.password or not parsed.hostname or parsed.fragment:
                raise ValueError("URL indicators must not contain credentials or fragments.")
            host = parsed.hostname.encode("idna").decode().lower()
            try:
                ipaddress.ip_address(host)
            except ValueError:
                domain_name(host)
            port = parsed.port
            host = f"[{host}]" if ":" in host else host
            if port and not (parsed.scheme.lower()=="http" and port==80 or parsed.scheme.lower()=="https" and port==443):
                host += ":"+str(port)
            inferred, normalized = "url", urlunsplit((parsed.scheme.lower(),host,parsed.path or "/",parsed.query,""))
        else:
            inferred, normalized = "domain", domain_name(value)
    if kind not in {"auto","ip","domain","hash","url"} or kind not in ("auto",inferred):
        raise ValueError("Indicator does not match its declared type.")
    return normalized,inferred


def domain_name(value):
    value = value.rstrip(".").encode("idna").decode().lower()
    if len(value)>253 or "." not in value or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in value.split(".")):
        raise ValueError("Provide a valid IP, domain, HTTP(S) URL or MD5/SHA1/SHA256 hash.")
    return value


def provider_configuration():
    enabled = {v.strip().lower() for v in os.getenv("TI_ENABLED_PROVIDERS","").split(",")}
    return [{"source":"local","enabled":True,"configured":True,"types":["ip","domain","hash","url"]}] + [
        {"source":name,"enabled":name in enabled,"configured":bool(os.getenv(key)),"types":sorted(kinds)} for name,(key,kinds) in PROVIDERS.items()]


class ProviderError(Exception):
    pass


def provider_client():
    return httpx.Client(timeout=httpx.Timeout(8.0),follow_redirects=False,trust_env=False)


def provider_request(client,method,url,**kwargs):
    # Fixed provider destinations only. Redirects and indicator dereferencing are forbidden.
    deadline = time.monotonic()+10
    with client.stream(method,url,**kwargs) as response:
        if response.status_code == 404:
            return None
        if response.status_code == 429:
            raise ProviderError("rate_limited")
        if response.status_code >= 300:
            raise ProviderError("provider_error")
        chunks,total = [],0
        for chunk in response.iter_bytes():
            if time.monotonic()>deadline:
                raise ProviderError("response_deadline_exceeded")
            total += len(chunk)
            if total>1_000_000:
                raise ProviderError("response_too_large")
            chunks.append(chunk)
        payload = json.loads(b"".join(chunks))
        if not isinstance(payload,dict):
            raise ProviderError("invalid_response")
        return payload


def count(value):
    if type(value) is not int or not 0<=value<=1_000_000_000:
        raise ProviderError("invalid_response")
    return value


def fetch_provider(name,value,kind):
    config = next(c for c in provider_configuration() if c["source"]==name)
    if not config["enabled"]:
        return "disabled", {"detail":"Provider is not enabled in TI_ENABLED_PROVIDERS."}
    if not config["configured"]:
        return "unconfigured", {"detail":"Provider API key is not configured."}
    if kind not in PROVIDERS[name][1]:
        return "unsupported", {"detail":"Provider does not support this indicator type."}
    target_host = urlsplit(value).hostname if kind=="url" else value if kind=="ip" else None
    if target_host:
        try:
            if not ipaddress.ip_address(target_host).is_global:
                return "not_applicable", {"detail":"Non-public IP indicators are kept local."}
        except ValueError:
            pass
    key = os.environ[PROVIDERS[name][0]]
    try:
        with provider_client() as client:
            if name=="virustotal":
                identifier = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=") if kind=="url" else quote(value,safe="")
                resource = {"hash":"files","ip":"ip_addresses","domain":"domains","url":"urls"}[kind]
                data = provider_request(client,"GET",f"https://www.virustotal.com/api/v3/{resource}/{identifier}",headers={"x-apikey":key})
                if data is None:
                    return "not_found", {"detail":"No existing provider report. No upload or rescan was requested."}
                attrs = data["data"]["attributes"]
                stats = attrs["last_analysis_stats"]
                allowed_stats = {"malicious","suspicious","harmless","undetected","timeout","confirmed-timeout","failure","type-unsupported"}
                context = {"last_analysis_stats":{k:count(v) for k,v in stats.items() if k in allowed_stats},"analysis_date":attrs.get("last_analysis_date")}
            elif name=="abuseipdb":
                data = provider_request(client,"GET","https://api.abuseipdb.com/api/v2/check",params={"ipAddress":value,"maxAgeInDays":90},headers={"Key":key,"Accept":"application/json"})
                attrs = data["data"]
                context = {"abuse_confidence_score":count(attrs["abuseConfidenceScore"]),"total_reports":count(attrs["totalReports"]),
                           "last_reported_at":attrs.get("lastReportedAt"),"note":"Provider abuse confidence describes reported abuse, not a malware probability."}
            elif name=="otx":
                resource = {"hash":"file","ip":"IPv6" if ":" in value else "IPv4","domain":"domain","url":"url"}[kind]
                data = provider_request(client,"GET",f"https://otx.alienvault.com/api/v1/indicators/{resource}/{quote(value,safe='')}/general",headers={"X-OTX-API-KEY":key})
                if data is None:
                    return "not_found", {"detail":"No existing OTX indicator record."}
                context = {"pulse_count":count(data["pulse_info"]["count"]),"note":"Pulse mentions are context, not proof of compromise."}
            else:
                if kind=="hash" and len(value)==40:
                    return "unsupported", {"detail":"URLhaus payload lookup supports MD5/SHA256, not SHA1."}
                resource,field = ("url","url") if kind=="url" else ("host","host") if kind in {"ip","domain"} else ("payload","sha256_hash" if len(value)==64 else "md5_hash")
                data = provider_request(client,"POST",f"https://urlhaus-api.abuse.ch/v1/{resource}/",data={field:value},headers={"Auth-Key":key})
                if data is None or data.get("query_status") in {"no_results","no_result"}:
                    return "not_found", {"detail":"No matching URLhaus record."}
                if data.get("query_status")!="ok":
                    raise ProviderError("provider_error")
                context = {"query_status":"ok","url_count":count(data.get("url_count",len(data.get("urls",[])))),
                           "url_status":str(data.get("url_status","unknown"))[:40],"note":"A listed indicator requires analyst validation."}
        return "context",context
    except ProviderError as error:
        return "rate_limited" if str(error)=="rate_limited" else "error", {"detail":str(error)}
    except (httpx.HTTPError,ValueError,KeyError,TypeError,AttributeError):
        # Never return request objects, raw provider bodies, headers or API keys.
        return "error", {"detail":"Provider connection or response validation failed."}
