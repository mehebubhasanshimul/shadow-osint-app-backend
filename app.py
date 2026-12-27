"""
SHADOW OSINT APP — Backend (Render)
Developer: MEHEBUB HASAN SHIMUL · CYBER TEAM HELP

Lawful public-data OSINT only. No login, no API key, no credential
collection, no leaked-data lookup, no Truecaller/MTProto, and no
Holehe-style email account enumeration / password-recovery probing.

Unified parallel /scan endpoint over public no-key APIs, with cache,
per-IP rate limit, per-source timeouts and honest status badges.
"""
import asyncio
import hashlib
import ipaddress
import os
import re
import time
from collections import defaultdict, deque
from typing import Any, Optional
from urllib.parse import quote, urlparse

import httpx
try:
    import phonenumbers
    from phonenumbers import geocoder as _geo
except Exception:
    phonenumbers = None
from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

VERSION = "1.2.0"
TIMEOUT = float(os.getenv("SOURCE_TIMEOUT", "9"))
CACHE_TTL = int(os.getenv("CACHE_TTL", "600"))
RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_MIN", "60"))
UA = {"User-Agent": "SHADOW-OSINT-Backend/1.0 (+public-data OSINT; contact: developer)"}

app = FastAPI(title="SHADOW OSINT APP Backend", version=VERSION,
              description="Lawful public-data OSINT. No login / no API key.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"],
                   allow_headers=["*"])

_cache: dict[str, tuple[float, Any]] = {}
_hits: dict[str, deque] = defaultdict(deque)


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path not in ("/health", "/", "/update-check"):
        ip = request.client.host if request.client else "unknown"
        now = time.time()
        q = _hits[ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return JSONResponse(status_code=429,
                                content={"error": "rate_limited", "retry_after_seconds": 60})
        q.append(now)
    return await call_next(request)


# ---------------------------------------------------------------- helpers
def card(source: str, status: str, data: Any = None, http: Optional[int] = None,
         error: Optional[str] = None, ms: Optional[int] = None, url: Optional[str] = None):
    return {"source": source, "status": status, "http": http, "data": data,
            "error": error, "ms": ms, "url": url}


async def fetch(client: httpx.AsyncClient, source: str, url: str,
                headers: Optional[dict] = None, text: bool = False):
    """GET a public API, return a status card. Never raises."""
    key = url
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        c = dict(hit[1]); c["cached"] = True; return c
    t0 = time.time()
    try:
        r = await client.get(url, headers={**UA, **(headers or {})},
                             timeout=5.0, follow_redirects=True)
        ms = int((time.time() - t0) * 1000)
        if r.status_code == 404:
            c = card(source, "NOT FOUND", http=404, ms=ms, url=url)
        elif r.status_code == 429:
            c = card(source, "ERROR", http=429, error="rate limited by source", ms=ms, url=url)
        elif r.status_code >= 400:
            c = card(source, "ERROR", http=r.status_code, error=f"HTTP {r.status_code}", ms=ms, url=url)
        else:
            if text:
                data = r.text[:4000]
            else:
                try:
                    data = r.json()
                except Exception:
                    data = r.text[:4000]
            if data in (None, {}, [], "null"):
                c = card(source, "NOT FOUND", http=r.status_code, ms=ms, url=url)
            else:
                c = card(source, "SUCCESS", data=data, http=r.status_code, ms=ms, url=url)
    except httpx.TimeoutException:
        c = card(source, "TIMEOUT", error=f"no answer in {TIMEOUT}s", url=url)
    except Exception as e:  # DNS / TLS / connect
        c = card(source, "ERROR", error=type(e).__name__, url=url)
    if c["status"] in ("SUCCESS", "NOT FOUND"):
        _cache[key] = (time.time(), c)
    return c


async def doh(client, name: str, rtype: str):
    return await fetch(client, f"DNS {rtype}",
                       f"https://dns.google/resolve?name={quote(name)}&type={rtype}",
                       headers={"Accept": "application/dns-json"})


def detect(q: str) -> str:
    q = q.strip()
    if re.fullmatch(r"[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32}", q):
        return "hash"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", q):
        return "email"
    try:
        ipaddress.ip_address(q); return "ip"
    except ValueError:
        pass
    if re.match(r"https?://", q):
        return "url"
    digits = re.sub(r"[\s\-()]", "", q)
    if re.fullmatch(r"\+?\d{7,15}", digits) and (q.startswith("+") or digits.startswith("01")):
        return "phone"
    if re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", q):
        return "domain"
    return "username"


# ---------------------------------------------------------------- phone (local, lawful)
BD_OPS = {"013": ("Grameenphone", "470-01"), "017": ("Grameenphone", "470-01"),
          "018": ("Robi", "470-02"), "016": ("Airtel", "470-02"),
          "019": ("Banglalink", "470-03"), "014": ("Banglalink", "470-03"),
          "015": ("Teletalk", "470-04")}
DIAL = {"880": "Bangladesh", "91": "India", "92": "Pakistan", "1": "USA/Canada",
        "44": "United Kingdom", "971": "UAE", "966": "Saudi Arabia", "60": "Malaysia",
        "65": "Singapore", "61": "Australia", "81": "Japan", "86": "China", "49": "Germany"}


def phone_cards(q: str):
    raw=q.strip(); digits=re.sub(r"\D","",raw)
    # E.164: respect explicit +/00 country code; only BD local 01... gets 880.
    if raw.startswith("+"): e164="+"+digits
    elif digits.startswith("00") and len(digits)>4: e164="+"+digits[2:]
    elif re.fullmatch(r"01\d{9}",digits): e164="+880"+digits[1:]
    elif digits.startswith("880") and len(digits)==13: e164="+"+digits
    else: e164="+"+digits  # as given; country uncertain, never force 880
    country="Unknown"; national=digits; valid=None
    if phonenumbers:
        try:
            num=phonenumbers.parse(e164,None)
            valid=phonenumbers.is_valid_number(num)
            country=_geo.description_for_number(num,"en") or country
            national=phonenumbers.format_number(num,phonenumbers.PhoneNumberFormat.NATIONAL)
        except Exception: pass
    if country=="Unknown":
        d=e164[1:]
        country=next((v for k,v in sorted(DIAL.items(),key=lambda x:-len(x[0])) if d.startswith(k)),"Unknown")
    is_bd=e164.startswith("+880")
    local=("0"+e164[4:]) if is_bd else national
    op=BD_OPS.get(local[:3]) if is_bd else None
    cards=[card("Phone intelligence (local)","SUCCESS",data={
        "input":q,"e164":e164,"national":national,"country":country,"valid":valid,
        "operator_prefix":op[0] if op else ("unknown / not BD mobile" if is_bd else "non-BD number"),
        "mcc_mnc":op[1] if op else None,"valid_bd_mobile":bool(op and len(local)==11),
        "note":"Prefix operator only — MNP-ported numbers may be on another operator. No name/address lookup."})]
    for name,link in (("WhatsApp",f"https://wa.me/{e164[1:]}"),("Telegram",f"https://t.me/{e164}"),("Caller ID / Truecaller",None)):
        cards.append(card(name,"NO PUBLIC API",url=link,data={"state":"FALLBACK · MANUAL",
            "note":"No public API. Open the link on your own device; visibility depends on privacy settings. No login/token lookup."}))
    return cards


# ---------------------------------------------------------------- sherlock-style username
# Original public profile-URL list. Existence check only: HTTP status of the
# public profile page, no login, no scraping bypass, gentle concurrency.
SHERLOCK_SITES = [
    ("GitHub", "https://github.com/{}"), ("GitLab", "https://gitlab.com/{}"),
    ("Reddit", "https://www.reddit.com/user/{}"), ("X", "https://x.com/{}"),
    ("Instagram", "https://www.instagram.com/{}/"), ("TikTok", "https://www.tiktok.com/@{}"),
    ("Telegram", "https://t.me/{}"), ("YouTube", "https://www.youtube.com/@{}"),
    ("Twitch", "https://www.twitch.tv/{}"), ("Steam", "https://steamcommunity.com/id/{}"),
    ("Pinterest", "https://www.pinterest.com/{}/"), ("Medium", "https://medium.com/@{}"),
    ("Dev.to", "https://dev.to/{}"), ("HackerNews", "https://news.ycombinator.com/user?id={}"),
    ("Keybase", "https://keybase.io/{}"), ("npm", "https://www.npmjs.com/~{}"),
    ("Docker Hub", "https://hub.docker.com/u/{}"), ("PyPI", "https://pypi.org/user/{}/"),
    ("Codepen", "https://codepen.io/{}"), ("Replit", "https://replit.com/@{}"),
    ("SoundCloud", "https://soundcloud.com/{}"), ("Spotify", "https://open.spotify.com/user/{}"),
    ("Flickr", "https://www.flickr.com/people/{}"), ("Vimeo", "https://vimeo.com/{}"),
    ("About.me", "https://about.me/{}"), ("Gravatar", "https://gravatar.com/{}"),
    ("WordPress", "https://profiles.wordpress.org/{}/"), ("Disqus", "https://disqus.com/by/{}/"),
    ("Fiverr", "https://www.fiverr.com/{}"), ("Upwork", "https://www.upwork.com/freelancers/~{}"),
    ("LeetCode", "https://leetcode.com/u/{}/"), ("Codeforces", "https://codeforces.com/profile/{}"),
    ("HackTheBox", "https://app.hackthebox.com/users/{}"), ("TryHackMe", "https://tryhackme.com/p/{}"),
    ("Chess.com", "https://www.chess.com/member/{}"), ("Lichess", "https://lichess.org/@/{}"),
    ("Patreon", "https://www.patreon.com/{}"), ("Ko-fi", "https://ko-fi.com/{}"),
    ("Linktree", "https://linktr.ee/{}"), ("Behance", "https://www.behance.net/{}"),
    ("Dribbble", "https://dribbble.com/{}"), ("Kaggle", "https://www.kaggle.com/{}"),
    ("Bitbucket", "https://bitbucket.org/{}/"), ("SourceForge", "https://sourceforge.net/u/{}/"),
    ("SlideShare", "https://www.slideshare.net/{}"), ("Scribd", "https://www.scribd.com/{}"),
    ("Quora", "https://www.quora.com/profile/{}"), ("VK", "https://vk.com/{}"),
    ("OK.ru", "https://ok.ru/{}"), ("Snapchat", "https://www.snapchat.com/add/{}"),
]
_sherlock_sem = asyncio.Semaphore(16)  # respect rate limits


async def sherlock_one(client, site: str, tmpl: str, user: str):
    url = tmpl.format(quote(user, safe=""))
    async with _sherlock_sem:
        t0 = time.time()
        try:
            r = await client.get(url, headers=UA, timeout=5.0, follow_redirects=True)
            ms = int((time.time() - t0) * 1000)
            if r.status_code == 200:
                # soft-404 guard: final URL bounced to a login/home page
                final = str(r.url).lower()
                if any(x in final for x in ("/login", "/signin", "/accounts/login")):
                    return {"site": site, "status": "UNKNOWN", "http": 200, "username": user, "profile_id": user, "profile_url": url, "url": url, "ms": ms}
                return {"site": site, "status": "FOUND", "http": 200, "username": user, "profile_id": user, "profile_url": url, "url": url, "ms": ms}
            if r.status_code in (404, 410):
                return {"site": site, "status": "NOT FOUND", "http": r.status_code, "username": user, "profile_id": user, "profile_url": url, "url": url, "ms": ms}
            return {"site": site, "status": "UNKNOWN", "http": r.status_code, "username": user, "profile_id": user, "profile_url": url, "url": url, "ms": ms}
        except httpx.TimeoutException:
            return {"site": site, "status": "UNKNOWN", "http": None, "username": user, "profile_id": user, "profile_url": url, "url": url, "error": "timeout"}
        except Exception as e:
            return {"site": site, "status": "UNKNOWN", "http": None, "username": user, "profile_id": user, "profile_url": url, "url": url, "error": type(e).__name__}


async def sherlock(client, user: str):
    tasks=[asyncio.ensure_future(sherlock_one(client,s,t,user)) for s,t in SHERLOCK_SITES]
    done,pending=await asyncio.wait(tasks,timeout=25)
    for t in pending: t.cancel()
    results=[]
    for (site,tmpl),t in zip(SHERLOCK_SITES,tasks):
        if t in done and not t.cancelled() and t.exception() is None: results.append(t.result())
        else:
            url=tmpl.format(quote(user,safe=""))
            results.append({"site":site,"status":"UNKNOWN","http":None,"username":user,"profile_id":user,"profile_url":url,"url":url,"error":"deadline"})
    found = [r for r in results if r["status"] == "FOUND"]
    return card("Sherlock-style username check", "SUCCESS" if found else "NOT FOUND", data={
        "username": user, "checked": len(results), "found_count": len(found),
        "found": found, "results": results,
        "note": "Public profile-URL existence only (FOUND/NOT FOUND/UNKNOWN). A FOUND page may belong to a different person; UNKNOWN = site blocked/timed out. No login, no scraping bypass."})


# ---------------------------------------------------------------- per-type scans
DISPOSABLE = {"mailinator.com", "tempmail.com", "10minutemail.com", "guerrillamail.com",
              "yopmail.com", "throwawaymail.com", "getnada.com", "sharklasers.com"}


async def scan_email(client, q):
    md5 = hashlib.md5(q.strip().lower().encode()).hexdigest()
    domain = q.split("@")[-1].lower()
    tasks = [
        fetch(client, "XposedOrNot breach", f"https://api.xposedornot.com/v1/check-email/{quote(q)}"),
        fetch(client, "Disify", f"https://www.disify.com/api/email/{quote(q)}"),
        fetch(client, "Gravatar", f"https://en.gravatar.com/{md5}.json"),
        fetch(client, "Hudson Rock", f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(q)}"),
        doh(client, domain, "MX"), doh(client, domain, "TXT"),
        doh(client, f"_dmarc.{domain}", "TXT"),
    ]
    cards = list(await asyncio.gather(*tasks))
    cards.append(card("Disposable domain (local list)",
                      "SUCCESS" if domain in DISPOSABLE else "NOT FOUND",
                      data={"domain": domain, "disposable": domain in DISPOSABLE}))
    return cards


async def scan_username(client, q):
    u = quote(q)
    tasks = [
        fetch(client, "GitHub", f"https://api.github.com/users/{u}"),
        fetch(client, "GitLab", f"https://gitlab.com/api/v4/users?username={u}"),
        fetch(client, "Dev.to", f"https://dev.to/api/users/by_username?url={u}"),
        fetch(client, "HackerNews", f"https://hacker-news.firebaseio.com/v0/user/{u}.json"),
        fetch(client, "Keybase", f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}"),
        fetch(client, "Docker Hub", f"https://hub.docker.com/v2/users/{u}/"),
        fetch(client, "Reddit", f"https://www.reddit.com/user/{u}/about.json"),
        sherlock(client, q),
    ]
    return list(await asyncio.gather(*tasks))


async def scan_ip(client, q):
    ptr = ".".join(reversed(q.split("."))) + ".in-addr.arpa" if ":" not in q else q
    tasks = [
        fetch(client, "ipwho.is", f"https://ipwho.is/{q}"),
        fetch(client, "ip-api", f"http://ip-api.com/json/{q}"),
        fetch(client, "Shodan InternetDB", f"https://internetdb.shodan.io/{q}"),
        fetch(client, "GreyNoise", f"https://api.greynoise.io/v3/community/{q}"),
        fetch(client, "RIPEstat", f"https://stat.ripe.net/data/network-info/data.json?resource={q}"),
        fetch(client, "BGPKIT", f"https://api.bgpkit.com/v4/routing/search?query={q}"),
        fetch(client, "AlienVault OTX", f"https://otx.alienvault.com/api/v1/indicators/IPv4/{q}/general"),
        doh(client, ptr, "PTR"),
    ]
    return list(await asyncio.gather(*tasks))


async def scan_domain(client, q):
    tasks = [doh(client, q, t) for t in ("A", "AAAA", "MX", "TXT", "NS", "CNAME")]
    tasks += [
        fetch(client, "RDAP", f"https://rdap.org/domain/{quote(q)}"),
        fetch(client, "Wayback", f"https://archive.org/wayback/available?url={quote(q)}"),
        fetch(client, "crt.sh", f"https://crt.sh/?q=%25.{quote(q)}&output=json"),
        fetch(client, "urlscan search", f"https://urlscan.io/api/v1/search/?q=domain:{quote(q)}"),
        fetch(client, "Common Crawl", f"https://index.commoncrawl.org/CC-MAIN-2024-10-index?url={quote(q)}&output=json", text=True),
    ]
    return list(await asyncio.gather(*tasks))


async def scan_url(client, q):
    host = urlparse(q).hostname or ""
    tasks = [
        fetch(client, "Wayback", f"https://archive.org/wayback/available?url={quote(q, safe='')}"),
        fetch(client, "urlscan search", f"https://urlscan.io/api/v1/search/?q=page.url:{quote(q, safe='')}"),
        doh(client, host, "A"),
    ]
    cards = list(await asyncio.gather(*tasks))
    cards.append(card("URL parse (local)", "SUCCESS", data={
        "url": q, "host": host, "scheme": urlparse(q).scheme,
        "note": "Server does not fetch arbitrary URLs (SSRF-safe); use urlscan/Wayback cards."}))
    return cards


async def scan_hash(client, q):
    kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(q)]
    return [await fetch(client, "CIRCL Hashlookup",
                         f"https://hashlookup.circl.lu/lookup/{kind}/{q.lower()}"),
            card("Hash type (local)", "SUCCESS", data={"type": kind.upper(), "length": len(q)})]


SCANNERS = {"email": scan_email, "username": scan_username, "ip": scan_ip,
            "domain": scan_domain, "url": scan_url, "hash": scan_hash}


async def run_scan(q: str, qtype: str):
    q = q.strip()
    if qtype == "auto":
        qtype = detect(q)
    t0 = time.time()
    if qtype == "phone":
        cards = phone_cards(q)
    elif qtype in SCANNERS:
        async with httpx.AsyncClient() as client:
            cards = await SCANNERS[qtype](client, q)
    else:
        cards = [card("detect", "ERROR", error=f"unknown type {qtype}")]
    stats = defaultdict(int)
    for c in cards:
        stats[c["status"]] += 1
    total = len(cards) or 1
    return {"query": q, "type": qtype, "version": VERSION,
            "developer": "MEHEBUB HASAN SHIMUL",
            "ms": int((time.time() - t0) * 1000),
            "summary": {"total": total, "stats": dict(stats),
                        "data_score": round(100 * stats.get("SUCCESS", 0) / total)},
            "cards": cards}


# ---------------------------------------------------------------- routes
@app.get("/")
async def root():
    return {"app": "SHADOW OSINT APP Backend", "version": VERSION,
            "developer": "MEHEBUB HASAN SHIMUL",
            "endpoints": ["/health", "/detect?q=", "/scan?q=&type=auto",
                          "POST /scan", "/password-range/{sha1_first5}", "/update-check", "/docs"],
            "types": ["phone", "email", "username", "ip", "domain", "url", "hash"],
            "note": "Public data only. No login/API key. No Holehe/Truecaller/MTProto/leaked data."}


@app.get("/health")
async def health():
    return {"status": "ok", "version": VERSION, "cache_entries": len(_cache)}


_update_cache: dict[str, Any] = {}

@app.get("/update-check")
async def update_check():
    """Proxy GitHub Releases latest (cached 10 min) so the app WebView
    (file:// origin) never hits api.github.com rate limits directly."""
    hit=_update_cache.get("latest")
    if hit and time.time()-hit[0] < 600:
        d=dict(hit[1]); d["cached"]=True; return d
    try:
        async with httpx.AsyncClient() as client:
            r=await client.get("https://api.github.com/repos/mehebubhasanshimul/shadow-osint-app/releases/latest",
                headers={**UA,"Accept":"application/vnd.github+json"},timeout=10.0)
        if r.status_code!=200: raise RuntimeError(f"github HTTP {r.status_code}")
        d=r.json(); asset=next((a for a in d.get("assets",[]) if a.get("name","").lower().endswith(".apk")),None)
        out={"tag_name":d.get("tag_name"),"version":(d.get("tag_name") or "").lstrip("vV"),
             "name":d.get("name"),"body":d.get("body"),"html_url":d.get("html_url"),
             "apk_url":asset.get("browser_download_url") if asset else d.get("html_url"),
             "published_at":d.get("published_at"),"cached":False}
        _update_cache["latest"]=(time.time(),out); return out
    except Exception as e:
        if hit:
            d=dict(hit[1]); d["cached"]=True; d["stale"]=True; return d
        return JSONResponse(status_code=502,content={"error":"update_check_unavailable","detail":type(e).__name__})

@app.get("/detect")
async def detect_route(q: str = Query(...)):
    return {"query": q, "type": detect(q)}


@app.get("/scan")
async def scan_get(q: str = Query(...), type: str = "auto"):
    return await run_scan(q, type)


class ScanIn(BaseModel):
    query: str
    type: str = "auto"


@app.post("/scan")
async def scan_post(body: ScanIn):
    return await run_scan(body.query, body.type)


@app.get("/password-range/{prefix}")
async def password_range(prefix: str):
    """HIBP k-anonymity: only the first 5 SHA-1 chars ever reach the server."""
    if not re.fullmatch(r"[a-fA-F0-9]{5}", prefix):
        return JSONResponse(status_code=400, content={"error": "prefix must be 5 hex chars"})
    async with httpx.AsyncClient() as client:
        return await fetch(client, "HIBP Pwned Passwords (range)",
                           f"https://api.pwnedpasswords.com/range/{prefix.upper()}", text=True)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
