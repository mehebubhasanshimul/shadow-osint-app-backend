"""
SHADOW OSINT APP — Backend (Render)
Developer: MEHEBUB HASAN SHIMUL · CYBER TEAM HELP

Curated holehe probing (no pkgutil forum noise) + legal/official API
fallback cards for sites that fail or rate-limit unauthenticated probes.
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

import anyio
import httpx

try:
    import phonenumbers
    from phonenumbers import geocoder as _geo
except Exception:
    phonenumbers = None

VERSION = "1.4.4"
TIMEOUT = float(os.getenv("SOURCE_TIMEOUT", "9"))
PROBE_TIMEOUT = float(os.getenv("PROBE_TIMEOUT", "25"))
CACHE_TTL = int(os.getenv("CACHE_TTL", "600"))
RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_MIN", "60"))
HOLEHE_BATCH_SIZE = int(os.getenv("HOLEHE_BATCH_SIZE", "6"))

PROXY_URL = (
    os.getenv("PROXY_URL")
    or os.getenv("HTTPS_PROXY")
    or os.getenv("HTTP_PROXY")
    or ""
).strip() or None
HOLEHE_PROXY_URL = os.getenv("HOLEHE_PROXY_URL", "").strip() or PROXY_URL
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip() or None

UA = {"User-Agent": "SHADOW-OSINT-Backend/1.4 (+public-data OSINT; contact: developer)"}

# Curated holehe modules only (excludes broken/blocked: snapchat, github, archive, pinterest, soundcloud)
CURATED_HOLEHE_SPECS: list[tuple[str, str]] = [
    ("holehe.modules.social_media.twitter", "twitter"),
    ("holehe.modules.music.spotify", "spotify"),
    ("holehe.modules.software.adobe", "adobe"),
    ("holehe.modules.social_media.tumblr", "tumblr"),
    ("holehe.modules.social_media.flickr", "flickr"),
    ("holehe.modules.coding.codepen", "codepen"),
    ("holehe.modules.social_media.quora", "quora"),
    ("holehe.modules.social_media.wordpress", "wordpress"),
]

LEGAL_API_FALLBACKS = [
    {
        "platform": "GitHub",
        "reason": "holehe probe broken/rate-limited",
        "official_api": "https://api.github.com/search/users",
        "docs": "https://docs.github.com/en/rest/search/search",
        "auth": "Optional GITHUB_TOKEN (env)",
    },
    {
        "platform": "Internet Archive",
        "reason": "ConnectError on direct probe",
        "official_api": "https://web.archive.org/cdx/search/cdx",
        "docs": "https://archive.org/help/wayback_api.php",
        "auth": "Public (rate-limited)",
    },
    {
        "platform": "Spotify",
        "reason": "Unauthenticated probe unstable",
        "official_api": "https://api.spotify.com/v1/search",
        "docs": "https://developer.spotify.com/personal/documentation/web-api",
        "auth": "OAuth / Client Credentials",
    },
    {
        "platform": "X (Twitter)",
        "reason": "Cloud IP / anti-bot blocking",
        "official_api": "https://api.x.com/2/users/by",
        "docs": "https://docs.x.com/",
        "auth": "OAuth / Bearer Token",
    },
    {
        "platform": "Meta (Facebook / Instagram) & TikTok / Amazon",
        "reason": "No reliable public email-existence probe",
        "official_api": None,
        "docs": None,
        "auth": "Manual / Official Platform Consent",
    },
]

HOLEHE_ERRORS: list[str] = []
HOLEHE_MODULES: list[tuple[str, Any]] = []
HOLEHE_AVAILABLE = False

try:
    import trio

    for _mod_path, _attr_name in CURATED_HOLEHE_SPECS:
        try:
            _m = __import__(_mod_path, fromlist=[_attr_name])
            _fn = getattr(_m, _attr_name, None)
            if callable(_fn):
                HOLEHE_MODULES.append((_attr_name, _fn))
            else:
                HOLEHE_ERRORS.append(f"{_attr_name}: not callable")
        except Exception as e:
            HOLEHE_ERRORS.append(f"{_attr_name}: {type(e).__name__}: {e}")

    HOLEHE_AVAILABLE = bool(HOLEHE_MODULES)
except Exception as e:
    trio = None
    HOLEHE_ERRORS.append(f"core: {type(e).__name__}: {e}")

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(
    title="SHADOW OSINT APP Backend",
    version=VERSION,
    description="Curated OSINT + guarded email probing + legal API fallbacks.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

_cache: dict[str, tuple[float, Any]] = {}
_hits: dict[str, deque] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        first = xff.split(",")[0].strip()
        if first:
            return first
    return request.client.host if request.client else "unknown"


def _make_async_client(timeout: float, proxy: Optional[str] = None) -> httpx.AsyncClient:
    kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": True}
    if proxy:
        kwargs["proxy"] = proxy
    return httpx.AsyncClient(**kwargs)


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path not in ("/health", "/", "/update-check"):
        ip = _client_ip(request)
        now = time.time()
        q = _hits[ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return JSONResponse(
                status_code=429,
                content={"error": "rate_limited", "retry_after_seconds": 60},
            )
        q.append(now)
    return await call_next(request)


def card(
    source: str,
    status: str,
    data: Any = None,
    http: Optional[int] = None,
    error: Optional[str] = None,
    ms: Optional[int] = None,
    url: Optional[str] = None,
):
    return {
        "source": source,
        "status": status,
        "http": http,
        "data": data,
        "error": error,
        "ms": ms,
        "url": url,
    }


async def fetch(
    client: httpx.AsyncClient,
    source: str,
    url: str,
    headers: Optional[dict] = None,
    text: bool = False,
):
    key = url
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        c = dict(hit[1])
        c["cached"] = True
        return c
    t0 = time.time()
    try:
        r = await client.get(
            url,
            headers={**UA, **(headers or {})},
            timeout=min(TIMEOUT + 3.0, 12.0),
            follow_redirects=True,
        )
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
            if isinstance(data, dict) and "duckduckgo" in url and not (
                data.get("Heading") or data.get("AbstractText") or data.get("Answer")
            ):
                c = card(source, "NOT FOUND", http=r.status_code, ms=ms, url=url)
            elif data in (None, {}, [], "null"):
                c = card(source, "NOT FOUND", http=r.status_code, ms=ms, url=url)
            else:
                c = card(source, "SUCCESS", data=data, http=r.status_code, ms=ms, url=url)
    except httpx.TimeoutException:
        c = card(source, "TIMEOUT", error="no answer in timeout window", url=url)
    except Exception as e:
        c = card(source, "ERROR", error=type(e).__name__, url=url)
    if c["status"] in ("SUCCESS", "NOT FOUND"):
        _cache[key] = (time.time(), c)
    return c


def _github_headers() -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        h["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return h


async def doh(client: httpx.AsyncClient, name: str, rtype: str):
    return await fetch(
        client,
        f"DNS {rtype}",
        f"https://dns.google/resolve?name={quote(name)}&type={rtype}",
        headers={"Accept": "application/dns-json"},
    )


def detect(q: str) -> str:
    q = q.strip()
    if re.fullmatch(r"[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32}", q):
        return "hash"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", q):
        return "email"
    try:
        ipaddress.ip_address(q)
        return "ip"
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


BD_OPS = {
    "013": ("Grameenphone", "470-01"),
    "017": ("Grameenphone", "470-01"),
    "018": ("Robi", "470-02"),
    "016": ("Airtel", "470-02"),
    "019": ("Banglalink", "470-03"),
    "014": ("Banglalink", "470-03"),
    "015": ("Teletalk", "470-04"),
}
DIAL = {
    "880": "Bangladesh",
    "91": "India",
    "92": "Pakistan",
    "1": "USA/Canada",
    "44": "United Kingdom",
    "971": "UAE",
    "966": "Saudi Arabia",
    "60": "Malaysia",
    "65": "Singapore",
    "61": "Australia",
    "81": "Japan",
    "86": "China",
    "49": "Germany",
}


def phone_cards(q: str):
    raw = q.strip()
    digits = re.sub(r"\D", "", raw)
    if raw.startswith("+"):
        e164 = "+" + digits
    elif digits.startswith("00") and len(digits) > 4:
        e164 = "+" + digits[2:]
    elif re.fullmatch(r"01\d{9}", digits):
        e164 = "+880" + digits[1:]
    elif digits.startswith("880") and len(digits) == 13:
        e164 = "+" + digits
    else:
        e164 = "+" + digits

    country = "Unknown"
    national = digits
    valid = None
    if phonenumbers:
        try:
            num = phonenumbers.parse(e164, None)
            valid = phonenumbers.is_valid_number(num)
            country = _geo.description_for_number(num, "en") or country
            national = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)
        except Exception:
            pass
    if country == "Unknown":
        d = e164[1:]
        country = next(
            (v for k, v in sorted(DIAL.items(), key=lambda x: -len(x[0])) if d.startswith(k)),
            "Unknown",
        )
    is_bd = e164.startswith("+880")
    local = ("0" + e164[4:]) if is_bd else national
    op = BD_OPS.get(local[:3]) if is_bd else None

    cards = [
        card(
            "Phone intelligence (local)",
            "SUCCESS",
            data={
                "input": q,
                "e164": e164,
                "national": national,
                "country": country,
                "valid": valid,
                "operator_prefix": op[0] if op else ("unknown / not BD mobile" if is_bd else "non-BD number"),
                "mcc_mnc": op[1] if op else None,
                "valid_bd_mobile": bool(op and len(local) == 11),
                "note": "Prefix operator only — MNP-ported numbers may be on another operator.",
            },
        )
    ]
    for name, link in (
        ("WhatsApp", f"https://wa.me/{e164[1:]}"),
        ("Telegram", f"https://t.me/{e164}"),
        ("Caller ID / Truecaller", None),
    ):
        cards.append(
            card(
                name,
                "NO PUBLIC API",
                url=link,
                data={
                    "state": "FALLBACK · MANUAL",
                    "note": "No public API. Open manually on your own device.",
                },
            )
        )
    return cards


def _run_holehe_sync(email: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    sem = trio.Semaphore(max(1, HOLEHE_BATCH_SIZE))

    async def _call_one(mod_name: str, mod_fn: Any, client: httpx.AsyncClient):
        async with sem:
            before = len(out)
            try:
                with trio.fail_after(min(TIMEOUT, 7.0)):
                    await mod_fn(email, client, out)
                if len(out) == before:
                    out.append({"name": mod_name, "exists": False, "rateLimit": False})
            except Exception as e:
                out.append({
                    "name": mod_name,
                    "exists": False,
                    "rateLimit": False,
                    "error": f"{type(e).__name__}: {e}",
                })

    async def _runner():
        async with _make_async_client(
            timeout=min(TIMEOUT, 7.0),
            proxy=HOLEHE_PROXY_URL,
        ) as hclient:
            try:
                async with trio.open_nursery() as nursery:
                    for mod_name, mod_fn in HOLEHE_MODULES:
                        nursery.start_soon(_call_one, mod_name, mod_fn, hclient)
            except BaseExceptionGroup as eg:
                for exc in eg.exceptions:
                    out.append({
                        "name": "nursery",
                        "exists": False,
                        "rateLimit": False,
                        "error": f"{type(exc).__name__}: {exc}",
                    })

    trio.run(_runner)
    return out


async def probe_email_accounts(email: str):
    norm = email.strip().lower()
    key = f"holehe:curated:{norm}:{HOLEHE_PROXY_URL or 'direct'}:{len(HOLEHE_MODULES)}"
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        c = dict(hit[1])
        c["cached"] = True
        return c

    if not HOLEHE_AVAILABLE or trio is None:
        return card(
            "Email account probe (holehe curated)",
            "SKIPPED",
            error="holehe/trio not available in runtime",
            data={"errors": HOLEHE_ERRORS[:5], "legal_api_fallbacks": LEGAL_API_FALLBACKS},
        )

    t0 = time.time()
    try:
        raw = await asyncio.wait_for(
            anyio.to_thread.run_sync(_run_holehe_sync, norm),
            timeout=PROBE_TIMEOUT,
        )
        found = [x for x in raw if isinstance(x, dict) and x.get("exists") is True]
        limited = sorted({
            str(x.get("name"))
            for x in raw
            if isinstance(x, dict) and x.get("rateLimit") is True
        })
        errors = [
            {"site": x.get("name"), "error": x.get("error")}
            for x in raw
            if isinstance(x, dict) and x.get("error")
        ]
        status = "SUCCESS" if found else ("ERROR" if errors and not limited else "NOT FOUND")
        c = card(
            "Email account probe (holehe curated)",
            status,
            ms=int((time.time() - t0) * 1000),
            data={
                "email": email,
                "mode": "curated",
                "proxy_enabled": bool(HOLEHE_PROXY_URL),
                "checked_modules": len(HOLEHE_MODULES),
                "loaded_names": [n for n, _ in HOLEHE_MODULES],
                "found_count": len(found),
                "found": found,
                "rate_limited_sites": limited,
                "errors": errors[:10],
                "import_errors": HOLEHE_ERRORS[:5],
                "legal_api_fallbacks": LEGAL_API_FALLBACKS,
            },
        )
        _cache[key] = (time.time(), c)
        return c
    except asyncio.TimeoutError:
        return card("Email account probe (holehe curated)", "TIMEOUT", error=f"exceeded {PROBE_TIMEOUT}s")
    except Exception as e:
        return card("Email account probe (holehe curated)", "ERROR", error=f"{type(e).__name__}: {e}")


SHERLOCK_SITES = [
    ("GitHub", "https://github.com/{}"),
    ("GitLab", "https://gitlab.com/{}"),
    ("Reddit", "https://www.reddit.com/user/{}"),
    ("X", "https://x.com/{}"),
    ("Instagram", "https://www.instagram.com/{}/"),
    ("TikTok", "https://www.tiktok.com/@{}"),
    ("Telegram", "https://t.me/{}"),
    ("YouTube", "https://www.youtube.com/@{}"),
    ("Twitch", "https://www.twitch.tv/{}"),
    ("Steam", "https://steamcommunity.com/id/{}"),
    ("Pinterest", "https://www.pinterest.com/{}/"),
    ("Medium", "https://medium.com/@{}"),
    ("Dev.to", "https://dev.to/{}"),
    ("HackerNews", "https://news.ycombinator.com/user?id={}"),
    ("Keybase", "https://keybase.io/{}"),
    ("npm", "https://www.npmjs.com/~{}"),
    ("Docker Hub", "https://hub.docker.com/u/{}"),
    ("PyPI", "https://pypi.org/user/{}/"),
    ("Codepen", "https://codepen.io/{}"),
    ("Replit", "https://replit.com/@{}"),
    ("SoundCloud", "https://soundcloud.com/{}"),
    ("Spotify", "https://open.spotify.com/user/{}"),
    ("Flickr", "https://www.flickr.com/people/{}"),
    ("Vimeo", "https://vimeo.com/{}"),
    ("About.me", "https://about.me/{}"),
    ("Gravatar", "https://gravatar.com/{}"),
    ("WordPress", "https://profiles.wordpress.org/{}/"),
    ("Disqus", "https://disqus.com/by/{}/"),
    ("Fiverr", "https://www.fiverr.com/{}"),
    ("Upwork", "https://www.upwork.com/freelancers/~{}"),
    ("LeetCode", "https://leetcode.com/u/{}/"),
    ("Codeforces", "https://codeforces.com/profile/{}"),
    ("HackTheBox", "https://app.hackthebox.com/users/{}"),
    ("TryHackMe", "https://tryhackme.com/p/{}"),
    ("Chess.com", "https://www.chess.com/member/{}"),
    ("Lichess", "https://lichess.org/@/{}"),
    ("Patreon", "https://www.patreon.com/{}"),
    ("Ko-fi", "https://ko-fi.com/{}"),
    ("Linktree", "https://linktr.ee/{}"),
    ("Behance", "https://www.behance.net/{}"),
    ("Dribbble", "https://dribbble.com/{}"),
    ("Kaggle", "https://www.kaggle.com/{}"),
    ("Bitbucket", "https://bitbucket.org/{}/"),
    ("SourceForge", "https://sourceforge.net/u/{}/"),
    ("SlideShare", "https://www.slideshare.net/{}"),
    ("Scribd", "https://www.scribd.com/{}"),
    ("Quora", "https://www.quora.com/profile/{}"),
    ("VK", "https://vk.com/{}"),
    ("OK.ru", "https://ok.ru/{}"),
    ("Snapchat", "https://www.snapchat.com/add/{}"),
]
_sherlock_sem = asyncio.Semaphore(16)


async def sherlock_one(client: httpx.AsyncClient, site: str, tmpl: str, user: str):
    url = tmpl.format(quote(user, safe=""))
    async with _sherlock_sem:
        t0 = time.time()
        try:
            r = await client.get(url, headers=UA, timeout=8.0, follow_redirects=True)
            ms = int((time.time() - t0) * 1000)
            if r.status_code == 200:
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


async def sherlock(client: httpx.AsyncClient, user: str):
    tasks = [asyncio.ensure_future(sherlock_one(client, s, t, user)) for s, t in SHERLOCK_SITES]
    done, pending = await asyncio.wait(tasks, timeout=40)
    for t in pending:
        t.cancel()
    results = []
    for (site, tmpl), t in zip(SHERLOCK_SITES, tasks):
        if t in done and not t.cancelled() and t.exception() is None:
            results.append(t.result())
        else:
            url = tmpl.format(quote(user, safe=""))
            results.append({"site": site, "status": "UNKNOWN", "http": None, "username": user, "profile_id": user, "profile_url": url, "url": url, "error": "deadline"})
    found = [r for r in results if r["status"] == "FOUND"]
    return card(
        "Sherlock-style username check",
        "SUCCESS" if found else "NOT FOUND",
        data={
            "username": user,
            "checked": len(results),
            "found_count": len(found),
            "found": found,
            "results": results,
        },
    )


DISPOSABLE = {
    "mailinator.com",
    "tempmail.com",
    "10minutemail.com",
    "guerrillamail.com",
    "yopmail.com",
    "throwawaymail.com",
    "getnada.com",
    "sharklasers.com",
}


async def scan_email(client: httpx.AsyncClient, q: str):
    md5 = hashlib.md5(q.strip().lower().encode()).hexdigest()
    domain = q.split("@")[-1].lower()
    tasks = [
        fetch(client, "XposedOrNot breach", f"https://api.xposedornot.com/v1/check-email/{quote(q)}"),
        fetch(client, "Disify", f"https://www.disify.com/api/email/{quote(q)}"),
        fetch(client, "Gravatar", f"https://en.gravatar.com/{md5}.json"),
        fetch(client, "Hudson Rock", f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(q)}"),
        fetch(
            client,
            "GitHub Email Search (API)",
            f"https://api.github.com/search/users?q={quote(q)}+in:email",
            headers=_github_headers(),
        ),
        doh(client, domain, "MX"),
        doh(client, domain, "TXT"),
        doh(client, f"_dmarc.{domain}", "TXT"),
        probe_email_accounts(q),
    ]
    cards = list(await asyncio.gather(*tasks))
    cards.append(
        card(
            "Disposable domain (local list)",
            "SUCCESS" if domain in DISPOSABLE else "NOT FOUND",
            data={"domain": domain, "disposable": domain in DISPOSABLE},
        )
    )
    return cards


async def scan_username(client: httpx.AsyncClient, q: str):
    u = quote(q)
    tasks = [
        fetch(client, "GitHub", f"https://api.github.com/users/{u}", headers=_github_headers()),
        fetch(client, "GitLab", f"https://gitlab.com/api/v4/users?username={u}"),
        fetch(client, "Dev.to", f"https://dev.to/api/users/by_username?url={u}"),
        fetch(client, "HackerNews", f"https://hacker-news.firebaseio.com/v0/user/{u}.json"),
        fetch(client, "Keybase", f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}"),
        fetch(client, "Docker Hub", f"https://hub.docker.com/v2/users/{u}/"),
        fetch(client, "Reddit", f"https://www.reddit.com/user/{u}/about.json"),
        fetch(client, "TikTok Profile (oEmbed)", f"https://www.tiktok.com/oembed?url={quote('https://www.tiktok.com/@'+q, safe='')}"),
        fetch(client, "Codeforces", f"https://codeforces.com/api/user.info?handles={u}"),
        fetch(client, "Stack Exchange", f"https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname={u}&site=stackoverflow"),
        fetch(client, "DuckDuckGo Instant Answer", f"https://api.duckduckgo.com/?q={u}&format=json&no_html=1&skip_disambig=1"),
        sherlock(client, q),
    ]
    return list(await asyncio.gather(*tasks))


async def scan_ip(client: httpx.AsyncClient, q: str):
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


async def scan_domain(client: httpx.AsyncClient, q: str):
    cdx_url = f"https://web.archive.org/cdx/search/cdx?url={quote(q)}&output=json&limit=5"
    tasks = [doh(client, q, t) for t in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA")]
    tasks += [
        fetch(client, "RDAP", f"https://rdap.org/domain/{quote(q)}"),
        fetch(client, "Wayback CDX API", cdx_url),
        fetch(client, "crt.sh", f"https://crt.sh/?q=%25.{quote(q)}&output=json"),
        fetch(client, "urlscan search", f"https://urlscan.io/api/v1/search/?q=domain:{quote(q)}"),
        fetch(client, "Common Crawl", f"https://index.commoncrawl.org/CC-MAIN-2024-10-index?url={quote(q)}&output=json", text=True),
        fetch(client, "DuckDuckGo Instant Answer", f"https://api.duckduckgo.com/?q={quote(q)}&format=json&no_html=1&skip_disambig=1"),
    ]
    return list(await asyncio.gather(*tasks))


async def scan_url(client: httpx.AsyncClient, q: str):
    host = urlparse(q).hostname or ""
    cdx_url = f"https://web.archive.org/cdx/search/cdx?url={quote(q, safe='')}&output=json&limit=5"
    tasks = [
        fetch(client, "Wayback CDX API", cdx_url),
        fetch(client, "urlscan search", f"https://urlscan.io/api/v1/search/?q=page.url:{quote(q, safe='')}"),
        doh(client, host, "A"),
    ]
    cards = list(await asyncio.gather(*tasks))
    cards.append(
        card(
            "URL parse (local)",
            "SUCCESS",
            data={"url": q, "host": host, "scheme": urlparse(q).scheme},
        )
    )
    return cards


async def scan_hash(client: httpx.AsyncClient, q: str):
    kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(q)]
    return [
        await fetch(client, "CIRCL Hashlookup", f"https://hashlookup.circl.lu/lookup/{kind}/{q.lower()}"),
        card("Hash type (local)", "SUCCESS", data={"type": kind.upper(), "length": len(q)}),
    ]


SCANNERS = {
    "email": scan_email,
    "username": scan_username,
    "ip": scan_ip,
    "domain": scan_domain,
    "url": scan_url,
    "hash": scan_hash,
}


def search_cards(q: str, qtype: str):
    if qtype == "username":
        queries = [
            f'"{q}"',
            f'"{q}" site:facebook.com OR site:instagram.com OR site:tiktok.com',
            f'"{q}" site:github.com OR site:linkedin.com OR site:x.com',
        ]
    elif qtype == "email":
        queries = [f'"{q}"', f'"{q}" site:github.com OR site:linkedin.com', f'"{q.split("@")[0]}"']
    elif qtype == "phone":
        queries = [f'"{q}"', f'"{q}" whatsapp OR telegram OR facebook']
    elif qtype in ("domain", "url"):
        host = urlparse(q).hostname or q
        queries = [f"site:{host}", f'"{host}"']
    elif qtype == "ip":
        queries = [f'"{q}"', f'"{q}" abuse OR blacklist']
    else:
        queries = [f'"{q}"']
    links = []
    for query in queries:
        e = quote(query)
        links += [
            {"label": f"Google: {query}", "url": f"https://www.google.com/search?q={e}"},
            {"label": f"Bing: {query}", "url": f"https://www.bing.com/search?q={e}"},
            {"label": f"DuckDuckGo: {query}", "url": f"https://duckduckgo.com/?q={e}"},
        ]
    return [card("Web Search (Google / Bing / DuckDuckGo)", "LINK CHECK", data={"queries": queries, "links": links})]


def footprint_card(cards, q: str, qtype: str):
    found_profiles, breaches = [], 0
    for c in cards:
        d = c.get("data") or {}
        if isinstance(d, dict) and isinstance(d.get("found"), list):
            found_profiles += [
                {
                    "site": f.get("site"),
                    "profile_id": f.get("profile_id"),
                    "profile_url": f.get("profile_url"),
                }
                for f in d["found"]
            ]
        if "xposed" in c["source"].lower() and isinstance(d, dict):
            b = d.get("breaches") or []
            flat = b[0] if b and isinstance(b[0], list) else b
            breaches = len(flat) if isinstance(flat, list) else breaches
    ok = sum(1 for c in cards if c["status"] == "SUCCESS")
    total = len(cards) or 1
    score = min(100, round(100 * ok / total) + min(20, len(found_profiles)))
    level = "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW"
    return card(
        "Digital Footprint Summary",
        "SUCCESS",
        data={
            "query": q,
            "type": qtype,
            "footprint_score": score,
            "level": level,
            "sources_with_data": ok,
            "sources_checked": total,
            "public_profiles_found": len(found_profiles),
            "profiles": found_profiles[:30],
            "known_breaches": breaches,
        },
    )


async def run_scan(q: str, qtype: str):
    q = q.strip()
    if qtype == "auto":
        qtype = detect(q)
    t0 = time.time()
    if qtype == "phone":
        cards = phone_cards(q)
    elif qtype in SCANNERS:
        async with _make_async_client(timeout=TIMEOUT + 3.0, proxy=PROXY_URL) as client:
            cards = await SCANNERS[qtype](client, q)
    else:
        cards = [card("detect", "ERROR", error=f"unknown type {qtype}")]
    if qtype != "password":
        cards = cards + search_cards(q, qtype)
        cards.append(footprint_card(cards, q, qtype))
    stats = defaultdict(int)
    for c in cards:
        stats[c["status"]] += 1
    total = len(cards) or 1
    return {
        "query": q,
        "type": qtype,
        "version": VERSION,
        "developer": "MEHEBUB HASAN SHIMUL",
        "proxy_enabled": bool(PROXY_URL),
        "holehe_proxy_enabled": bool(HOLEHE_PROXY_URL),
        "holehe_mode": "curated",
        "holehe_available": HOLEHE_AVAILABLE,
        "holehe_modules_loaded": len(HOLEHE_MODULES),
        "ms": int((time.time() - t0) * 1000),
        "summary": {
            "total": total,
            "stats": dict(stats),
            "data_score": round(100 * stats.get("SUCCESS", 0) / total),
        },
        "cards": cards,
    }


@app.get("/")
async def root():
    return {
        "app": "SHADOW OSINT APP Backend",
        "version": VERSION,
        "developer": "MEHEBUB HASAN SHIMUL",
        "proxy_enabled": bool(PROXY_URL),
        "holehe_proxy_enabled": bool(HOLEHE_PROXY_URL),
        "holehe_mode": "curated",
        "holehe_available": HOLEHE_AVAILABLE,
        "holehe_modules_loaded": len(HOLEHE_MODULES),
        "holehe_errors": HOLEHE_ERRORS[:5],
        "legal_api_fallbacks": LEGAL_API_FALLBACKS,
        "endpoints": ["/health", "/detect?q=", "/scan?q=&type=auto", "POST /scan", "/password-range/{sha1_first5}", "/docs"],
    }


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "version": VERSION,
        "proxy_enabled": bool(PROXY_URL),
        "holehe_proxy_enabled": bool(HOLEHE_PROXY_URL),
        "holehe_mode": "curated",
        "holehe_available": HOLEHE_AVAILABLE,
        "holehe_modules_loaded": len(HOLEHE_MODULES),
        "holehe_errors": HOLEHE_ERRORS[:5],
        "cache_entries": len(_cache),
    }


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
    if not re.fullmatch(r"[a-fA-F0-9]{5}", prefix):
        return JSONResponse(status_code=400, content={"error": "prefix must be 5 hex chars"})
    async with _make_async_client(timeout=TIMEOUT + 3.0, proxy=PROXY_URL) as client:
        return await fetch(client, "HIBP Pwned Passwords (range)", f"https://api.pwnedpasswords.com/range/{prefix.upper()}", text=True)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
