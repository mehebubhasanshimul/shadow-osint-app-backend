# SHADOW OSINT APP — Backend

Developer: **MEHEBUB HASAN SHIMUL** · CYBER TEAM HELP

Lawful public-data OSINT backend for the SHADOW OSINT APP. No login, no API
key, no credential collection, no leaked-data lookup, no Truecaller/MTProto,
and **no Holehe-style email account enumeration / password-recovery probing**
(that is why the file is `app.py`, not `holehe_api.py`).

## Endpoints

| Route | কাজ |
|---|---|
| `GET /health` | server ঠিক আছে কিনা |
| `GET /detect?q=` | phone/email/username/ip/domain/url/hash চেনা |
| `GET /scan?q=&type=auto` | সব public source parallel scan, card + status badge |
| `POST /scan` `{"query":"octocat","type":"auto"}` | একই, POST দিয়ে |
| `GET /password-range/{sha1_first5}` | HIBP k-anonymity (শুধু প্রথম ৫ অক্ষর) |
| `GET /docs` | Swagger UI |

Username scan-এ Sherlock-style public profile-URL existence check আছে
(৫০ সাইট, FOUND / NOT FOUND / UNKNOWN, login বা scraping bypass নেই)।
Phone scan-এ BD operator/MCC-MNC + WhatsApp/Telegram **NO PUBLIC API**
Manual fallback card আসে।

## Render deploy (free)

1. GitHub repo: `shadow-osint-app-backend` (public) — এই ফাইলগুলো push করো।
2. [render.com](https://render.com) → **New → Blueprint** → repo বাছো।
   `render.yaml` নিজে service বানাবে (free plan, `/health` check)।
   অথবা **New → Web Service** → Build: `pip install -r requirements.txt`,
   Start: `uvicorn app:app --host 0.0.0.0 --port $PORT`।
3. Deploy শেষে URL পাবে, যেমন `https://shadow-osint-app-backend.onrender.com`
4. Test: ওই URL + `/health`, তারপর `/scan?q=example.com`
5. অ্যাপের Settings → Backend URL-এ ওই URL বসালে app backend দিয়ে scan করবে
   (CORS সমস্যা কমবে)। Backend ছাড়াও app আগের মতো চলবে।

Free plan-এ server ঘুমিয়ে যায় — প্রথম request-এ ৩০–৬০ সেকেন্ড লাগতে পারে।

## Local run

```bash
pip install -r requirements.txt
uvicorn app:app --port 8000
# http://127.0.0.1:8000/scan?q=octocat
```


v1.3.0: Web search link cards (Google/Bing/DuckDuckGo, no scraping), digital footprint summary, TikTok oEmbed, Codeforces, Stack Exchange, DuckDuckGo instant answer, GitHub email search, /tools open-source catalog (30), longer per-source timeouts (12s, Sherlock 40s deadline), update-check apk_size.
