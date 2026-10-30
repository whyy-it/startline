// Startline worker — one proxy for all three feeds (Cloudflare Worker "startline-proxy")
//   GET /sports/...                              → The Odds API v4, key added server-side
//   GET /espn/{game}/{season}/{leagueId}?view=…  → ESPN Fantasy lm-api-reads, cookies added server-side
//                                                  game = ffl (football) or flb (baseball)
//   GET /cbs/...                                 → the SJFL league site (sjfj.football.cbssports.com),
//                                                  login cookie added server-side
//   GET|PUT /cfg/{64-hex}                        → encrypted settings blobs for the phone-sync PIN
//                                                  (KV namespace bound as CFG; ciphertext only)
// Secrets (never in this file, never in git):
//   wrangler secret put ODDS_API_KEY
//   wrangler secret put ESPN_S2     (espn_s2 cookie — long, URL-encoded string)
//   wrangler secret put ESPN_SWID   (SWID cookie, braces included: {XXXXXXXX-...})
//   wrangler secret put CBS_COOKIE  (the whole Cookie request header from a logged-in league page:
//                                    Web Inspector → Network → the sjfj… document request → Request Headers → Cookie)
// Cookies come from the logged-in sites; a 401 from a route means its cookie expired.

const ODDS_UPSTREAM = 'https://api.the-odds-api.com/v4';
const ESPN_UPSTREAM = 'https://lm-api-reads.fantasy.espn.com/apis/v3/games';
const CBS_UPSTREAM = 'https://sjfj.football.cbssports.com';
const ALLOWED_ORIGINS = [
  'https://whyy-it.github.io',   // GitHub Pages
  'http://localhost:8000',       // python3 -m http.server 8000
  'http://127.0.0.1:8000',
];

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const cors = {
      'Access-Control-Allow-Origin': ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0],
      'Access-Control-Allow-Methods': 'GET, PUT, OPTIONS',
      'Access-Control-Allow-Headers': '*',
      'Access-Control-Expose-Headers': 'x-requests-remaining, x-requests-used, x-requests-last',
      'Vary': 'Origin',
    };
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

    const url = new URL(req.url);
    if (url.pathname.startsWith('/cfg/')) return cfg(req, url, env, cors);   // the one route that also takes PUT
    if (req.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: cors });
    if (url.pathname.startsWith('/sports/')) return odds(url, env, cors);
    if (url.pathname.startsWith('/espn/')) return espn(url, env, cors);
    if (url.pathname.startsWith('/cbs/')) return cbs(url, env, cors);
    return new Response('Routes: /sports/..., /espn/{ffl|flb}/{season}/{leagueId}, /cbs/..., /cfg/{id}', { status: 404, headers: cors });
  },
};

async function odds(url, env, cors) {
  const up = new URL(ODDS_UPSTREAM + url.pathname);
  url.searchParams.forEach((v, k) => { if (k !== 'apiKey') up.searchParams.set(k, v); });
  up.searchParams.set('apiKey', env.ODDS_API_KEY);

  const r = await fetch(up.toString(), { headers: { accept: 'application/json' } });
  const h = new Headers(cors);
  h.set('content-type', r.headers.get('content-type') || 'application/json');
  for (const k of ['x-requests-remaining', 'x-requests-used', 'x-requests-last']) { const v = r.headers.get(k); if (v) h.set(k, v); }
  return new Response(r.body, { status: r.status, headers: h });
}

async function espn(url, env, cors) {
  const m = url.pathname.match(/^\/espn\/(ffl|flb|fba|fhl)\/(\d{4})\/(\d+)\/?$/);
  if (!m) return new Response('Use /espn/{ffl|flb}/{season}/{leagueId}', { status: 404, headers: cors });
  const [, game, season, leagueId] = m;

  const up = new URL(`${ESPN_UPSTREAM}/${game}/seasons/${season}/segments/0/leagues/${leagueId}`);
  url.searchParams.forEach((v, k) => up.searchParams.append(k, v));

  const r = await fetch(up.toString(), {
    headers: {
      accept: 'application/json',
      cookie: `espn_s2=${env.ESPN_S2}; SWID=${env.ESPN_SWID}`,
      'user-agent': 'Mozilla/5.0 (startline worker)',
    },
  });
  const h = new Headers(cors);
  h.set('content-type', r.headers.get('content-type') || 'application/json');
  h.set('cache-control', 'no-store');
  return new Response(r.body, { status: r.status, headers: h });
}

async function cbs(url, env, cors) {
  const up = new URL(CBS_UPSTREAM + url.pathname.slice(4));
  url.searchParams.forEach((v, k) => up.searchParams.append(k, v));

  const r = await fetch(up.toString(), {
    headers: {
      accept: 'application/json, text/html;q=0.9',
      cookie: env.CBS_COOKIE || '',
      'user-agent': 'Mozilla/5.0 (startline worker)',
    },
    redirect: 'manual',
  });
  const h = new Headers(cors);
  h.set('content-type', r.headers.get('content-type') || 'text/plain');
  h.set('cache-control', 'no-store');
  // CBS answers a dead cookie with a redirect to the login page, not a 401 — convert it.
  if (r.status >= 300 && r.status < 400) {
    return new Response('CBS redirected to login — refresh the CBS_COOKIE secret. Location: ' + (r.headers.get('location') || ''), { status: 401, headers: h });
  }
  return new Response(r.body, { status: r.status, headers: h });
}

// /cfg/{id}: the browser encrypts settings with a PIN-derived key and stores base64 ciphertext
// under a SHA-256 id. This worker never sees the PIN or the plaintext — it just parks the blob.
async function cfg(req, url, env, cors) {
  const h = new Headers(cors);
  h.set('cache-control', 'no-store');
  h.set('content-type', 'text/plain');
  if (!env.CFG) return new Response('CFG KV binding missing — add [[kv_namespaces]] to wrangler.toml', { status: 500, headers: h });
  const key = url.pathname.slice(5);
  if (!/^[0-9a-f]{64}$/.test(key)) return new Response('Bad key', { status: 400, headers: h });
  if (req.method === 'PUT') {
    const body = await req.text();
    if (body.length > 24576) return new Response('Too big', { status: 413, headers: h });
    await env.CFG.put('cfg:' + key, body);
    return new Response('ok', { status: 200, headers: h });
  }
  if (req.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: h });
  const v = await env.CFG.get('cfg:' + key);
  return new Response(v == null ? 'No saved settings for this PIN yet' : v, { status: v == null ? 404 : 200, headers: h });
}
