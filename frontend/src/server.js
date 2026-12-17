const express = require('express');
const axios   = require('axios');
const http    = require('http');
const path    = require('path');
require('express-async-errors');

const app          = express();
const PORT         = process.env.PORT        || 3000;
const BACKEND_URL  = process.env.BACKEND_URL || 'http://backend:8030';

const intEnv = (k, d) => { const n = parseInt(process.env[k], 10); return n > 0 ? n : d; };
const RUNS_PER_MINUTE        = intEnv('RUNS_PER_MINUTE', 6);          // per client IP
const MAX_CONCURRENT_PER_IP  = intEnv('MAX_CONCURRENT_RUNS_PER_IP', 1);
const API_PER_MINUTE         = intEnv('API_PER_MINUTE', 600);         // per client IP
const INPUT_PER_MINUTE       = intEnv('INPUT_PER_MINUTE', 4000);      // live-control events

// Parse backend host/port for raw http proxy (SSE needs no buffering)
const backendUrl   = new URL(BACKEND_URL);
const BACKEND_HOST = backendUrl.hostname;
const BACKEND_PORT = parseInt(backendUrl.port) || 8030;

app.disable('x-powered-by');

/* Real client IP. Behind Cloudflare Tunnel the origin is only reachable through
   Cloudflare, so CF-Connecting-IP is trustworthy. Do NOT expose this port
   directly to the internet, or the header can be spoofed. */
const clientIp = req => req.get('cf-connecting-ip') || req.socket.remoteAddress || 'unknown';

/* ── security headers ─────────────────────────────────────────── */
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",            // the UI uses inline handlers
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src https://fonts.gstatic.com",
    "img-src 'self' data:",                         // live frames are data: URIs
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
  ].join('; '));
  next();
});

app.use(express.json({ limit: '256kb' }));
app.use(express.static(path.join(__dirname, '../public')));

/* ── tiny fixed-window rate limiter ───────────────────────────── */
function makeCounter(windowMs, max) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
  }, windowMs).unref();
  return key => {
    const now = Date.now();
    let h = hits.get(key);
    if (!h || h.reset <= now) { h = { count: 0, reset: now + windowMs }; hits.set(key, h); }
    h.count++;
    return { ok: h.count <= max, retryAfter: Math.max(1, Math.ceil((h.reset - now) / 1000)) };
  };
}
const runCounter   = makeCounter(60_000, RUNS_PER_MINUTE);
const apiCounter   = makeCounter(60_000, API_PER_MINUTE);
const inputCounter = makeCounter(60_000, INPUT_PER_MINUTE);
const activeRuns   = new Map();   // ip -> running streams

const ID_RE  = /^[A-Za-z0-9-]{1,64}$/;
const SID_RE = /^[0-9a-f-]{36}$/;

/* ── SSE passthrough (no axios — it buffers) ──────────────────── */
app.get('/api/tests/:id/stream', (req, res) => {
  const ip = clientIp(req);

  res.setHeader('Content-Type',  'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection',    'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();

  // Errors are sent as SSE events (not HTTP 4xx) so the UI can show them.
  const fail = msg => {
    res.write(`data: ${JSON.stringify({ type: 'error', data: { message: msg } })}\n\n`);
    res.end();
  };

  if (!ID_RE.test(req.params.id)) return fail('invalid test id');
  if (!runCounter(ip).ok)         return fail('Too many runs. Please wait a minute and try again.');
  if ((activeRuns.get(ip) || 0) >= MAX_CONCURRENT_PER_IP)
    return fail('You already have a run in progress. Wait for it to finish.');

  activeRuns.set(ip, (activeRuns.get(ip) || 0) + 1);
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    const n = (activeRuns.get(ip) || 1) - 1;
    n > 0 ? activeRuns.set(ip, n) : activeRuns.delete(ip);
  };
  res.on('close', release);

  const proxy = http.request({
    hostname: BACKEND_HOST,
    port:     BACKEND_PORT,
    path:     `/api/tests/${encodeURIComponent(req.params.id)}/stream`,
    method:   'GET',
  }, upstream => {
    upstream.on('data', chunk => {
      // respect backpressure: a slow client must not make us buffer frames forever
      if (!res.write(chunk)) {
        upstream.pause();
        res.once('drain', () => upstream.resume());
      }
    });
    upstream.on('end',   () => res.end());
    upstream.on('error', () => res.end());
  });
  proxy.on('error', err => fail(`backend unavailable: ${err.code || 'error'}`));
  req.on('close', () => proxy.destroy());   // client left -> backend cancels the run
  proxy.end();
});

/* ── rate limits on the remaining API ─────────────────────────── */
app.post('/api/tests/:id/run', (req, res, next) => {
  const r = runCounter(clientIp(req));
  if (!r.ok) {
    res.setHeader('Retry-After', r.retryAfter);
    return res.status(429).json({ error: 'Too many runs. Please wait a minute and try again.' });
  }
  next();
});

app.use('/api/sessions', (req, res, next) => {
  if (!SID_RE.test(req.path.split('/')[1] || '')) return res.status(400).json({ error: 'invalid session' });
  const r = inputCounter(clientIp(req));
  if (!r.ok) { res.setHeader('Retry-After', r.retryAfter); return res.status(429).json({ error: 'Too many requests' }); }
  next();
});

app.use('/api', (req, res, next) => {
  if (req.path.startsWith('/sessions/')) return next();
  const r = apiCounter(clientIp(req));
  if (!r.ok) { res.setHeader('Retry-After', r.retryAfter); return res.status(429).json({ error: 'Too many requests' }); }
  next();
});

/* ── JSON API proxy ───────────────────────────────────────────── */
app.use('/api', async (req, res) => {
  try {
    const r = await axios({
      method: req.method,
      url:    `${BACKEND_URL}/api${req.path}`,
      params: req.query,
      data:   req.body,
      headers: { 'Content-Type': 'application/json' },
      timeout: 60000,
      maxRedirects: 0,
    });
    res.status(r.status).json(r.data);
  } catch (err) {
    if (err.response) res.status(err.response.status).json(err.response.data);
    else              res.status(502).json({ error: 'Backend unavailable' });
  }
});

/* ── Health ───────────────────────────────────────────────────── */
app.get('/health', async (req, res) => {
  try {
    const r = await axios.get(`${BACKEND_URL}/health`, { timeout: 4000 });
    res.json({ frontend: 'ok', backend: r.data });
  } catch {
    res.status(502).json({ frontend: 'ok', backend: 'unreachable' });
  }
});

/* ── SPA fallback ─────────────────────────────────────────────── */
app.get('*', (req, res) =>
  res.sendFile(path.join(__dirname, '../public/index.html'))
);

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'internal error' });
});

const server = app.listen(PORT, () => {
  console.log(`🌐 Frontend :${PORT}  →  Backend ${BACKEND_URL}`);
});

/* graceful shutdown: stop accepting, let streams finish (max 15s) */
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => {
    console.log(`${sig}: shutting down…`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 15_000).unref();
  });
}