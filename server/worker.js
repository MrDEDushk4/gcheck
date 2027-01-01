// Минимальный serverless-бэкенд (Cloudflare Worker) для серверной аттестации отчётов gcheck.
// Секреты (ADMIN_TOKEN) хранятся ТОЛЬКО в Cloudflare Secrets (wrangler secret put ADMIN_TOKEN),
// никогда в клиентском .exe и никогда в публичном GitHub-репозитории.
//
// Поток работы:
//   1. Администратор (с ADMIN_TOKEN) запрашивает POST /api/session -> получает { sessionId, nonce, expiresAt }.
//   2. Администратор передаёт nonce игроку (один сеанс = один одноразовый nonce, TTL по умолчанию 30 мин).
//   3. Игрок (клиент gcheck) отправляет POST /api/report { sessionId, nonce, report } по HTTPS.
//      Воркер проверяет nonce (constant-time), помечает его использованным (защита от replay),
//      вычисляет серверный SHA-256 и сохраняет отчёт в KV с TTL (по умолчанию 7 дней).
//   4. Администратор читает GET /api/report/<sessionId> с заголовком Authorization: Bearer <ADMIN_TOKEN>.

const SESSION_TTL_SEC = 30 * 60;
const REPORT_TTL_SEC = 7 * 24 * 60 * 60;
const MAX_REPORT_BYTES = 256 * 1024;
const SESSION_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;

const SECURITY_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};

function json(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: SECURITY_HEADERS });
}

function bytesToBase64Url(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function randomToken(numBytes = 24) {
  const buf = new Uint8Array(numBytes);
  crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

async function sha256Hex(str) {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const ha = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(String(a))));
  const hb = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(String(b))));
  let diff = 0;
  for (let i = 0; i < ha.length; i++) diff |= ha[i] ^ hb[i];
  return diff === 0;
}

async function requireAdmin(request, env) {
  if (!env.ADMIN_TOKEN || env.ADMIN_TOKEN.length < 24) {
    return false;
  }
  const auth = request.headers.get('authorization') || '';
  if (!auth.startsWith('Bearer ')) return false;
  const token = auth.slice(7);
  return timingSafeEqualStr(token, env.ADMIN_TOKEN);
}

async function readBoundedJson(request, maxBytes) {
  const cl = request.headers.get('content-length');
  if (cl && Number(cl) > maxBytes) {
    throw new Error('payload_too_large');
  }
  const text = await request.text();
  if (text.length > maxBytes || new TextEncoder().encode(text).length > maxBytes) {
    throw new Error('payload_too_large');
  }
  return JSON.parse(text);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.protocol !== 'https:') {
        return json(400, { error: 'https_required' });
      }

      if (request.method === 'GET' && url.pathname === '/api/health') {
        return json(200, { ok: true });
      }

      // 1. Создание одноразовой сессии проверки (только администратор)
      if (request.method === 'POST' && url.pathname === '/api/session') {
        if (!(await requireAdmin(request, env))) {
          return json(401, { error: 'unauthorized' });
        }
        const sessionId = randomToken(18);
        const nonce = randomToken(24);
        const now = Math.floor(Date.now() / 1000);
        const record = {
          sessionId,
          nonceHash: await sha256Hex(nonce),
          createdAt: now,
          expiresAt: now + SESSION_TTL_SEC,
          used: false,
        };
        await env.GCHECK_KV.put(`sess:${sessionId}`, JSON.stringify(record), {
          expirationTtl: SESSION_TTL_SEC,
        });
        return json(201, { sessionId, nonce, expiresAt: record.expiresAt });
      }

      // 2. Одноразовая отправка отчёта клиентом gcheck
      if (request.method === 'POST' && url.pathname === '/api/report') {
        let body;
        try {
          body = await readBoundedJson(request, MAX_REPORT_BYTES);
        } catch (err) {
          return json(err.message === 'payload_too_large' ? 413 : 400, { error: err.message || 'bad_json' });
        }
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return json(400, { error: 'invalid_body' });
        }
        const { sessionId, nonce, report } = body;
        if (typeof sessionId !== 'string' || !SESSION_ID_RE.test(sessionId) ||
            typeof nonce !== 'string' || !NONCE_RE.test(nonce) ||
            !report || typeof report !== 'object' || Array.isArray(report)) {
          return json(400, { error: 'invalid_fields' });
        }

        const rawSess = await env.GCHECK_KV.get(`sess:${sessionId}`);
        if (!rawSess) {
          return json(404, { error: 'session_not_found_or_expired' });
        }
        const sess = JSON.parse(rawSess);
        const now = Math.floor(Date.now() / 1000);
        if (sess.used || now > sess.expiresAt) {
          return json(409, { error: 'session_already_used_or_expired' });
        }
        const incomingHash = await sha256Hex(nonce);
        if (!(await timingSafeEqualStr(incomingHash, sess.nonceHash))) {
          return json(403, { error: 'invalid_nonce' });
        }

        // Гасим сессию (Примечание: KV eventually-consistent; для строгой атомарности используйте Durable Object)
        sess.used = true;
        sess.usedAt = now;
        await env.GCHECK_KV.put(`sess:${sessionId}`, JSON.stringify(sess), { expirationTtl: 60 });

        const canonical = JSON.stringify(report);
        const stored = {
          sessionId,
          receivedAt: now,
          serverSha256: await sha256Hex(canonical),
          report,
        };
        await env.GCHECK_KV.put(`rpt:${sessionId}`, JSON.stringify(stored), {
          expirationTtl: REPORT_TTL_SEC,
        });
        return json(201, { ok: true, sessionId, serverSha256: stored.serverSha256, receivedAt: now });
      }

      // 3. Получение отчёта администратором
      if (request.method === 'GET' && url.pathname.startsWith('/api/report/')) {
        if (!(await requireAdmin(request, env))) {
          return json(401, { error: 'unauthorized' });
        }
        const sessionId = url.pathname.slice('/api/report/'.length);
        if (!SESSION_ID_RE.test(sessionId)) {
          return json(400, { error: 'invalid_session_id' });
        }
        const rawRpt = await env.GCHECK_KV.get(`rpt:${sessionId}`);
        if (!rawRpt) {
          return json(404, { error: 'report_not_found' });
        }
        return new Response(rawRpt, { status: 200, headers: SECURITY_HEADERS });
      }

      return json(404, { error: 'not_found' });
    } catch {
      return json(500, { error: 'internal_error' });
    }
  },
};
