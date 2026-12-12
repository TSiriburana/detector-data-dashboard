const MAX_BODY_BYTES = 32_768;
const encoder = new TextEncoder();
const profiles = new Set(['nikhef-v4-unverified', 'muonlab103-100']);

function json(body, status = 200, headers = {}) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store', ...headers } });
}

async function readUpdates(db, url, headers) {
  const rawAfter = url.searchParams.get('after');
  if (rawAfter === null) {
    const { cursor } = await db.prepare('SELECT coalesce(max(change_id), 0) AS cursor FROM detector_changes').first();
    return json({ cursor }, 200, headers);
  }
  const after = Number(rawAfter);
  if (!/^\d+$/.test(rawAfter) || !Number.isSafeInteger(after)) {
    return json({ error: 'Invalid update cursor' }, 400, headers);
  }
  const { results } = await db.prepare(
    'SELECT c.change_id, d.run_id, d.sequence, d.received_at_utc, d.profile, d.raw_hex, s.placement, p.label AS placement_label ' +
    'FROM detector_changes c JOIN detector_chunks d ON d.run_id = c.run_id AND d.sequence = c.sequence ' +
    'LEFT JOIN detector_recording_setup s ON s.run_id = d.run_id ' +
    'LEFT JOIN detector_placement_types p ON p.code = s.placement ' +
    'WHERE c.change_id > ? ORDER BY c.change_id LIMIT ?'
  ).bind(after, chunkPageSize + 1).all();
  const chunks = results.slice(0, chunkPageSize);
  return json({ chunks, cursor: chunks.at(-1)?.change_id ?? after, has_more: results.length > chunkPageSize }, 200, headers);
}

async function isAuthorized(request, token) {
  const header = request.headers.get('Authorization') ?? '';
  if (!header.startsWith('Bearer ') || header.length > 512) return false;
  const [expected, supplied] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(token)),
    crypto.subtle.digest('SHA-256', encoder.encode(header.slice(7))),
  ]);
  const x = new Uint8Array(expected);
  const y = new Uint8Array(supplied);
  let difference = 0;
  for (let i = 0; i < x.length; i++) difference |= x[i] ^ y[i];
  return difference === 0;
}

async function readPayload(request) {
  if (Number(request.headers.get('Content-Length')) > MAX_BODY_BYTES) return { tooLarge: true };
  if (!request.body) return {};
  const reader = request.body.getReader();
  const body = new Uint8Array(MAX_BODY_BYTES);
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (length + value.byteLength > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => {});
        return { tooLarge: true };
      }
      body.set(value, length);
      length += value.byteLength;
    }
    return { value: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body.subarray(0, length))) };
  } catch {
    return {};
  } finally {
    reader.releaseLock();
  }
}

function normalize(value) {
  if (!value || value.source !== 'hardware' || !profiles.has(value.profile)) return;
  if (typeof value.run_id !== 'string' || !/^[\w-]{1,80}$/.test(value.run_id)) return;
  if (!Number.isSafeInteger(value.sequence) || value.sequence < 0) return;
  if (typeof value.raw_hex !== 'string' || !/^(?:[a-f0-9]{2}){1,4096}$/i.test(value.raw_hex)) return;
  if (typeof value.received_at_utc !== 'string' || value.received_at_utc.length > 40 ||
      !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value.received_at_utc) ||
      !Number.isFinite(Date.parse(value.received_at_utc))) return;
  if (typeof value.device_serial !== 'string' || !value.device_serial.length || value.device_serial.length > 64) return;
  return {
    source: value.source,
    profile: value.profile,
    run_id: value.run_id,
    sequence: value.sequence,
    received_at_utc: value.received_at_utc,
    device_serial: value.device_serial,
    raw_hex: value.raw_hex.toLowerCase(),
  };
}

const insertChunk = 'INSERT INTO detector_chunks ' +
  '(run_id, sequence, source, profile, device_serial, received_at_utc, raw_hex, digest) ' +
  'SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 ' +
  'WHERE ?2 = 0 OR EXISTS (SELECT 1 FROM detector_chunks ' +
  'WHERE run_id = ?1 AND sequence = ?2 - 1 AND profile = ?4 AND device_serial = ?5) ' +
  'ON CONFLICT (run_id, sequence) DO NOTHING';

const dashboardOrigin = 'https://tsiriburana.github.io';
const chunkPageSize = 100;
const runPageSize = 50;
const runIdPattern = /^[\w-]{1,80}$/;

async function readCloud(request, env, url) {
  const origin = request.headers.get('Origin');
  if (origin && origin !== dashboardOrigin) return json({ error: 'Origin not allowed' }, 403);
  const headers = {
    'Access-Control-Allow-Origin': dashboardOrigin,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
  };
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
  if (request.method !== 'GET') return json({ error: 'Method not allowed' }, 405, { ...headers, Allow: 'GET, OPTIONS' });
  if (!env.DB) return json({ error: 'Cloud read access is not configured' }, 503, headers);

  try {
    if (url.pathname === '/api/updates') return await readUpdates(env.DB, url, headers);
    if (url.pathname === '/api/runs') {
      const beforeTime = url.searchParams.get('before_time');
      const beforeRun = url.searchParams.get('before_run');
      if ((beforeTime === null) !== (beforeRun === null) || (beforeTime !== null &&
          (!runIdPattern.test(beforeRun) || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(beforeTime)))) {
        return json({ error: 'Invalid run cursor' }, 400, headers);
      }
      const columns = 'SELECT d.run_id, d.stored_at_utc, s.placement, p.label AS placement_label FROM detector_chunks d ' +
        'LEFT JOIN detector_recording_setup s ON s.run_id = d.run_id ' +
        'LEFT JOIN detector_placement_types p ON p.code = s.placement WHERE d.sequence = 0';
      const order = ' ORDER BY d.stored_at_utc DESC, d.run_id DESC LIMIT ?';
      const query = beforeTime === null
        ? env.DB.prepare(columns + order).bind(runPageSize + 1)
        : env.DB.prepare(columns + ' AND (d.stored_at_utc, d.run_id) < (?, ?)' + order).bind(beforeTime, beforeRun, runPageSize + 1);
      const { results } = await query.all();
      const runs = results.slice(0, runPageSize);
      const last = results.length > runPageSize ? runs.at(-1) : null;
      return json({ runs, next: last && { before_time: last.stored_at_utc, before_run: last.run_id } }, 200, headers);
    }

    const runId = url.searchParams.get('run_id') ?? '';
    const rawAfter = url.searchParams.get('after') ?? '-1';
    const after = Number(rawAfter);
    if (!runIdPattern.test(runId) || !/^(?:-1|\d+)$/.test(rawAfter) || !Number.isSafeInteger(after)) {
      return json({ error: 'Invalid run or chunk cursor' }, 400, headers);
    }
    const { results } = await env.DB.prepare(
      'SELECT sequence, received_at_utc, profile, raw_hex FROM detector_chunks ' +
      'WHERE run_id = ? AND sequence > ? ORDER BY sequence LIMIT ?'
    ).bind(runId, after, chunkPageSize + 1).all();
    const chunks = results.slice(0, chunkPageSize);
    return json({ chunks, next: results.length > chunkPageSize ? chunks.at(-1).sequence : null }, 200, headers);
  } catch {
    return json({ error: 'Cloud data temporarily unavailable' }, 503, headers);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    if (pathname === '/api/runs' || pathname === '/api/chunks' || pathname === '/api/updates') return readCloud(request, env, url);
    if (pathname === '/' && request.method === 'GET') return json({ service: 'Detector Ingest' });
    if (pathname !== '/health' && pathname !== '/api/ingest') return json({ error: 'Not found' }, 404);
    const method = pathname === '/health' ? 'GET' : 'POST';
    if (request.method !== method) return json({ error: 'Method not allowed' }, 405, { Allow: method });
    if (!env.DB || typeof env.INGEST_TOKEN !== 'string' || env.INGEST_TOKEN.length < 32) {
      return json({ error: 'Receiver is not configured' }, 503);
    }

    try {
      if (pathname === '/health') {
        await env.DB.prepare('SELECT 1 FROM detector_chunks LIMIT 1').first();
        return json({ ok: true });
      }
      if (!await isAuthorized(request, env.INGEST_TOKEN)) return json({ error: 'Unauthorized' }, 401);
      const payload = await readPayload(request);
      if (payload.tooLarge) return json({ error: 'Payload too large' }, 413);
      const chunk = normalize(payload.value);
      if (!chunk) return json({ error: 'Invalid detector chunk' }, 400);

      const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(JSON.stringify(chunk)))),
        byte => byte.toString(16).padStart(2, '0')).join('');
      const { run_id, sequence, source, profile, device_serial, received_at_utc, raw_hex } = chunk;

      // Keep the insert and retry verification on the same D1 session when available.
      const db = env.DB.withSession ? env.DB.withSession('first-primary') : env.DB;
      const insert = await db.prepare(insertChunk).bind(run_id, sequence, source, profile, device_serial, received_at_utc, raw_hex, digest).run();
      if (insert.meta.changes === 1) return json({ ok: true, run_id, sequence });
      const existing = await db.prepare('SELECT digest FROM detector_chunks WHERE run_id = ? AND sequence = ?').bind(run_id, sequence).first();
      if (existing?.digest === digest) return json({ ok: true, run_id, sequence, duplicate: true });
      return json({ error: existing ? 'Sequence content conflict' : 'Missing preceding chunk or run configuration changed' }, 409);
    } catch {
      return json({ error: 'Storage temporarily unavailable' }, 503);
    }
  },
};
