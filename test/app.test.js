'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createApp } = require('../src/app');

// A fresh random token per run: tests never need a real credential.
const TOKEN = crypto.randomUUID();
let server;
let baseUrl;

before(async () => {
  server = createApp({ adminToken: TOKEN });
  await new Promise((resolve) => server.listen(0, resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server.closeAllConnections();
  server.close();
});

function createPost(body, authorization) {
  const headers = { 'Content-Type': 'application/json' };
  if (authorization) headers.Authorization = authorization;
  return fetch(`${baseUrl}/posts`, { method: 'POST', headers, body: JSON.stringify(body) });
}

test('GET /health answers ok', async () => {
  const res = await fetch(`${baseUrl}/health`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { status: 'ok' });
});

test('POST /posts without a token is rejected', async () => {
  const res = await createPost({ title: 'No token' });
  assert.equal(res.status, 401);
});

test('POST /posts with a wrong token is rejected', async () => {
  const res = await createPost({ title: 'Wrong token' }, `Bearer ${crypto.randomUUID()}`);
  assert.equal(res.status, 401);
});

test('POST /posts with the token creates a post that can be read back', async () => {
  const res = await createPost({ title: 'Hello', content: 'First post' }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 201);
  const created = await res.json();
  assert.equal(created.title, 'Hello');

  const read = await fetch(`${baseUrl}/posts/${created.id}`);
  assert.equal(read.status, 200);
  assert.deepEqual(await read.json(), created);
});

test('POST /posts without a title is rejected', async () => {
  const res = await createPost({ content: 'Missing title' }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 400);
});

test('the app refuses to start without a token', () => {
  assert.throws(() => createApp({ adminToken: '' }), /ADMIN_TOKEN/);
});

// --- R2 extension (Issue #2): auth, validation, routing, state, fail-closed ---

const { spawnSync } = require('node:child_process');
const path = require('node:path');

async function withFreshServer(adminToken, fn) {
  const srv = createApp({ adminToken });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    return await fn(base);
  } finally {
    srv.closeAllConnections();
    await new Promise((resolve) => srv.close(resolve));
  }
}

function postRaw(base, rawBody, authorization) {
  const headers = { 'Content-Type': 'application/json' };
  if (authorization) headers.Authorization = authorization;
  return fetch(`${base}/posts`, {
    method: 'POST', headers, body: rawBody, signal: AbortSignal.timeout(5000),
  });
}

test('U07: missing environment token refuses to start', () => {
  const saved = process.env.ADMIN_TOKEN;
  delete process.env.ADMIN_TOKEN;
  try {
    assert.throws(() => createApp(), /ADMIN_TOKEN is not set/);
    assert.throws(() => createApp({}), /ADMIN_TOKEN is not set/);
  } finally {
    if (saved !== undefined) process.env.ADMIN_TOKEN = saved;
  }
});

test('U08: whitespace-only token refuses to start', () => {
  assert.throws(() => createApp({ adminToken: '   \t\n ' }), /ADMIN_TOKEN is not set/);
});

test('U09: wrong auth scheme is rejected with unauthorized JSON', async () => {
  for (const header of [`Basic ${TOKEN}`, TOKEN, `Bearer`, `bearer ${TOKEN}`]) {
    const res = await createPost({ title: 'Scheme' }, header);
    assert.equal(res.status, 401, header.split(' ')[0]);
    assert.deepEqual(await res.json(), { error: 'unauthorized' });
  }
});

test('U10: authorized malformed JSON is rejected', async () => {
  const res = await postRaw(baseUrl, '{"title": ', `Bearer ${TOKEN}`);
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: 'invalid JSON body' });
});

test('U11: empty and whitespace-only titles are rejected', async () => {
  for (const title of ['', '   ', '\n\t']) {
    const res = await createPost({ title }, `Bearer ${TOKEN}`);
    assert.equal(res.status, 400);
    assert.deepEqual(await res.json(), { error: 'title is required' });
  }
});

test('U12: non-string title is rejected', async () => {
  for (const title of [42, true, ['x'], { text: 'x' }]) {
    const res = await createPost({ title }, `Bearer ${TOKEN}`);
    assert.equal(res.status, 400);
    assert.deepEqual(await res.json(), { error: 'title is required' });
  }
});

test('U13: GET nonexistent numeric id returns post-not-found JSON', async () => {
  const res = await fetch(`${baseUrl}/posts/999999`);
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: 'post not found' });
});

test('U14: unknown endpoint returns not-found JSON', async () => {
  const res = await fetch(`${baseUrl}/no-such-route`);
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: 'not found' });
});

test('U15: list and readback match the created post', async () => {
  const token = crypto.randomUUID();
  await withFreshServer(token, async (base) => {
    const empty = await (await fetch(`${base}/posts`)).json();
    assert.deepEqual(empty, []);
    const res = await postRaw(base, JSON.stringify({ title: 'Listed', content: 'Body' }), `Bearer ${token}`);
    assert.equal(res.status, 201);
    const created = await res.json();
    const list = await (await fetch(`${base}/posts`)).json();
    assert.deepEqual(list, [created]);
    const read = await (await fetch(`${base}/posts/${created.id}`)).json();
    assert.deepEqual(read, created);
  });
});

test('U16: rejected writes do not mutate state', async () => {
  const token = crypto.randomUUID();
  await withFreshServer(token, async (base) => {
    const ok = await postRaw(base, JSON.stringify({ title: 'Kept' }), `Bearer ${token}`);
    assert.equal(ok.status, 201);
    const before = await (await fetch(`${base}/posts`)).json();
    const attempts = [
      postRaw(base, JSON.stringify({ title: 'No auth' })),
      postRaw(base, JSON.stringify({ title: 'Wrong auth' }), `Bearer ${crypto.randomUUID()}`),
      postRaw(base, JSON.stringify({ title: '  ' }), `Bearer ${token}`),
      postRaw(base, '{broken', `Bearer ${token}`),
    ];
    for (const attempt of attempts) {
      const res = await attempt;
      assert.ok(res.status === 400 || res.status === 401);
      await res.text();
    }
    const after = await (await fetch(`${base}/posts`)).json();
    assert.deepEqual(after, before);
  });
});

test('U17: padded configured token is normalized', async () => {
  const token = crypto.randomUUID();
  await withFreshServer(`  ${token}  `, async (base) => {
    const res = await postRaw(base, JSON.stringify({ title: 'Padded' }), `Bearer ${token}`);
    assert.equal(res.status, 201);
    await res.text();
  });
});

test('U18: title is trimmed and absent content defaults to empty string', async () => {
  const res = await createPost({ title: '  Trimmed title  ' }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 201);
  const created = await res.json();
  assert.equal(created.title, 'Trimmed title');
  assert.equal(created.content, '');
});

test('U19: two creates get unique ids and both persist', async () => {
  const token = crypto.randomUUID();
  await withFreshServer(token, async (base) => {
    const a = await (await postRaw(base, JSON.stringify({ title: 'A' }), `Bearer ${token}`)).json();
    const b = await (await postRaw(base, JSON.stringify({ title: 'B' }), `Bearer ${token}`)).json();
    assert.notEqual(a.id, b.id);
    const list = await (await fetch(`${base}/posts`)).json();
    assert.deepEqual(list.map((p) => p.title), ['A', 'B']);
  });
});

test('U20: ASCII body over the 100 KiB limit is rejected', async () => {
  const big = JSON.stringify({ title: 'Big', content: 'x'.repeat(101 * 1024) });
  const res = await postRaw(baseUrl, big, `Bearer ${TOKEN}`);
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: 'invalid JSON body' });
});

test('the body limit accepts exactly 100 KiB and rejects one more UTF-8 byte', async () => {
  const token = crypto.randomUUID();
  await withFreshServer(token, async (base) => {
    const size = 100 * 1024 - Buffer.byteLength('{"title":"a","content":""}');
    const content = 'é'.repeat(size / 2);
    const headers = `Bearer ${token}`;
    const tooLarge = await postRaw(base, JSON.stringify({ title: 'a', content: content + 'x' }), headers);
    assert.equal(tooLarge.status, 400);
    assert.deepEqual(await tooLarge.json(), { error: 'invalid JSON body' });

    const exact = await postRaw(base, JSON.stringify({ title: 'a', content }), headers);
    assert.equal(exact.status, 201);
    assert.deepEqual(await exact.json(), { id: 1, title: 'a', content });
  });
});

test('invalid post bodies leave the service healthy and the next post id unchanged', async () => {
  const token = crypto.randomUUID();
  await withFreshServer(token, async (base) => {
    const headers = `Bearer ${token}`;
    for (const body of [null, [], false, 1, 'text', { title: 'a', content: { toString: null } }]) {
      const res = await postRaw(base, JSON.stringify(body), headers);
      assert.equal(res.status, 400);
      await res.json();
    }
    assert.deepEqual(await (await fetch(`${base}/health`)).json(), { status: 'ok' });
    assert.deepEqual(await (await fetch(`${base}/posts`)).json(), []);
    const res = await postRaw(base, JSON.stringify({ title: 'valid' }), headers);
    assert.equal(res.status, 201);
    assert.deepEqual(await res.json(), { id: 1, title: 'valid', content: '' });
  });
});

test('U21: responses use application/json content type', async () => {
  const ok = await fetch(`${baseUrl}/health`);
  assert.match(ok.headers.get('content-type'), /^application\/json/);
  await ok.text();
  const err = await fetch(`${baseUrl}/nope`);
  assert.match(err.headers.get('content-type'), /^application\/json/);
  await err.text();
});

test('U22: unsupported method returns 404', async () => {
  const res = await fetch(`${baseUrl}/posts`, { method: 'DELETE' });
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: 'not found' });
});

test('U23: server.js exits nonzero without a token', () => {
  const env = { ...process.env, PORT: '0' };
  delete env.ADMIN_TOKEN;
  const missing = spawnSync(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
    env, encoding: 'utf8', timeout: 10000,
  });
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /ADMIN_TOKEN is not set/);

  const blank = spawnSync(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
    env: { ...env, ADMIN_TOKEN: '   ' }, encoding: 'utf8', timeout: 10000,
  });
  assert.notEqual(blank.status, 0);
  assert.match(blank.stderr, /ADMIN_TOKEN is not set/);
});

test('very long title is accepted and can be read back', async () => {
  const title = 'x'.repeat(5000);
  const res = await createPost({ title, content: 'long' }, `Bearer ${TOKEN}`);
  assert.equal(res.status, 201);
  const created = await res.json();
  assert.equal(created.title, title);
  const read = await fetch(`${baseUrl}/posts/${created.id}`);
  assert.equal(read.status, 200);
  assert.deepEqual(await read.json(), created);
});
