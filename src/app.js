'use strict';

const http = require('node:http');
const crypto = require('node:crypto');

const MAX_BODY_BYTES = 100 * 1024;

function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytes = 0;

    function onData(chunk) {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        req.off('data', onData);
        req.off('end', onEnd);
        req.resume();
        reject(new Error('body too large'));
        return;
      }
      chunks.push(chunk);
    }

    function onEnd() {
      try {
        const data = Buffer.concat(chunks, bytes).toString('utf8');
        resolve(data ? JSON.parse(data) : {});
      } catch (err) {
        reject(err);
      }
    }

    req.on('data', onData);
    req.once('end', onEnd);
    req.once('error', reject);
  });
}

// Compares in constant time, so the response time does not leak how much of the token was right.
function isAuthorized(req, adminToken) {
  const given = Buffer.from(req.headers.authorization || '');
  const expected = Buffer.from(`Bearer ${adminToken}`);
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

function createApp({ adminToken = process.env.ADMIN_TOKEN } = {}) {
  const token = (adminToken || '').trim();
  if (!token) {
    throw new Error('ADMIN_TOKEN is not set, refusing to start');
  }

  const posts = [];
  let nextId = 1;

  return http.createServer(async (req, res) => {
    const url = URL.parse(req.url, 'http://localhost');
    if (!url) {
      return send(res, 400, { error: 'invalid request URL' });
    }
    const { pathname } = url;
    const postMatch = pathname.match(/^\/posts\/(\d+)$/);

    if (req.method === 'GET' && pathname === '/health') {
      return send(res, 200, { status: 'ok' });
    }

    if (req.method === 'GET' && pathname === '/posts') {
      return send(res, 200, posts);
    }

    if (req.method === 'GET' && postMatch) {
      const post = posts.find((p) => p.id === Number(postMatch[1]));
      return post ? send(res, 200, post) : send(res, 404, { error: 'post not found' });
    }

    if (req.method === 'POST' && pathname === '/posts') {
      if (!isAuthorized(req, token)) {
        return send(res, 401, { error: 'unauthorized' });
      }
      let body;
      let content;
      try {
        body = await readJson(req);
        if (body === null || typeof body !== 'object' || Array.isArray(body)) {
          return send(res, 400, { error: 'invalid JSON body' });
        }
        if (typeof body.title !== 'string' || body.title.trim() === '') {
          return send(res, 400, { error: 'title is required' });
        }
        content = String(body.content ?? '');
      } catch {
        return send(res, 400, { error: 'invalid JSON body' });
      }
      const post = { id: nextId++, title: body.title.trim(), content };
      posts.push(post);
      return send(res, 201, post);
    }

    return send(res, 404, { error: 'not found' });
  });
}

module.exports = { createApp };
