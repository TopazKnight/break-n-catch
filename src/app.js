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
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > MAX_BODY_BYTES) reject(new Error('body too large'));
    });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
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
    const { pathname } = new URL(req.url, 'http://localhost');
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
      try {
        body = await readJson(req);
      } catch {
        return send(res, 400, { error: 'invalid JSON body' });
      }
      if (typeof body.title !== 'string' || body.title.trim() === '') {
        return send(res, 400, { error: 'title is required' });
      }
      const post = { id: nextId++, title: body.title.trim(), content: String(body.content ?? '') };
      posts.push(post);
      return send(res, 201, post);
    }

    return send(res, 404, { error: 'not found' });
  });
}

module.exports = { createApp };
