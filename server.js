const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);

const ADMIN_ORIGIN = process.env.ADMIN_ORIGIN;

const ALLOWED_ORIGINS = [
  'https://abu-jannah.onrender.com',
  ADMIN_ORIGIN
].filter(Boolean);

const io = new Server(server, {
  cors: {
    origin: ALLOWED_ORIGINS,
    methods: ['GET', 'POST']
  }
});

const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
const sessions = new Map();
const loginAttempts = new Map();

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  }

  if (req.method === 'OPTIONS') {
    if (!ALLOWED_ORIGINS.includes(origin)) return res.sendStatus(403);
    return res.sendStatus(204);
  }

  next();
});

app.use(express.json({ limit: '20kb' }));
app.use(express.static('public'));

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = crypto
    .createHmac('sha256', ADMIN_TOKEN)
    .update(body)
    .digest('base64url');
  return body + '.' + signature;
}

function verifyToken(token) {
  if (!ADMIN_TOKEN || typeof token !== 'string') return false;

  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const expected = crypto
    .createHmac('sha256', ADMIN_TOKEN)
    .update(parts[0])
    .digest();

  let supplied;
  try {
    supplied = Buffer.from(parts[1], 'base64url');
  } catch {
    return false;
  }

  if (supplied.length !== expected.length ||
      !crypto.timingSafeEqual(supplied, expected)) return false;

  try {
    const payload = JSON.parse(
      Buffer.from(parts[0], 'base64url').toString()
    );
    return payload.exp > Date.now();
  } catch {
    return false;
  }
}

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  if (!verifyToken(token)) return res.sendStatus(401);
  next();
}

app.get('/create', (req, res) => {
  const id = crypto.randomBytes(16).toString('hex');

  sessions.set(id, {
    active: false,
    location: null,
    history: [],
    createdAt: new Date().toISOString()
  });

  res.json({ shareUrl: `/share/${id}` });
});

app.get('/share/:id', (req, res) => {
  if (!sessions.has(req.params.id)) return res.sendStatus(404);
  res.sendFile(__dirname + '/public/share.html');
});

app.post('/admin/login', (req, res) => {
  if (!ADMIN_TOKEN) return res.sendStatus(503);

  const ip = req.ip;
  const now = Date.now();
  const attempt = loginAttempts.get(ip) || { count: 0, start: now };

  if (now - attempt.start > 10 * 60 * 1000) {
    attempt.count = 0;
    attempt.start = now;
  }

  if (attempt.count >= 8) return res.sendStatus(429);

  attempt.count++;
  loginAttempts.set(ip, attempt);

  const supplied = String(req.body?.password || '');
  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_TOKEN);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.sendStatus(401);
  }

  loginAttempts.delete(ip);

  const token = sign({ exp: Date.now() + 8 * 60 * 60 * 1000 });
  res.json({ token, expiresIn: 8 * 60 * 60 });
});

app.get('/admin/api/sessions', requireAdmin, (req, res) => {
  const result = [];

  for (const [id, session] of sessions) {
    result.push({
      id,
      active: session.active,
      location: session.location,
      history: session.history,
      createdAt: session.createdAt
    });
  }

  res.json(result);
});



io.on('connection', socket => {
  socket.on('join-admin', data => {
    if (!verifyToken(socket.handshake.auth?.token)) return;
    if (!data || typeof data.id !== 'string') return;
    if (!sessions.has(data.id)) return;

    socket.join('admin-' + data.id);

    const session = sessions.get(data.id);
    socket.emit('session-state', {
      id: data.id,
      active: session.active,
      location: session.location,
      history: session.history
    });
  });
});

io.on('connection', socket => {
  // Participant events are handled only for sockets without admin access.
  // Admin sockets are authenticated through the server middleware.
});

io.on('connection', socket => {
  socket.on('consent-location', data => {
    if (!data || typeof data.id !== 'string') return;
    if (!sessions.has(data.id)) return;

    socket.data.consentId = data.id;
    sessions.get(data.id).active = true;
    socket.emit('sharing-started');
    io.to('admin-' + data.id).emit('sharing-started');
  });

  socket.on('location-update', data => {
    if (!data || socket.data.consentId !== data.id) return;
    if (!sessions.has(data.id)) return;

    const lat = Number(data.lat);
    const lng = Number(data.lng);

    if (!Number.isFinite(lat) || !Number.isFinite(lng) ||
        Math.abs(lat) > 90 || Math.abs(lng) > 180) return;

    const session = sessions.get(data.id);
    const location = {
      id: data.id,
      lat,
      lng,
      updatedAt: new Date().toISOString()
    };

    session.location = location;
    session.history.push([lat, lng]);

    if (session.history.length > 2000) {
      session.history.shift();
    }

    io.to('admin-' + data.id).emit('location-update', location);
  });

  socket.on('stop-sharing', id => {
    if (socket.data.consentId !== id || !sessions.has(id)) return;

    socket.data.consentId = null;
    const session = sessions.get(id);
    session.active = false;

    io.to('admin-' + id).emit('sharing-stopped');
  });

  socket.on('disconnect', () => {
    const id = socket.data.consentId;
    if (!id || !sessions.has(id)) return;

    sessions.get(id).active = false;
    io.to('admin-' + id).emit('sharing-stopped');
  });
});

server.listen(process.env.PORT || 3000, '0.0.0.0', () => {
  console.log('Abu Jannah server started.');
  if (!ADMIN_TOKEN) {
    console.log('Warning: ADMIN_TOKEN is not configured.');
  }
});
