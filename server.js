const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const sessions = new Map();
const adminToken = crypto.randomBytes(32).toString('hex');

app.use(express.static('public'));

app.get('/create', (req, res) => {
  const id = crypto.randomBytes(16).toString('hex');
  sessions.set(id, { active: false, location: null });
  res.json({
    shareUrl: `/share/${id}`,
    dashboardUrl: `/admin/${id}?key=${adminToken}`
  });
});

app.get('/share/:id', (req, res) => {
  if (!sessions.has(req.params.id)) return res.sendStatus(404);
  res.sendFile(__dirname + '/public/share.html');
});

app.get('/admin/:id', (req, res) => {
  if (req.query.key !== adminToken) return res.sendStatus(403);
  if (!sessions.has(req.params.id)) return res.sendStatus(404);
  res.sendFile(__dirname + '/public/admin.html');
});

io.on('connection', socket => {

  socket.on('join-admin', data => {
    if (!data || data.key !== adminToken ||
        !sessions.has(data.id)) return;

    socket.join('admin-' + data.id);
    socket.data.adminId = data.id;

    const session = sessions.get(data.id);
    if (session.location) {
      socket.emit('location-update', session.location);
    }
  });

  socket.on('consent-location', data => {
    if (!data || !sessions.has(data.id)) return;

    socket.data.consentId = data.id;
    sessions.get(data.id).active = true;
    socket.emit('sharing-started');
  });

  socket.on('location-update', data => {
    if (!data || socket.data.consentId !== data.id) return;
    if (!sessions.has(data.id)) return;

    const session = sessions.get(data.id);
    session.location = {
      lat: Number(data.lat),
      lng: Number(data.lng),
      updatedAt: new Date().toISOString()
    };

    if (!Number.isFinite(session.location.lat) ||
        !Number.isFinite(session.location.lng) ||
        Math.abs(session.location.lat) > 90 ||
        Math.abs(session.location.lng) > 180) return;

    io.to('admin-' + data.id).emit(
      'location-update', session.location
    );
  });

  socket.on('stop-sharing', id => {
    if (socket.data.consentId !== id || !sessions.has(id)) return;

    socket.data.consentId = null;
    sessions.get(id).active = false;
    sessions.get(id).location = null;

    io.to('admin-' + id).emit('sharing-stopped');
  });

  socket.on('disconnect', () => {
    const id = socket.data.consentId;
    if (id && sessions.has(id)) {
      sessions.get(id).active = false;
      sessions.get(id).location = null;
      io.to('admin-' + id).emit('sharing-stopped');
    }
  });
});

server.listen(process.env.PORT || 3000, '0.0.0.0', () => {
  console.log('Secure server running on port 3000');
  console.log('New Admin key:', adminToken);
});
