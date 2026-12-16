const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');
const multer = require('multer');

const pool = require('./database/db');
const initializeDatabase = require('./database/init');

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
const locationSockets = new Map();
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


const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp'];
    cb(null, allowed.includes(file.mimetype));
  }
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

app.get('/create', async (req, res) => {
  const id = crypto.randomBytes(16).toString('hex');

  try {
    await pool.query(
      'INSERT INTO raffle_sessions (id) VALUES ($1)',
      [id]
    );

    sessions.set(id, {
      active: false,
      location: null,
      history: [],
      createdAt: new Date().toISOString()
    });

    res.json({ shareUrl: `/share/${id}` });
  } catch (error) {
    console.error('Session creation failed:', error.message);
    res.status(500).json({ error: 'تعذر إنشاء رابط المشاركة.' });
  }
});


app.post('/api/register', (req, res) => {
  upload.single('photo')(req, res, async (uploadError) => {
    if (uploadError) {
      return res.status(400).json({ error: 'الصورة غير مقبولة أو حجمها أكبر من 1 ميغابايت.' });
    }

    try {
      const {
        session_id,
        full_name,
        neighborhood,
        city,
        governorate,
        country,
        data_consent
      } = req.body || {};

      const fieldLimits = [
        [full_name, 200],
        [neighborhood, 150],
        [city, 150],
        [governorate, 150],
        [country, 100]
      ];

      if (!session_id || !/^[a-f0-9]{32}$/.test(session_id)) {
        return res.status(400).json({ error: 'رابط المشاركة غير صالح.' });
      }

      if (fieldLimits.some(([v, max]) =>
        typeof v !== 'string' || !v.trim() || v.trim().length > max
      )) {
        return res.status(400).json({ error: 'يرجى التأكد من البيانات وأطوال الحقول.' });
      }

      if (data_consent !== 'true') {
        return res.status(400).json({ error: 'يجب الموافقة على حفظ بيانات التسجيل.' });
      }

      if (!req.file) {
        return res.status(400).json({ error: 'الصورة الشخصية مطلوبة.' });
      }

      const b = req.file.buffer;
      let actualMime = null;

      if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
        actualMime = 'image/jpeg';
      } else if (
        b.length >= 8 &&
        b.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]))
      ) {
        actualMime = 'image/png';
      } else if (
        b.length >= 12 &&
        b.toString('ascii', 0, 4) === 'RIFF' &&
        b.toString('ascii', 8, 12) === 'WEBP'
      ) {
        actualMime = 'image/webp';
      }

      if (!actualMime || actualMime !== req.file.mimetype) {
        return res.status(400).json({ error: 'صيغة الصورة غير مدعومة.' });
      }

      const client = await pool.connect();
      let saved;

      try {
        await client.query('BEGIN');

        const session = await client.query(
          `SELECT id, location_consent, location_consent_at, sharing_active
           FROM raffle_sessions
           WHERE id = $1
           FOR UPDATE`,
          [session_id]
        );

        if (!session.rowCount) {
          await client.query('ROLLBACK');
          return res.status(404).json({ error: 'رابط المشاركة غير موجود أو منتهي.' });
        }

        if (!session.rows[0].location_consent) {
          await client.query('ROLLBACK');
          return res.status(400).json({ error: 'يجب الموافقة على مشاركة الموقع أولاً.' });
        }

        if (!session.rows[0].sharing_active) {
          await client.query('ROLLBACK');
          return res.status(400).json({ error: 'يجب إبقاء مشاركة الموقع مفعّلة لإكمال التسجيل.' });
        }

        const locationCheck = await client.query(
          `SELECT EXISTS(
             SELECT 1 FROM session_location_history WHERE session_id = $1
           ) AS has_location,
           MAX(recorded_at) AS last_location_at
           FROM session_location_history
           WHERE session_id = $1`,
          [session_id]
        );

        if (!locationCheck.rows[0].has_location) {
          await client.query('ROLLBACK');
          return res.status(400).json({ error: 'لم يتم استلام موقعك بعد.' });
        }

        saved = await client.query(
          `INSERT INTO participants
            (session_id, full_name, neighborhood, city, governorate, country,
             photo_data, photo_mime, photo_size, data_consent, data_consent_at,
             location_consent, location_consent_at, location_sharing_active,
             last_location_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,TRUE,NOW(),TRUE,$10,$11,$12)
           RETURNING id, registered_at`,
          [
            session_id, full_name.trim(), neighborhood.trim(),
            city.trim(), governorate.trim(), country.trim(),
            b, actualMime, b.length,
            session.rows[0].location_consent_at,
            session.rows[0].sharing_active,
            locationCheck.rows[0].last_location_at
          ]
        );

        await client.query(
          `INSERT INTO location_history
            (participant_id, latitude, longitude, recorded_at)
           SELECT $1, latitude, longitude, recorded_at
           FROM session_location_history
           WHERE session_id = $2
           ORDER BY recorded_at ASC`,
          [saved.rows[0].id, session_id]
        );

        await client.query(
          'DELETE FROM session_location_history WHERE session_id = $1',
          [session_id]
        );

        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      } finally {
        client.release();
      }

      res.status(201).json({
        success: true,
        participant_id: saved.rows[0].id,
        registered_at: saved.rows[0].registered_at
      });
    } catch (error) {
      if (error.code === '23505') {
        return res.status(409).json({ error: 'هذا الرابط مسجل مسبقاً.' });
      }
      console.error('Participant registration failed:', error.message);
      res.status(500).json({ error: 'تعذر حفظ التسجيل حالياً.' });
    }
  });
});

app.get('/share/:id', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, created_at, sharing_active FROM raffle_sessions WHERE id = $1',
      [req.params.id]
    );

    if (!result.rowCount) return res.sendStatus(404);

    if (!sessions.has(req.params.id)) {
      sessions.set(req.params.id, {
        active: result.rows[0].sharing_active,
        location: null,
        history: [],
        createdAt: result.rows[0].created_at
      });
    }

    res.sendFile(__dirname + '/public/share.html');
  } catch (error) {
    console.error('Share page lookup failed:', error.message);
    res.sendStatus(500);
  }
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

app.get('/admin/api/sessions', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         rs.id,
         rs.sharing_active AS active,
         rs.created_at AS "createdAt",
         p.id AS "participantId",
         p.full_name AS "fullName",
         p.neighborhood,
         p.city,
         p.governorate,
         p.country,
         p.registered_at AS "registeredAt",
         p.data_consent AS "dataConsent",
         p.location_consent AS "locationConsent",
         p.location_sharing_active AS "participantSharingActive",
         p.last_location_at AS "lastLocationAt",
         (p.photo_data IS NOT NULL) AS "photoAvailable",
         CASE
           WHEN p.id IS NOT NULL THEN (
             SELECT json_build_object(
               'lat', h.latitude,
               'lng', h.longitude,
               'updatedAt', h.recorded_at
             )
             FROM location_history h
             WHERE h.participant_id = p.id
             ORDER BY h.recorded_at DESC
             LIMIT 1
           )
           ELSE (
             SELECT json_build_object(
               'lat', h.latitude,
               'lng', h.longitude,
               'updatedAt', h.recorded_at
             )
             FROM session_location_history h
             WHERE h.session_id = rs.id
             ORDER BY h.recorded_at DESC
             LIMIT 1
           )
         END AS location,
         CASE
           WHEN p.id IS NOT NULL THEN COALESCE((
             SELECT json_agg(
               json_build_array(points.latitude, points.longitude)
               ORDER BY points.recorded_at
             )
             FROM (
               SELECT latitude, longitude, recorded_at
               FROM location_history
               WHERE participant_id = p.id
               ORDER BY recorded_at DESC
               LIMIT 2000
             ) points
           ), '[]'::json)
           ELSE COALESCE((
             SELECT json_agg(
               json_build_array(points.latitude, points.longitude)
               ORDER BY points.recorded_at
             )
             FROM (
               SELECT latitude, longitude, recorded_at
               FROM session_location_history
               WHERE session_id = rs.id
               ORDER BY recorded_at DESC
               LIMIT 2000
             ) points
           ), '[]'::json)
         END AS history
       FROM raffle_sessions rs
       LEFT JOIN participants p ON p.session_id = rs.id
       ORDER BY rs.created_at DESC`
    );

    res.json(result.rows);
  } catch (error) {
    console.error('Loading admin sessions failed:', error.message);
    res.status(500).json({ error: 'تعذر تحميل بيانات المشاركين.' });
  }
});

app.get('/admin/api/participants/:id/photo', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'رقم المشارك غير صالح.' });
  }

  try {
    const result = await pool.query(
      `SELECT photo_data, photo_mime
       FROM participants
       WHERE id = $1`,
      [id]
    );

    if (!result.rowCount || !result.rows[0].photo_data) {
      return res.status(404).json({ error: 'الصورة غير موجودة.' });
    }

    const photo = result.rows[0];
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(photo.photo_mime)) {
      return res.status(415).json({ error: 'صيغة الصورة غير مدعومة.' });
    }

    res.set({
      'Content-Type': photo.photo_mime,
      'Content-Length': photo.photo_data.length,
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff'
    });

    res.send(photo.photo_data);
  } catch (error) {
    console.error('Loading participant photo failed:', error.message);
    res.status(500).json({ error: 'تعذر تحميل الصورة.' });
  }
});


io.on('connection', socket => {
  socket.on('join-admin', async data => {
    if (!verifyToken(socket.handshake.auth?.token)) return;
    if (!data || typeof data.id !== 'string' ||
        !/^[a-f0-9]{32}$/.test(data.id)) return;

    try {
      const result = await pool.query(
        'SELECT id FROM raffle_sessions WHERE id = $1',
        [data.id]
      );
      if (!result.rowCount) return;

      socket.join('admin-' + data.id);
    } catch (error) {
      console.error('Admin room join failed:', error.message);
    }
  });

  socket.on('consent-location', async (data, acknowledge) => {
    const reply = typeof acknowledge === 'function' ? acknowledge : () => {};

    try {
      if (!data || typeof data.id !== 'string' ||
          !/^[a-f0-9]{32}$/.test(data.id)) {
        return reply({ success: false, error: 'رابط المشاركة غير صالح.' });
      }

      const result = await pool.query(
        `UPDATE raffle_sessions
         SET location_consent = TRUE,
             location_consent_at = NOW(),
             sharing_active = TRUE,
             last_seen_at = NOW()
         WHERE id = $1
         RETURNING id, created_at`,
        [data.id]
      );

      if (!result.rowCount) {
        return reply({ success: false, error: 'رابط المشاركة غير موجود.' });
      }

      if (!sessions.has(data.id)) {
        sessions.set(data.id, {
          active: true,
          location: null,
          history: [],
          createdAt: result.rows[0].created_at
        });
      }

      socket.data.consentId = data.id;

      if (!locationSockets.has(data.id)) {
        locationSockets.set(data.id, new Set());
      }
      locationSockets.get(data.id).add(socket.id);
      socket.join('share-' + data.id);

      sessions.get(data.id).active = true;

      io.to('admin-' + data.id).emit('sharing-started');
      reply({ success: true });
    } catch (error) {
      console.error('Location consent failed:', error.message);
      reply({ success: false, error: 'تعذر تفعيل مشاركة الموقع.' });
    }
  });

  socket.on('location-update', async (data, acknowledge) => {
    const reply = typeof acknowledge === 'function'
      ? acknowledge
      : () => {};

    if (!data || socket.data.consentId !== data.id) {
      return reply({ success: false, error: 'الموافقة على الموقع غير مفعّلة.' });
    }

    const lat = Number(data.lat);
    const lng = Number(data.lng);

    if (!Number.isFinite(lat) || !Number.isFinite(lng) ||
        Math.abs(lat) > 90 || Math.abs(lng) > 180) {
      return reply({ success: false, error: 'إحداثيات الموقع غير صحيحة.' });
    }

    try {
      const session = await pool.query(
        `UPDATE raffle_sessions
         SET last_seen_at = NOW()
         WHERE id = $1
           AND location_consent = TRUE
           AND sharing_active = TRUE
         RETURNING id`,
        [data.id]
      );

      if (!session.rowCount) {
        return reply({ success: false, error: 'مشاركة الموقع متوقفة.' });
      }

      await pool.query(
        `INSERT INTO session_location_history
         (session_id, latitude, longitude)
         VALUES ($1, $2, $3)`,
        [data.id, lat, lng]
      );

      const participant = await pool.query(
        `UPDATE participants
         SET last_location_at = NOW(),
             location_consent = TRUE,
             location_sharing_active = TRUE
         WHERE session_id = $1
         RETURNING id`,
        [data.id]
      );

      if (participant.rowCount) {
        await pool.query(
          `INSERT INTO location_history
           (participant_id, latitude, longitude)
           VALUES ($1, $2, $3)`,
          [participant.rows[0].id, lat, lng]
        );
      }

      const location = {
        id: data.id,
        lat,
        lng,
        updatedAt: new Date().toISOString()
      };

      const current = sessions.get(data.id);
      if (current) {
        current.location = location;
        current.history.push([lat, lng]);
        if (current.history.length > 2000) current.history.shift();
      }

      io.to('admin-' + data.id).emit('location-update', location);

      reply({ success: true });
    } catch (error) {
      console.error('Location update failed:', error.message);
      reply({ success: false, error: 'تعذر حفظ الموقع في قاعدة البيانات.' });
    }
  });

  async function markSharingStopped(id) {
    try {
      await pool.query(
        `UPDATE raffle_sessions
         SET sharing_active = FALSE
         WHERE id = $1`,
        [id]
      );

      await pool.query(
        `UPDATE participants
         SET location_sharing_active = FALSE
         WHERE session_id = $1`,
        [id]
      );
    } catch (error) {
      console.error('Stopping location sharing failed:', error.message);
    }

    const current = sessions.get(id);
    if (current) current.active = false;

    io.to('admin-' + id).emit('sharing-stopped');
  }

  socket.on('stop-sharing', async id => {
    if (socket.data.consentId !== id) return;

    const activeSockets = locationSockets.get(id);

    if (activeSockets) {
      for (const socketId of activeSockets) {
        const connectedSocket = io.sockets.sockets.get(socketId);
        if (connectedSocket) {
          connectedSocket.data.consentId = null;
        }
      }
      locationSockets.delete(id);
    }

    io.to('share-' + id).emit('sharing-stopped');
    await markSharingStopped(id);
  });

  socket.on('disconnect', async () => {
    const id = socket.data.consentId;
    if (!id) return;

    socket.data.consentId = null;

    const activeSockets = locationSockets.get(id);
    if (!activeSockets) return;

    activeSockets.delete(socket.id);

    if (activeSockets.size === 0) {
      locationSockets.delete(id);
      await markSharingStopped(id);
    }
  });
});

initializeDatabase()
  .then(() => {
    server.listen(process.env.PORT || 3000, '0.0.0.0', () => {
      console.log('Abu Jannah server started.');
      console.log('Database initialized successfully.');

      if (!ADMIN_TOKEN) {
        console.log('Warning: ADMIN_TOKEN is not configured.');
      }
    });
  })
  .catch((error) => {
    console.error('Database initialization failed:', error.message);
    process.exit(1);
  });
