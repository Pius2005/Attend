require('dotenv').config();
const express = require('express');
const cors = require('cors');
const https = require('https');
const fs = require('fs');
const path = require('path');
const PDFDocument = require('pdfkit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const supabase = require('./supabase');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const JWT_SECRET = process.env.JWT_SECRET;
const LECTURER_INVITE_CODE = process.env.LECTURER_INVITE_CODE;
const TOKEN_TTL_MS = 15000; // rotating QR token lifetime: 15 seconds

if (!JWT_SECRET) {
  console.error('Missing JWT_SECRET. Set it in a .env file (see .env.example) before starting the server.');
  process.exit(1);
}
if (!LECTURER_INVITE_CODE) {
  console.error('Missing LECTURER_INVITE_CODE. Set it in a .env file (see .env.example) before starting the server.');
  process.exit(1);
}

// ---------- helpers ----------
function sign(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '12h' });
}

function auth(requiredRole) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Missing token' });
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      if (requiredRole && decoded.role !== requiredRole) {
        return res.status(403).json({ error: 'Wrong role for this action' });
      }
      req.user = decoded;
      next();
    } catch (e) {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
  };
}

function hashDevice(deviceId) {
  return crypto.createHash('sha256').update(deviceId).digest('hex');
}

async function logAudit(actorId, actorRole, action, details) {
  const { error } = await supabase.from('audit_log').insert({
    id: uuidv4(), actor_id: actorId, actor_role: actorRole, action, details: details || {}
  });
  if (error) console.error('Audit logging failed:', error.message);
}

function rotateTokenIfNeeded(session) {
  const now = Date.now();
  if (!session.current_token || !session.token_expires_at || now >= session.token_expires_at) {
    const newToken = crypto.randomBytes(16).toString('hex');
    const expiresAt = now + TOKEN_TTL_MS;
    db.prepare('UPDATE sessions SET current_token = ?, token_expires_at = ? WHERE id = ?')
      .run(newToken, expiresAt, session.id);
    return { current_token: newToken, token_expires_at: expiresAt };
  }
  return { current_token: session.current_token, token_expires_at: session.token_expires_at };
}

// ---------- validation helpers ----------
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function badPassword(pw) {
  return !pw || pw.length < 8;
}

// ---------- signup routes ----------
app.post('/api/auth/register/student', async (req, res) => {
  const { matric_no, name, email, password } = req.body;
  if (!matric_no || !name || !email || !password) {
    return res.status(400).json({ error: 'matric_no, name, email, and password are all required' });
  }
  if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Enter a valid email address' });
  if (badPassword(password)) return res.status(400).json({ error: 'Password must be at least 8 characters' });

  const normalizedEmail = email.trim().toLowerCase();
  const { data: existing, error: lookupError } = await supabase.from('students')
    .select('id').or(`email.eq.${normalizedEmail},matric_no.eq.${matric_no.trim()}`).limit(1);
  if (lookupError) return res.status(500).json({ error: 'Database lookup failed' });
  if (existing?.length) return res.status(409).json({ error: 'An account with that email or matric number already exists' });

  const id = uuidv4();
  const { error: insertError } = await supabase.from('students').insert({
    id, matric_no: matric_no.trim(), name: name.trim(), email: normalizedEmail, password_hash: bcrypt.hashSync(password, 10)
  });
  if (insertError) return res.status(409).json({ error: 'An account with that email or matric number already exists' });

  void logAudit(id, 'student', 'signup', { email: normalizedEmail, matric_no });
  const token = sign({ id, role: 'student', name, email });
  res.status(201).json({ token, user: { id, name, email, matric_no } });
});

app.post('/api/auth/register/lecturer', async (req, res) => {
  const { name, email, password, invite_code } = req.body;
  if (!name || !email || !password || !invite_code) {
    return res.status(400).json({ error: 'name, email, password, and invite_code are all required' });
  }
  if (invite_code !== LECTURER_INVITE_CODE) {
    return res.status(403).json({ error: 'Invalid staff invite code' });
  }
  if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Enter a valid email address' });
  if (badPassword(password)) return res.status(400).json({ error: 'Password must be at least 8 characters' });

  const normalizedEmail = email.trim().toLowerCase();
  const { data: existing, error: lookupError } = await supabase.from('lecturers').select('id').eq('email', normalizedEmail).limit(1);
  if (lookupError) return res.status(500).json({ error: 'Database lookup failed' });
  if (existing?.length) return res.status(409).json({ error: 'An account with that email already exists' });

  const id = uuidv4();
  const { error: insertError } = await supabase.from('lecturers').insert({
    id, name: name.trim(), email: normalizedEmail, password_hash: bcrypt.hashSync(password, 10)
  });
  if (insertError) return res.status(409).json({ error: 'An account with that email already exists' });

  void logAudit(id, 'lecturer', 'signup', { email: normalizedEmail });
  const token = sign({ id, role: 'lecturer', name, email });
  res.status(201).json({ token, user: { id, name, email } });
});

// ---------- auth routes ----------
app.post('/api/auth/login', async (req, res) => {
  const { email, password, role } = req.body;
  if (!email || !password || !role) return res.status(400).json({ error: 'email, password, role required' });

  if (!['student', 'lecturer', 'admin'].includes(role)) {
    return res.status(400).json({ error: 'Invalid account role' });
  }
  const table = role === 'lecturer' ? 'lecturers' : role === 'admin' ? 'administrators' : 'students';
  const { data: user, error } = await supabase.from(table).select('*').eq('email', email.trim().toLowerCase()).maybeSingle();
  if (error) return res.status(500).json({ error: 'Database lookup failed' });
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const token = sign({ id: user.id, role, name: user.name, email: user.email });
  res.json({
    token,
    user: { id: user.id, name: user.name, email: user.email, matric_no: user.matric_no || null }
  });
});

// ---------- lecturer routes ----------
app.get('/api/admin/overview', auth('admin'), async (req, res) => {
  const [lecturers, courses, sessions, records] = await Promise.all([
    supabase.from('lecturers').select('id,name,email,created_at').order('name'),
    supabase.from('courses').select('*').order('code'),
    supabase.from('sessions').select('*').order('started_at', { ascending: false }),
    supabase.from('attendance_records').select('*').order('checked_in_at', { ascending: false })
  ]);
  const error = lecturers.error || courses.error || sessions.error || records.error;
  if (error) return res.status(500).json({ error: 'Could not load administrator overview' });
  res.json({ lecturers: lecturers.data, courses: courses.data, sessions: sessions.data, attendance: records.data });
});

app.get('/api/admin/attendance.csv', auth('admin'), async (req, res) => {
  const { data: records, error } = await supabase.from('attendance_records')
    .select('status,flag_reason,checked_in_at,students(name,matric_no),sessions(courses(code,title,lecturers(name,email)))')
    .order('checked_in_at', { ascending: false });
  if (error) return res.status(500).json({ error: 'Could not export attendance' });
  const esc = value => `"${String(value ?? '').replace(/"/g, '""')}"`;
  const rows = ['Lecturer,Email,Course code,Course title,Student,Matric number,Status,Flag reason,Checked in'];
  records.forEach(record => rows.push([
    record.sessions?.courses?.lecturers?.name, record.sessions?.courses?.lecturers?.email,
    record.sessions?.courses?.code, record.sessions?.courses?.title, record.students?.name,
    record.students?.matric_no, record.status, record.flag_reason, record.checked_in_at
  ].map(esc).join(',')));
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="attend-all-attendance.csv"');
  res.send(rows.join('\n'));
});

app.get('/api/courses', auth('lecturer'), (req, res) => {
  const courses = db.prepare('SELECT * FROM courses WHERE lecturer_id = ?').all(req.user.id);
  res.json(courses);
});

app.post('/api/courses', auth('lecturer'), (req, res) => {
  const { code, title } = req.body;
  if (!code || !title) return res.status(400).json({ error: 'code and title are required' });

  const id = uuidv4();
  db.prepare('INSERT INTO courses (id, code, title, lecturer_id) VALUES (?, ?, ?, ?)')
    .run(id, code.trim().toUpperCase(), title.trim(), req.user.id);

  logAudit(req.user.id, 'lecturer', 'course_create', { course_id: id, code });
  res.status(201).json({ id, code: code.trim().toUpperCase(), title: title.trim() });
});

app.post('/api/sessions/start', auth('lecturer'), (req, res) => {
  const { course_id } = req.body;
  const course = db.prepare('SELECT * FROM courses WHERE id = ? AND lecturer_id = ?').get(course_id, req.user.id);
  if (!course) return res.status(404).json({ error: 'Course not found' });

  const id = uuidv4();
  const token = crypto.randomBytes(16).toString('hex');
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  db.prepare('INSERT INTO sessions (id, course_id, lecturer_id, status, current_token, token_expires_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(id, course_id, req.user.id, 'active', token, expiresAt);

  logAudit(req.user.id, 'lecturer', 'session_start', { session_id: id, course_id });
  res.json({ session_id: id, course_code: course.code, course_title: course.title });
});

app.post('/api/sessions/:id/end', auth('lecturer'), (req, res) => {
  const session = db.prepare('SELECT * FROM sessions WHERE id = ? AND lecturer_id = ?').get(req.params.id, req.user.id);
  if (!session) return res.status(404).json({ error: 'Session not found' });
  db.prepare("UPDATE sessions SET status = 'ended', ended_at = CURRENT_TIMESTAMP WHERE id = ?").run(session.id);
  logAudit(req.user.id, 'lecturer', 'session_end', { session_id: session.id });
  res.json({ ok: true });
});

// Lecturer polls this to get the current rotating QR (as data URL) + roster
app.get('/api/sessions/:id/qr', auth('lecturer'), async (req, res) => {
  const session = db.prepare('SELECT * FROM sessions WHERE id = ? AND lecturer_id = ?').get(req.params.id, req.user.id);
  if (!session) return res.status(404).json({ error: 'Session not found' });
  if (session.status !== 'active') return res.status(400).json({ error: 'Session has ended' });

  const rotated = rotateTokenIfNeeded(session);
  const qrPayload = JSON.stringify({ session_id: session.id, token: rotated.current_token });
  const qrDataUrl = await QRCode.toDataURL(qrPayload, { margin: 1, width: 300 });

  res.json({
    qr_data_url: qrDataUrl,
    expires_in_ms: Math.max(0, rotated.token_expires_at - Date.now()),
  });
});

app.get('/api/sessions/:id/roster', auth('lecturer'), (req, res) => {
  const session = db.prepare('SELECT * FROM sessions WHERE id = ? AND lecturer_id = ?').get(req.params.id, req.user.id);
  if (!session) return res.status(404).json({ error: 'Session not found' });

  const roster = db.prepare(`
    SELECT ar.id, s.matric_no, s.name, ar.status, ar.flag_reason, ar.checked_in_at
    FROM attendance_records ar JOIN students s ON s.id = ar.student_id
    WHERE ar.session_id = ? ORDER BY ar.checked_in_at ASC
  `).all(session.id);

  res.json({ session_status: session.status, roster });
});

// Lecturer manual override (mark present/flagged manually — logged in audit trail)
app.get('/api/sessions/history', auth('lecturer'), (req, res) => {
  const sessions = db.prepare(`
    SELECT
      se.id,
      se.status,
      se.started_at,
      se.ended_at,
      c.code AS course_code,
      c.title AS course_title,
      COALESCE(SUM(CASE WHEN ar.status = 'present' THEN 1 ELSE 0 END), 0) AS present_count,
      COALESCE(SUM(CASE WHEN ar.status = 'flagged' THEN 1 ELSE 0 END), 0) AS flagged_count
    FROM sessions se
    JOIN courses c ON c.id = se.course_id
    LEFT JOIN attendance_records ar ON ar.session_id = se.id
    WHERE se.lecturer_id = ?
    GROUP BY se.id
    ORDER BY se.started_at DESC
  `).all(req.user.id);

  res.json(sessions);
});

app.get('/api/sessions/daily-report', auth('lecturer'), (req, res) => {
  const date = String(req.query.date || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return res.status(400).json({ error: 'Provide a report date in YYYY-MM-DD format' });
  }

  const sessions = db.prepare(`
    SELECT se.id, se.status, se.started_at, se.ended_at, c.code AS course_code, c.title AS course_title
    FROM sessions se
    JOIN courses c ON c.id = se.course_id
    WHERE se.lecturer_id = ? AND date(se.started_at) = ?
    ORDER BY se.started_at ASC
  `).all(req.user.id, date);

  const recordsBySession = db.prepare(`
    SELECT s.matric_no, s.name, ar.status, ar.checked_in_at
    FROM attendance_records ar
    JOIN students s ON s.id = ar.student_id
    WHERE ar.session_id = ?
    ORDER BY ar.checked_in_at ASC
  `);

  const reportSessions = sessions.map(session => ({
    ...session,
    records: recordsBySession.all(session.id)
  }));

  const formatTime = (timestamp) => timestamp
    ? new Date(`${timestamp}Z`).toLocaleString('en-NG', { timeZone: 'Africa/Lagos' })
    : 'Not ended';
  const totalPresent = reportSessions.reduce((total, session) =>
    total + session.records.filter(record => record.status === 'present').length, 0);
  const totalFlagged = reportSessions.reduce((total, session) =>
    total + session.records.filter(record => record.status === 'flagged').length, 0);

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="attend-report-${date}.pdf"`);

  const doc = new PDFDocument({ size: 'A4', margin: 42, bufferPages: true });
  doc.info.Title = `Attend daily report - ${date}`;
  doc.pipe(res);

  const pageWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
  const left = doc.page.margins.left;
  const bottom = doc.page.height - doc.page.margins.bottom;

  function reportHeader(continued = false) {
    doc.fillColor('#121212').font('Helvetica-Bold').fontSize(20).text('ATTEND', left, 42);
    doc.fillColor('#444444').font('Helvetica').fontSize(10).text('Daily attendance report', left, 68);
    doc.fillColor('#121212').font('Helvetica-Bold').fontSize(13).text(date, left, 96);
    doc.font('Helvetica').fontSize(9).fillColor('#555555')
      .text(`${reportSessions.length} session(s) - ${totalPresent} present - ${totalFlagged} flagged`, left, 115);
    if (continued) doc.text('Continued', left + pageWidth - 52, 115, { width: 52, align: 'right' });
    doc.moveTo(left, 136).lineTo(left + pageWidth, 136).strokeColor('#D6D6D6').stroke();
    return 154;
  }

  function sessionTableHeader(y) {
    const headers = [['Matric no.', left], ['Student', left + 112], ['Status', left + 296], ['Checked in', left + 376]];
    doc.font('Helvetica-Bold').fontSize(8).fillColor('#555555');
    headers.forEach(([label, x]) => doc.text(label, x, y));
    doc.moveTo(left, y + 13).lineTo(left + pageWidth, y + 13).strokeColor('#D6D6D6').stroke();
    return y + 20;
  }

  let y = reportHeader();
  if (reportSessions.length === 0) {
    doc.font('Helvetica').fontSize(11).fillColor('#444444').text('No sessions were recorded for this date.', left, y);
  }

  for (const session of reportSessions) {
    if (y > bottom - 100) {
      doc.addPage();
      y = reportHeader(true);
    }
    doc.font('Helvetica-Bold').fontSize(12).fillColor('#121212')
      .text(`${session.course_code} - ${session.course_title}`, left, y);
    y += 17;
    doc.font('Helvetica').fontSize(8.5).fillColor('#555555')
      .text(`Started: ${formatTime(session.started_at)}   Ended: ${formatTime(session.ended_at)}   Status: ${session.status}`, left, y);
    y += 18;
    y = sessionTableHeader(y);

    if (session.records.length === 0) {
      doc.font('Helvetica-Oblique').fontSize(9).fillColor('#666666').text('No attendance records.', left, y);
      y += 20;
    }

    for (const record of session.records) {
      if (y > bottom - 32) {
        doc.addPage();
        y = reportHeader(true);
        doc.font('Helvetica-Bold').fontSize(11).fillColor('#121212').text(`${session.course_code} - continued`, left, y);
        y = sessionTableHeader(y + 17);
      }
      doc.font('Helvetica').fontSize(8.5).fillColor('#222222');
      doc.text(record.matric_no, left, y, { width: 104, ellipsis: true });
      doc.text(record.name, left + 112, y, { width: 176, ellipsis: true });
      doc.text(record.status, left + 296, y, { width: 72, ellipsis: true });
      doc.text(formatTime(record.checked_in_at), left + 376, y, { width: 140, ellipsis: true });
      y += 16;
    }
    y += 14;
  }

  const pageCount = doc.bufferedPageRange().count;
  for (let page = 0; page < pageCount; page += 1) {
    doc.switchToPage(page);
    doc.font('Helvetica').fontSize(8).fillColor('#777777')
      .text(`Generated by Attend - Page ${page + 1} of ${pageCount}`, left, bottom + 12, { width: pageWidth, align: 'center' });
  }
  doc.end();
});

app.post('/api/sessions/:id/override', auth('lecturer'), (req, res) => {
  const { student_matric_no, status } = req.body;
  const session = db.prepare('SELECT * FROM sessions WHERE id = ? AND lecturer_id = ?').get(req.params.id, req.user.id);
  if (!session) return res.status(404).json({ error: 'Session not found' });

  const student = db.prepare('SELECT * FROM students WHERE matric_no = ?').get(student_matric_no);
  if (!student) return res.status(404).json({ error: 'Student not found' });

  const existing = db.prepare('SELECT * FROM attendance_records WHERE session_id = ? AND student_id = ?').get(session.id, student.id);
  if (existing) {
    db.prepare('UPDATE attendance_records SET status = ?, flag_reason = ? WHERE id = ?')
      .run(status, 'lecturer_override', existing.id);
  } else {
    db.prepare(`INSERT INTO attendance_records (id, session_id, student_id, method, status, flag_reason)
      VALUES (?, ?, ?, 'manual_override', ?, 'lecturer_override')`)
      .run(uuidv4(), session.id, student.id, status);
  }
  logAudit(req.user.id, 'lecturer', 'manual_override', { session_id: session.id, student_matric_no, status });
  res.json({ ok: true });
});

// ---------- student routes ----------
app.get('/api/students/me/attendance', auth('student'), (req, res) => {
  const rows = db.prepare(`
    SELECT ar.checked_in_at, ar.status, c.code, c.title
    FROM attendance_records ar
    JOIN sessions se ON se.id = ar.session_id
    JOIN courses c ON c.id = se.course_id
    WHERE ar.student_id = ?
    ORDER BY ar.checked_in_at DESC
  `).all(req.user.id);
  res.json(rows);
});

app.post('/api/checkin', auth('student'), (req, res) => {
  const { session_id, token, device_id } = req.body;
  if (!session_id || !token || !device_id) {
    return res.status(400).json({ error: 'session_id, token, device_id required' });
  }

  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(session_id);
  if (!session || session.status !== 'active') {
    return res.status(400).json({ error: 'Session not active' });
  }
  if (Date.now() > session.token_expires_at || token !== session.current_token) {
    return res.status(400).json({ error: 'QR code expired — ask lecturer to refresh and rescan' });
  }

  const student = db.prepare('SELECT * FROM students WHERE id = ?').get(req.user.id);
  const incomingHash = hashDevice(device_id);

  // Device binding: first check-in ever binds the device to this account.
  // Later check-ins from a different device are flagged, not silently allowed.
  let status = 'present';
  let flagReason = null;

  if (!student.device_id_hash) {
    db.prepare('UPDATE students SET device_id_hash = ?, device_bound_at = CURRENT_TIMESTAMP WHERE id = ?')
      .run(incomingHash, student.id);
  } else if (student.device_id_hash !== incomingHash) {
    status = 'flagged';
    flagReason = 'device_mismatch';
  }

  try {
    db.prepare(`INSERT INTO attendance_records (id, session_id, student_id, method, device_id_hash, status, flag_reason)
      VALUES (?, ?, ?, 'qr_device_bind', ?, ?, ?)`)
      .run(uuidv4(), session_id, student.id, incomingHash, status, flagReason);
  } catch (e) {
    if (String(e).includes('UNIQUE')) {
      return res.status(409).json({ error: 'Already checked in for this session' });
    }
    throw e;
  }

  logAudit(student.id, 'student', 'checkin', { session_id, status, flagReason });

  if (status === 'flagged') {
    return res.status(200).json({
      ok: true,
      status: 'flagged',
      message: 'Checked in, but from an unrecognized device. This has been flagged for your lecturer to review.'
    });
  }
  res.json({ ok: true, status: 'present', message: 'Attendance recorded.' });
});

// Active session lookup for a course (student convenience — still requires scanning the QR to actually check in)
app.get('/api/courses/:id/active-session', auth('student'), (req, res) => {
  const session = db.prepare("SELECT id FROM sessions WHERE course_id = ? AND status = 'active' ORDER BY started_at DESC LIMIT 1").get(req.params.id);
  res.json({ session_id: session ? session.id : null });
});

app.get('/api/courses/all', auth('student'), (req, res) => {
  res.json(db.prepare('SELECT id, code, title FROM courses').all());
});

const PORT = process.env.PORT || 3001;
const HOST = process.env.HOST || '0.0.0.0';
const HTTPS_PORT = process.env.HTTPS_PORT || 3443;
const TLS_PFX_PATH = process.env.TLS_PFX_PATH;
const TLS_PFX_PASSPHRASE = process.env.TLS_PFX_PASSPHRASE;

function logNetworkAddress(protocol, port) {
  console.log(`Attend server running on ${protocol}://${HOST}:${port}`);
  console.log('For another device on the same network, use this computer\'s LAN IP address instead of localhost.');
}

if (TLS_PFX_PATH && TLS_PFX_PASSPHRASE) {
  const tlsOptions = {
    pfx: fs.readFileSync(path.resolve(__dirname, TLS_PFX_PATH)),
    passphrase: TLS_PFX_PASSPHRASE
  };

  https.createServer(tlsOptions, app).listen(HTTPS_PORT, HOST, () => {
    logNetworkAddress('https', HTTPS_PORT);
  });

  const redirectApp = express();
  redirectApp.use((req, res) => {
    const requestHost = (req.headers.host || 'localhost').replace(/:\d+$/, '');
    res.redirect(307, `https://${requestHost}:${HTTPS_PORT}${req.originalUrl}`);
  });
  redirectApp.listen(PORT, HOST, () => {
    console.log(`HTTP requests on port ${PORT} redirect to HTTPS.`);
  });
} else {
  app.listen(PORT, HOST, () => {
    logNetworkAddress('http', PORT);
    console.log('Camera access on phones requires HTTPS. Configure TLS_PFX_PATH and TLS_PFX_PASSPHRASE to enable it.');
  });
}
