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

async function rotateTokenIfNeeded(session) {
  const now = Date.now();
  if (!session.current_token || !session.token_expires_at || now >= session.token_expires_at) {
    const newToken = crypto.randomBytes(16).toString('hex');
    const expiresAt = now + TOKEN_TTL_MS;
    const { error } = await supabase.from('sessions').update({ current_token: newToken, token_expires_at: expiresAt }).eq('id', session.id);
    if (error) throw new Error('Could not rotate session token');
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

app.get('/api/courses', auth('lecturer'), async (req, res) => {
  const { data, error } = await supabase.from('courses').select('*').eq('lecturer_id', req.user.id);
  if (error) return res.status(500).json({ error: 'Could not load courses' });
  res.json(data);
});

app.post('/api/courses', auth('lecturer'), async (req, res) => {
  const { code, title } = req.body;
  if (!code || !title) return res.status(400).json({ error: 'code and title are required' });

  const id = uuidv4();
  const { error } = await supabase.from('courses').insert({ id, code: code.trim().toUpperCase(), title: title.trim(), lecturer_id: req.user.id });
  if (error) return res.status(500).json({ error: 'Could not create course' });

  logAudit(req.user.id, 'lecturer', 'course_create', { course_id: id, code });
  res.status(201).json({ id, code: code.trim().toUpperCase(), title: title.trim() });
});

app.post('/api/sessions/start', auth('lecturer'), async (req, res) => {
  const { course_id } = req.body;
  const { data: course, error: courseError } = await supabase.from('courses').select('*').eq('id', course_id).eq('lecturer_id', req.user.id).maybeSingle();
  if (courseError) return res.status(500).json({ error: 'Could not load course' });
  if (!course) return res.status(404).json({ error: 'Course not found' });

  const id = uuidv4();
  const token = crypto.randomBytes(16).toString('hex');
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  const { error } = await supabase.from('sessions').insert({ id, course_id, lecturer_id: req.user.id, status: 'active', current_token: token, token_expires_at: expiresAt });
  if (error) return res.status(500).json({ error: 'Could not start session' });

  logAudit(req.user.id, 'lecturer', 'session_start', { session_id: id, course_id });
  res.json({ session_id: id, course_code: course.code, course_title: course.title });
});

app.post('/api/sessions/:id/end', auth('lecturer'), async (req, res) => {
  const { data: session, error: lookupError } = await supabase.from('sessions').select('*').eq('id', req.params.id).eq('lecturer_id', req.user.id).maybeSingle();
  if (lookupError) return res.status(500).json({ error: 'Could not load session' });
  if (!session) return res.status(404).json({ error: 'Session not found' });
  const { error } = await supabase.from('sessions').update({ status: 'ended', ended_at: new Date().toISOString() }).eq('id', session.id);
  if (error) return res.status(500).json({ error: 'Could not end session' });
  void logAudit(req.user.id, 'lecturer', 'session_end', { session_id: session.id });
  res.json({ ok: true });
});

// Lecturer polls this to get the current rotating QR (as data URL) + roster
app.get('/api/sessions/:id/qr', auth('lecturer'), async (req, res) => {
  const { data: session, error } = await supabase.from('sessions').select('*').eq('id', req.params.id).eq('lecturer_id', req.user.id).maybeSingle();
  if (error) return res.status(500).json({ error: 'Could not load session' });
  if (!session) return res.status(404).json({ error: 'Session not found' });
  if (session.status !== 'active') return res.status(400).json({ error: 'Session has ended' });

  const rotated = await rotateTokenIfNeeded(session);
  const qrPayload = JSON.stringify({ session_id: session.id, token: rotated.current_token });
  const qrDataUrl = await QRCode.toDataURL(qrPayload, { margin: 1, width: 300 });

  res.json({
    qr_data_url: qrDataUrl,
    expires_in_ms: Math.max(0, rotated.token_expires_at - Date.now()),
  });
});

app.get('/api/sessions/:id/roster', auth('lecturer'), async (req, res) => {
  const { data: session, error: sessionError } = await supabase.from('sessions').select('*').eq('id', req.params.id).eq('lecturer_id', req.user.id).maybeSingle();
  if (sessionError) return res.status(500).json({ error: 'Could not load session' });
  if (!session) return res.status(404).json({ error: 'Session not found' });
  const { data: rows, error } = await supabase.from('attendance_records')
    .select('id,status,flag_reason,checked_in_at,students(matric_no,name)').eq('session_id', session.id).order('checked_in_at');
  if (error) return res.status(500).json({ error: 'Could not load roster' });
  const roster = rows.map(row => ({ ...row, matric_no: row.students?.matric_no, name: row.students?.name, students: undefined }));

  res.json({ session_status: session.status, roster });
});

// Lecturer manual override (mark present/flagged manually — logged in audit trail)
app.get('/api/sessions/history', auth('lecturer'), async (req, res) => {
  const { data, error } = await supabase.from('sessions').select('id,status,started_at,ended_at,courses(code,title),attendance_records(status)').eq('lecturer_id', req.user.id).order('started_at', { ascending: false });
  if (error) return res.status(500).json({ error: 'Could not load session history' });
  res.json(data.map(session => ({ id: session.id, status: session.status, started_at: session.started_at, ended_at: session.ended_at, course_code: session.courses?.code, course_title: session.courses?.title, present_count: session.attendance_records.filter(r => r.status === 'present').length, flagged_count: session.attendance_records.filter(r => r.status === 'flagged').length })));
});

app.get('/api/sessions/daily-report', auth('lecturer'), async (req, res) => {
  const date = String(req.query.date || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return res.status(400).json({ error: 'Provide a report date in YYYY-MM-DD format' });
  }

  const { data, error } = await supabase.from('sessions').select('id,status,started_at,ended_at,courses(code,title),attendance_records(status,checked_in_at,students(matric_no,name))').eq('lecturer_id', req.user.id).gte('started_at', `${date}T00:00:00.000Z`).lt('started_at', `${date}T23:59:59.999Z`).order('started_at');
  if (error) return res.status(500).json({ error: 'Could not load report data' });
  const reportSessions = data.map(session => ({ id: session.id, status: session.status, started_at: session.started_at, ended_at: session.ended_at, course_code: session.courses?.code, course_title: session.courses?.title, records: session.attendance_records.map(record => ({ ...record, matric_no: record.students?.matric_no, name: record.students?.name })) }));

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

app.post('/api/sessions/:id/override', auth('lecturer'), async (req, res) => {
  const { student_matric_no, status } = req.body;
  const { data: session } = await supabase.from('sessions').select('*').eq('id', req.params.id).eq('lecturer_id', req.user.id).maybeSingle();
  if (!session) return res.status(404).json({ error: 'Session not found' });

  const { data: student } = await supabase.from('students').select('*').eq('matric_no', student_matric_no).maybeSingle();
  if (!student) return res.status(404).json({ error: 'Student not found' });

  const { data: existing } = await supabase.from('attendance_records').select('*').eq('session_id', session.id).eq('student_id', student.id).maybeSingle();
  if (existing) {
    await supabase.from('attendance_records').update({ status, flag_reason: 'lecturer_override' }).eq('id', existing.id);
  } else {
    await supabase.from('attendance_records').insert({ id: uuidv4(), session_id: session.id, student_id: student.id, method: 'manual_override', status, flag_reason: 'lecturer_override' });
  }
  void logAudit(req.user.id, 'lecturer', 'manual_override', { session_id: session.id, student_matric_no, status });
  res.json({ ok: true });
});

// ---------- student routes ----------
app.get('/api/students/me/attendance', auth('student'), async (req, res) => {
  const { data, error } = await supabase.from('attendance_records')
    .select('checked_in_at,status,sessions(courses(code,title))').eq('student_id', req.user.id).order('checked_in_at', { ascending: false });
  if (error) return res.status(500).json({ error: 'Could not load attendance' });
  const rows = data.map(row => ({ checked_in_at: row.checked_in_at, status: row.status, code: row.sessions?.courses?.code, title: row.sessions?.courses?.title }));
  res.json(rows);
});

app.post('/api/checkin', auth('student'), async (req, res) => {
  const { session_id, token, device_id } = req.body;
  if (!session_id || !token || !device_id) {
    return res.status(400).json({ error: 'session_id, token, device_id required' });
  }

  const { data: session, error: sessionError } = await supabase.from('sessions').select('*').eq('id', session_id).maybeSingle();
  if (sessionError) return res.status(500).json({ error: 'Could not load session' });
  if (!session || session.status !== 'active') {
    return res.status(400).json({ error: 'Session not active' });
  }
  if (Date.now() > session.token_expires_at || token !== session.current_token) {
    return res.status(400).json({ error: 'QR code expired — ask lecturer to refresh and rescan' });
  }

  const { data: student, error: studentError } = await supabase.from('students').select('*').eq('id', req.user.id).maybeSingle();
  if (studentError || !student) return res.status(500).json({ error: 'Could not load student account' });
  const incomingHash = hashDevice(device_id);

  // Device binding: first check-in ever binds the device to this account.
  // Later check-ins from a different device are flagged, not silently allowed.
  let status = 'present';
  let flagReason = null;

  if (!student.device_id_hash) {
    const { error } = await supabase.from('students').update({ device_id_hash: incomingHash, device_bound_at: new Date().toISOString() }).eq('id', student.id);
    if (error) return res.status(500).json({ error: 'Could not bind device' });
  } else if (student.device_id_hash !== incomingHash) {
    status = 'flagged';
    flagReason = 'device_mismatch';
  }

  const { error: recordError } = await supabase.from('attendance_records').insert({ id: uuidv4(), session_id, student_id: student.id, method: 'qr_device_bind', device_id_hash: incomingHash, status, flag_reason: flagReason });
  if (recordError) return res.status(recordError.code === '23505' ? 409 : 500).json({ error: recordError.code === '23505' ? 'Already checked in for this session' : 'Could not record attendance' });

  void logAudit(student.id, 'student', 'checkin', { session_id, status, flagReason });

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
app.get('/api/courses/:id/active-session', auth('student'), async (req, res) => {
  const { data: session, error } = await supabase.from('sessions').select('id').eq('course_id', req.params.id).eq('status', 'active').order('started_at', { ascending: false }).limit(1).maybeSingle();
  if (error) return res.status(500).json({ error: 'Could not load active session' });
  res.json({ session_id: session ? session.id : null });
});

app.get('/api/courses/all', auth('student'), async (req, res) => {
  const { data, error } = await supabase.from('courses').select('id,code,title').order('code');
  if (error) return res.status(500).json({ error: 'Could not load courses' });
  res.json(data);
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
