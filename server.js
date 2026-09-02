require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');
const db = require('./supabase');

const app = express();
const port = process.env.PORT || 3001;
const jwtSecret = process.env.JWT_SECRET;
const inviteCode = process.env.LECTURER_INVITE_CODE;
if (!jwtSecret || !inviteCode) throw new Error('JWT_SECRET and LECTURER_INVITE_CODE are required.');
app.use(cors()); app.use(express.json()); app.use(express.static('public'));

const sign = user => jwt.sign({ id: user.id, role: user.role, name: user.name, email: user.email }, jwtSecret, { expiresIn: '12h' });
const auth = role => (req, res, next) => { try { const token = (req.headers.authorization || '').replace('Bearer ', ''); const user = jwt.verify(token, jwtSecret); if (role && user.role !== role) return res.status(403).json({ error: 'Forbidden' }); req.user = user; next(); } catch { res.status(401).json({ error: 'Unauthorized' }); } };
const fail = (res, error) => error && res.status(500).json({ error: error.message });

app.get('/api/health', async (req, res) => { const { error } = await db.from('students').select('id', { head: true }); if (error) return fail(res, error); res.json({ ok: true }); });
app.post('/api/auth/register/:role', async (req, res) => {
  const { role } = req.params; const { name, email, password, matric_no, invite_code } = req.body;
  if (!['student', 'lecturer'].includes(role) || !name || !email || !password || (role === 'student' && !matric_no)) return res.status(400).json({ error: 'Missing required fields' });
  if (role === 'lecturer' && invite_code !== inviteCode) return res.status(403).json({ error: 'Invalid lecturer invite code' });
  const table = role === 'student' ? 'students' : 'lecturers'; const normalized = email.trim().toLowerCase();
  const { data: existing, error: lookup } = await db.from(table).select('id').eq('email', normalized).maybeSingle(); if (lookup) return fail(res, lookup); if (existing) return res.status(409).json({ error: 'Email already registered' });
  const user = { id: uuidv4(), name: name.trim(), email: normalized, password_hash: bcrypt.hashSync(password, 12) }; if (role === 'student') user.matric_no = matric_no.trim();
  const { error } = await db.from(table).insert(user); if (error) return fail(res, error); res.status(201).json({ token: sign({ ...user, role }), user: { id: user.id, name: user.name, email: user.email, role } });
});
app.post('/api/auth/login', async (req, res) => {
  const { email, password, role } = req.body; if (!email || !password || !['student','lecturer','admin'].includes(role)) return res.status(400).json({ error: 'Invalid login request' });
  const table = role === 'admin' ? 'administrators' : `${role}s`; const { data: user, error } = await db.from(table).select('*').eq('email', email.trim().toLowerCase()).maybeSingle(); if (error) return fail(res, error); if (!user || !bcrypt.compareSync(password, user.password_hash)) return res.status(401).json({ error: 'Invalid credentials' });
  res.json({ token: sign({ ...user, role }), user: { id: user.id, name: user.name, email: user.email, role } });
});
app.get('/api/courses', auth('lecturer'), async (req,res) => { const { data, error } = await db.from('courses').select('*').eq('lecturer_id', req.user.id); if (error) return fail(res,error); res.json(data); });
app.post('/api/courses', auth('lecturer'), async (req,res) => { const { code, title } = req.body; if (!code || !title) return res.status(400).json({error:'code and title are required'}); const course={id:uuidv4(),code:code.trim().toUpperCase(),title:title.trim(),lecturer_id:req.user.id}; const {error}=await db.from('courses').insert(course); if(error)return fail(res,error);res.status(201).json(course); });
app.post('/api/sessions', auth('lecturer'), async (req,res) => { const { course_id }=req.body; const {data:course}=await db.from('courses').select('*').eq('id',course_id).eq('lecturer_id',req.user.id).maybeSingle();if(!course)return res.status(404).json({error:'Course not found'});const session={id:uuidv4(),course_id,lecturer_id:req.user.id,status:'active',current_token:crypto.randomBytes(16).toString('hex'),token_expires_at:Date.now()+15000};const {error}=await db.from('sessions').insert(session);if(error)return fail(res,error);res.status(201).json(session); });
app.post('/api/sessions/:id/end', auth('lecturer'), async (req,res) => { const { data, error } = await db.from('sessions').update({ status:'ended', ended_at:new Date().toISOString() }).eq('id',req.params.id).eq('lecturer_id',req.user.id).select().maybeSingle(); if(error)return fail(res,error);if(!data)return res.status(404).json({error:'Session not found'});res.json({ok:true}); });
app.post('/api/checkin', auth('student'), async (req,res) => { const { session_id, token }=req.body; if(!session_id||!token)return res.status(400).json({error:'session_id and token are required'});const {data:session,error:sessionError}=await db.from('sessions').select('*').eq('id',session_id).maybeSingle();if(sessionError)return fail(res,sessionError);if(!session||session.status!=='active'||Date.now()>session.token_expires_at||token!==session.current_token)return res.status(400).json({error:'Invalid or expired session QR'});const {error}=await db.from('attendance_records').insert({id:uuidv4(),session_id,student_id:req.user.id,status:'present'});if(error)return res.status(error.code==='23505'?409:500).json({error:error.code==='23505'?'Already checked in':'Could not record attendance'});res.json({ok:true,status:'present'}); });
app.get('/api/students/me/attendance', auth('student'), async (req,res) => { const {data,error}=await db.from('attendance_records').select('status,checked_in_at,sessions(courses(code,title))').eq('student_id',req.user.id).order('checked_in_at',{ascending:false});if(error)return fail(res,error);res.json(data.map(x=>({status:x.status,checked_in_at:x.checked_in_at,code:x.sessions?.courses?.code,title:x.sessions?.courses?.title}))); });
app.get('/api/admin/overview', auth('admin'), async (req,res) => { const [lecturers,courses,sessions,attendance]=await Promise.all(['lecturers','courses','sessions','attendance_records'].map(table=>db.from(table).select('*')));const error=lecturers.error||courses.error||sessions.error||attendance.error;if(error)return fail(res,error);res.json({lecturers:lecturers.data,courses:courses.data,sessions:sessions.data,attendance:attendance.data}); });
app.get('/api/admin/attendance.csv', auth('admin'), async (req,res) => { const {data,error}=await db.from('attendance_records').select('status,checked_in_at,students(name,matric_no),sessions(courses(code,title,lecturers(name,email)))').order('checked_in_at',{ascending:false});if(error)return fail(res,error);const cell=v=>`"${String(v||'').replace(/"/g,'""')}"`;const csv=['Lecturer,Email,Course,Title,Student,Matric,Status,Checked in',...data.map(r=>[r.sessions?.courses?.lecturers?.name,r.sessions?.courses?.lecturers?.email,r.sessions?.courses?.code,r.sessions?.courses?.title,r.students?.name,r.students?.matric_no,r.status,r.checked_in_at].map(cell).join(','))].join('\n');res.type('text/csv').attachment('attend-attendance.csv').send(csv); });
app.listen(port, () => console.log(`ATTEND API running on port ${port}`));
