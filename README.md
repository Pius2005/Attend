# Attend — Secure Student Attendance System (No GPS)

Proof of presence via rotating QR codes + per-student device binding — no location
data is ever requested or stored. Real signup for both roles — no demo/hardcoded
accounts.

## Setup

```
npm install
cp .env.example .env
```

Open `.env` and fill in:

- `JWT_SECRET` — a long random string that signs login sessions.
  Generate one: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
- `LECTURER_INVITE_CODE` — a code you make up and hand out to real lecturers/staff.
  Anyone with this code can register a lecturer account and start attendance
  sessions, so keep it out of anything public (don't put it in a shared repo,
  group chat, etc.).

The server refuses to start if either is missing — there's no fallback secret.

```
npm start          # -> http://localhost:3001
```

### Accessing Attend from another device

`localhost` works only on the computer running the server. To sign in from a
phone or another computer on the same Wi-Fi/LAN, open the server computer's
LAN address instead, for example `http://192.168.1.25:3001`. If it cannot be
reached, allow Node.js (or inbound TCP port 3001) through that computer's
firewall. The server listens on all network interfaces by default; set `HOST`
in `.env` if your deployment needs a different bind address.

Phone cameras require HTTPS. For local USB tethering or Wi-Fi use, configure a
local certificate and open the HTTPS address shown by the server (default port
`3443`). The first visit may ask you to trust the local certificate.

## Getting your first accounts

There are no seeded accounts. On first run:

1. Open `http://localhost:3001`, choose **Lecturer → Create account**, and
   sign up using the `LECTURER_INVITE_CODE` from your `.env`.
2. Once signed in, add a course (code + title) — you'll be prompted since you
   have none yet.
3. Students sign up themselves under **Student → Create account** with their
   name, matric number, email, and a password (min. 8 characters).
4. Start a session as the lecturer, and have a student scan the QR from their
   own logged-in account to check in.

## How verification works

1. Lecturer starts a session — server generates a random token, rotated every
   15 seconds, encoded into a QR code shown on their screen.
2. Student scans the QR with their phone's camera (`public/student.html`, using
   html5-qrcode). The scanned payload is `{session_id, token}`.
3. Server checks the token matches the session's *current* token and hasn't
   expired. A screenshotted or shared QR code is useless within ~15 seconds.
4. On a student's first-ever check-in, their browser/device is fingerprinted
   (a random ID stored in localStorage, hashed server-side) and bound to their
   account. If a later check-in comes from a different device, it's recorded
   as "flagged" (not silently accepted or silently rejected) so the lecturer
   can review it — this is what stops a friend checking in on someone's behalf.
5. Lecturers can manually override any record; every override is written to
   an `audit_log` table.

No latitude/longitude, no GPS permission, no continuous location tracking
anywhere in the codebase — grep the repo for "geolocation" or "gps" and
you'll find nothing.

## Structure

```
server.js      - Express API (auth, signup, sessions, QR rotation, check-in, roster)
db.js          - SQLite schema only (no seed data)
.env.example   - copy to .env and fill in real values
public/        - index.html (login/signup), lecturer.html (courses + session + roster),
                 student.html (scan + history), style.css
```

## Stack

Node.js/Express, SQLite (better-sqlite3), JWT auth, bcrypt password hashing
(cost factor 10), qrcode (server-side QR generation), html5-qrcode (client-side
camera scanning), dotenv (env config).

## Security notes for a real deployment

- `attend.db` holds real password hashes and student PII — it's git-ignored;
  don't commit it, and back it up somewhere access-controlled.
- Rotate `LECTURER_INVITE_CODE` if it leaks; anyone with it can self-register
  as staff.
- Serve over HTTPS in production — the QR payload and login credentials
  should never travel in plaintext.
- Consider rate-limiting `/api/auth/*` and `/api/checkin` before putting this
  in front of a real class, to blunt brute-force and check-in spam attempts.

## Tested and confirmed working

- Lecturer signup rejected without the correct invite code
- Duplicate email/matric number rejected on signup
- Weak passwords (<8 chars) rejected
- Course creation, session start, token rotation, and expiry rejection
- Duplicate check-in prevention
- Device-mismatch flagging (second device on a bound account gets flagged,
  not silently accepted or blocked)
- Manual override + audit logging
- Server refuses to boot without `JWT_SECRET` / `LECTURER_INVITE_CODE` set
