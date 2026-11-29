'use strict';
/* ==========================================================
   CampusFix – Smart Campus Issue Reporting & Resolution System
   Vanilla JavaScript, data kept in LocalStorage.
   Sections: 1 constants · 2 storage · 3 business logic
             4 helpers · 5 views · 6 detail dialog · 7 init
   ========================================================== */

/* ---------- 1. Constants ---------- */
const STORE = {
  complaints: 'campusfix_complaints',
  counter: 'campusfix_counter',
  role: 'campusfix_role',
  user: 'campusfix_user',
  ver: 'campusfix_schema'
};
const SCHEMA = 2; // bump when campus locations change so old saved data is refreshed
const DAY = 24 * 60 * 60 * 1000;
const STATUSES = ['Pending', 'In Progress', 'Resolved'];
const PRIORITIES = ['Critical', 'High', 'Medium', 'Low'];

// Priority points per category, per campus place and per student-chosen severity
const CATEGORY_POINTS = {
  'Safety': 40, 'Electrical': 40,
  'Water/Plumbing': 30, 'Washroom': 30,
  'AC/Cooling': 25, 'Internet/IT': 25,
  'Furniture': 10, 'Cleanliness': 10, 'Other': 10
};
const SEVERITY_POINTS = { Low: 0, Medium: 5, High: 10 };

// Campus map: name, rectangle, points for priority
const MAP = [
  { name: 'Ground Floor', sub: '', pts: 20 },
  { name: 'First Floor', sub: '', pts: 20 },
  { name: 'Second Floor', sub: '', pts: 20 },
  { name: 'Third Floor', sub: '', pts: 20 },
  { name: 'Fourth Floor', sub: '', pts: 20 },
  { name: 'Library', sub: 'Reading hall', pts: 15 },
  { name: 'Cafeteria', sub: 'Seating & kitchen', pts: 10 },
  { name: 'Washrooms', sub: 'All floors', pts: 15 },
  { name: 'Admin Block', sub: 'Offices', pts: 10 },
  { name: 'Main Gate', sub: 'Entrance & parking', pts: 5 }
];

const STOP_WORDS = new Set(['the', 'and', 'not', 'are', 'was', 'has', 'have', 'with', 'for', 'from', 'this', 'that', 'its', 'our', 'very', 'room', 'since', 'again', 'also',
  'is', 'in', 'at', 'on', 'of', 'to', 'it', 'be', 'by', 'we', 'my', 'an', 'as', 'there', 'their', 'they', 'been', 'during', 'while', 'when', 'after', 'before', 'near']);
const DEMO_NAMES = ['Ayesha Khan', 'Bilal Ahmed', 'Sana Malik', 'Hamza Ali', 'Fatima Noor', 'Usman Raza'];

/* ---------- 2. Storage (LocalStorage persistence) ---------- */
function load(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw === null ? fallback : JSON.parse(raw);
  } catch (e) {
    return fallback;
  }
}
function save(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    return true;
  } catch (e) {
    return false;
  }
}

let complaints = [];

function persist() {
  complaints.forEach(recalc);
  return save(STORE.complaints, complaints);
}

/* ---------- 2b. Admin authentication ----------
   Browser-only login: the password is never stored as plain text (salted, repeatedly
   hashed SHA-256), the session lives in sessionStorage and ends after 15 idle minutes
   or when the tab closes, and 5 wrong attempts lock the form for 60 seconds.
   NOTE: without a server this is access control for a demo/viva, not real security. */
const AUTH = { key: 'campusfix_admin', list: 'campusfix_admins', sess: 'campusfix_session', lock: 'campusfix_lock', idleMs: 15 * 60 * 1000, maxTries: 5, lockMs: 60 * 1000, rounds: 3000 };
// Default account: username "admin". The admin should change the password after first login.
const DEFAULT_ADMIN = { user: 'admin', salt: 'cf-demo-salt-2026', hash: '8f035650cf160b5a1e1803537edf7b4afdf6aa90ed6bb519b992a2fcfec775ac', isDefault: true };

function sha256(msg) {
  const K = [];
  for (let n = 2; K.length < 64; n++) {
    let prime = true;
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
    if (prime) K.push(Math.floor((Math.cbrt(n) % 1) * 4294967296));
  }
  const ror = (x, n) => (x >>> n) | (x << (32 - n));
  const bytes = new TextEncoder().encode(msg);
  const len = bytes.length;
  const data = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  data.set(bytes);
  data[len] = 0x80;
  const dv = new DataView(data.buffer);
  dv.setUint32(data.length - 8, Math.floor((len * 8) / 4294967296));
  dv.setUint32(data.length - 4, (len * 8) >>> 0);
  let h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const w = new Uint32Array(64);
  for (let i = 0; i < data.length; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4);
    for (let t = 16; t < 64; t++) {
      const s0 = ror(w[t - 15], 7) ^ ror(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = ror(w[t - 2], 17) ^ ror(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let t = 0; t < 64; t++) {
      const t1 = (hh + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + w[t]) >>> 0;
      const t2 = ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h = h.map((v, idx) => (v + [a, b, c, d, e, f, g, hh][idx]) >>> 0);
  }
  return h.map((v) => v.toString(16).padStart(8, '0')).join('');
}
function hashPassword(password, salt) {
  let h = sha256(salt + ':' + password);
  for (let i = 0; i < AUTH.rounds; i++) h = sha256(h + salt);
  return h;
}
function randomSalt() {
  try { return Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join(''); }
  catch (e) { return String(Math.random()).slice(2) + Date.now().toString(36); }
}
// Admin accounts live in a list. First run: just the default account.
function getAdmins() {
  let list = load(AUTH.list, null);
  if (!Array.isArray(list)) {
    const old = load(AUTH.key, null); // older version stored one account only
    list = [old && old.user && old.salt && old.hash ? old : Object.assign({}, DEFAULT_ADMIN)];
  }
  list = list.filter((a) => a && a.user && a.salt && a.hash);
  return list.length ? list : [Object.assign({}, DEFAULT_ADMIN)];
}
function saveAdmins(list) { return save(AUTH.list, list); }
function findAdmin(name) {
  const n = String(name).trim().toLowerCase();
  return getAdmins().find((a) => a.user.toLowerCase() === n) || null;
}
function currentAdmin() {
  const s = getSession();
  return s ? findAdmin(s.user) : null;
}
const passwordProblem = (p) => (p.length < 8 || !/[A-Za-z]/.test(p) || !/\d/.test(p)
  ? 'Password needs at least 8 characters, with a letter and a number.' : null);

// Session (sessionStorage: ends when the tab closes; also expires after idle time)
function getSession() {
  try {
    const s = JSON.parse(sessionStorage.getItem(AUTH.sess));
    if (s && s.user && s.exp > Date.now() && findAdmin(s.user)) return s;
  } catch (e) { /* no session */ }
  return null;
}
function isAdmin() { return getSession() !== null; }
function writeSession(user) {
  try { sessionStorage.setItem(AUTH.sess, JSON.stringify({ user, exp: Date.now() + AUTH.idleMs })); } catch (e) { /* ignore */ }
}
function endSession() {
  try { sessionStorage.removeItem(AUTH.sess); } catch (e) { /* ignore */ }
}
let lastTouch = 0;
function touchSession() {
  const s = getSession();
  if (s && Date.now() - lastTouch > 5000) { lastTouch = Date.now(); writeSession(s.user); }
}

// Login with attempt limit; returns { ok, msg }
function attemptLogin(user, password) {
  const lock = load(AUTH.lock, { fails: 0, until: 0 });
  if (lock.until > Date.now()) {
    return { ok: false, msg: 'Too many wrong attempts. Try again in ' + Math.ceil((lock.until - Date.now()) / 1000) + ' seconds.' };
  }
  const admin = findAdmin(user);
  // always hashed, so timing does not reveal whether the username exists
  const passOk = hashPassword(password, admin ? admin.salt : DEFAULT_ADMIN.salt) === (admin ? admin.hash : '');
  if (admin && passOk) {
    save(AUTH.lock, { fails: 0, until: 0 });
    writeSession(admin.user);
    return { ok: true };
  }
  lock.fails = (lock.fails || 0) + 1;
  if (lock.fails >= AUTH.maxTries) {
    lock.fails = 0;
    lock.until = Date.now() + AUTH.lockMs;
    save(AUTH.lock, lock);
    return { ok: false, msg: 'Too many wrong attempts. Login is locked for 60 seconds.' };
  }
  save(AUTH.lock, lock);
  return { ok: false, msg: 'Incorrect username or password. ' + (AUTH.maxTries - lock.fails) + ' attempt(s) left.' };
}

// Change password; returns an error message, or null on success
function changePassword(current, next, again) {
  if (!isAdmin()) return 'Please log in again.';
  const admin = currentAdmin();
  if (!admin) return 'Please log in again.';
  if (hashPassword(current, admin.salt) !== admin.hash) return 'Current password is incorrect.';
  const problem = passwordProblem(next);
  if (problem) return 'New password needs at least 8 characters, with a letter and a number.';
  if (next !== again) return 'The new passwords do not match.';
  if (next === current) return 'The new password must be different from the current one.';
  const salt = randomSalt();
  const list = getAdmins().map((a) => (a.user === admin.user ? Object.assign({}, a, { salt, hash: hashPassword(next, salt), isDefault: false }) : a));
  return saveAdmins(list) ? null : 'Could not save the new password.';
}

// Add another admin account (only a signed-in admin can do this); returns an error message or null
function addAdmin(username, password, again) {
  if (!isAdmin()) return 'Please log in again.';
  const name = username.trim();
  if (!/^[A-Za-z0-9_.]{3,20}$/.test(name)) return 'Username must be 3 to 20 characters: letters, numbers, dot or underscore.';
  if (findAdmin(name)) return 'This username is already taken.';
  const problem = passwordProblem(password);
  if (problem) return problem;
  if (password !== again) return 'The two passwords do not match.';
  const salt = randomSalt();
  const list = getAdmins();
  list.push({ user: name, salt, hash: hashPassword(password, salt), isDefault: false, createdBy: getSession().user, createdAt: new Date().toISOString() });
  return saveAdmins(list) ? null : 'Could not save the new admin.';
}
// Remove an admin account; you cannot remove yourself and the last admin always stays
function removeAdmin(username) {
  if (!isAdmin()) return 'Please log in again.';
  if (username.toLowerCase() === getSession().user.toLowerCase()) return 'You cannot remove the account you are signed in with.';
  const list = getAdmins();
  const next = list.filter((a) => a.user.toLowerCase() !== username.toLowerCase());
  if (next.length === list.length) return 'Admin not found.';
  if (!next.length) return 'At least one admin must remain.';
  return saveAdmins(next) ? null : 'Could not save the change.';
}

/* ---------- 3. Business logic ---------- */
const iso =(ms) => new Date(ms === undefined ? Date.now() : ms).toISOString();

// Complaint ID generation: CF-<year>-<0001>
function nextId() {
  const n = load(STORE.counter, 0) + 1;
  save(STORE.counter, n);
  return 'CF-' + new Date().getFullYear() + '-' + String(n).padStart(4, '0');
}

function locationPoints(location) {
  const place = MAP.find((m) => location === m.name || location.startsWith(m.name + ' - '));
  return place ? place.pts : 5;
}

// Priority calculation: returns the score, the level and a breakdown for display
function priorityParts(c) {
  const ageDays = Math.floor((Date.now() - new Date(c.createdAt).getTime()) / DAY);
  const parts = [
    ['Category', CATEGORY_POINTS[c.category] || 10],
    ['Location', locationPoints(c.location)],
    ['Severity', SEVERITY_POINTS[c.severity] || 0],
    ['Repeat reports', Math.min(25, (c.reportCount - 1) * 5)],
    ['Waiting time', c.status === 'Resolved' ? 0 : Math.min(10, Math.max(0, ageDays) * 2)]
  ];
  const score = Math.min(100, parts.reduce((sum, p) => sum + p[1], 0));
  const level = score >= 70 ? 'Critical' : score >= 50 ? 'High' : score >= 30 ? 'Medium' : 'Low';
  return { parts, score, level };
}
function recalc(c) {
  const p = priorityParts(c);
  c.score = p.score;
  c.priority = p.level;
}

// Duplicate detection: same place + category, similar words, still open, last 30 days
function keywords(text) {
  return new Set(
    text.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').split(/\s+/)
      .filter((w) => w.length >= 2 && !STOP_WORDS.has(w))
  );
}
function jaccard(a, b) {
  if (!a.size || !b.size) return 0;
  let shared = 0;
  a.forEach((w) => { if (b.has(w)) shared++; });
  return shared / (a.size + b.size - shared);
}
function findDuplicate(data) {
  const words = keywords(data.description + ' ' + data.category);
  return complaints.find((c) =>
    c.status !== 'Resolved' &&
    c.location.toLowerCase() === data.location.toLowerCase() &&
    c.category === data.category &&
    Date.now() - new Date(c.createdAt).getTime() <= 30 * DAY &&
    jaccard(words, keywords(c.description + ' ' + c.category)) >= 0.4
  );
}

function createComplaint(data) {
  const now = iso();
  const c = {
    id: nextId(),
    category: data.category,
    location: data.location,
    description: data.description,
    image: data.image || null,
    severity: data.severity,
    priority: 'Low',
    score: 0,
    status: 'Pending',
    reportCount: 1,
    reports: [{ by: data.name, at: now, text: data.description }],
    createdAt: now,
    timeline: [{ status: 'Pending', at: now, note: 'Complaint submitted' }],
    feedback: null
  };
  recalc(c);
  return c;
}

// Returns { kind: 'new' | 'merged' | 'already', complaint }
function submitComplaint(data) {
  const dup = findDuplicate(data);
  if (dup) {
    if (dup.reports.some((r) => r.by.toLowerCase() === data.name.toLowerCase())) {
      return { kind: 'already', complaint: dup };
    }
    const now = iso();
    dup.reportCount++;
    dup.reports.push({ by: data.name, at: now, text: data.description });
    dup.timeline.push({ status: dup.status, at: now, note: 'Another student reported the same issue (' + dup.reportCount + ' reports)' });
    if (!dup.image && data.image) dup.image = data.image;
    if (!persist()) { dup.reportCount--; dup.reports.pop(); dup.timeline.pop(); return { kind: 'error' }; }
    return { kind: 'merged', complaint: dup };
  }
  const c = createComplaint(data);
  complaints.push(c);
  if (!persist()) { complaints.pop(); return { kind: 'error' }; }
  return { kind: 'new', complaint: c };
}

// Status update (admin)
function updateStatus(c, status, note) {
  if (!isAdmin()) return false; // only a logged-in admin may change a complaint
  c.status = status;
  c.timeline.push({ status, at: iso(), note: note || '' });
  persist();
  return true;
}
function deleteComplaint(id) {
  if (!isAdmin()) return false;
  complaints = complaints.filter((c) => c.id !== id);
  persist();
  return true;
}

// Dashboard statistics
function resolutionHours(c) {
  const done = c.timeline.slice().reverse().find((t) => t.status === 'Resolved');
  if (c.status !== 'Resolved' || !done) return null;
  return (new Date(done.at) - new Date(c.createdAt)) / 3600000;
}
function countBy(list, keyFn, weightFn) {
  const map = {};
  list.forEach((c) => {
    const k = keyFn(c);
    map[k] = (map[k] || 0) + (weightFn ? weightFn(c) : 1);
  });
  return Object.entries(map).map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value);
}
function getStats() {
  const resolved = complaints.filter((c) => c.status === 'Resolved');
  const hours = resolved.map(resolutionHours).filter((h) => h !== null);
  const rated = complaints.filter((c) => c.feedback);
  return {
    total: complaints.length,
    pending: complaints.filter((c) => c.status === 'Pending').length,
    progress: complaints.filter((c) => c.status === 'In Progress').length,
    resolved: resolved.length,
    avgHours: hours.length ? hours.reduce((a, b) => a + b, 0) / hours.length : null,
    rate: complaints.length ? Math.round((resolved.length / complaints.length) * 100) : 0,
    avgRating: rated.length ? rated.reduce((s, c) => s + c.feedback.rating, 0) / rated.length : null,
    totalReports: complaints.reduce((s, c) => s + c.reportCount, 0)
  };
}

// Recurring issue: 5+ reports for one place + category within 7 days, still unresolved
function recurringIssues() {
  const groups = {};
  complaints.filter((c) => c.status !== 'Resolved').forEach((c) => {
    const recent = c.reports.filter((r) => Date.now() - new Date(r.at).getTime() <= 7 * DAY).length;
    const key = c.location + '|' + c.category;
    if (!groups[key]) groups[key] = { location: c.location, category: c.category, count: 0 };
    groups[key].count += recent;
  });
  return Object.values(groups).filter((g) => g.count >= 5).sort((a, b) => b.count - a.count);
}

// Search / filter / sort
function applyFilters(items, f) {
  const q = f.q.trim().toLowerCase();
  const list = items.filter((c) =>
    (!q || [c.id, c.category, c.location, c.description].join(' ').toLowerCase().includes(q)) &&
    (!f.status || c.status === f.status) &&
    (!f.category || c.category === f.category) &&
    (!f.priority || c.priority === f.priority)
  );
  const sorters = {
    newest: (a, b) => new Date(b.createdAt) - new Date(a.createdAt),
    oldest: (a, b) => new Date(a.createdAt) - new Date(b.createdAt),
    priority: (a, b) => b.score - a.score,
    reports: (a, b) => b.reportCount - a.reportCount
  };
  return list.sort(sorters[f.sort] || sorters.newest);
}

/* ---------- Demo data ---------- */
function seedData() {
  const now = Date.now();
  const make = (cat, loc, desc, sev, status, days, resolvedAfterH, rating, comment, who) => {
    const times = days.map((d) => now - d * DAY);
    const created = Math.min.apply(null, times);
    const c = {
      id: nextId(), category: cat, location: loc, description: desc, image: null,
      severity: sev, priority: 'Low', score: 0, status, reportCount: days.length,
      reports: times.map((t, i) => ({ by: i === 0 && who ? who : DEMO_NAMES[i % DEMO_NAMES.length], at: iso(t), text: desc })),
      createdAt: iso(created),
      timeline: [{ status: 'Pending', at: iso(created), note: 'Complaint submitted' }],
      feedback: null
    };
    if (status !== 'Pending') c.timeline.push({ status: 'In Progress', at: iso(created + 0.4 * DAY), note: 'Assigned to maintenance team' });
    if (status === 'Resolved') {
      c.timeline.push({ status: 'Resolved', at: iso(created + resolvedAfterH * 3600000), note: 'Issue fixed' });
      if (rating) c.feedback = { rating, comment, by: c.reports[0].by, at: iso(created + (resolvedAfterH + 3) * 3600000) };
    }
    recalc(c);
    return c;
  };
  return [
    make('AC/Cooling', 'Second Floor - Room 12', 'AC is not cooling during lectures', 'High', 'In Progress', [5, 4, 3, 2, 1, 0.4]),
    make('Electrical', 'First Floor - Computer Lab 2', 'Sockets sparking near PC row 3', 'High', 'Pending', [1, 0.5]),
    make('Washroom', 'Washrooms - Ground floor', 'No water supply in the washroom', 'Medium', 'Resolved', [9, 8.8, 8.6], 26, 4, 'Fixed the next day, thank you.'),
    make('Internet/IT', 'Library - Reading hall', 'WiFi keeps disconnecting', 'Medium', 'In Progress', [6, 5, 4]),
    make('Furniture', 'Ground Floor - Room 3', 'Broken chairs in the front row', 'Low', 'Resolved', [14], 70, 5, 'Replaced quickly.'),
    make('Cleanliness', 'Cafeteria - Seating area', 'Tables are not cleaned after lunch', 'Low', 'Pending', [2], 0, 0, '', 'Demo Student'),
    make('Water/Plumbing', 'Washrooms - First floor', 'Leaking tap flooding the floor', 'High', 'Resolved', [12, 11.9], 8, 5, 'Very fast response.'),
    make('Safety', 'Main Gate - Entrance', 'Loose wire hanging from floodlight pole', 'High', 'Pending', [0.2]),
    make('AC/Cooling', 'Third Floor - Lab 1', 'AC making a loud noise', 'Medium', 'Pending', [3, 2]),
    make('Internet/IT', 'Fourth Floor - Computer Lab 1', 'Projector not connecting to laptops', 'Low', 'Resolved', [20], 5, 0, '', 'Demo Student')
  ];
}

/* ---------- 4. Helpers ---------- */
const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
const esc = (s) => String(s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
const fmtDate = (d) => new Date(d).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
const fmtDateTime = (d) => new Date(d).toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
const slug = (s) => s.toLowerCase().replace(/\s+/g, '-');
const fmtHours = (h) => (h === null ? '–' : h < 48 ? Math.round(h) + ' h' : (h / 24).toFixed(1) + ' days');
const stars = (n) => '★'.repeat(n) + '☆'.repeat(5 - n);

function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { el.hidden = true; }, 3500);
}
const priorityBadge = (p) => '<span class="badge p-' + slug(p) + '">' + p + '</span>';
const statusBadge = (s) => '<span class="badge s-' + slug(s) + '">' + s + '</span>';

function hbars(rows, color) {
  if (!rows.length) return '<p class="muted">No data yet.</p>';
  const max = Math.max.apply(null, rows.map((r) => r.value).concat(1));
  return rows.map((r) =>
    '<div class="hbar"><span class="hb-label" title="' + esc(r.label) + '">' + esc(r.label) + '</span>' +
    '<div class="hb-track"><div class="hb-fill" style="width:' + (r.value / max * 100) + '%;background:' + (r.color || color) + '"></div></div>' +
    '<span class="hb-val">' + (r.text || r.value) + '</span></div>'
  ).join('');
}

function donut(parts) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  let offset = 25;
  const rings = parts.map((p) => {
    const pct = total ? (p.value / total) * 100 : 0;
    const ring = '<circle r="15.9155" cx="21" cy="21" fill="none" stroke="' + p.color + '" stroke-width="6" stroke-dasharray="' + pct + ' ' + (100 - pct) + '" stroke-dashoffset="' + offset + '"/>';
    offset -= pct;
    return ring;
  }).join('');
  const legend = parts.map((p) => '<li><i style="background:' + p.color + '"></i>' + p.label + ' <strong>' + p.value + '</strong></li>').join('');
  return '<svg viewBox="0 0 42 42" class="donut" role="img" aria-label="Complaints by status">' +
    '<circle r="15.9155" cx="21" cy="21" fill="none" stroke="#edf1f4" stroke-width="6"/>' + rings +
    '<text x="21" y="22.5" text-anchor="middle" class="donut-n">' + total + '</text>' +
    '<text x="21" y="27" text-anchor="middle" class="donut-t">complaints</text></svg>' +
    '<ul class="legend">' + legend + '</ul>';
}

/* ---------- 5. Views ---------- */
const state = {
  role: 'student',
  user: 'Demo Student',
  view: 'submit',
  image: null,
  lists: {
    my: { q: '', status: '', category: '', priority: '', sort: 'newest' },
    all: { q: '', status: '', category: '', priority: '', sort: 'newest' }
  }
};
const NAV = {
  student: [['submit', 'Report issue'], ['my', 'My complaints']],
  admin: [['dashboard', 'Dashboard'], ['all', 'All complaints'], ['analytics', 'Analytics']]
};

function showView(id) {
  // a view that is not in the current role's menu (e.g. the dashboard without login) is never shown
  if (!NAV[state.role].some((n) => n[0] === id)) id = NAV[state.role][0][0];
  state.view = id;
  $$('.view').forEach((v) => { v.hidden = v.id !== 'view-' + id; });
  $$('#nav button').forEach((b) => b.classList.toggle('active', b.dataset.view === id));
  renderCurrent();
}
function buildNav() {
  $('#nav').innerHTML = NAV[state.role].map((n) => '<button type="button" data-view="' + n[0] + '">' + n[1] + '</button>').join('');
  $$('#nav button').forEach((b) => b.addEventListener('click', () => showView(b.dataset.view)));
}
// The role always comes from the login session, never from stored or typed values.
function applySession() {
  const session = getSession();
  state.role = session ? 'admin' : 'student';
  $('#userName').hidden = !!session;
  $('#adminLoginBtn').hidden = !!session;
  $('#adminBar').hidden = !session;
  $('#adminName').textContent = session ? session.user : '';
  $('#resetDemo').hidden = !session;
  buildNav();
  showView(state.view);
}
function logout(msg) {
  endSession();
  ['detail', 'pwDlg', 'loginDlg', 'adminsDlg'].forEach((id) => { const d = $('#' + id); if (d.open) d.close(); });
  applySession();
  if (msg) toast(msg);
}
function renderCurrent() {
  if (state.role !== 'admin' && ['dashboard', 'all', 'analytics'].includes(state.view)) return;
  const map ={ my: () => renderList('my'), all: () => renderList('all'), dashboard: renderDashboard, analytics: renderAnalytics };
  if (map[state.view]) map[state.view]();
}

/* -- Student: submit form -- */
function buildMap() {
  const svg = $('#campusMap');
  const mobile = window.matchMedia('(max-width: 650px)').matches;
  const floors = ['Fourth Floor', 'Third Floor', 'Second Floor', 'First Floor', 'Ground Floor']; // top to bottom
  const facs = ['Admin Block', 'Library', 'Cafeteria', 'Washrooms', 'Main Gate'];
  const code = { 'Fourth Floor': '4', 'Third Floor': '3', 'Second Floor': '2', 'First Floor': '1', 'Ground Floor': 'G', 'Admin Block': 'AD', 'Library': 'LB', 'Cafeteria': 'CF', 'Washrooms': 'WC', 'Main Gate': 'MG' };
  const subOf = (n) => (MAP.find((m) => m.name === n) || {}).sub || '';

  // geometry: every item is [name, kind, x, y, w, h]
  const items = [];
  let vw, vh, frame, roof, lawn, fHead, road = null, walk = null, tree = [];
  if (!mobile) {
    vw = 900; vh = 580;
    const y0 = 68, h = 84, gap = 8;
    floors.forEach((n, i) => items.push([n, 'floor', 58, y0 + i * (h + gap), 504, h]));
    facs.forEach((n, i) => items.push([n, 'facility', 628, y0 + i * (h + gap), 232, h]));
    frame = [44, 34, 532, 494]; roof = [44, 34, 532, 26]; lawn = [14, 14, 872, 552]; fHead = [628, 52];
    walk = [602, 68, 520]; road = [538, 26, 14, 872, 330];
    tree = [[30, 120], [30, 300], [30, 480], [880, 120], [880, 300], [880, 480]];
  } else {
    vw = 420; vh = 676;
    const y0 = 52, h = 64, gap = 8;
    floors.forEach((n, i) => items.push([n, 'floor', 30, y0 + i * (h + gap), 360, h]));
    facs.forEach((n, i) => {
      const row = Math.floor(i / 2), col = i % 2, last = i === facs.length - 1;
      items.push([n, 'facility', last ? 30 : 30 + col * 195, 450 + row * 72, last ? 360 : 165, h]);
    });
    frame = [18, 20, 384, 392]; roof = [18, 20, 384, 24]; lawn = [8, 8, 404, 660]; fHead = [30, 438];
  }
  const T = mobile
    ? { badge: 15, fn: 16, fs: 11.5, cn: 14, cs: 11.5, win: 4, ww: 24, tx: 58 }
    : { badge: 19, fn: 19, fs: 12.5, cn: 15.5, cs: 12, win: 6, ww: 28, tx: 70 };

  const place = ([name, kind, x, y, w, h], idx) => {
    const cy = y + h / 2;
    const isFloor = kind === 'floor';
    const r = isFloor ? T.badge : 15;
    const bx = x + (isFloor ? T.badge + 17 : 28);
    const tx = isFloor ? x + T.tx : x + 54;
    const nm = isFloor ? T.fn : T.cn, sb = isFloor ? T.fs : T.cs;
    return `<g class="map-place ${kind}" data-name="${name}" tabindex="0" role="button" aria-pressed="false" aria-label="Select ${name}${subOf(name) ? ', ' + subOf(name) : ''}">
      <title>${name}${subOf(name) ? ' — ' + subOf(name) : ''}</title>
      <clipPath id="cmc${idx}"><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/></clipPath>
      <rect class="cm-shadow" x="${x + 1.5}" y="${y + 3.5}" width="${w}" height="${h}" rx="10"/>
      <rect class="cm-body" x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/>
      <rect class="cm-accent" x="${x}" y="${y}" width="7" height="${h}" clip-path="url(#cmc${idx})"/>
      <circle class="cm-badge" cx="${bx}" cy="${cy}" r="${r}"/><text class="cm-code ${code[name].length > 1 ? 'sm' : ''}" x="${bx}" y="${cy + (isFloor ? 6 : 4.2)}" text-anchor="middle">${code[name]}</text>
      <text class="cm-name" style="font-size:${nm}px" x="${tx}" y="${subOf(name) ? cy - 1 : cy + nm * 0.35}">${name}</text>
      ${subOf(name) ? `<text class="cm-sub" style="font-size:${sb}px" x="${tx}" y="${cy + sb + 4}">${subOf(name)}</text>` : ''}
      <g class="cm-check"><circle cx="${x + w - 4}" cy="${y + 4}" r="9.5"/><path d="M${x + w - 8.6} ${y + 4}l3.2 3.4 6-6.6"/></g>
    </g>`;
  };
  const tr = ([x, y]) => `<g class="cm-tree"><circle cx="${x + 1.5}" cy="${y + 2}" r="7" class="cm-tree-shadow"/><circle cx="${x}" cy="${y}" r="7" class="cm-tree-crown"/><circle cx="${x - 2.5}" cy="${y - 2.5}" r="2.6" class="cm-tree-light"/></g>`;

  svg.setAttribute('viewBox', `0 0 ${vw} ${vh}`);
  svg.innerHTML = `
    <rect class="cm-ground" width="${vw}" height="${vh}"/>
    <rect class="cm-lawn" x="${lawn[0]}" y="${lawn[1]}" width="${lawn[2]}" height="${lawn[3]}" rx="18"/>
    ${walk ? `<path class="cm-path-edge" d="M${walk[0]} ${walk[1]}V${walk[2]}"/><path class="cm-path" d="M${walk[0]} ${walk[1]}V${walk[2]}"/>` : ''}
    ${road ? `<rect class="cm-road" x="${road[2]}" y="${road[0]}" width="${road[3]}" height="${road[1]}"/><path class="cm-road-line" d="M${road[2] + 12} ${road[0] + road[1] / 2}H${road[2] + road[3] - 12}"/>
      <text class="cm-street" x="${road[2] + 28}" y="${road[0] + road[1] / 2 + 3.5}">CAMPUS ROAD</text>
      <g class="cm-entry"><rect x="${road[4] - 48}" y="${road[0] + 4}" width="96" height="${road[1] - 8}" rx="${(road[1] - 8) / 2}"/><text x="${road[4]}" y="${road[0] + road[1] / 2 + 3.6}" text-anchor="middle">▲ MAIN ENTRY</text></g>` : ''}
    <rect class="cm-frame" x="${frame[0]}" y="${frame[1]}" width="${frame[2]}" height="${frame[3]}" rx="14"/>
    <path class="cm-roof" d="M${roof[0]} ${roof[1] + roof[3]}V${roof[1] + 14}a14 14 0 0 1 14-14h${roof[2] - 28}a14 14 0 0 1 14 14v${roof[3] - 14}z"/>
    <text class="cm-roof-text" x="${roof[0] + 20}" y="${roof[1] + roof[3] / 2 + 3.8}">MAIN BUILDING</text>
    <text class="cm-roof-text r" x="${roof[0] + roof[2] - 20}" y="${roof[1] + roof[3] / 2 + 3.8}" text-anchor="end">5 FLOORS</text>
    <text class="cm-street" x="${fHead[0]}" y="${fHead[1]}">CAMPUS FACILITIES</text>
    ${tree.map(tr).join('')}
    ${items.map(place).join('')}`;

  const current = $('#location').value;
  $$('#campusMap .map-place').forEach((g) => {
    const pick = () => selectBlock(g.dataset.name);
    g.addEventListener('click', pick);
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
  });
  markSelected(current);
  if (!svg.dataset.bound) {
    svg.dataset.bound = '1';
    let wasMobile = mobile;
    window.matchMedia('(max-width: 650px)').addEventListener('change', (e) => { if (e.matches !== wasMobile) { wasMobile = e.matches; buildMap(); } });
  }
}
function markSelected(name) {
  $$('#campusMap .map-place').forEach((g) => {
    const on = !!name && g.dataset.name === name;
    g.classList.toggle('selected', on);
    g.setAttribute('aria-pressed', on ? 'true' : 'false');
  });
}
function selectBlock(name) {
  $('#location').value = name;
  markSelected(name);
  setErr('location', '');
  $('#spot').focus();
}
function setErr(field, msg) {
  const el = $('.err[data-for="' + field + '"]');
  if (el) el.textContent = msg;
}

// Form validation
function validateForm() {
  let ok = true;
  const fail = (field, msg) => { setErr(field, msg); ok = false; };
  ['category', 'location', 'description'].forEach((f) => setErr(f, ''));
  if (!state.user.trim()) { toast('Please type your name at the top of the page first.'); $('#userName').focus(); ok = false; }
  if (!$('#category').value) fail('category', 'Please choose a category.');
  if (!$('#location').value) fail('location', 'Click a place on the map.');
  const desc = $('#description').value.trim();
  if (desc.length < 15) fail('description', 'Please write at least 15 characters (' + desc.length + ' so far).');
  return ok;
}

function compressImage(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = reject;
    reader.onload = () => {
      const img = new Image();
      img.onerror = reject;
      img.onload = () => {
        const scale = Math.min(1, 800 / img.width);
        const canvas = document.createElement('canvas');
        canvas.width = Math.round(img.width * scale);
        canvas.height = Math.round(img.height * scale);
        canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
        resolve(canvas.toDataURL('image/jpeg', 0.7));
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  });
}
function clearImage() {
  state.image = null;
  $('#image').value = '';
  $('#previewBox').hidden = true;
  $('#preview').removeAttribute('src');
}
function resetForm() {
  $('#complaintForm').reset();
  $('#descCount').textContent = '0/300';
  markSelected('');
  ['category', 'location', 'description', 'image'].forEach((f) => setErr(f, ''));
  clearImage();
}

function onSubmit(e) {
  e.preventDefault();
  if (!validateForm()) return;
  const spot = $('#spot').value.trim();
  const base = $('#location').value;
  const res = submitComplaint({
    name: state.user.trim(),
    category: $('#category').value,
    severity: $('#severity').value,
    location: spot ? base + ' - ' + spot : base,
    description: $('#description').value.trim(),
    image: state.image
  });
  const box = $('#submitResult');
  const c = res.complaint;
  if (res.kind === 'error') {
    toast('Could not save: browser storage is full. Try a smaller photo or remove the photo.');
    return;
  }
  if (res.kind === 'new') {
    box.className = 'card result';
    box.innerHTML = '<h2>Complaint submitted</h2><p>Your complaint ID is <strong>' + c.id + '</strong>. Priority: ' + priorityBadge(c.priority) + ' Status: ' + statusBadge(c.status) + '</p>' +
      '<p class="muted">Track it under “My complaints”.</p>';
  } else if (res.kind === 'merged') {
    box.className = 'card result merged';
    box.innerHTML = '<h2>Same issue already reported</h2><p>Your report was added to <strong>' + c.id + '</strong>, so management sees it as <strong>' + c.reportCount + ' students</strong> affected. Priority is now ' + priorityBadge(c.priority) + '.</p>' +
      '<p class="muted">No separate ticket was created. You can follow it under “My complaints”.</p>';
  } else {
    box.className = 'card result merged';
    box.innerHTML = '<h2>You already reported this</h2><p>This issue is already open as <strong>' + c.id + '</strong> with your report on it.</p>';
  }
  box.hidden = false;
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  resetForm();
}

/* -- Lists (student history + admin all complaints) -- */
function toolbarHtml(p) {
  const f = state.lists[p];
  const opts = (arr, cur, all) => '<option value="">' + all + '</option>' + arr.map((v) => '<option' + (v === cur ? ' selected' : '') + '>' + v + '</option>').join('');
  return '<div class="toolbar card">' +
    '<input type="search" id="' + p + '-q" placeholder="Search ID, place or keyword…" value="' + esc(f.q) + '" aria-label="Search">' +
    '<select id="' + p + '-status" aria-label="Status">' + opts(STATUSES, f.status, 'All statuses') + '</select>' +
    '<select id="' + p + '-category" aria-label="Category">' + opts(Object.keys(CATEGORY_POINTS), f.category, 'All categories') + '</select>' +
    '<select id="' + p + '-priority" aria-label="Priority">' + opts(PRIORITIES, f.priority, 'All priorities') + '</select>' +
    '<select id="' + p + '-sort" aria-label="Sort">' +
    [['newest', 'Newest first'], ['oldest', 'Oldest first'], ['priority', 'Highest priority'], ['reports', 'Most reported']]
      .map((s) => '<option value="' + s[0] + '"' + (f.sort === s[0] ? ' selected' : '') + '>' + s[1] + '</option>').join('') +
    '</select><span id="' + p + '-count" class="muted"></span></div>';
}
function initToolbar(p) {
  $('#' + p + '-toolbar').innerHTML = toolbarHtml(p);
  ['q', 'status', 'category', 'priority', 'sort'].forEach((k) => {
    const el = $('#' + p + '-' + k);
    el.addEventListener(k === 'q' ? 'input' : 'change', () => { state.lists[p][k] = el.value; renderList(p, true); });
  });
}
function myComplaints() {
  const me = state.user.trim().toLowerCase();
  return complaints.filter((c) => c.reports.some((r) => r.by.toLowerCase() === me));
}
function renderList(p, keepToolbar) {
  if (!keepToolbar) initToolbar(p);
  const items = p === 'my' ? myComplaints() : complaints;
  const rows = applyFilters(items, state.lists[p]);
  $('#' + p + '-count').textContent = rows.length + ' of ' + items.length;
  const box = $('#' + p + '-list');
  if (!rows.length) {
    box.innerHTML = '<div class="card empty">' + (p === 'my' && !items.length
      ? 'You have no complaints yet for “' + esc(state.user) + '”. Use “Report issue” to submit one.'
      : 'No complaints match these filters.') + '</div>';
    return;
  }
  box.innerHTML = '<div class="table-wrap"><table><thead><tr><th>ID</th><th>Category</th><th>Location</th><th>Priority</th><th>Status</th><th>Reports</th><th>Date</th></tr></thead><tbody>' +
    rows.map((c) =>
      '<tr data-id="' + c.id + '" tabindex="0"><td><strong>' + c.id + '</strong></td><td>' + esc(c.category) + '</td><td class="wrap">' + esc(c.location) + '</td><td>' +
      priorityBadge(c.priority) + '</td><td>' + statusBadge(c.status) + '</td><td>' + c.reportCount + '</td><td>' + fmtDate(c.createdAt) + '</td></tr>'
    ).join('') + '</tbody></table></div>';
}

/* -- Admin: dashboard -- */
function renderDashboard() {
  const s = getStats();
  const alerts = recurringIssues();
  $('#dash-alerts').innerHTML = alerts.length
    ? '<div class="alert"><strong>Recurring issue alert.</strong> The same problem was reported many times this week:<ul>' +
      alerts.map((a) => '<li>' + esc(a.category) + ' at <strong>' + esc(a.location) + '</strong>: ' + a.count + ' reports in 7 days</li>').join('') + '</ul></div>'
    : '';
  const me = currentAdmin();
  if (me && me.isDefault) {
    $('#dash-alerts').insertAdjacentHTML('afterbegin', '<div class="pw-notice"><strong>Change the default password.</strong> You are signed in with the default admin password. Use “Change password” in the top bar.</div>');
  }
  $('#dash-cards').innerHTML = [
    ['total', s.total, 'Total complaints'], ['pending', s.pending, 'Pending'],
    ['progress', s.progress, 'In progress'], ['resolved', s.resolved, 'Resolved']
  ].map((c) => '<div class="card stat ' + c[0] + '"><div class="n">' + c[1] + '</div><div class="l">' + c[2] + '</div></div>').join('');

  $('#chart-status').innerHTML = donut([
    { label: 'Pending', value: s.pending, color: '#b45309' },
    { label: 'In progress', value: s.progress, color: '#1d4ed8' },
    { label: 'Resolved', value: s.resolved, color: '#15803d' }
  ]);
  const prioColor = { Critical: '#b91c1c', High: '#c2410c', Medium: '#ca8a04', Low: '#64748b' };
  $('#chart-priority').innerHTML = hbars(PRIORITIES.map((p) => ({
    label: p, value: complaints.filter((c) => c.priority === p && c.status !== 'Resolved').length, color: prioColor[p]
  })), '#64748b') + '<p class="muted">Open complaints only.</p>';
  $('#chart-category').innerHTML = hbars(countBy(complaints, (c) => c.category, (c) => c.reportCount), '#0f766e');

  const urgent = complaints.filter((c) => c.status !== 'Resolved').sort((a, b) => b.score - a.score).slice(0, 5);
  $('#dash-urgent').innerHTML = urgent.length ? urgent.map((c) =>
    '<div class="urgent-item" data-id="' + c.id + '" tabindex="0"><div><strong>' + esc(c.category) + '</strong> · ' + esc(c.location) +
    '<small>' + c.id + ' · ' + c.reportCount + ' report' + (c.reportCount > 1 ? 's' : '') + '</small></div>' + priorityBadge(c.priority) + '</div>'
  ).join('') : '<p class="muted">Nothing open. Nice work.</p>';
}

/* -- Admin: analytics -- */
function renderAnalytics() {
  const s = getStats();
  $('#an-cards').innerHTML = [
    ['neutral', fmtHours(s.avgHours), 'Average resolution time'],
    ['resolved', s.rate + '%', 'Resolution rate'],
    ['neutral', s.avgRating === null ? '–' : s.avgRating.toFixed(1) + ' / 5', 'Average student rating'],
    ['total', s.totalReports, 'Total student reports']
  ].map((c) => '<div class="card stat ' + c[0] + '"><div class="n">' + c[1] + '</div><div class="l">' + c[2] + '</div></div>').join('');

  $('#an-locations').innerHTML = hbars(countBy(complaints, (c) => c.location, (c) => c.reportCount).slice(0, 7), '#0f766e');
  $('#an-categories').innerHTML = hbars(countBy(complaints, (c) => c.category, (c) => c.reportCount), '#1d4ed8');

  const byCat = {};
  complaints.forEach((c) => {
    const h = resolutionHours(c);
    if (h !== null) (byCat[c.category] = byCat[c.category] || []).push(h);
  });
  const rows = Object.entries(byCat).map(([label, arr]) => {
    const avg = arr.reduce((a, b) => a + b, 0) / arr.length;
    return { label, value: avg, text: fmtHours(avg) };
  }).sort((a, b) => b.value - a.value);
  $('#an-restime').innerHTML = hbars(rows, '#b45309');

  const rec = recurringIssues();
  $('#an-recurring').innerHTML = rec.length
    ? '<div class="table-wrap"><table><thead><tr><th>Location</th><th>Issue</th><th>Reports</th></tr></thead><tbody>' +
      rec.map((a) => '<tr style="cursor:default"><td class="wrap">' + esc(a.location) + '</td><td>' + esc(a.category) + '</td><td><strong>' + a.count + '</strong></td></tr>').join('') + '</tbody></table></div>'
    : '<p class="muted">No recurring issues this week.</p>';
}

/* ---------- 6. Detail dialog (timeline, status update, feedback) ---------- */
let currentId = null;

function openDetail(id) {
  const c = complaints.find((x) => x.id === id);
  if (!c) return;
  currentId = id;
  const dlg = $('#detail');
  dlg.innerHTML = detailHtml(c);
  bindDetail(c);
  if (!dlg.open) dlg.showModal();
}

function detailHtml(c) {
  const p = priorityParts(c);
  const me = state.user.trim().toLowerCase();
  const isReporter = c.reports.some((r) => r.by.toLowerCase() === me);
  const isAdminUser = isAdmin();

  let html = '<div class="dlg"><div class="dlg-head"><div><h2>' + c.id + ' · ' + esc(c.category) + '</h2></div>' +
    '<button type="button" class="btn ghost small" id="dlgClose">Close</button></div>' +
    '<div class="badges">' + statusBadge(c.status) + priorityBadge(c.priority) + '<span class="badge p-low">' + c.reportCount + ' report' + (c.reportCount > 1 ? 's' : '') + '</span></div>' +
    '<dl><dt>Location</dt><dd>' + esc(c.location) + '</dd><dt>Description</dt><dd>' + esc(c.description) + '</dd>' +
    '<dt>Severity</dt><dd>' + c.severity + ' (student view)</dd><dt>Submitted</dt><dd>' + fmtDateTime(c.createdAt) + ' by ' + esc(c.reports[0].by) + '</dd>' +
    (isAdminUser && c.reports.length > 1 ? '<dt>Also reported by</dt><dd>' + c.reports.slice(1).map((r) => esc(r.by)).join(', ') + '</dd>' : '') + '</dl>' +
    (c.image ? '<img class="evidence" src="' + c.image + '" alt="Photo attached to the complaint">' : '') +
    '<h3>Priority score: ' + c.score + ' / 100</h3><div class="breakdown">' + p.parts.map((x) => x[0] + ' ' + x[1]).join(' + ') + ' = ' + p.score + '</div>' +
    '<h3>Status timeline</h3><ol class="timeline">' +
    c.timeline.map((t) => '<li class="t-' + slug(t.status) + '"><strong>' + t.status + '</strong><small>' + fmtDateTime(t.at) + (t.note ? ' · ' + esc(t.note) : '') + '</small></li>').join('') + '</ol>';

  if (c.feedback) {
    html += '<h3>Student feedback</h3><p><span class="stars-static">' + stars(c.feedback.rating) + '</span> ' + esc(c.feedback.comment || '') + '<br><small class="muted">by ' + esc(c.feedback.by) + '</small></p>';
  } else if (c.status === 'Resolved' && isReporter && !isAdminUser) {
    html += '<div class="feedback-box"><strong>How did we do?</strong><div class="stars" id="stars">' +
      [1, 2, 3, 4, 5].map((n) => '<button type="button" data-n="' + n + '" aria-label="' + n + ' star">★</button>').join('') + '</div>' +
      '<textarea id="fbComment" rows="2" maxlength="200" placeholder="Optional comment"></textarea><small class="err" id="fbErr"></small>' +
      '<div style="margin-top:.6rem"><button type="button" class="btn primary" id="fbSubmit">Send feedback</button></div></div>';
  }
  if (isAdminUser) {
    html += '<div class="admin-box"><strong>Update status</strong><div class="row" style="margin-top:.6rem">' +
      '<select id="newStatus">' + STATUSES.map((s) => '<option' + (s === c.status ? ' selected' : '') + '>' + s + '</option>').join('') + '</select>' +
      '<input id="statusNote" maxlength="100" placeholder="Note for the timeline (optional)">' +
      '<button type="button" class="btn primary" id="saveStatus">Save</button></div>' +
      '<div style="margin-top:.8rem"><button type="button" class="btn danger small" id="deleteBtn">Delete complaint</button></div></div>';
  }
  return html + '</div>';
}

function bindDetail(c) {
  $('#dlgClose').addEventListener('click', () => $('#detail').close());
  const saveBtn = $('#saveStatus');
  if (saveBtn) {
    saveBtn.addEventListener('click', () => {
      const status = $('#newStatus').value;
      const note = $('#statusNote').value.trim();
      if (status === c.status && !note) { toast('Choose a different status or add a note.'); return; }
      if (!updateStatus(c, status, note || (status === c.status ? '' : 'Status changed to ' + status))) {
        logout('Your admin session has ended. Please log in again.');
        return;
      }
      toast(c.id + ' updated to ' + status);
      openDetail(c.id);
      renderCurrent();
    });
    $('#deleteBtn').addEventListener('click', () => {
      if (confirm('Delete ' + c.id + ' permanently?')) {
        if (!deleteComplaint(c.id)) {
          logout('Your admin session has ended. Please log in again.');
          return;
        }
        $('#detail').close();
        renderCurrent();
        toast(c.id + ' deleted');
      }
    });
  }
  const starBox = $('#stars');
  if (starBox) {
    let rating = 0;
    $$('button', starBox).forEach((b) => b.addEventListener('click', () => {
      rating = Number(b.dataset.n);
      $$('button', starBox).forEach((x) => x.classList.toggle('on', Number(x.dataset.n) <= rating));
    }));
    $('#fbSubmit').addEventListener('click', () => {
      if (!rating) { $('#fbErr').textContent = 'Please choose 1 to 5 stars.'; return; }
      c.feedback = { rating, comment: $('#fbComment').value.trim(), by: state.user.trim(), at: iso() };
      persist();
      toast('Thank you for your feedback!');
      openDetail(c.id);
    });
  }
}

/* ---------- 6b. Login / password dialogs ---------- */
function openLogin() {
  $('#loginUser').value = '';
  $('#loginPass').value = '';
  $('#loginPass').type = 'password';
  $('#showPw').checked = false;
  $('#loginErr').textContent = '';
  $('#loginDlg').showModal();
  $('#loginUser').focus();
}
function onLogin(e) {
  e.preventDefault();
  const err = $('#loginErr');
  const user = $('#loginUser').value;
  const pass = $('#loginPass').value;
  if (!user.trim() || !pass) { err.textContent = 'Enter your username and password.'; return; }
  const res = attemptLogin(user, pass);
  if (!res.ok) {
    err.textContent = res.msg;
    $('#loginPass').value = '';
    $('#loginPass').focus();
    return;
  }
  $('#loginPass').value = '';
  $('#loginDlg').close();
  state.view = 'dashboard';
  applySession();
  toast('Welcome, ' + getSession().user + '.');
}
function onChangePw(e) {
  e.preventDefault();
  const msg = changePassword($('#pwCurrent').value, $('#pwNew').value, $('#pwAgain').value);
  if (msg) { $('#pwErr').textContent = msg; return; }
  $('#pwDlg').close();
  toast('Password changed.');
  renderDashboard(); // clears the default-password reminder
}
function renderAdminList() {
  const me = getSession() ? getSession().user.toLowerCase() : '';
  $('#adminList').innerHTML = getAdmins().map((a) => {
    const mine = a.user.toLowerCase() === me;
    return '<li><span><strong>' + esc(a.user) + '</strong>' + (mine ? ' <em>(you)</em>' : '') +
      '<small>' + (a.createdBy ? 'added by ' + esc(a.createdBy) + ' on ' + fmtDate(a.createdAt) : 'original account') + '</small></span>' +
      (mine ? '' : '<button type="button" class="btn danger small" data-remove="' + esc(a.user) + '">Remove</button>') + '</li>';
  }).join('');
}
function openAdmins() {
  ['newAdminUser', 'newAdminPass', 'newAdminPass2'].forEach((id) => { $('#' + id).value = ''; });
  $('#adminsErr').textContent = '';
  renderAdminList();
  $('#adminsDlg').showModal();
}
function onAddAdmin(e) {
  e.preventDefault();
  const name = $('#newAdminUser').value.trim();
  const msg = addAdmin(name, $('#newAdminPass').value, $('#newAdminPass2').value);
  if (msg) { $('#adminsErr').textContent = msg; return; }
  ['newAdminUser', 'newAdminPass', 'newAdminPass2'].forEach((id) => { $('#' + id).value = ''; });
  $('#adminsErr').textContent = '';
  renderAdminList();
  toast('Admin “' + name + '” added. They can log in with that username and password.');
}
function initAuth() {
  $('#adminsBtn').addEventListener('click', openAdmins);
  $('#adminsClose').addEventListener('click', () => $('#adminsDlg').close());
  $('#addAdminForm').addEventListener('submit', onAddAdmin);
  $('#adminList').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-remove]');
    if (!btn) return;
    const name = btn.dataset.remove;
    if (!confirm('Remove admin “' + name + '”? They will not be able to log in any more.')) return;
    const msg = removeAdmin(name);
    $('#adminsErr').textContent = msg || '';
    if (!msg) { renderAdminList(); toast('Admin “' + name + '” removed.'); }
  });
  $('#adminLoginBtn').addEventListener('click', openLogin);
  $('#loginCancel').addEventListener('click', () => $('#loginDlg').close());
  $('#loginForm').addEventListener('submit', onLogin);
  $('#showPw').addEventListener('change', (e) => { $('#loginPass').type = e.target.checked ? 'text' : 'password'; });
  $('#logoutBtn').addEventListener('click', () => logout('You have been logged out.'));
  $('#changePwBtn').addEventListener('click', () => {
    ['pwCurrent', 'pwNew', 'pwAgain'].forEach((id) => { $('#' + id).value = ''; });
    $('#pwErr').textContent = '';
    $('#pwDlg').showModal();
    $('#pwCurrent').focus();
  });
  $('#pwCancel').addEventListener('click', () => $('#pwDlg').close());
  $('#pwForm').addEventListener('submit', onChangePw);
  ['click', 'keydown'].forEach((ev) => document.addEventListener(ev, touchSession, true));
  // idle timeout: sign out when the session has expired
  setInterval(() => { if (state.role === 'admin' && !isAdmin()) logout('Session expired after 15 minutes without activity. Please log in again.'); }, 10000);
}

/* ---------- 7. Init ---------- */
function init() {
  complaints = load(STORE.complaints, null);
  if (!Array.isArray(complaints) || load(STORE.ver, 0) !== SCHEMA) {
    save(STORE.ver, SCHEMA);
    save(STORE.counter, 0);
    complaints = seedData();
    persist();
  } else {
    persist(); // refreshes priority scores (waiting time changes every day)
  }
  state.user = load(STORE.user, 'Demo Student');
  $('#userName').value = state.user;

  const cat = $('#category');
  Object.keys(CATEGORY_POINTS).forEach((k) => cat.insertAdjacentHTML('beforeend', '<option>' + k + '</option>'));
  buildMap();

  $('#complaintForm').addEventListener('submit', onSubmit);
  $('#clearForm').addEventListener('click', () => { resetForm(); $('#submitResult').hidden = true; });
  $('#description').addEventListener('input', (e) => {
    $('#descCount').textContent = e.target.value.length + '/300';
    if (e.target.value.trim().length >= 15) setErr('description', '');
  });
  $('#category').addEventListener('change', () => setErr('category', ''));
  $('#image').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    setErr('image', '');
    if (!file) { clearImage(); return; }
    if (!/^image\/(jpeg|png|webp)$/.test(file.type)) { setErr('image', 'Only JPG, PNG or WebP images are allowed.'); clearImage(); return; }
    if (file.size > 5 * 1024 * 1024) { setErr('image', 'Image must be under 5 MB.'); clearImage(); return; }
    try {
      state.image = await compressImage(file);
      $('#preview').src = state.image;
      $('#previewBox').hidden = false;
    } catch (err) {
      setErr('image', 'Could not read this image.');
      clearImage();
    }
  });
  $('#removeImg').addEventListener('click', clearImage);

  $('#userName').addEventListener('input', (e) => {
    state.user = e.target.value;
    save(STORE.user, state.user);
    if (state.view === 'my') renderList('my', true);
  });
  initAuth();

  // open a complaint from any table row or "urgent" item
  document.addEventListener('click', (e) => {
    const el = e.target.closest('tr[data-id], .urgent-item[data-id]');
    if (el) openDetail(el.dataset.id);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      const el = e.target.closest && e.target.closest('tr[data-id], .urgent-item[data-id]');
      if (el) openDetail(el.dataset.id);
    }
  });
  $('#detail').addEventListener('click', (e) => { if (e.target === $('#detail')) $('#detail').close(); });

  $('#resetDemo').addEventListener('click', () => {
    if (!isAdmin()) { logout('Please log in as admin first.'); return; }
    if (confirm('Delete all current data and restore the demo complaints?')) {
      save(STORE.counter, 0);
      complaints = seedData();
      persist();
      renderCurrent();
      toast('Demo data restored.');
    }
  });

  try { localStorage.removeItem(STORE.role); } catch (e) { /* old role flag is no longer used */ }
  applySession();
}

document.addEventListener('DOMContentLoaded', init);
