# -*- coding: utf-8 -*-
"""مختبر الأمن السيبراني - خادم بايثون بدون مكتبات خارجية.
MODE=site  -> الموقع العام الآمن   |   MODE=lab -> المختبر التدريبي (فيه ثغرات عمدًا)"""
import os, re, sqlite3, hashlib, hmac, secrets, html, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from http.cookies import SimpleCookie

BASE = os.path.dirname(os.path.abspath(__file__))
MODE = os.environ.get('MODE', 'site')
DATA = os.environ.get('DATA_DIR', os.path.join(BASE, 'data'))
DB = os.path.join(DATA, 'site.db' if MODE == 'site' else 'lab.db')
SESS = {}
e = lambda s: html.escape('' if s is None else str(s))

ROLES = {'admin': 'مدير النظام', 'manager': 'مدير قسم', 'employee': 'موظف', 'user': 'مستخدم عادي'}
PERMS = {
 'admin': ['admin_panel', 'staff_panel', 'manage_accounts', 'manage_employees', 'view_departments', 'view_demo', 'view_logs'],
 'manager': ['staff_panel', 'manage_employees', 'view_departments', 'view_demo'],
 'employee': ['staff_panel', 'view_departments'],
 'user': []}
PAGES = [('/admin', 'لوحة المدير', 'admin_panel'), ('/staff', 'لوحة الموظف', 'staff_panel'), ('/me', 'لوحتي', None),
 ('/accounts', 'إدارة الحسابات', 'manage_accounts'), ('/employees', 'إدارة الموظفين', 'manage_employees'),
 ('/departments', 'الأقسام والإدارات', 'view_departments'), ('/demo-users', 'بيانات تجريبية', 'view_demo'),
 ('/logs', 'سجل العمليات', 'view_logs'), ('/settings', 'إعدادات الحساب', None)]

SCHEMA_SITE = """
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, name TEXT, pw TEXT, role TEXT, dept_id INTEGER, active INTEGER DEFAULT 1, fails INTEGER DEFAULT 0, locked REAL DEFAULT 0);
CREATE TABLE roles(name TEXT PRIMARY KEY, label TEXT);
CREATE TABLE role_perms(role TEXT, perm TEXT);
CREATE TABLE departments(id INTEGER PRIMARY KEY, name TEXT, head TEXT);
CREATE TABLE employees(id INTEGER PRIMARY KEY, name TEXT, title TEXT, dept_id INTEGER);
CREATE TABLE logs(id INTEGER PRIMARY KEY, ts TEXT, actor TEXT, action TEXT);"""
SCHEMA_LAB = """CREATE TABLE lab_users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, note TEXT);"""

def hp(p, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + '$' + hashlib.pbkdf2_hmac('sha256', p.encode(), salt.encode(), 100000).hex()
def vp(p, stored): return hmac.compare_digest(hp(p, stored.split('$')[0]), stored)

def db(sql, a=()):
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    try:
        r = c.execute(sql, a).fetchall(); c.commit(); return r
    finally: c.close()

def init():
    os.makedirs(DATA, exist_ok=True)
    if os.path.exists(DB): return
    c = sqlite3.connect(DB)
    if MODE == 'site':
        c.executescript(SCHEMA_SITE)
        for r, l in ROLES.items():
            c.execute('INSERT INTO roles VALUES(?,?)', (r, l))
            for p in PERMS[r]: c.execute('INSERT INTO role_perms VALUES(?,?)', (r, p))
        for n, h in [('الأمن الدفاعي', 'سارة'), ('اختبار الاختراق', 'عمر'), ('الدعم الفني', 'منى')]:
            c.execute('INSERT INTO departments(name,head) VALUES(?,?)', (n, h))
        for u, n, p, r, d in [('admin', 'مدير النظام (وهمي)', 'Admin#2024', 'admin', 1), ('manager1', 'سارة - مدير قسم', 'Manager#2024', 'manager', 1),
                              ('employee1', 'خالد - موظف', 'Employee#2024', 'employee', 2), ('user1', 'ليلى - مستخدمة', 'User#2024', 'user', 3)]:
            c.execute('INSERT INTO users(username,name,pw,role,dept_id) VALUES(?,?,?,?,?)', (u, n, hp(p), r, d))
        for n, t, d in [('سارة', 'رئيسة فريق الدفاع', 1), ('خالد', 'محلل أمني', 2), ('منى', 'مسؤولة الدعم', 3)]:
            c.execute('INSERT INTO employees(name,title,dept_id) VALUES(?,?,?)', (n, t, d))
    else:
        c.executescript(SCHEMA_LAB)
        c.executemany('INSERT INTO lab_users(username,password,role,note) VALUES(?,?,?,?)', [
            ('ali', '1234', 'user', 'ملاحظة علي الخاصة: FLAG{idor_ali}'),
            ('sara', 'abcd', 'user', 'ملاحظة سارة الخاصة: FLAG{idor_sara}'),
            ('admin', 'admin123', 'admin', 'سر المدير: FLAG{sqli_admin}')])
    c.commit(); c.close()

def log(actor, action):
    db('INSERT INTO logs(ts,actor,action) VALUES(?,?,?)', (time.strftime('%Y-%m-%d %H:%M:%S'), actor, action))

CSS = """*{box-sizing:border-box}body{margin:0;font-family:Tahoma,Arial,sans-serif;background:#f3f5f9;color:#1b2430;line-height:1.8}
header{background:#12263f;padding:10px 14px}header h1{margin:0;font-size:18px;color:#fff}nav{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
nav a,nav button{color:#fff;background:#24476f;padding:4px 10px;border-radius:6px;text-decoration:none;font-size:14px;border:0;cursor:pointer;font-family:inherit}
main{max-width:900px;margin:16px auto;padding:0 12px}.card{background:#fff;border-radius:10px;padding:16px;margin-bottom:14px;box-shadow:0 1px 4px #0002}
input,select{width:100%;padding:9px;margin:4px 0 10px;border:1px solid #bbb;border-radius:6px;font-family:inherit;font-size:15px}
button.b{background:#1f6feb;color:#fff;border:0;padding:9px 18px;border-radius:6px;font-family:inherit;cursor:pointer}
.tw{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}th,td{padding:7px;border-bottom:1px solid #ddd;text-align:right}
.err{background:#ffe3e3;padding:8px;border-radius:6px}.ok{background:#e0f7e5;padding:8px;border-radius:6px}.warn{background:#fff3cd;padding:10px;border-radius:6px}
td form{display:flex;gap:4px;align-items:center}td select,td input{margin:0;width:auto}"""

def layout(title, body, nav, code=200):
    return code, f'<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)} - مختبر الأمن السيبراني</title><style>{CSS}</style></head><body><header><h1>🛡️ مختبر الأمن السيبراني</h1><nav>{nav}</nav></header><main>{body}</main></body></html>'

def table(heads, rows):
    return '<div class="tw"><table><tr>' + ''.join(f'<th>{h}</th>' for h in heads) + '</tr>' + ''.join('<tr>' + ''.join(f'<td>{c}</td>' for c in r) + '</tr>' for r in rows) + '</table></div>'

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, res, extra=()):
        code, body = res; b = body.encode()
        self.send_response(code); self.send_header('Content-Type', 'text/html; charset=utf-8'); self.send_header('Content-Length', str(len(b)))
        if MODE == 'site':
            self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header('X-Content-Type-Options', 'nosniff')
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def redir(self, to, extra=()):
        self.send_response(302); self.send_header('Location', to)
        for k, v in extra: self.send_header(k, v)
        self.end_headers()
    def route(self, m):
        u = urlparse(self.path); qs = {k: v[0] for k, v in parse_qs(u.query).items()}; f = {}
        if m == 'POST':
            n = int(self.headers.get('Content-Length', 0) or 0)
            if n > 20000: return self.out((413, 'too big'))
            f = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        p = u.path.rstrip('/') or '/'
        try: (site if MODE == 'site' else lab)(self, m, p, qs, f)
        except Exception as ex:
            print('ERR', ex); self.out(layout('خطأ', '<div class="card err">حدث خطأ في الخادم.</div>', '<a href="/">الرئيسية</a>', 500))
    do_GET = lambda self: self.route('GET')
    do_POST = lambda self: self.route('POST')

# ------------------------------------------------ الموقع العام (آمن) ------------------------------------------------
def cur_user(s):
    ck = SimpleCookie(s.headers.get('Cookie', ''))
    ss = SESS.get(ck['sid'].value) if 'sid' in ck else None
    if not ss: return None
    r = db('SELECT * FROM users WHERE id=?', (ss['uid'],))
    if not r or not r[0]['active']: return None
    u = dict(r[0]); u['csrf'] = ss['csrf']
    u['perms'] = {x['perm'] for x in db('SELECT perm FROM role_perms WHERE role=?', (u['role'],))}
    return u

def page(s, title, body, u=None, code=200, extra=()):
    nav = '<a href="/">الرئيسية</a>'
    if u:
        nav += ''.join(f'<a href="{a}">{l}</a>' for a, l, pm in PAGES if pm is None or pm in u['perms'])
        nav += f'<form method="post" action="/logout" style="display:inline"><input type="hidden" name="csrf" value="{u["csrf"]}"><button>خروج</button></form>'
    else: nav += '<a href="/login">تسجيل الدخول</a><a href="/register">إنشاء حساب</a>'
    s.out(layout(title, body, nav, code), extra)

def need(s, u, perm, path):
    if not u: s.redir('/login'); return False
    if perm and perm not in u['perms']:
        log(u['username'], 'محاولة وصول مرفوضة إلى ' + path)
        page(s, 'ممنوع', '<div class="card err"><h2>⛔ غير مصرّح</h2><p>ليست لديك صلاحية لهذه الصفحة (تم التحقق في الخادم).</p></div>', u, 403); return False
    return True

def csrf_ok(u, f): return u and hmac.compare_digest(f.get('csrf', ''), u['csrf'])

def site(s, m, p, qs, f):
    u = cur_user(s)
    if p == '/':
        return page(s, 'الرئيسية', '<div class="card"><h2>أهلاً بك في مختبر الأمن السيبراني</h2><p>منصة تعليمية بسيطة لتعلّم التحكم بالوصول والصلاحيات. كل البيانات وهمية.</p></div><div class="card"><h3>الحسابات التجريبية</h3>' + table(['المستخدم', 'كلمة المرور', 'الدور'], [['admin', 'Admin#2024', 'مدير النظام'], ['manager1', 'Manager#2024', 'مدير قسم'], ['employee1', 'Employee#2024', 'موظف'], ['user1', 'User#2024', 'مستخدم عادي']]) + '</div>', u)
    if p == '/login':
        if u: return s.redir('/dashboard')
        msg = ''
        if m == 'POST':
            r = db('SELECT * FROM users WHERE username=?', (f.get('username', '')[:30],))
            now = time.time(); bad = 'اسم المستخدم أو كلمة المرور غير صحيحة'
            if r and r[0]['locked'] > now: msg = 'تم قفل الحساب مؤقتًا بسبب محاولات كثيرة. حاول بعد دقيقة.'
            elif r and r[0]['active'] and vp(f.get('password', ''), r[0]['pw']):
                db('UPDATE users SET fails=0 WHERE id=?', (r[0]['id'],))
                sid = secrets.token_urlsafe(24); SESS[sid] = {'uid': r[0]['id'], 'csrf': secrets.token_hex(16)}
                log(r[0]['username'], 'تسجيل دخول ناجح')
                sec = '; Secure' if s.headers.get('X-Forwarded-Proto') == 'https' else ''
                return s.redir('/dashboard', [('Set-Cookie', f'sid={sid}; HttpOnly; SameSite=Lax; Path=/{sec}')])
            else:
                msg = bad
                if r:
                    n = r[0]['fails'] + 1
                    db('UPDATE users SET fails=?, locked=? WHERE id=?', (0 if n >= 5 else n, now + 60 if n >= 5 else 0, r[0]['id']))
                    log(r[0]['username'], 'فشل تسجيل دخول')
        return page(s, 'تسجيل الدخول', f'<div class="card"><h2>تسجيل الدخول</h2>{"<p class=err>"+e(msg)+"</p>" if msg else ""}<form method="post">اسم المستخدم<input name="username" required>كلمة المرور<input name="password" type="password" required><button class="b">دخول</button></form></div>')
    if p == '/register':
        msg = ''
        if m == 'POST':
            un, nm, pw = f.get('username', ''), f.get('name', '').strip(), f.get('password', '')
            if not re.fullmatch(r'[A-Za-z0-9_]{3,20}', un): msg = 'اسم المستخدم: 3-20 حرفًا إنجليزيًا أو أرقامًا أو _'
            elif not 2 <= len(nm) <= 40: msg = 'الاسم من 2 إلى 40 حرفًا'
            elif len(pw) < 8: msg = 'كلمة المرور 8 أحرف على الأقل'
            elif db('SELECT 1 FROM users WHERE username=?', (un,)): msg = 'اسم المستخدم مستخدم من قبل'
            else:
                db('INSERT INTO users(username,name,pw,role) VALUES(?,?,?,?)', (un, nm, hp(pw), 'user'))  # الدور دائمًا user
                log(un, 'إنشاء حساب جديد'); return s.redir('/login')
        return page(s, 'إنشاء حساب', f'<div class="card"><h2>إنشاء حساب</h2>{"<p class=err>"+e(msg)+"</p>" if msg else ""}<form method="post">اسم المستخدم (إنجليزي)<input name="username" required>الاسم الكامل<input name="name" required>كلمة المرور<input name="password" type="password" required><button class="b">إنشاء</button></form></div>')
    if p == '/logout':
        if m == 'POST' and csrf_ok(u, f):
            ck = SimpleCookie(s.headers.get('Cookie', '')); SESS.pop(ck['sid'].value, None); log(u['username'], 'تسجيل خروج')
        return s.redir('/')
    if p == '/dashboard':
        if not u: return s.redir('/login')
        return s.redir({'admin': '/admin', 'manager': '/staff', 'employee': '/staff'}.get(u['role'], '/me'))
    if p == '/admin':
        if not need(s, u, 'admin_panel', p): return
        n = lambda t: db(f'SELECT COUNT(*) c FROM {t}')[0]['c']
        return page(s, 'لوحة المدير', f'<div class="card"><h2>لوحة مدير النظام</h2><p>الحسابات: <b>{n("users")}</b> | الموظفون: <b>{n("employees")}</b> | الأقسام: <b>{n("departments")}</b> | السجلات: <b>{n("logs")}</b></p></div>', u)
    if p == '/staff':
        if not need(s, u, 'staff_panel', p): return
        return page(s, 'لوحة الموظف', f'<div class="card"><h2>لوحة الموظف</h2><p>مرحبًا {e(u["name"])} — دورك: {ROLES[u["role"]]}</p></div>', u)
    if p == '/me':
        if not need(s, u, None, p): return
        d = db('SELECT name FROM departments WHERE id=?', (u['dept_id'],))
        return page(s, 'لوحتي', f'<div class="card"><h2>لوحة المستخدم</h2><p>الاسم: {e(u["name"])}<br>اسم المستخدم: {e(u["username"])}<br>الدور: {ROLES[u["role"]]}<br>القسم: {e(d[0]["name"]) if d else "—"}</p></div>', u)
    if p == '/accounts':
        if not need(s, u, 'manage_accounts', p): return
        msg = ''
        if m == 'POST':
            if not csrf_ok(u, f): return page(s, 'ممنوع', '<div class="card err">رمز CSRF غير صحيح</div>', u, 403)
            try: tid = int(f.get('uid', 0))
            except ValueError: tid = 0
            if f.get('role') in ROLES and tid != u['id'] and db('SELECT 1 FROM users WHERE id=?', (tid,)):
                act = 1 if f.get('active') == '1' else 0
                db('UPDATE users SET role=?, active=? WHERE id=?', (f['role'], act, tid)); log(u['username'], f'تعديل الحساب {tid}: دور={f["role"]} نشط={act}'); msg = '<p class="ok">تم الحفظ</p>'
            else: msg = '<p class="err">طلب غير صالح</p>'
        rows = []
        for r in db('SELECT * FROM users ORDER BY id'):
            if r['id'] == u['id']: rows.append([e(r['username']), e(r['name']), ROLES[r['role']], 'حسابك', ''])
            else:
                opts = ''.join(f'<option value="{k}"{" selected" if k == r["role"] else ""}>{v}</option>' for k, v in ROLES.items())
                rows.append([e(r['username']), e(r['name']), ROLES[r['role']], ('نشط' if r['active'] else 'موقوف'), f'<form method="post"><input type="hidden" name="csrf" value="{u["csrf"]}"><input type="hidden" name="uid" value="{r["id"]}"><select name="role">{opts}</select><select name="active"><option value="1"{" selected" if r["active"] else ""}>نشط</option><option value="0"{"" if r["active"] else " selected"}>موقوف</option></select><button class="b">حفظ</button></form>'])
        return page(s, 'إدارة الحسابات', f'<div class="card"><h2>إدارة الحسابات</h2>{msg}' + table(['المستخدم', 'الاسم', 'الدور', 'الحالة', 'تعديل'], rows) + '</div>', u)
    if p == '/employees':
        if not need(s, u, 'manage_employees', p): return
        msg = ''
        if m == 'POST':
            nm, tt = f.get('name', '').strip(), f.get('title', '').strip()
            if not csrf_ok(u, f): return page(s, 'ممنوع', '<div class="card err">رمز CSRF غير صحيح</div>', u, 403)
            if 2 <= len(nm) <= 40 and 2 <= len(tt) <= 40 and f.get('dept_id', '').isdigit() and db('SELECT 1 FROM departments WHERE id=?', (int(f['dept_id']),)):
                db('INSERT INTO employees(name,title,dept_id) VALUES(?,?,?)', (nm, tt, int(f['dept_id']))); log(u['username'], 'إضافة موظف: ' + nm); msg = '<p class="ok">تمت الإضافة</p>'
            else: msg = '<p class="err">بيانات غير صالحة</p>'
        rows = [[e(r['name']), e(r['title']), e(r['dept'])] for r in db('SELECT e.name,e.title,d.name dept FROM employees e LEFT JOIN departments d ON d.id=e.dept_id')]
        dopts = ''.join(f'<option value="{d["id"]}">{e(d["name"])}</option>' for d in db('SELECT * FROM departments'))
        return page(s, 'إدارة الموظفين', f'<div class="card"><h2>الموظفون</h2>{msg}' + table(['الاسم', 'المسمى', 'القسم'], rows) + f'</div><div class="card"><h3>إضافة موظف</h3><form method="post"><input type="hidden" name="csrf" value="{u["csrf"]}">الاسم<input name="name" required>المسمى<input name="title" required>القسم<select name="dept_id">{dopts}</select><button class="b">إضافة</button></form></div>', u)
    if p == '/departments':
        if not need(s, u, 'view_departments', p): return
        return page(s, 'الأقسام', '<div class="card"><h2>الأقسام والإدارات</h2>' + table(['القسم', 'رئيس القسم'], [[e(r['name']), e(r['head'])] for r in db('SELECT * FROM departments')]) + '</div>', u)
    if p == '/demo-users':
        if not need(s, u, 'view_demo', p): return
        return page(s, 'بيانات تجريبية', '<div class="card"><h2>بيانات المستخدمين التجريبية</h2><p class="warn">بيانات وهمية للتدريب فقط.</p>' + table(['المستخدم', 'الاسم', 'الدور', 'القسم'], [[e(r['username']), e(r['name']), ROLES[r['role']], e(r['dn'] or '—')] for r in db('SELECT u.*,d.name dn FROM users u LEFT JOIN departments d ON d.id=u.dept_id')]) + '</div>', u)
    if p == '/logs':
        if not need(s, u, 'view_logs', p): return
        return page(s, 'سجل العمليات', '<div class="card"><h2>سجل العمليات (آخر 100)</h2>' + table(['الوقت', 'المنفّذ', 'العملية'], [[e(r['ts']), e(r['actor']), e(r['action'])] for r in db('SELECT * FROM logs ORDER BY id DESC LIMIT 100')]) + '</div>', u)
    if p == '/settings':
        if not need(s, u, None, p): return
        msg = ''
        if m == 'POST':
            if not csrf_ok(u, f): return page(s, 'ممنوع', '<div class="card err">رمز CSRF غير صحيح</div>', u, 403)
            nm = f.get('name', '').strip()
            if f.get('new'):
                if vp(f.get('old', ''), u['pw']) and len(f['new']) >= 8:
                    db('UPDATE users SET pw=? WHERE id=?', (hp(f['new']), u['id'])); log(u['username'], 'تغيير كلمة المرور'); msg = '<p class="ok">تم تغيير كلمة المرور</p>'
                else: msg = '<p class="err">كلمة المرور الحالية خاطئة أو الجديدة أقل من 8 أحرف</p>'
            elif 2 <= len(nm) <= 40:
                db('UPDATE users SET name=? WHERE id=?', (nm, u['id'])); log(u['username'], 'تغيير الاسم'); msg = '<p class="ok">تم حفظ الاسم</p>'; u['name'] = nm
        return page(s, 'إعدادات الحساب', f'<div class="card"><h2>إعدادات الحساب</h2>{msg}<form method="post"><input type="hidden" name="csrf" value="{u["csrf"]}">الاسم<input name="name" value="{e(u["name"])}"><button class="b">حفظ الاسم</button></form></div><div class="card"><h3>تغيير كلمة المرور</h3><form method="post"><input type="hidden" name="csrf" value="{u["csrf"]}">الحالية<input name="old" type="password">الجديدة (8+)<input name="new" type="password"><button class="b">تغيير</button></form></div>', u)
    page(s, 'غير موجود', '<div class="card err">الصفحة غير موجودة</div>', u, 404)

# ------------------------------------------------ المختبر التدريبي (ثغرات عمدًا!) ------------------------------------------------
LNAV = '<a href="/">الرئيسية</a><a href="/login">دخول</a><a href="/profile?id=1">IDOR</a><a href="/search">SQLi</a><a href="/xss">XSS</a><a href="/admin">صلاحيات</a>'
def lp(s, t, b, code=200, extra=()):
    s.out(layout(t, '<div class="warn">⚠️ مختبر تدريبي فيه ثغرات عمدًا، بيانات وهمية فقط. لا تضع فيه أي بيانات حقيقية.</div><br>' + b, LNAV, code), extra)
def lq(sql):
    c = sqlite3.connect(DB)
    try: return c.execute(sql).fetchall()
    finally: c.close()

def lab(s, m, p, qs, f):
    ck = SimpleCookie(s.headers.get('Cookie', ''))
    uid = ck['lab_uid'].value if 'lab_uid' in ck else None
    role = ck['lab_role'].value if 'lab_role' in ck else None
    if p == '/':
        return lp(s, 'المختبر', '<div class="card"><h2>تمارين المختبر</h2><ol><li><b>أخطاء المصادقة وSQLi:</b> صفحة الدخول</li><li><b>IDOR:</b> صفحة الملف الشخصي</li><li><b>SQL Injection:</b> البحث</li><li><b>XSS:</b> صفحة الصدى</li><li><b>تصعيد الصلاحيات:</b> صفحة المدير</li></ol><p>الهدف: اجمع كل FLAG ثم اقرأ الإصلاح بالأسفل.</p></div>')
    if p == '/login':
        msg = ''
        if m == 'POST':
            un, pw = f.get('username', ''), f.get('password', '')
            if "'" not in un and not lq(f"SELECT id FROM lab_users WHERE username='{un}'"):
                msg = 'المستخدم غير موجود'   # ثغرة: تسريب وجود المستخدم
            try: r = lq(f"SELECT id,role FROM lab_users WHERE username='{un}' AND password='{pw}'")  # ثغرة: SQLi
            except Exception as ex: return lp(s, 'دخول', f'<div class="card err">خطأ SQL: {ex}</div>')  # ثغرة: تسريب الأخطاء
            if r:
                return s.redir('/profile?id=' + str(r[0][0]), [('Set-Cookie', f'lab_uid={r[0][0]}; Path=/'), ('Set-Cookie', f'lab_role={r[0][1]}; Path=/')])  # ثغرة: الدور في كوكي غير موقّع
            msg = msg or 'كلمة المرور خاطئة'
        return lp(s, 'دخول', f'<div class="card"><h2>دخول ضعيف</h2>{"<p class=err>"+msg+"</p>" if msg else ""}<form method="post">المستخدم<input name="username">كلمة المرور<input name="password"><button class="b">دخول</button></form><p>تلميح: جرّب <code>\' OR \'1\'=\'1</code>، وجرّب تخمين كلمات المرور (لا يوجد قفل).</p></div>')
    if p == '/profile':
        r = lq(f"SELECT username,role,note FROM lab_users WHERE id={int(qs.get('id', 0) or 0)}")  # ثغرة IDOR: لا فحص ملكية
        b = f'<div class="card"><h2>الملف الشخصي</h2>' + (f'<p>{e(r[0][0])} ({e(r[0][1])})<br>{e(r[0][2])}</p>' if r else '<p>لا يوجد</p>') + '<p>تلميح: غيّر رقم id في الرابط.</p></div>'
        return lp(s, 'الملف', b)
    if p == '/search':
        q = qs.get('q', '')
        try: rows = lq(f"SELECT id,username FROM lab_users WHERE username LIKE '%{q}%'") if q else []  # ثغرة SQLi
        except Exception as ex: rows = [('خطأ', str(ex))]
        return lp(s, 'بحث', '<div class="card"><h2>بحث عن مستخدم</h2><form><input name="q" placeholder="ابحث"><button class="b">بحث</button></form>' + table(['id', 'المستخدم'], [[e(a), e(b)] for a, b in rows]) + '<p>تلميح: UNION SELECT لقراءة عمود note.</p></div>')
    if p == '/xss':
        return lp(s, 'XSS', f'<div class="card"><h2>صفحة الصدى</h2><form><input name="q"><button class="b">أرسل</button></form><p>أنت كتبت: {qs.get("q", "")}</p><p>تلميح: جرّب <code>&lt;img src=x onerror=alert(1)&gt;</code></p></div>')  # ثغرة XSS: بدون ترميز
    if p == '/admin':
        if role != 'admin': return lp(s, 'ممنوع', '<div class="card err">للمدير فقط. تلميح: انظر كوكي lab_role في أدوات المتصفح.</div>', 403)  # ثغرة: ثقة بالكوكي
        return lp(s, 'المدير', '<div class="card ok"><h2>لوحة المدير</h2>FLAG{privilege_escalation}</div>')
    lp(s, 'غير موجود', '<div class="card err">غير موجود</div>', 404)

if __name__ == '__main__':
    init()
    port = int(os.environ.get('PORT', 8000))
    print(f'MODE={MODE} http://127.0.0.1:{port}')
    ThreadingHTTPServer(('0.0.0.0', port), H).serve_forever()
