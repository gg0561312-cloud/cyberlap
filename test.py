import subprocess,sys,time,http.client,os,re,urllib.parse,shutil
def start(mode,port):
    d='/tmp/t_'+mode; shutil.rmtree(d,ignore_errors=True)
    return subprocess.Popen([sys.executable,'app.py'],env=dict(os.environ,MODE=mode,PORT=str(port),DATA_DIR=d),stdout=subprocess.DEVNULL)
def req(port,m,path,body=None,ck=''):
    c=http.client.HTTPConnection('127.0.0.1',port); h={'Cookie':ck}
    if body is not None: h['Content-Type']='application/x-www-form-urlencoded'; body=urllib.parse.urlencode(body)
    c.request(m,path,body,h); r=c.getresponse(); d=r.read().decode()
    return r.status,d,r.getheader('Set-Cookie'),r.getheader('Location')
ok=True
def chk(name,cond):
    global ok; ok&=bool(cond); print(('✅' if cond else '❌'),name)
def login(port,u,p):
    st,_,ck,_=req(port,'POST','/login',{'username':u,'password':p}); return (ck or '').split(';')[0]
a=start('site',8101); b=start('lab',8102); time.sleep(2)
try:
    chk('الرئيسية 200',req(8101,'GET','/')[0]==200)
    chk('زائر -> /logs يحوّل للدخول',req(8101,'GET','/logs')[0]==302)
    ad=login(8101,'admin','Admin#2024'); chk('دخول المدير',ad.startswith('sid='))
    for pg in ['/admin','/accounts','/employees','/departments','/demo-users','/logs','/settings','/me']:
        chk('المدير يفتح '+pg,req(8101,'GET',pg,ck=ad)[0]==200)
    us=login(8101,'user1','User#2024')
    for pg in ['/admin','/accounts','/employees','/logs','/demo-users','/departments']:
        chk('المستخدم ممنوع من '+pg,req(8101,'GET',pg,ck=us)[0]==403)
    chk('المستخدم يفتح /me',req(8101,'GET','/me',ck=us)[0]==200)
    em=login(8101,'employee1','Employee#2024')
    chk('الموظف يفتح /staff',req(8101,'GET','/staff',ck=em)[0]==200)
    chk('الموظف ممنوع من /accounts',req(8101,'GET','/accounts',ck=em)[0]==403)
    # تصعيد صلاحيات عبر POST من المستخدم
    st,pg,_,_=req(8101,'GET','/settings',ck=us); tok=re.search(r'name="csrf" value="(\w+)"',pg).group(1)
    chk('المستخدم لا يستطيع تعديل الأدوار',req(8101,'POST','/accounts',{'csrf':tok,'uid':'1','role':'user','active':'0'},ck=us)[0]==403)
    chk('POST بدون CSRF مرفوض',req(8101,'POST','/settings',{'name':'x'},ck=us)[0]==403)
    st,pg,_,_=req(8101,'GET','/accounts',ck=ad); tok=re.search(r'name="csrf" value="(\w+)"',pg).group(1)
    req(8101,'POST','/accounts',{'csrf':tok,'uid':'4','role':'employee','active':'1'},ck=ad)
    chk('المدير يرقّي user1 لموظف',req(8101,'GET','/staff',ck=us)[0]==200)
    req(8101,'POST','/register',{'username':'newbie','name':'جديد','password':'Passw0rd!!','role':'admin'})
    nb=login(8101,'newbie','Passw0rd!!'); chk('التسجيل ينتج مستخدمًا عاديًا (لا يمكن تمرير role)',req(8101,'GET','/admin',ck=nb)[0]==403)
    for i in range(5): req(8101,'POST','/login',{'username':'employee1','password':'bad'})
    chk('قفل الحساب بعد 5 محاولات',login(8101,'employee1','Employee#2024')=='')
    chk('سجل العمليات يحوي أحداثًا','تسجيل دخول ناجح' in req(8101,'GET','/logs',ck=ad)[1])
    # المختبر
    chk('المختبر: IDOR',('FLAG{idor_sara}' in req(8102,'GET','/profile?id=2')[1]))
    chk('المختبر: SQLi دخول',req(8102,'POST','/login',{'username':"admin' --",'password':'x'})[0]==302)
    q=urllib.parse.quote("zzz' UNION SELECT id,note FROM lab_users --")
    chk('المختبر: SQLi UNION','FLAG{sqli_admin}' in req(8102,'GET','/search?q='+q)[1])
    chk('المختبر: XSS ينعكس','<img src=x onerror=alert(1)>' in req(8102,'GET','/xss?q='+urllib.parse.quote('<img src=x onerror=alert(1)>'))[1])
    chk('المختبر: ممنوع بدون كوكي',req(8102,'GET','/admin')[0]==403)
    chk('المختبر: تصعيد بتعديل الكوكي','FLAG{privilege_escalation}' in req(8102,'GET','/admin',ck='lab_role=admin')[1])
    chk('الموقع العام لا يحتوي مسارات المختبر',req(8101,'GET','/xss')[0]==404)
finally:
    a.terminate(); b.terminate()
print('النتيجة:', 'نجحت كل الاختبارات' if ok else 'فيها إخفاقات'); sys.exit(0 if ok else 1)
