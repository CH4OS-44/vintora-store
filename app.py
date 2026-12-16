import psycopg
from urllib.request import Request, urlopen
from urllib.error import URLError
from html import escape
import os, json, secrets, hmac, re, time, base64, hashlib, struct
from pathlib import Path
from urllib.parse import urlsplit
from flask import Flask, request, session, jsonify, send_file
from werkzeug.security import generate_password_hash, check_password_hash
ROOT=Path(__file__).resolve().parent
app=Flask(__name__); app.secret_key=os.environ.get('VINTORA_SECRET') or secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=24*1024*1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict', SESSION_COOKIE_SECURE=os.environ.get('VINTORA_HTTPS')=='1')
password=os.environ.get('VINTORA_PASSWORD')
if not password or len(password)<12: raise RuntimeError('VINTORA_PASSWORD en az 12 karakter olmalı.')
password_hash=generate_password_hash(password)
TOTP_SECRET = os.environ['VINTORA_TOTP_SECRET'].strip().upper().replace(' ', '')
TOTP_KEY = base64.b32decode(TOTP_SECRET + '=' * (-len(TOTP_SECRET) % 8))
if len(TOTP_KEY) < 20: raise RuntimeError('TOTP anahtarı çok kısa')
app.config.update(SESSION_COOKIE_SECURE=True)

def matching_step(code):
    if not isinstance(code, str) or not re.fullmatch(r'[0-9]{6}', code): return None
    step = int(time.time()) // 30
    for n in (step, step-1, step+1):
        digest = hmac.new(TOTP_KEY, struct.pack('>Q', n), hashlib.sha1).digest()
        offset = digest[-1] & 15
        value = (struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff) % 1000000
        if hmac.compare_digest(f'{value:06d}', code): return n
    return None


DATABASE_URL = os.environ["DATABASE_URL"]

def db():
    return psycopg.connect(DATABASE_URL, sslmode="require")

with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS admin_security (id INTEGER PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0, blocked_until BIGINT NOT NULL DEFAULT 0, last_step BIGINT NOT NULL DEFAULT -1)")
    c.execute("ALTER TABLE admin_security ENABLE ROW LEVEL SECURITY")
    c.execute("REVOKE ALL ON TABLE admin_security FROM anon, authenticated")
    c.execute("INSERT INTO admin_security (id) VALUES (1) ON CONFLICT DO NOTHING")
    c.execute("CREATE TABLE IF NOT EXISTS catalog (id INTEGER PRIMARY KEY, data TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, data TEXT, created_at TIMESTAMPTZ DEFAULT NOW())")
    c.execute("INSERT INTO catalog (id, data) VALUES (1, %s) ON CONFLICT (id) DO NOTHING", ((ROOT / "demo.json").read_text(),))

with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS drop_subscribers (email TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, confirmed BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ DEFAULT NOW())")
    c.execute("ALTER TABLE drop_subscribers ENABLE ROW LEVEL SECURITY")
    c.execute("REVOKE ALL ON TABLE drop_subscribers FROM anon, authenticated")
    c.execute("CREATE TABLE IF NOT EXISTS drop_rate (id INTEGER PRIMARY KEY, last_send BIGINT NOT NULL DEFAULT 0)")
    c.execute("ALTER TABLE drop_rate ENABLE ROW LEVEL SECURITY")
    c.execute("REVOKE ALL ON TABLE drop_rate FROM anon, authenticated")
    c.execute("INSERT INTO drop_rate (id) VALUES (1) ON CONFLICT DO NOTHING")


# VINTORA_SANA_OZEL_NOT_DB_START
with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS love_notes (id TEXT PRIMARY KEY, message TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())")
    c.execute("ALTER TABLE love_notes ENABLE ROW LEVEL SECURITY")
    c.execute("REVOKE ALL ON TABLE love_notes FROM PUBLIC, anon, authenticated")
    c.execute("CREATE TABLE IF NOT EXISTS love_note_rate (id INTEGER PRIMARY KEY, last_send BIGINT NOT NULL DEFAULT 0)")
    c.execute("ALTER TABLE love_note_rate ENABLE ROW LEVEL SECURITY")
    c.execute("REVOKE ALL ON TABLE love_note_rate FROM PUBLIC, anon, authenticated")
    c.execute("INSERT INTO love_note_rate (id) VALUES (1) ON CONFLICT DO NOTHING")
# VINTORA_SANA_OZEL_NOT_DB_END

def catalog(c): return json.loads(c.execute('SELECT data FROM catalog WHERE id=1').fetchone()[0])
def error(msg,status=400): return jsonify(error=msg),status
@app.before_request
def guard():
 if session.get('admin'):
  if session.get('security_version') != 2 or time.time() - session.get('last_active', 0) >= 1800:
   session.clear()
  elif request.path in ('/api/session','/api/products','/api/orders','/api/activity','/api/love/notes'):
   session['last_active'] = int(time.time())
 if request.method in ('POST','PUT') and request.headers.get('Origin') and request.headers['Origin']!=os.environ.get('VINTORA_ORIGIN',request.host_url.rstrip('/')): return error('Geçersiz kaynak',403)
@app.get('/')
def home(): return send_file(ROOT/'index.html')
@app.get('/urun/<product_id>')
def product_page(product_id): return send_file(ROOT/'index.html')
@app.get('/favicon.png')
def favicon():
    return send_file(ROOT / 'favicon.png')
@app.get('/api/session')
def status(): return ('',204) if session.get('admin') else ('',401)
@app.post('/api/login')
def login():
 data = request.get_json(silent=True)
 if not isinstance(data, dict): data = {}
 p, code = data.get('password'), data.get('otp')
 with db() as c:
  failures, blocked, last_step = c.execute('SELECT failures, blocked_until, last_step FROM admin_security WHERE id=1 FOR UPDATE').fetchone()
  now = int(time.time())
  if blocked > now: return error('Çok fazla deneme. 15 dakika sonra tekrar deneyin.',429)
  if blocked: failures = 0
  step = matching_step(code) if isinstance(p,str) and len(p)<=1024 and check_password_hash(password_hash,p) else None
  if step is None or step <= last_step:
   failures += 1
   c.execute('UPDATE admin_security SET failures=%s, blocked_until=%s WHERE id=1',(failures,now+900 if failures>=5 else 0))
   return error('Çok fazla deneme. 15 dakika sonra tekrar deneyin.' if failures>=5 else 'Şifre veya doğrulama kodu geçersiz.',429 if failures>=5 else 401)
  c.execute('UPDATE admin_security SET failures=0, blocked_until=0, last_step=%s WHERE id=1',(step,))
 session.clear(); session.update(admin=True, security_version=2, last_active=int(time.time())); return '',204
@app.post('/api/activity')
def activity(): return ('',204) if session.get('admin') else ('',401)
@app.post('/api/logout')
def logout(): session.clear();return ('',204)
@app.route('/api/products',methods=['GET','PUT'])
def products():
 with db() as c:
  if request.method=='GET': return jsonify(catalog(c))
  if not session.get('admin'): return error('Yetkisiz',401)
  rows=request.get_json(silent=True)
  try:
   assert isinstance(rows,list) and len(rows)<=500
   ids=set()
   for p in rows:
    assert re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',p['id']) and p['id'] not in ids;ids.add(p['id'])
    assert all(isinstance(p[k],str) and len(p[k])<=500 for k in ('name','cat','size','desc'))
    assert type(p['stock']) is int and 0<=p['stock']<=10000 and type(p['price']) in (int,float) and 0<=p['price']<=1000000
    link=p.get('shopier',''); assert isinstance(link,str) and len(link)<=500
    if link:
     u=urlsplit(link); assert u.scheme=='https' and u.netloc in ('shopier.com','www.shopier.com') and u.path not in ('','/')
    assert isinstance(p['photo'],str) and len(p['photo'])<=2800000 and (not p['photo'] or re.fullmatch(r'data:image/(?:png|jpeg|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=]+',p['photo']))
    photos=p.get('photos',[])
    assert isinstance(photos,list) and len(photos)<=6
    assert all(isinstance(im,str) and len(im)<=2800000 and re.fullmatch(r'data:image/(?:png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+',im) for im in photos)
  except (AssertionError,KeyError,TypeError): return error('Geçersiz ürün')
  c.execute('UPDATE catalog SET data=%s WHERE id=1',(json.dumps(rows),));return ('',204)
@app.route('/api/orders',methods=['GET','POST'])
def orders():
 with db() as c:
  if request.method=='GET':
   if not session.get('admin'):return error('Yetkisiz',401)
   return jsonify([json.loads(r[0]) for r in c.execute('SELECT data FROM orders ORDER BY created_at DESC')])
  return error('Sipariş ve ödeme Shopier üzerinden yapılır.',405)
  d=request.get_json(silent=True) or {}; contact=d.get('contact'); cart=d.get('cart');
  if not isinstance(contact,str) or not re.fullmatch(r'@?[a-zA-Z0-9_.]{1,30}',contact) or not isinstance(cart,dict) or not cart:return error('Geçersiz talep')
  ps={p['id']:p for p in catalog(c)};items=[];total=0
  for id,q in cart.items():
   p=ps.get(id)
   if not p or type(q) is not int or not 1<=q<=p['stock']:return error('Stok değişti; sepeti kontrol et')
   items.append(dict(name=p['name'],qty=q,price=p['price']));total+=round(p['price']*100)*q
  id=secrets.token_hex(6);o=dict(id=id,contact=contact,items=items,total=total/100,status='Talep')
  c.execute('INSERT INTO orders (id,data) VALUES (%s,%s)',(id,json.dumps(o)));return jsonify(id=id),201
     
@app.get('/admin')
def admin_page():
    return send_file(ROOT / 'Vintora_Admin' / 'admin.html', max_age=0)

@app.get('/admin-assets/<name>')
def admin_assets(name):
    if name not in ('admin.webmanifest', 'admin-icon.png', 'admin-192.png', 'admin-512.png'):
        return '', 404
    return send_file(ROOT / 'Vintora_Admin' / name)

@app.get('/admin-sw.js')
def admin_sw():
    return send_file(ROOT / 'Vintora_Admin' / 'admin-sw.js', max_age=0)



DROP_URL = 'https://vintorastore.online'
def drop_template(title, message, button, link, token, confirmation=False, photos=()):
    pictures = ''.join(f'<p><img src="cid:drop-{i}" width="500" alt="Ürün fotoğrafı {i+1}" style="display:block;width:100%;max-width:500px;height:auto;border:0"></p>' for i in range(len(photos)))
    safe_message = escape(message).replace(chr(10), '<br>')
    footer = 'Bu isteği sen yapmadıysan mesajı yok sayabilirsin.' if confirmation else 'Bu mesajı VINTORA ürün duyurularına abone olduğun için aldın.'
    return f'''<!doctype html><html lang="tr"><body style="margin:0;background:#090909;color:#eeeeee;font-family:Arial,sans-serif"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" bgcolor="#090909"><tr><td align="center" style="padding:24px 10px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background:#141414;border:1px solid #333333"><tr><td align="center" style="padding:24px;background:#090909;color:#eeeeee"><div style="font-family:Impact,Arial Black,Arial,sans-serif;font-size:36px;font-weight:900;font-style:italic;letter-spacing:3px">VINTORA</div><div style="font-size:11px;letter-spacing:2px;color:#c5e84b">🇬🇧 UK UNDERGROUND / ARCHIVE</div></td></tr><tr><td align="center"><img src="{DROP_URL}/static/drop-art.jpg" width="560" alt="VINTORA Underground Archive" style="display:block;width:100%;max-width:560px;height:auto;border:0"></td></tr><tr><td style="padding:28px;color:#eeeeee"><div style="font-size:11px;letter-spacing:2px;color:#c5e84b">EXCLUSIVE ACCESS / 001</div><h1 style="font-family:Impact,Arial Black,Arial,sans-serif;font-size:34px;font-style:italic;line-height:1.05;margin:16px 0;color:#eeeeee">{escape(title)}</h1><p style="font-size:16px;line-height:1.65;overflow-wrap:anywhere;color:#eeeeee">{safe_message}</p>{pictures}<table role="presentation" cellspacing="0" cellpadding="0"><tr><td bgcolor="#c5e84b" style="padding:15px 22px"><a href="{escape(link,quote=True)}" style="color:#111111;text-decoration:none;font-weight:bold">{escape(button)} →</a></td></tr></table><p style="font-size:12px;letter-spacing:2px;color:#aaaaaa;margin-top:30px">NOT FOR EVERYONE. / OLD SOUL. NEW ERA.</p></td></tr><tr><td align="center" style="padding:22px;border-top:1px solid #333333;font-size:12px;line-height:1.6;color:#aaaaaa">{footer}<br><a href="{DROP_URL}/drop/unsubscribe/{token}" style="color:#cccccc;text-decoration:underline">Abonelikten çık / Kaydı sil</a><br><a href="{DROP_URL}" style="color:#cccccc">vintorastore.online</a></td></tr></table></td></tr></table></body></html>'''

def mail_ready(): return bool(os.getenv('RESEND_API_KEY') and os.getenv('DROP_FROM'))
def drop_mail(email, subject, body, photos=()):
    payload = json.dumps({'from':os.environ['DROP_FROM'],'to':[email],'subject':subject,'html':body, **({'attachments':[{'filename':f'product-{i+1}.jpg','content':p,'content_id':f'drop-{i}'} for i,p in enumerate(photos)]} if photos else {})}).encode()
    req = Request('https://api.resend.com/emails',data=payload,headers={'Authorization':'Bearer '+os.environ['RESEND_API_KEY'],'Content-Type':'application/json','User-Agent':'Vintora/1.0'},method='POST')
    with urlopen(req,timeout=8) as response: return response.status in (200,201,202)

@app.post('/api/drop/subscribe')
def drop_subscribe():
    if not mail_ready(): return error('E-posta sistemi henüz aktif değil.',503)
    if request.headers.get('Origin') != os.getenv('VINTORA_ORIGIN',DROP_URL): return error('Geçersiz kaynak',403)
    data=request.get_json(silent=True) or {}
    if not isinstance(data,dict): return error('Geçersiz istek')
    email=data.get('email')
    if not isinstance(email,str) or len(email)>254 or not re.fullmatch(r'[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+',email.strip()) or data.get('consent') is not True: return error('Geçerli e-posta ve onay gerekli.')
    email=email.strip().lower(); token=secrets.token_urlsafe(32)
    with db() as c:
        now=int(time.time()); last=c.execute('SELECT last_send FROM drop_rate WHERE id=1 FOR UPDATE').fetchone()[0]
        if now-last<10: return error('Lütfen 10 saniye sonra tekrar dene.',429)
        if c.execute('SELECT 1 FROM drop_subscribers WHERE email=%s',(email,)).fetchone(): return jsonify(ok=True)
        c.execute('UPDATE drop_rate SET last_send=%s WHERE id=1',(now,))
        c.execute('INSERT INTO drop_subscribers(email,token) VALUES (%s,%s)',(email,token))
        try: drop_mail(email,'VINTORA | Aboneliğini doğrula',drop_template('JOIN THE ARCHIVE.','Yeni ürün duyurularını almak için aboneliğini doğrula.','ABONELİĞİ DOĞRULA',f'{DROP_URL}/drop/confirm/{token}',token,True))
        except (URLError,TimeoutError):
            c.execute('DELETE FROM drop_subscribers WHERE email=%s',(email,)); return error('E-posta gönderilemedi. Tekrar dene.',503)
    return jsonify(ok=True)

@app.route('/drop/<action>/<token>',methods=['GET','POST'])
def drop_action(action,token):
    if action not in ('confirm','unsubscribe') or not re.fullmatch(r'[A-Za-z0-9_-]{43}',token): return error('Geçersiz bağlantı',404)
    label='Aboneliği doğrula' if action=='confirm' else 'Abonelikten çık'
    if request.method=='GET': return f'<meta charset="utf-8"><title>VINTORA</title><h1>VINTORA</h1><form method="post"><button>{label}</button></form>'
    with db() as c:
        if action=='confirm': c.execute('UPDATE drop_subscribers SET confirmed=TRUE WHERE token=%s',(token,))
        else: c.execute('DELETE FROM drop_subscribers WHERE token=%s',(token,))
    return '<meta charset="utf-8"><h1>İşlem tamamlandı.</h1><a href="/">VINTORA</a>'

@app.get('/api/drop/stats')
def drop_stats():
    if not session.get('admin'): return error('Yetkisiz',401)
    with db() as c: count=c.execute('SELECT count(*) FROM drop_subscribers WHERE confirmed').fetchone()[0]
    return jsonify(count=count,ready=mail_ready())

@app.post('/api/drop/send')
def drop_send():
    if not session.get('admin'): return error('Yetkisiz',401)
    if not mail_ready(): return error('Resend ayarları eksik.',503)
    data=request.get_json(silent=True) or {}
    if not isinstance(data,dict): return error('Geçersiz istek')
    subject,body=data.get('subject'),data.get('body')
    if not isinstance(subject,str) or not 1<=len(subject.strip())<=120 or not isinstance(body,str) or not 1<=len(body.strip())<=2000: return error('Başlık ve mesaj gerekli.')
    images=data.get('photos',[])
    if not isinstance(images,list) or len(images)>3: return error('En fazla 3 fotoğraf.')
    photos=[]
    for im in images:
        if not isinstance(im,str) or len(im)>1400000 or not re.fullmatch(r'data:image/jpeg;base64,[A-Za-z0-9+/=]+',im): return error('Geçersiz fotoğraf.')
        encoded=im.split(',',1)[1]
        try: raw=base64.b64decode(encoded,validate=True)
        except ValueError: return error('Geçersiz fotoğraf.')
        if not raw.startswith(b'\xff\xd8\xff') or not raw.endswith(b'\xff\xd9'): return error('JPEG gerekli.')
        photos.append(encoded)
    with db() as c: recipients=c.execute('SELECT email,token FROM drop_subscribers WHERE confirmed ORDER BY email LIMIT 11').fetchall()
    if len(recipients)>10: return error("10 üzeri abone için kuyruklu gönderim kurulmalı.",409)
    sent=failed=0
    for email,token in recipients:
        try:
            if drop_mail(email,subject,drop_template('THE DROP IS LIVE.',body,'SHOP THE DROP',DROP_URL,token,photos=photos),photos): sent+=1
            else: failed+=1
        except (URLError,TimeoutError): failed+=1
        time.sleep(.55)
    return jsonify(sent=sent,failed=failed)



# VINTORA_SANA_OZEL_NOT_API_START
# This is a verifier of a derived, high-entropy token, not the photo decryption code.
LOVE_NOTE_VERIFIER = "04909e6728d05a9b099f54c5574d1cc7cf09198a248c749ddeb60c364518eaf9"

@app.after_request
def love_no_cache(response):
    if request.path.startswith('/api/love/'):
        response.headers['Cache-Control'] = 'no-store, private'
    return response

@app.post('/api/love/note')
def love_note():
    if os.environ.get('VINTORA_LOVE_DISABLED') == '1':
        return error('Not bırakma özelliği kapalı.', 403)
    if not request.is_json or (request.content_length or 0) > 8192:
        return error('Geçersiz istek.', 400)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error('Geçersiz istek.', 400)
    token = data.get('token')
    if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{64}', token) or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), LOVE_NOTE_VERIFIER):
        return error('Yetkisiz', 401)
    message = data.get('message')
    if not isinstance(message, str) or not 1 <= len(message.strip()) <= 1200 or '\x00' in message:
        return error('1–1200 karakter arasında bir not yaz.', 400)
    with db() as c:
        now = int(time.time())
        last = c.execute('SELECT last_send FROM love_note_rate WHERE id=1 FOR UPDATE').fetchone()[0]
        if now-last < 8:
            return error('Yeni bir not göndermek için birkaç saniye bekle.', 429)
        if c.execute('SELECT count(*) FROM love_notes').fetchone()[0] >= 1000:
            return error('Not kutusu dolu.', 409)
        c.execute('INSERT INTO love_notes (id,message) VALUES (%s,%s)', (secrets.token_hex(16), message.strip()))
        c.execute('UPDATE love_note_rate SET last_send=%s WHERE id=1', (now,))
    return jsonify(ok=True), 201

@app.get('/api/love/notes')
def love_notes():
    if not session.get('admin'):
        return error('Yetkisiz', 401)
    with db() as c:
        rows = c.execute('SELECT id,message,created_at FROM love_notes ORDER BY created_at DESC LIMIT 1000').fetchall()
    return jsonify([{'id':r[0], 'message':r[1], 'created_at':r[2].isoformat()} for r in rows])
# VINTORA_SANA_OZEL_NOT_API_END

if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
