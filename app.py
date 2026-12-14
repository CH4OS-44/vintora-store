import psycopg
import os, json, sqlite3, secrets, hmac, re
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

DATABASE_URL = os.environ["DATABASE_URL"]

def db():
    return psycopg.connect(DATABASE_URL, sslmode="require")

with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS catalog (id INTEGER PRIMARY KEY, data TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, data TEXT, created_at TIMESTAMPTZ DEFAULT NOW())")
    c.execute("INSERT INTO catalog (id, data) VALUES (1, %s) ON CONFLICT (id) DO NOTHING", ((ROOT / "demo.json").read_text(),))

def catalog(c): return json.loads(c.execute('SELECT data FROM catalog WHERE id=1').fetchone()[0])
def error(msg,status=400): return jsonify(error=msg),status
@app.before_request
def guard():
 if request.method in ('POST','PUT') and request.headers.get('Origin') and request.headers['Origin']!=os.environ.get('VINTORA_ORIGIN',request.host_url.rstrip('/')): return error('Geçersiz kaynak',403)
@app.get('/')
def home(): return send_file(ROOT/'index.html')
@app.get('/favicon.png')
def favicon():
    return send_file(ROOT / 'favicon.png')
@app.get('/api/session')
def status(): return ('',204) if session.get('admin') else ('',401)
@app.post('/api/login')
def login():
 p=(request.get_json(silent=True) or {}).get('password','');
 if not isinstance(p,str) or not check_password_hash(password_hash,p): return error('Giriş başarısız',401)
 session.clear();session['admin']=True;return ('',204)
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


if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
