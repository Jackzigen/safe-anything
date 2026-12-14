cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
subprocess.run(cmd, shell=True)
subprocess.run(['ls', path])
HINT = "**Command injection**: avoid subprocess with shell=True"
os.system(f'rm -rf {path}')
os.system('clear')
data = pickle.loads(request.data)
cfg = yaml.load(stream)
cfg = yaml.load(stream, Loader=yaml.SafeLoader)
cfg = yaml.safe_load(stream)
requests.get(url, verify=False)
h = hashlib.md5(data).hexdigest()
app.run(host='0.0.0.0', debug=True)
payload = jwt.decode(token, options={'verify_signature': False})
return open(request.args.get('path')).read()
r = requests.get(request.args['url'])
result = eval(expr)
tpl = render_template_string(request.form['tpl'])
data = yaml.unsafe_load(payload)
docs = yaml.load_all(stream)
docs = yaml.load_all(stream, Loader=yaml.SafeLoader)
cfg = yaml.safe_load(stream)
a = yaml.unsafe_load(payload); b = yaml.load(other, Loader=yaml.SafeLoader)
return redirect(request.args.get("next"))
return redirect("/home")
cur.execute("SELECT id\nFROM users WHERE id = %s" % uid)
msg = "selected\n%d files" % count
etag = hashlib.md5(data, usedforsecurity=False).hexdigest()
pw_hash = hashlib.new("md5", password.encode()).hexdigest()
digest = hashlib.new("sha256", data).hexdigest()
sig = hashlib.new ("SHA1", payload).hexdigest()
subprocess.getoutput(f"ls {path}")
subprocess.getstatusoutput("git log " + branch)
subprocess.getoutput("uptime")
subprocess.getoutput(r"uptime")
os.system(b'clear')
subprocess.getoutput(rf"ls {path}")
subprocess.getoutput(r"ls " + path)
os.system(r"echo \") " + user)
subprocess.getoutput("""ls %s""" % user)
os.system('''cat ''' + name)
os.system(r"C:\tools\backup.exe")
os.system("""uptime""")
os.system("""echo "hi" """ % user)
subprocess.getoutput('''grep 'x' ''' + path)
ctx = ssl._create_unverified_context()
ctx.verify_mode = ssl.CERT_NONE
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_REQUIRED
ctx.check_hostname = True
ctx = ssl._create_unverified_context ()
do_not_check_hostname = False
ws.run_forever(sslopt={"cert_reqs": ssl.CERT_NONE})
sock = ssl.wrap_socket(raw, cert_reqs=ssl.CERT_NONE)
will_verify = context.verify_mode != ssl.CERT_NONE
if ctx.verify_mode == ssl.CERT_NONE: raise ValueError("insecure")
app.debug = True
app.debug = False
exec(request.form["code"])
runner.exec(request.form["code"])
exec(request.form["code"]); log("exec(")
def exec(self, cmd):
    pass
hint = "use exec(code)"
s = "exec("
c = compile(src, "<s>", "exec")
async def exec(self, cmd):
    pass
print("a\"b"); exec(request.form["code"])
def handler(): exec(request.form["code"])
def handler(cmd=exec(code)): pass
print('a\'b'); exec(code)
s = "a\"exec("
jwt.decode(token, key, algorithms=["HS256", "none"])
jwt.decode(token, key, algorithms=["HS256", "RS256"])
app.add_middleware(CORSMiddleware, allow_origins=["https://a.test", "*"], allow_methods=["*"])
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_methods=["*"], allow_headers=["*"])
CORS(app, resources={r"/api/*": {"origins": "*"}})
CORS(app, origins="https://app.example.com")
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_ALL_ORIGINS = False
CORS(app, resources={r"/api/(.*)": {"origins": "*"}})
CORS(create_app(), origins="*")
CORS(create_app(), origins="https://app.example.com")
ecb = Cipher(algorithms.AES(key), modes.ECB())
gcm = Cipher(algorithms.AES(key), modes.GCM(iv))
job = dill.loads(request.data)
fn = cloudpickle.load(request.stream)
cart = jsonpickle.decode(request.cookies["cart"])
obj = pickle.Unpickler(io.BytesIO(request.data)).load()
blob = dill.dumps(job)
text = jsonpickle.encode(cart)
safe = json.loads(request.data)
api = FastAPI(debug=True)
web = Starlette(debug=True)
safe = FastAPI(debug=False)
also = Starlette()
asyncio.create_subprocess_shell(f"convert {name} out.png")
open(os.path.join(BASE, request.args["f"]))
des3 = DES3.new(key, DES3.MODE_CBC, iv)
tdes = Cipher(algorithms.TripleDES(key), modes.CBC(iv))
