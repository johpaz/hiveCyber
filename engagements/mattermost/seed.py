"""Prepara usuarios, equipos y datos privados con una marca secreta en cada uno."""
import json, os, secrets, sys, urllib.request, urllib.error, base64
B = "http://127.0.0.1:8065/api/v4"; alias = sys.argv[1].split("@")[0]
state, sessions = os.environ["LAB_STATE"], os.environ["LAB_SESSIONS"]
def call(method, path, body=None, tok=None, raw=None, ctype="application/json"):
    h = {"Content-Type": ctype, "X-Requested-With": "XMLHttpRequest"}  # sin esto el login no da cookies
    if tok: h["Authorization"] = "Bearer " + tok
    r = urllib.request.Request(B + path, method=method, headers=h, data=raw if raw is not None else (json.dumps(body).encode() if body is not None else None))
    with urllib.request.urlopen(r, timeout=20) as x: return json.loads(x.read() or b"{}"), x.headers
def opt(name, f):
    """Dato que puede no existir en esta edición: se avisa y se sigue."""
    try: return f()
    except urllib.error.HTTPError as e: print(f"  sin {name}: HTTP {e.code} {json.loads(e.read() or b'{}').get('id','')}"); return None
users, tok, marks, ids = {}, {}, {}, {}
def mark(name, *who):  # `who`: quién puede verla legítimamente
    m = f"MARCA{secrets.token_hex(8)}"; marks[m] = {"dato": name, "pueden": ["admin", *who]}; return m
creds = {}
for n in ("admin", "ana", "beto", "carla"):
    creds[n] = "Hc-" + secrets.token_urlsafe(18) + "9!"
    u, _ = call("POST", "/users", {"email": f"{alias}+{n}@bugcrowdninja.com", "username": n if n != "admin" else "operador", "password": creds[n]}, tok.get("admin"))
    users[n] = u["id"]
    _, h = call("POST", "/users/login", {"login_id": u["username"], "password": creds[n]})
    tok[n] = h["Token"]
    if n != "admin":
        jar = dict(c.split(";")[0].split("=", 1) for c in h.get_all("Set-Cookie"))
        p = os.path.join(sessions, f"mm-{n}.json"); os.makedirs(sessions, 0o700, exist_ok=True)
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"hosts": ["127.0.0.1:8065"], "cookie": "; ".join(f"{k}={v}" for k, v in jar.items()), "headers": {"X-CSRF-Token": jar["MMCSRF"], "X-Requested-With": "XMLHttpRequest"}}, f)
A = tok["admin"]
def team(n): return call("POST", "/teams", {"name": n, "display_name": n.capitalize(), "type": "I"}, A)[0]["id"]
norte, sur = team("norte"), team("sur")
for t, n in ((norte, "ana"), (norte, "beto"), (sur, "carla")): call("POST", f"/teams/{t}/members", {"team_id": t, "user_id": users[n]}, A)
call("PUT", f"/teams/{norte}/members/{users['ana']}/schemeRoles", {"scheme_admin": True, "scheme_user": True}, A)
def channel(t, name, typ, who, **kw): return call("POST", "/channels", {"team_id": t, "name": name, "display_name": name, "type": typ, **kw}, tok[who])[0]["id"]
def post(ch, who, text, **kw): return call("POST", "/posts", {"channel_id": ch, "message": text, **kw}, tok[who])[0]["id"]
def upload(ch, who, name, data):
    b = "limite" + secrets.token_hex(8)
    raw = (f'--{b}\r\nContent-Disposition: form-data; name="channel_id"\r\n\r\n{ch}\r\n--{b}\r\nContent-Disposition: form-data; name="files"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() + data + f"\r\n--{b}--\r\n".encode()
    return call("POST", "/files", tok=tok[who], raw=raw, ctype=f"multipart/form-data; boundary={b}")[0]["file_infos"][0]["id"]
priv = channel(norte, "direccion", "P", "ana", purpose=mark("propósito del canal privado", "ana"), header=mark("cabecera del canal privado", "ana"))
spriv = channel(sur, "sur-privado", "P", "carla")
comun = channel(norte, "comun", "O", "ana"); call("POST", f"/channels/{comun}/members", {"user_id": users["beto"]}, A)
raiz = post(priv, "ana", "Mensaje privado " + mark("mensaje privado", "ana"))
hilo = post(priv, "ana", "Respuesta " + mark("respuesta en hilo privado", "ana"), root_id=raiz)
fijo = post(priv, "ana", "Fijado " + mark("mensaje fijado", "ana")); call("POST", f"/posts/{fijo}/pin", tok=tok["ana"])
borrado = post(priv, "ana", "Borrado " + mark("mensaje borrado", "ana")); call("DELETE", f"/posts/{borrado}", tok=tok["ana"])
editado = post(priv, "ana", "Antes " + mark("versión anterior de un mensaje", "ana")); call("PUT", f"/posts/{editado}/patch", {"message": "Después"}, tok["ana"])
txt = upload(priv, "ana", f"{mark('nombre de archivo', 'ana')}.txt", mark("contenido de archivo", "ana").encode())
png = upload(priv, "ana", "plano.png", base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="))
confile = post(priv, "ana", "Con archivos", file_ids=[txt, png])
spost = post(spriv, "carla", "Mensaje de Sur " + mark("mensaje privado de Sur", "carla"))
dm = call("POST", "/channels/direct", [users["ana"], users["admin"]], tok["ana"])[0]["id"]
dpost = post(dm, "ana", "Directo " + mark("mensaje directo", "ana"))
publico = post(comun, "ana", "Hola a todos, mensaje de ana en el canal común")
opt("borrador", lambda: call("POST", "/drafts", {"user_id": users["ana"], "channel_id": priv, "message": mark("borrador", "ana")}, tok["ana"]))
opt("preferencia", lambda: call("PUT", f"/users/{users['ana']}/preferences", [{"user_id": users["ana"], "category": "nota", "name": "n", "value": mark("preferencia", "ana")}], tok["ana"]))
cat = opt("categoría", lambda: call("POST", f"/users/{users['ana']}/teams/{norte}/channels/categories", {"user_id": users["ana"], "team_id": norte, "display_name": mark("categoría lateral", "ana"), "type": "custom", "channel_ids": [priv]}, tok["ana"])[0]["id"])
hin = opt("webhook entrante", lambda: call("POST", "/hooks/incoming", {"channel_id": priv, "display_name": "in", "description": mark("webhook entrante", "ana")}, tok["ana"])[0]["id"])
hout = opt("webhook saliente", lambda: call("POST", "/hooks/outgoing", {"team_id": norte, "channel_id": comun, "display_name": "out", "description": mark("webhook saliente", "ana"), "trigger_words": ["zzz"], "callback_urls": ["http://127.0.0.1:9/"]}, tok["ana"])[0])
cmd = opt("comando", lambda: call("POST", "/commands", {"team_id": norte, "trigger": "zorro", "method": "P", "url": "http://127.0.0.1:9/", "description": mark("comando", "ana")}, tok["ana"])[0])
for o, n in ((hout, "token de webhook saliente"), (cmd, "token de comando")):
    if o and o.get("token"): marks[o["token"]] = {"dato": n, "pueden": ["admin", "ana"]}
call("PUT", f"/users/{users['ana']}/roles", {"roles": "system_user system_user_access_token"}, A)
pat = opt("token personal", lambda: call("POST", f"/users/{users['ana']}/tokens", {"description": mark("token personal", "ana")}, tok["ana"])[0])
if pat: marks[pat["token"]] = {"dato": "valor del token personal", "pueden": ["ana"]}
bot = opt("bot", lambda: call("POST", "/bots", {"username": "botoperador", "description": "bot de prueba"}, A)[0]["user_id"])
marker = opt("marcador", lambda: call("POST", f"/channels/{priv}/bookmarks", {"display_name": mark("marcador del canal", "ana"), "type": "link", "link_url": "https://example.com"}, tok["ana"])[0]["id"])
ids = {"usuarios": users, "equipos": {"norte": norte, "sur": sur}, "canales": {"norte_privado": priv, "sur_privado": spriv, "norte_comun": comun, "directo_ana_operador": dm},
  "mensajes": {"privado": raiz, "respuesta": hilo, "fijado": fijo, "borrado": borrado, "editado": editado, "con_archivos": confile, "sur_privado": spost, "directo": dpost, "comun_de_ana": publico},
  "archivos": {"texto": txt, "imagen": png}, "categoria": cat, "webhook_entrante": hin, "webhook_saliente": hout and hout["id"], "comando": cmd and cmd["id"], "token_personal": pat and pat["id"], "bot": bot, "marcador": marker}
with os.fdopen(os.open(os.path.join(state, "lab.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    json.dump({"ids": ids, "marcas": marks, "tokens": tok, "claves": creds}, f, indent=1)
print(f"4 usuarios, 2 equipos, {len(marks)} marcas secretas")
