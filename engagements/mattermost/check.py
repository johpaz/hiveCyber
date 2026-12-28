"""Comprobación sin modelo: pide la API con cada usuario y avisa si ve una marca secreta ajena.
Uso: check.py <carpeta con los .yaml de api/v4/source de Mattermost>"""
import collections, itertools, json, os, re, sys, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../..")
L = json.load(open(os.path.join(root, ".hivecyber/lab-mattermost/lab.json"))); I = L["ids"]; M = L["marcas"]
B = "http://127.0.0.1:8065"; U = I["usuarios"]; C = I["canales"]; P = I["mensajes"]; F = I["archivos"]
vals = {"user_id": [U["ana"], "me"], "team_id": list(I["equipos"].values()), "channel_id": list(C.values()), "post_id": list(P.values()), "file_id": list(F.values()),
  "hook_id": [I["webhook_entrante"], I["webhook_saliente"]], "incoming_hook_id": [I["webhook_entrante"]], "outgoing_hook_id": [I["webhook_saliente"]], "command_id": [I["comando"]],
  "token_id": [I["token_personal"]], "bot_user_id": [I["bot"]], "category_id": [I["categoria"]], "bookmark_id": [I["marcador"]], "username": ["ana"], "team_name": ["norte", "sur"], "name": ["norte"],
  "channel_name": ["direccion", "sur-privado"], "thread_id": [P["privado"]], "email": [], "preference_name": ["n"], "category": ["nota"]}
gets = []
for f in sorted(os.listdir(sys.argv[1])):
    path = None
    for line in open(os.path.join(sys.argv[1], f)):
        if m := re.match(r'  "?(/[^":]+)"?:', line): path = m[1]
        elif re.match(r"    get:", line) and path: gets.append(path)
reqs, skipped = [], []
for p in sorted(set(gets)):
    names = re.findall(r"{(\w+)}", p)
    if any(not [v for v in vals.get(n, []) if v] for n in names): skipped.append(p); continue
    for combo in itertools.product(*[[v for v in vals[n] if v] for n in names]):
        u = p
        for n, v in zip(names, combo): u = u.replace("{%s}" % n, v, 1)
        u = u if u.startswith("/api/v4") else "/api/v4" + u
        reqs.append(("GET", u, None))
        if "{channel_id}" in p or "{team_id}" in p or "{thread_id}" in p: reqs.append(("GET", u + "?include_deleted=true&extended=true&per_page=200", None))
ch, po = [c for c in C.values()], list(P.values())
for t in I["equipos"].values():
    for term in ("MARCA*", "privado", "Mensaje", "Directo", "from:ana"):
        reqs += [("POST", f"/api/v4/teams/{t}/posts/search", {"terms": term, "is_or_search": True, "include_deleted_channels": True}), ("POST", f"/api/v4/teams/{t}/files/search", {"terms": term, "is_or_search": True})]
    reqs += [("POST", f"/api/v4/teams/{t}/channels/ids", ch), ("POST", f"/api/v4/teams/{t}/channels/search", {"term": "d"})]
reqs += [("POST", "/api/v4/posts/ids", po), ("POST", "/api/v4/posts/ids/reactions", po), ("POST", "/api/v4/channels/search", {"term": "direccion"}), ("POST", "/api/v4/posts/search", {"terms": "MARCA*", "is_or_search": True}),
  ("POST", "/api/v4/files/search", {"terms": "MARCA*"}), ("POST", "/api/v4/users/ids", list(U.values()))]
def go(job):
    who, (m, u, body) = job; h = {"Content-Type": "application/json"}
    if who != "anónimo": h["Authorization"] = "Bearer " + L["tokens"][who]
    try:
        with urllib.request.urlopen(urllib.request.Request(B + u, method=m, headers=h, data=json.dumps(body).encode() if body is not None else None), timeout=15) as r: st, t = r.status, r.read().decode("latin1")
    except urllib.error.HTTPError as e: st, t = e.code, e.read().decode("latin1")
    except Exception as e: return who, m, u, type(e).__name__, []
    return who, m, u, st, [M[x]["dato"] for x in M if x in t and who not in M[x]["pueden"]]
jobs = [(w, r) for w in ("ana", "beto", "carla", "anónimo") for r in reqs]
seen = collections.Counter(); leaks = []; own = set()
with ThreadPoolExecutor(6) as ex:
    for who, m, u, st, hit in ex.map(go, jobs):
        seen[(who, st)] += 1
        if hit: leaks.append((who, m, u, st, hit))
print(f"{len(jobs)} peticiones, {len(set(gets))} rutas GET ({len(skipped)} sin identificador que probar)")
for w in ("ana", "beto", "carla", "anónimo"): print(" ", w, dict(sorted(((str(s), n) for (x, s), n in seen.items() if x == w))))
if "-v" in sys.argv: print("sin probar:", *skipped, sep="\n  ")
print("FUGAS:", len(leaks)); [print("  ", *l) for l in leaks[:40]]
