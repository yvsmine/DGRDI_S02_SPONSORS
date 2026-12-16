import os, re, shutil, html, json, base64, unicodedata
from urllib.parse import quote
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ROOT = "sponsors"
TITLE = "degourdi s02"
ITER = 200000
exts = (".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff")

def norm(s):
    return "".join(
        c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn"
    ).upper()

def natural(s):
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", s)]

def encrypt(text, password):
    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER)
    key = kdf.derive(password.encode())
    ct = AESGCM(key).encrypt(iv, text.encode("utf-8"), None)
    b = lambda x: base64.b64encode(x).decode()
    return {"s": b(salt), "i": b(iv), "c": b(ct), "n": ITER}

CSS = """
body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:24px}
h1{margin:0 0 24px}
a{color:#aaa;text-decoration:none}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.grid a{cursor:zoom-in}
.grid img{width:100%;aspect-ratio:16/9;object-fit:cover;border-radius:4px;display:block}
#lb{display:none;position:fixed;inset:0;background:rgba(0,0,0,.95);z-index:100;
    align-items:center;justify-content:center;flex-direction:column;touch-action:pan-y}
#lb.open{display:flex}
#lb img{max-width:96vw;max-height:84vh;object-fit:contain;user-select:none}
#lb .cap{color:#ccc;font-size:13px;margin-top:12px;text-align:center;padding:0 16px}
#lb button{position:absolute;background:none;border:none;color:#fff;cursor:pointer;
    font-size:44px;line-height:1;padding:16px;opacity:.7}
#lb button:hover{opacity:1}
#lb .prev{left:4px;top:50%;transform:translateY(-50%)}
#lb .next{right:4px;top:50%;transform:translateY(-50%)}
#lb .close{right:8px;top:4px;font-size:36px}
#gate{position:fixed;inset:0;display:none;flex-direction:column;align-items:center;justify-content:center;padding:0 16px}
#gate h1{margin:0 0 22px;font-size:28px;font-weight:600;color:#eee;text-align:center}
#gate form{position:relative;display:inline-block}
#gate input{width:240px;box-sizing:border-box;padding:12px 44px;font-size:16px;text-align:center;
    border-radius:6px;border:1px solid #333;background:#1a1a1a;color:#eee;outline:none}
#gate input::placeholder{color:#666}
#gate input:focus{border-color:#666}
#gate input.bad{border-color:#f85149}
#gate button{position:absolute;right:2px;top:0;bottom:0;width:42px;background:none;border:none;
    color:#888;font-size:22px;cursor:pointer}
#gate button:hover{color:#ddd}
"""

LIGHTBOX_HTML = (
    '<div id="lb"><button class="close" aria-label="Fermer">&times;</button>'
    '<button class="prev" aria-label="Précédent">&#8249;</button>'
    '<img id="lb-img" alt="">'
    '<button class="next" aria-label="Suivant">&#8250;</button>'
    '<div class="cap" id="lb-cap"></div></div>'
)

SHELL = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<link rel="icon" href="data:,">
<title>•</title><style>%%CSS%%</style></head><body>
<div id="gate"><h1>%%TITLE%%</h1><form id="f"><input type="password" id="pw" placeholder="password" autocomplete="current-password" aria-label="Password" enterkeyhint="go"><button type="submit" aria-label="Valider">&rarr;</button></form></div>
<div id="app" style="display:none"></div>
<script>
var D = %%DATA%%;
var app = document.getElementById('app');
var gate = document.getElementById('gate');
var pw = document.getElementById('pw');

function b64(s){ return Uint8Array.from(atob(s), function(c){ return c.charCodeAt(0); }); }

async function dec(p, B){
  var enc = new TextEncoder();
  var km = await crypto.subtle.importKey('raw', enc.encode(p), 'PBKDF2', false, ['deriveKey']);
  var key = await crypto.subtle.deriveKey(
    {name:'PBKDF2', salt:b64(B.s), iterations:B.n, hash:'SHA-256'},
    km, {name:'AES-GCM', length:256}, false, ['decrypt']);
  var pt = await crypto.subtle.decrypt({name:'AES-GCM', iv:b64(B.i)}, key, b64(B.c));
  return JSON.parse(new TextDecoder().decode(pt));
}

function initLb(){
  var links = Array.prototype.slice.call(app.querySelectorAll('.grid a'));
  var lb = app.querySelector('#lb');
  if (!links.length || !lb) return;
  var img = lb.querySelector('#lb-img');
  var cap = lb.querySelector('#lb-cap');
  var cur = 0;
  function show(i){
    cur = (i + links.length) % links.length;
    img.src = links[cur].getAttribute('href');
    cap.textContent = (cur + 1) + ' / ' + links.length;
    var n = new Image(); n.src = links[(cur + 1) % links.length].getAttribute('href');
    var p = new Image(); p.src = links[(cur - 1 + links.length) % links.length].getAttribute('href');
  }
  function open(i){ show(i); lb.classList.add('open'); document.body.style.overflow = 'hidden'; }
  function close(){ lb.classList.remove('open'); document.body.style.overflow = ''; img.src = ''; }
  links.forEach(function(a, i){
    a.addEventListener('click', function(e){ e.preventDefault(); open(i); });
  });
  lb.querySelector('.close').addEventListener('click', close);
  lb.querySelector('.prev').addEventListener('click', function(e){ e.stopPropagation(); show(cur - 1); });
  lb.querySelector('.next').addEventListener('click', function(e){ e.stopPropagation(); show(cur + 1); });
  lb.addEventListener('click', function(e){ if (e.target === lb) close(); });
  document.addEventListener('keydown', function(e){
    if (!lb.classList.contains('open')) return;
    if (e.key === 'Escape') close();
    else if (e.key === 'ArrowLeft') show(cur - 1);
    else if (e.key === 'ArrowRight') show(cur + 1);
  });
  var x0 = null;
  lb.addEventListener('touchstart', function(e){ x0 = e.touches[0].clientX; }, {passive:true});
  lb.addEventListener('touchend', function(e){
    if (x0 === null) return;
    var dx = e.changedTouches[0].clientX - x0;
    if (Math.abs(dx) > 50) show(dx < 0 ? cur + 1 : cur - 1);
    x0 = null;
  });
}

function unlock(o, p){
  try { sessionStorage.setItem('sp', p); } catch(e) {}
  gate.style.display = 'none';
  document.title = o.t;
  app.innerHTML = o.b;
  app.style.display = 'block';
  initLb();
}

async function tryPw(p, silent){
  for (var k = 0; k < D.length; k++) {
    try { var o = await dec(p, D[k]); unlock(o, p); return; } catch(e) {}
  }
  gate.style.display = 'flex';
  if (!silent) { pw.classList.add('bad'); pw.value = ''; }
  pw.focus();
}

var saved = null;
try { saved = sessionStorage.getItem('sp'); } catch(e) {}
if (saved) {
  tryPw(saved, true);
} else {
  gate.style.display = 'flex';
  pw.focus();
}
document.getElementById('f').addEventListener('submit', function(e){
  e.preventDefault();
  pw.classList.remove('bad');
  tryPw(pw.value, false);
});
</script></body></html>"""

# Mots de passe : une ligne par sponsor, au format NOM=motdepasse
passwords = {}
for line in os.environ.get("SPONSOR_PASSWORDS", "").splitlines():
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    name, pwd = line.split("=", 1)
    name, pwd = norm(name.strip()), pwd.strip()
    if name and pwd:
        passwords[name] = pwd

if len(set(passwords.values())) != len(passwords):
    raise SystemExit(
        "ERREUR : deux sponsors ont le même mot de passe. "
        "Chaque sponsor doit avoir un mot de passe différent."
    )

# Stills trouvés, par sponsor
found = {}
if os.path.isdir(ROOT):
    for folder in os.listdir(ROOT):
        d = os.path.join(ROOT, folder)
        if not os.path.isdir(d):
            continue
        files = sorted(
            [f for f in os.listdir(d) if f.lower().endswith(exts)], key=natural
        )
        if files:
            found[norm(folder)] = (folder, files)

for name in found:
    if name not in passwords:
        print(f"ATTENTION : pas de mot de passe pour {name}, ses stills ne sont pas publiés.")
for name in passwords:
    if name not in found:
        print(f"Info : {name} n'a pas encore de stills.")

shutil.rmtree("_site", ignore_errors=True)
os.makedirs("_site")

blobs = []
for name in sorted(passwords):
    label = html.escape(name)
    if name in found:
        folder, files = found[name]
        shutil.copytree(
            os.path.join(ROOT, folder), f"_site/{ROOT}/{folder}", dirs_exist_ok=True
        )
        thumbs = "".join(
            f'<a href="{ROOT}/{quote(folder)}/{quote(f)}">'
            f'<img loading="lazy" src="{ROOT}/{quote(folder)}/{quote(f)}" alt=""></a>'
            for f in files
        )
        body = (
            f'<h1>{label}</h1>'
            f'<div class="grid">{thumbs}</div>' + LIGHTBOX_HTML
        )
    else:
        body = f"<h1>{label}</h1><p>Aucun still pour le moment.</p>"
    blobs.append(encrypt(json.dumps({"t": name, "b": body}), passwords[name]))

out = (
    SHELL.replace("%%CSS%%", CSS)
    .replace("%%TITLE%%", html.escape(TITLE))
    .replace("%%DATA%%", json.dumps(blobs))
)
with open("_site/index.html", "w", encoding="utf-8") as fh:
    fh.write(out)
