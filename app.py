import base64, hashlib, hmac, io, json, os, re, secrets, struct, subprocess, threading, time
import qrcode, qrcode.image.svg
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VAULTS, MNT = "/vaults", "/mnt/vc"
USER = os.environ.get("UI_USERNAME") or "admin"
PASS = os.environ.get("UI_PASSWORD", "")
SESSIONS = set()
PENDING = {}
LOCK = threading.Lock()
CONFIG = os.environ.get("CONFIG_FILE", "/data/settings.json")
try:
    with open(CONFIG) as f:
        CFG = json.load(f)
except FileNotFoundError:
    CFG = {}

def save():
    with open(os.open(CONFIG + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(CFG, f)
    os.replace(CONFIG + ".tmp", CONFIG)

def totp(secret, step):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"

def match_step(secret, code, after=0):
    now = int(time.time()) // 30
    for step in (now - 1, now, now + 1):
        if step > after and hmac.compare_digest(totp(secret, step).encode(), code.encode()):
            return step

def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()

def check_code(code):
    """Accept a fresh authenticator code or an unused recovery code."""
    tf = CFG["twoFactor"]
    code = re.sub(r"[\s-]", "", str(code)).lower()
    step = match_step(tf["secret"], code, tf["last"])
    if step:
        tf["last"] = step
    elif digest(code) in tf["recovery"]:
        tf["recovery"].remove(digest(code))
    else:
        return False
    save()
    return True

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#10151f"><title>VeraCrypt</title><link rel="icon" type="image/svg+xml" href="/icon.svg"><style>
:root{color-scheme:dark;--bg:#10151f;--panel:#192231;--panel2:#202c3d;--line:#2c3a4e;--text:#edf3fb;--muted:#9aa9bc;--blue:#35b8ed}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 Inter,system-ui,Segoe UI,sans-serif}[hidden]{display:none!important}
.wrap{max-width:1120px;margin:auto;padding:34px 22px 60px}.top,.brand,.route{display:flex;align-items:center;gap:14px}.top{justify-content:space-between;flex-wrap:wrap;margin-bottom:28px}
.logo{width:54px;height:54px;object-fit:contain}
h1{font-size:23px;letter-spacing:-.5px;margin:0}h2{font-size:16px;margin:0 0 17px}.sub,.meta{color:var(--muted);font-size:12px}
.grid{display:grid;grid-template-columns:1.55fr 1fr;gap:18px;align-items:stretch}@media(max-width:760px){.grid{grid-template-columns:1fr}}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:17px;padding:21px;min-width:0}
.pill{border:1px solid #43566d;border-radius:999px;padding:9px 16px;font-size:13px;font-weight:700;background:linear-gradient(180deg,#26364a,#1b293a);color:#e1eaf5}button.pill,a.pill{cursor:pointer}.pill{display:inline-flex;align-items:center;justify-content:center;height:40px;padding-top:0;padding-bottom:0;font-family:inherit;line-height:1;text-decoration:none;white-space:nowrap}
.pill.on{color:#8cf0bd;border-color:#208b61;background:linear-gradient(180deg,#123b30,#102d27)}
#list{display:grid;gap:10px}.route{justify-content:space-between;background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:13px 14px;overflow-wrap:anywhere}
form,.stack{display:grid;gap:12px}label{display:grid;gap:6px;color:var(--muted);font-size:12px}label.check{display:flex;align-items:center}
input:not([type=checkbox]),select,.picker{width:100%;height:44px;padding:0 14px;border:1px solid #34445b;border-radius:11px;background:#111a27;color:var(--text);font:inherit;font-size:14px;text-align:left;outline:none}
.field{display:grid;gap:6px}.field>label{display:block}.reveal{position:relative;display:block}.reveal input:not([type=checkbox]){padding-right:48px}.reveal input::-ms-reveal{display:none}
.eye{position:absolute;top:0;right:0;width:44px;height:44px;display:flex;align-items:center;justify-content:center;padding:0;border:0;border-radius:11px;background:none;color:var(--muted);cursor:pointer}.eye:hover{color:var(--text)}.eye:focus-visible{outline:2px solid var(--blue);outline-offset:-4px}.eye:not(.on) .slash{display:none}
.tabs{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}@media(max-width:560px){.tabs{grid-template-columns:1fr 1fr}}.tabs .btn{min-height:36px;padding:8px 6px;font-size:13px;white-space:nowrap}.tabs .btn.danger[aria-selected=true]{border-color:#ffc0c5;box-shadow:0 0 0 1px #ffc0c5}
#job{font-size:14px}#job:empty{display:none}
select.native{display:none}.pick-list{padding:16px 18px;overflow-y:auto}.pick-list .picker{flex:0 0 auto}.pick-list .picker.sel{border-color:var(--blue)}
input:focus,select:focus,.picker:focus-visible{border-color:var(--blue);box-shadow:0 0 0 3px #35b8ed26}input[type=checkbox]{accent-color:var(--blue)}.picker{cursor:pointer}
.veil{position:fixed;inset:0;z-index:20;display:flex;align-items:center;justify-content:center;padding:18px;background:#050a12c7;backdrop-filter:blur(7px)}#login{background:var(--bg)}
.box{width:min(420px,100%);max-height:80vh;overflow:auto;background:#192638;border:1px solid #34465d;border-radius:16px;padding:21px;box-shadow:0 24px 80px #000a}
.pill svg{margin-right:7px}.pill.coffee{background:#fd0;border-color:#fd0;color:#000}.pill.coffee:hover{filter:brightness(1.05)}
.btn{appearance:none;-webkit-appearance:none;border:1px solid #48c8f5;border-radius:11px;padding:10px 15px;font:inherit;font-weight:750;letter-spacing:.01em;cursor:pointer;background:linear-gradient(180deg,#42c4f2,#27aee4);color:#071a28;box-shadow:0 5px 16px #22b8ed20,inset 0 1px #ffffff55;transition:filter .16s,transform .16s,box-shadow .16s}.btn:hover:not(:disabled){filter:brightness(1.08);box-shadow:0 7px 20px #22b8ed35,inset 0 1px #ffffff66}.btn:active:not(:disabled){transform:translateY(1px)}.btn:focus-visible{outline:2px solid #8be0ff;outline-offset:3px}.btn.secondary{border-color:#435b75;background:linear-gradient(180deg,#30445c,#22354a);color:#e8f1fb;box-shadow:inset 0 1px #ffffff0a}.btn.danger{border-color:#87434d;background:linear-gradient(180deg,#59323c,#402630);color:#ffc0c5;box-shadow:inset 0 1px #ffffff0a}.btn:disabled{opacity:.5;cursor:not-allowed}.logout-pill{display:none;align-items:center;justify-content:center;min-height:39px;padding:9px 17px;border:1px solid #43566d;border-radius:999px;background:linear-gradient(180deg,#26364a,#1b293a);color:#e1eaf5;font-size:13px;font-weight:700;letter-spacing:.01em;box-shadow:inset 0 1px #ffffff0a;transition:.18s}.logout-pill:hover{border-color:#6b829d;background:linear-gradient(180deg,#30445c,#22354a)}.logout-pill:focus-visible{outline:2px solid var(--blue);outline-offset:3px}.logout-pill.icon-only{width:39px;padding:0}.picker-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:17px 18px;border-bottom:1px solid #34445b}.picker-head h3{margin:0;font-size:16px}.picker-close{width:34px;height:34px;border:1px solid #43566d;border-radius:9px;background:#111a27;color:#dce7f4;font-size:20px;cursor:pointer}.status{display:inline-flex;align-items:center;justify-content:center;align-self:center;min-height:22px;line-height:1.2}.status.off{background:#3b3030;color:#f39a9a}.status.unknown{background:#3b3526;color:#e8c77d}
.error{color:#ff9da4;font-size:13px;min-height:18px}.empty{color:var(--muted);padding:22px;text-align:center;border:1px dashed var(--line);border-radius:12px}
.dlg-veil{position:fixed;inset:0;z-index:40;display:none;align-items:center;justify-content:center;padding:18px;background:rgba(5,10,18,.78);backdrop-filter:blur(7px)}.dlg-veil.show{display:flex}
.dlg-box{width:min(460px,100%);max-height:80vh;display:flex;flex-direction:column;overflow:hidden;background:#192638;border:1px solid #34465d;border-radius:16px;box-shadow:0 24px 80px #000a}
.dlg-head{display:flex;align-items:center;gap:10px;padding:17px 20px;border-bottom:1px solid #34445b}.dlg-head h3{margin:0;font-size:16px}
.dlg-icon{flex:0 0 auto;width:26px;height:26px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-weight:800;font-size:14px;background:#183a4a;color:var(--blue)}.dlg-box.danger .dlg-icon{background:#4a2530;color:#ff9da4}.dlg-box.warn .dlg-icon{background:#4a3410;color:#ffc778}
.dlg-msg{padding:18px 20px;color:#cfdbe9;font-size:14px;line-height:1.55;white-space:pre-wrap;overflow-wrap:anywhere;overflow-y:auto}
.dlg-actions{display:flex;justify-content:flex-end;gap:10px;padding:14px 20px 18px}.dlg-actions .btn{min-height:38px;padding:9px 18px;font-size:13px}
.set-veil{position:fixed;inset:0;z-index:15;display:none;align-items:flex-start;justify-content:center;padding:28px 18px;overflow-y:auto;background:rgba(5,10,18,.78);backdrop-filter:blur(7px)}.set-veil.show{display:flex}
.set-box{width:min(680px,100%);margin:auto;display:flex;flex-direction:column;background:#192638;border:1px solid #34465d;border-radius:16px;box-shadow:0 24px 80px #000a}
.set-body{display:grid;gap:14px;padding:18px}#setErr:empty{display:none}
.set-sec{border:1px solid #2f4057;border-radius:13px;padding:16px 16px 14px;background:#142031}
.set-sec-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:4px}.set-sec h4{margin:0;font-size:15px}
.set-desc{margin:0 0 12px;color:var(--muted);font-size:12.5px;line-height:1.5}
.set-row{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}.set-row.end{justify-content:flex-end}
.set-val{font-weight:650;font-size:14px;overflow-wrap:anywhere}
.set-sec .btn{min-height:36px;padding:8px 14px;font-size:13px;white-space:nowrap}
.set-sec .meta{margin-top:2px;line-height:1.45;overflow-wrap:anywhere;white-space:pre-line}
.switch{position:relative;flex:0 0 auto;width:46px;height:26px;padding:0;border:1px solid #435b75;border-radius:999px;background:#22354a;cursor:pointer;transition:background .18s,border-color .18s}.switch .knob{position:absolute;top:2px;left:2px;width:20px;height:20px;border-radius:50%;background:#e8f1fb;box-shadow:0 1px 3px #0006;transition:transform .18s}.switch[aria-checked="true"]{background:linear-gradient(180deg,#42c4f2,#27aee4);border-color:#48c8f5}.switch[aria-checked="true"] .knob{transform:translateX(20px);background:#fff}.switch:focus-visible{outline:2px solid #8be0ff;outline-offset:3px}.switch:disabled{opacity:.5;cursor:not-allowed}
#githubLink{display:inline-flex;align-items:center;justify-content:center;gap:7px;text-decoration:none}
#buyCoffee{display:inline-flex;align-items:center;justify-content:center;gap:6px;text-decoration:none;background:#ffdd00;border:1px solid #e6c700;color:#000;font-weight:650;box-shadow:none}#buyCoffee:hover:not(:disabled){background:#ffe433;border-color:#e6c700;color:#000;filter:none}
.tfa-qr{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin:12px 0}.tfa-qr img{width:180px;height:180px;border-radius:10px;background:#fff;padding:0;image-rendering:pixelated}
.tfa-key{display:block;margin-top:6px;padding:8px 10px;border-radius:8px;background:#101a27;border:1px solid var(--line);color:#dce7f4;font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.06em;word-break:break-all;user-select:all}
.tfa-codes{display:grid;grid-template-columns:repeat(2,1fr);gap:8px;margin:12px 0}.tfa-codes code{padding:9px 10px;text-align:center;border-radius:8px;background:#101a27;border:1px solid var(--line);color:#dce7f4;font:14px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.05em;user-select:all}
.tfa-form{display:grid;gap:12px;margin-top:6px}.tfa-form .error{min-height:0}.tfa-form .error:empty{display:none}
@media(max-width:560px){.tfa-codes{grid-template-columns:1fr}.tfa-qr{justify-content:center}}
.logout-pill{display:inline-flex;height:39px;cursor:pointer;font-family:inherit}.logout-pill.icon-only svg{display:block}.pill{height:39px}
.status{font-size:11px;border-radius:20px;padding:4px 9px;background:#183c31;color:#66e0ad;white-space:nowrap}.status.off{background:#3b3030;color:#f39a9a}.status.unknown{background:#3b3526;color:#e8c77d}
</style></head><body>
<div class="veil" id="login" hidden><div class="box"><div class="brand"><img class="logo" src="/icon.svg" alt=""><div><h2 style="margin:0">Welcome back</h2><div class="sub">VeraCrypt Manager</div></div></div>
<p class="sub">Sign in to manage your encrypted volumes.</p><form id="loginForm"><label>Username<input id="user" autocomplete="username" required></label>
<div class="field"><label for="pass">Password</label><span class="reveal"><input id="pass" type="password" autocomplete="current-password" required><button type="button" class="eye" data-for="pass" data-name="password" aria-label="Show password"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><label id="codeRow" hidden>Authentication or recovery code<input id="code" autocomplete="one-time-code"></label><button class="btn">Sign in</button><div class="meta" id="err"></div></form></div></div>
<div class="veil" id="pick" hidden><section class="dlg-box" role="dialog" aria-modal="true" aria-labelledby="pickTitle"><header class="picker-head"><h3 id="pickTitle"></h3><button class="picker-close" id="pickClose" type="button" aria-label="Close">×</button></header><div class="stack pick-list" id="files"></div></section></div>
<div class="set-veil" id="settingsVeil" role="presentation" aria-hidden="true"><section class="set-box" role="dialog" aria-modal="true" aria-labelledby="setTitle">
<header class="picker-head"><h3 id="setTitle">Settings</h3><button class="picker-close" id="setClose" type="button" aria-label="Close">×</button></header>
<div class="set-body">
<section class="set-sec" aria-labelledby="h-http">
<div class="set-sec-head"><h4 id="h-http">Block HTTP</h4><span class="status unknown" id="httpState">…</span></div>
<p class="set-desc" id="httpDesc">Only allow this app to be opened over HTTPS. Plain HTTP requests are refused.</p>
<div class="set-row"><div><div class="set-val">HTTPS only</div><div class="meta" id="httpHint"></div></div><button class="switch" id="httpToggle" type="button" role="switch" aria-checked="false" aria-label="Block HTTP and allow HTTPS only" disabled><span class="knob" aria-hidden="true"></span></button></div>
<div class="meta" id="httpNote"></div>
</section>
<section class="set-sec" aria-labelledby="h-user">
<div class="set-sec-head"><h4 id="h-user">Sign-in screen</h4></div>
<p class="set-desc">Fill in your username on this device, so you only type your password. Don't turn this on for a shared computer.</p>
<div class="set-row"><div class="set-val">Remember username</div><button class="switch" id="userToggle" type="button" role="switch" aria-checked="false" aria-label="Remember username"><span class="knob" aria-hidden="true"></span></button></div>
</section>
<section class="set-sec" aria-labelledby="h-tfa">
<div class="set-sec-head"><h4 id="h-tfa">Two-factor authentication</h4><span class="status unknown" id="tfaState">…</span></div>
<p class="set-desc">Ask for a code from an authenticator app each time you sign in, in addition to your password.</p>
<div id="tfaBox"></div>
</section>
<div class="error" id="setErr" role="alert"></div>
<section class="set-sec" aria-labelledby="h-support">
<div class="set-sec-head"><h4 id="h-support">Support</h4></div>
<p class="set-desc">If VeraCrypt Manager is useful to you, you can support its development.</p>
<div class="set-row" style="justify-content:flex-start"><a class="btn" id="buyCoffee" href="https://buymeacoffee.com/billyj" target="_blank" rel="noopener noreferrer">☕ Buy me a coffee</a><a class="btn secondary" id="githubLink" href="https://github.com/billyj80/veracrypt" target="_blank" rel="noopener noreferrer"><svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.1.79-.25.79-.56v-2c-3.2.7-3.87-1.37-3.87-1.37-.52-1.33-1.28-1.68-1.28-1.68-1.04-.71.08-.7.08-.7 1.15.08 1.76 1.19 1.76 1.19 1.03 1.76 2.69 1.25 3.35.96.1-.74.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.25.45-2.28 1.19-3.08-.12-.29-.52-1.46.11-3.04 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.58.23 2.75.11 3.04.74.8 1.19 1.83 1.19 3.08 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>GitHub</a></div>
</section>
</div></section></div>
<div class="set-veil" id="manageVeil"><section class="set-box" role="dialog" aria-modal="true" aria-labelledby="manTitle">
<header class="picker-head"><h3 id="manTitle">Manage volumes</h3><button class="picker-close" id="manClose" type="button" aria-label="Close">×</button></header>
<div class="set-body"><div class="tabs" role="tablist" aria-label="Volume actions"><button type="button" role="tab" data-form="createForm">Create volume</button><button type="button" role="tab" data-form="changeForm">Change password</button><button type="button" role="tab" data-form="renameForm">Rename volume</button><button type="button" role="tab" data-form="deleteForm">Delete volume</button></div><div class="meta" id="job" role="status"></div>
<section class="set-sec"><h2>Create a volume</h2><form id="createForm"><label>File name<input id="cname" required maxlength="100" placeholder="documents.hc"></label><label>Size<input id="csize" required inputmode="numeric" pattern="[1-9][0-9]*" data-msg="Whole number"></label><label>Unit<select id="cunit"><option value="M">MB</option><option value="G">GB</option></select></label><label>File system<select id="cfs"><option value="exFAT">exFAT</option><option value="ext4">ext4</option><option value="NTFS">NTFS</option><option value="FAT">FAT</option></select></label><div class="field"><label for="cpw">Password</label><span class="reveal"><input id="cpw" type="password" autocomplete="new-password" required><button type="button" class="eye" data-for="cpw" data-name="password" aria-label="Show password"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="field"><label for="cpw2">Confirm password</label><span class="reveal"><input id="cpw2" type="password" autocomplete="new-password" required><button type="button" class="eye" data-for="cpw2" data-name="password" aria-label="Show password"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="field"><label for="cpim">PIM</label><span class="reveal"><input id="cpim" type="password" inputmode="numeric" pattern="[0-9]*" data-msg="Digits only" autocomplete="off" placeholder="Leave empty if none"><button type="button" class="eye" data-for="cpim" data-name="PIM" aria-label="Show PIM"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><button class="btn job">Create volume</button></form></section>
<section class="set-sec"><h2>Change volume password</h2><form id="changeForm"><label>Volume file<select id="hfile" required></select></label><label>Current hash algorithm<select id="hhash"><option value="">Detect automatically (slow)</option><option value="SHA-512">SHA-512</option><option value="SHA-256">SHA-256</option><option value="BLAKE2s-256">BLAKE2s-256</option><option value="Whirlpool">Whirlpool</option><option value="Streebog">Streebog</option><option value="Argon2id">Argon2id</option></select></label><div class="field"><label for="hold">Current password</label><span class="reveal"><input id="hold" type="password" autocomplete="off" required><button type="button" class="eye" data-for="hold" data-name="password" aria-label="Show password"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="field"><label for="holdpim">Current PIM</label><span class="reveal"><input id="holdpim" type="password" inputmode="numeric" pattern="[0-9]*" data-msg="Digits only" autocomplete="off" placeholder="Leave empty if none"><button type="button" class="eye" data-for="holdpim" data-name="PIM" aria-label="Show PIM"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="field"><label for="hpw">New password</label><span class="reveal"><input id="hpw" type="password" autocomplete="new-password" required><button type="button" class="eye" data-for="hpw" data-name="password" aria-label="Show password"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="field"><label for="hpw2">Confirm new password</label><span class="reveal"><input id="hpw2" type="password" autocomplete="new-password" required><button type="button" class="eye" data-for="hpw2" data-name="password" aria-label="Show password"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="field"><label for="hpim">New PIM</label><span class="reveal"><input id="hpim" type="password" inputmode="numeric" pattern="[0-9]*" data-msg="Digits only" autocomplete="off" placeholder="Leave empty if none"><button type="button" class="eye" data-for="hpim" data-name="PIM" aria-label="Show PIM"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="meta">Keep a backup copy of the volume file first. Keyfiles are not supported.</div><button class="btn job">Change password</button></form></section>
<section class="set-sec"><h2>Rename a volume</h2><form id="renameForm"><label>Volume file<select id="rfile" required></select></label>
<label>New name<input id="rname" required maxlength="100" autocomplete="off"></label><button class="btn job">Rename volume</button></form></section>
<section class="set-sec"><h2>Delete a volume</h2><form id="deleteForm"><label>Volume file<select id="dfile" required></select></label>
<label>Type the file name to confirm<input id="dconfirm" autocomplete="off" autocapitalize="off" spellcheck="false" required></label>
<div class="meta">This permanently deletes the file and everything in it. It cannot be undone.</div><button class="btn danger job">Delete volume</button></form></section></div></section></div>
<div class="dlg-veil" id="dlgVeil"><section class="dlg-box warn" role="alertdialog"><header class="dlg-head"><span class="dlg-icon">!</span><h3 id="dlgTitle"></h3></header><div class="dlg-msg" id="dlgMsg"></div><div class="dlg-actions"><button type="button" class="btn secondary" id="dlgCancel">Cancel</button><button type="button" class="btn" id="dlgOk">OK</button></div></section></div>
<main class="wrap"><header class="top"><div class="brand"><img class="logo" src="/icon.svg" alt=""><div><h1>VeraCrypt Manager</h1><div class="sub">Mount encrypted volumes into ZimaOS Files</div></div></div>
<div class="brand" style="flex-wrap:wrap"><div class="pill" id="count">Loading…</div><button class="logout-pill" id="out" type="button">Log out</button><button class="logout-pill icon-only" id="manage" type="button" aria-label="Manage volumes"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><path d="M6 16h.01"/><path d="M10 16h.01"/></svg></button><button class="logout-pill icon-only" id="set" type="button" aria-label="Settings"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h0a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h0a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v0a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></button></div></header>
<div class="grid"><section class="panel"><h2>Mounted volumes</h2><div id="list"></div></section>
<section class="panel"><h2>Mount a volume</h2><form id="mountForm"><label>Volume file<button type="button" class="picker" id="file">Choose a file…</button></label>
<div class="field"><label for="pw">Password</label><span class="reveal"><input id="pw" type="password" autocomplete="off" required><button type="button" class="eye" data-for="pw" data-name="password" aria-label="Show password"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div><div class="field"><label for="pim">PIM</label><span class="reveal"><input id="pim" type="password" inputmode="numeric" pattern="[0-9]*" data-msg="Digits only" autocomplete="off" placeholder="Leave empty if none"><button type="button" class="eye" data-for="pim" data-name="PIM" aria-label="Show PIM"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg></button></span></div>
<label class="check"><input id="ro" type="checkbox">Read-only</label><button class="btn" id="go">Mount</button><div class="meta" id="msg" role="status"></div></form></section></div>
</main>
<script>
const $=id=>document.getElementById(id),el=(t,c,x)=>Object.assign(document.createElement(t),{className:c,textContent:x});let file="";
async function api(path,body){const r=await fetch(path,body&&{method:"POST",headers:{"X-VC":"1"},body:JSON.stringify(body)});
const d=await r.json().catch(()=>({}));if(r.status===401)$("login").hidden=false;if(!r.ok)throw d;return d}
function reveal(b,show){$(b.dataset.for).type=show?"text":"password";b.classList.toggle("on",show);b.setAttribute("aria-label",(show?"Hide ":"Show ")+b.dataset.name)}
document.querySelectorAll(".eye").forEach(b=>b.onclick=()=>reveal(b,$(b.dataset.for).type==="password"));
const hideAll=form=>$(form).querySelectorAll(".eye").forEach(b=>reveal(b,false));
function choose(f){file=f;$("file").textContent=f||"Choose a file…"}
async function load(){const s=await api("/state");$("login").hidden=true;
$("count").textContent=s.mounted.length+" mounted";$("count").classList.toggle("on",s.mounted.length>0);
FILES=s.files;
for(const id of["hfile","rfile","dfile"]){const v=$(id).value;$(id).replaceChildren(new Option("Choose a file…",""),...s.files.map(f=>new Option(f,f)));$(id).value=s.files.includes(v)?v:""}syncSelects();showJob(s.job);
$("list").replaceChildren(...s.mounted.map(n=>{const d=el("div","route",""),b=el("button","btn danger","Unmount");b.onclick=()=>run("/unmount",{name:n});d.append(el("div","",n),b);return d}));
if(!s.mounted.length)$("list").append(el("div","meta","Nothing mounted."))}
let timer,wasBusy=false;
function showJob(j){if(wasBusy&&!j.busy)warn(j.msg,j.msg.includes("failed")?"Something went wrong":"Done");wasBusy=j.busy;$("job").textContent=j.busy?j.msg:"";document.querySelectorAll(".job").forEach(b=>b.disabled=j.busy);clearTimeout(timer);if(j.busy)timer=setTimeout(()=>load().catch(()=>{}),3000)}
async function startJob(form,path,body){try{const r=await api(path,body);if(r.started){$(form).reset();hideAll(form);wasBusy=true}await load();if(!r.started)warn(r.msg)}catch(e){warn("Request failed")}$("job").scrollIntoView({block:"nearest"})}
$("createForm").onsubmit=async e=>{e.preventDefault();if($("cpw").value!==$("cpw2").value){warn("The passwords do not match");return}
if(!await askConfirm("Create "+$("cname").value.trim()+"?\\nSize: "+$("csize").value+" "+$("cunit").value+"B\\nFile system: "+$("cfs").value,{title:"Create volume",confirmText:"Create"}))return;
startJob("createForm","/create",{name:$("cname").value,size:$("csize").value,unit:$("cunit").value,fs:$("cfs").value,password:$("cpw").value,pim:$("cpim").value})};
$("changeForm").onsubmit=async e=>{e.preventDefault();if($("hpw").value!==$("hpw2").value){warn("The new passwords do not match");return}
if(!await askConfirm("Change the password and PIM for "+$("hfile").value+"?\\nThe old password will stop working on this file.",{title:"Change password",confirmText:"Change"}))return;
startJob("changeForm","/change",{file:$("hfile").value,hash:$("hhash").value,password:$("hold").value,pim:$("holdpim").value,newPassword:$("hpw").value,newPim:$("hpim").value})};
$("renameForm").onsubmit=async e=>{e.preventDefault();const f=$("rfile").value,n=$("rname").value.trim();
if(!await askConfirm("Rename "+f+" to "+n+"?",{title:"Rename volume",confirmText:"Rename"}))return;
try{const r=await api("/rename",{file:f,name:n});if(r.renamed){$("renameForm").reset();if(file===f)choose("")}await load();warn(r.msg,r.renamed?"Done":undefined)}catch(x){warn("Request failed")}};
$("dfile").onchange=()=>{$("dconfirm").value=""};
$("deleteForm").onsubmit=async e=>{e.preventDefault();const f=$("dfile").value;if($("dconfirm").value!==f){warn("The name you typed does not match");return}
if(!await askConfirm("Permanently delete "+f+"? Everything in it will be lost.",{title:"Delete volume",confirmText:"Delete",tone:"danger"}))return;
try{const r=await api("/delete",{file:f,confirm:$("dconfirm").value});if(r.deleted){$("deleteForm").reset();if(file===f)choose("")}await load();warn(r.msg,r.deleted?"Done":undefined)}catch(x){warn("Request failed")}$("job").scrollIntoView({block:"nearest"})};
async function run(path,body){$("msg").textContent="Working, this can take a minute…";$("go").disabled=true;
let m;try{m=(await api(path,body)).msg}catch(e){m="Request failed"}$("msg").textContent=m;if(!/^(Mounted|Unmounted) /.test(m)){$("msg").textContent="";warn(m,"Something went wrong")}$("go").disabled=false;load().catch(()=>{})}
let FILES=[],opener;
const closeList=()=>{$("pick").hidden=true;if(opener)opener.focus()};
function openList(title,items,current,onPick){opener=document.activeElement;$("pickTitle").textContent=title;
$("files").replaceChildren(...items.map(([v,t])=>{const b=el("button","picker"+(v===current?" sel":""),t);b.type="button";b.onclick=()=>{closeList();onPick(v)};return b}));
if(!items.length)$("files").append(el("div","meta","No files in /DATA/vera-vaults"));
$("pick").hidden=false;($("files").querySelector(".sel,button")||$("pickClose")).focus()}
$("file").onclick=async()=>{await load().catch(()=>{});openList("Select volume file",FILES.map(f=>[f,f]),file,choose)};
$("pickClose").onclick=closeList;$("pick").onclick=e=>{if(e.target===$("pick"))closeList()};
$("pick").onkeydown=e=>{if(e.key==="Escape")closeList()};
const selects=[...document.querySelectorAll("select")].map(sel=>{const b=el("button","picker",""),name=sel.parentNode.firstChild.textContent;b.type="button";sel.className="native";sel.after(b);
b.onclick=()=>openList(name,[...sel.options].filter(o=>!sel.required||o.value).map(o=>[o.value,o.text]),sel.value,v=>{sel.value=v;sel.dispatchEvent(new Event("change"));syncSelects()});return[sel,b]});
function syncSelects(){for(const[sel,b]of selects)b.textContent=sel.selectedOptions[0]?.text||"Choose a file…"}
document.addEventListener("reset",()=>setTimeout(syncSelects));syncSelects();
$("mountForm").onsubmit=e=>{e.preventDefault();if(!file){warn("Choose a volume file");return}
run("/mount",{file,password:$("pw").value,pim:$("pim").value,ro:$("ro").checked});$("pw").value=$("pim").value="";hideAll("mountForm")};
$("loginForm").onsubmit=async e=>{e.preventDefault();try{await api("/login",{user:$("user").value,password:$("pass").value,code:$("code").value});if(savedUser())storeUser($('user').value);$("pass").value=$("code").value="";hideAll("loginForm");$("codeRow").hidden=true;$("err").textContent="";load()}
catch(x){if(x.twofa){const had=!$("codeRow").hidden;$("codeRow").hidden=false;$("code").focus();$("err").textContent=had?"Wrong code":""}else $("err").textContent=x.msg||"Wrong username or password"}};
let settingsData,tfaView="idle",tfaSetup=null,tfaCodes=null;
const USER_KEY='vcUsername';
const savedUser=()=>{try{return localStorage.getItem(USER_KEY)||''}catch(e){return ''}};
function storeUser(name){try{name?localStorage.setItem(USER_KEY,name):localStorage.removeItem(USER_KEY)}catch(e){}}
function renderUserSec(){$('userToggle').setAttribute('aria-checked',!!savedUser())}
$('userToggle').addEventListener('click',()=>{
  if(savedUser())storeUser('');else if(settingsData)storeUser(settingsData.username);
  renderUserSec();
});
$('user').value=savedUser();
const q=x=>document.querySelector(x),esc=v=>String(v).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
async function call(url,o={}){try{return await api(url,o.method?JSON.parse(o.body||"{}"):undefined)}catch(x){throw new Error(x.msg||"Request failed")}}
const showAlert=(m,o={})=>warn(m,o.title||"Something went wrong");
function askConfirm(msg,o={}){return new Promise(done=>{const v=q("#dlgVeil"),ok=q("#dlgOk"),no=q("#dlgCancel"),back=document.activeElement;
q("#dlgVeil .dlg-box").className="dlg-box "+(o.tone||"warn");q("#dlgTitle").textContent=o.title||"Check this";q("#dlgMsg").textContent=msg;
ok.textContent=o.confirmText||"OK";ok.className="btn"+(o.tone==="danger"?" danger":"");no.hidden=!!o.alert;
const end=r=>{v.classList.remove("show");v.onkeydown=null;if(back)back.focus();done(r)};
ok.onclick=()=>end(true);no.onclick=()=>end(false);
v.onkeydown=e=>{if(e.key==="Escape")end(false);if(e.key==="Tab"){e.preventDefault();(document.activeElement===ok&&!no.hidden?no:ok).focus()}};
v.classList.add("show");setTimeout(()=>(o.tone==="danger"?no:ok).focus(),50)})}
const warn=(msg,title)=>askConfirm(msg,{alert:true,title});
// Themed replacement for the browser's form validation bubbles
let warned=false;
document.addEventListener("invalid",e=>{e.preventDefault();if(warned)return;warned=true;setTimeout(()=>warned=false);
const i=e.target,l=i.labels[0],name=(l?l.firstChild.textContent:"This field").trim();(i.classList.contains("native")?i.nextElementSibling:i).focus();
warn(i.validity.valueMissing?(i.tagName==="SELECT"?"Choose an option for: ":"Please fill in: ")+name:name+": "+(i.dataset.msg||i.validationMessage),"Missing or invalid")},true);
// Block HTTP (HTTPS only)
function renderHttpSec(){
  const h=settingsData&&settingsData.httpsOnly;if(!h)return;
  const on=h.enabled,t=q('#httpToggle');
  const st=q('#httpState');st.className='status'+(on?'':' off');st.textContent=on?'HTTP blocked':'HTTP allowed';
  t.setAttribute('aria-checked',on?'true':'false');
  t.disabled=!on&&!h.viaHttps;
  q('#httpHint').textContent=on?'Plain HTTP is refused':'Plain HTTP is allowed';
  q('#httpNote').textContent=h.overridden
    ?'ALLOW_HTTP=true is set on the container, so HTTP is still allowed. Remove it for this switch to take effect.'
    :(!on&&!h.viaHttps?'You are connected over plain HTTP. Open the app through its HTTPS address to turn this on, otherwise you would lock yourself out.':'');
}
async function toggleHttpSetting(){
  const h=settingsData.httpsOnly,enable=!h.enabled;
  if(enable&&!await askConfirm('Block plain HTTP?\\n\\nOnly HTTPS connections will be allowed from now on. Anyone opening this app over HTTP (for example http://SERVER-IP:8197) will be refused. You are on HTTPS now, so you will not be locked out.',{title:'Block HTTP',confirmText:'Block HTTP',tone:'warn'}))return;
  const t=q('#httpToggle');t.disabled=true;
  try{
    const r=await call('/settings',{method:'POST',body:JSON.stringify({blockHttp:enable})});
    h.enabled=r.enabled;
  }catch(e){await showAlert(e.message,{title:'Could not change HTTP access'})}
  finally{renderHttpSec()}
}
q('#httpToggle').addEventListener('click',toggleHttpSetting);
// Two-factor authentication
async function copyText(text){
  try{await navigator.clipboard.writeText(text);return true}catch{}
  try{const t=document.createElement('textarea');t.value=text;t.style.position='fixed';t.style.opacity='0';document.body.appendChild(t);t.select();const ok=document.execCommand('copy');t.remove();return ok}catch{return false}
}
function renderTfa(){
  const box=q('#tfaBox'),d=settingsData.twoFactor,on=d.enabled;
  const st=q('#tfaState');st.className='status'+(on?'':' off');st.textContent=on?'Enabled':'Disabled';
  if(tfaCodes){
    box.innerHTML=`<div class="meta" style="white-space:normal">Two-factor authentication is on. Save these recovery codes somewhere safe. Each one works once if you lose access to your authenticator app. <b>They will not be shown again.</b></div>
<div class="tfa-codes">${tfaCodes.map(c=>`<code>${esc(c)}</code>`).join('')}</div>
<div class="set-row end"><button class="btn secondary" type="button" id="tfaCopy">Copy codes</button><button class="btn" type="button" id="tfaDone">I have saved them</button></div>`;
    q('#tfaCopy').onclick=async e=>{const ok=await copyText(tfaCodes.join('\\n'));e.target.textContent=ok?'Copied':'Copy failed, select them manually'};
    q('#tfaDone').onclick=()=>{tfaCodes=null;renderTfa()};
  }else if(tfaView==='setup'&&tfaSetup){
    const key=tfaSetup.secret.replace(/(.{4})/g,'$1 ').trim();
    box.innerHTML=`<div class="meta" style="white-space:normal">1. Scan this QR code with an authenticator app such as Google Authenticator, Microsoft Authenticator, Authy or 1Password.</div>
<div class="tfa-qr"><img src="${esc(tfaSetup.qr)}" alt="QR code for two-factor setup" width="180" height="180"><div style="min-width:0;flex:1 1 180px"><div class="meta" style="white-space:normal">Cannot scan? Enter this key in your app instead:</div><code class="tfa-key">${esc(key)}</code></div></div>
<form class="tfa-form" id="tfaVerifyForm"><label>2. Enter the 6-digit code shown in the app<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123456" required></label>
<div class="error" id="tfaErr" role="alert"></div>
<div class="set-row end"><button class="btn secondary" type="button" id="tfaCancel">Cancel</button><button class="btn" type="submit" id="tfaVerifyBtn">Verify and enable</button></div></form>`;
    q('#tfaCancel').onclick=tfaCancel;
    q('#tfaVerifyForm').onsubmit=tfaVerify;
    q('#tfaVerifyForm input').focus();
  }else if(tfaView==='disable'){
    box.innerHTML=`<form class="tfa-form" id="tfaDisableForm"><div class="meta" style="white-space:normal">To turn off two-factor authentication, confirm your password and enter a current code (or a recovery code).</div>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<label>Authentication code<input name="code" inputmode="text" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" maxlength="14" placeholder="123456" required></label>
<div class="error" id="tfaErr" role="alert"></div>
<div class="set-row end"><button class="btn secondary" type="button" id="tfaCancel">Cancel</button><button class="btn danger" type="submit" id="tfaDisableBtn">Disable 2FA</button></div></form>`;
    q('#tfaCancel').onclick=()=>{tfaView='idle';renderTfa()};
    q('#tfaDisableForm').onsubmit=tfaDisable;
    q('#tfaDisableForm input').focus();
  }else if(on){
    box.innerHTML=`<div class="set-row"><div class="meta" style="white-space:normal">${d.recoveryLeft} recovery code${d.recoveryLeft===1?'':'s'} left</div><button class="btn danger" type="button" id="tfaOff">Disable 2FA</button></div>`;
    q('#tfaOff').onclick=()=>{tfaView='disable';renderTfa()};
  }else{
    box.innerHTML=`<div class="set-row end"><button class="btn" type="button" id="tfaOn">Enable 2FA</button></div>`;
    q('#tfaOn').onclick=tfaStart;
  }
}
async function tfaStart(){
  const b=q('#tfaOn');if(b)b.disabled=true;
  try{tfaSetup=await call('/2fa/setup',{method:'POST'});tfaView='setup';renderTfa()}
  catch(e){if(b)b.disabled=false;await showAlert(e.message,{title:'Could not start setup'})}
}
async function tfaCancel(){tfaSetup=null;tfaView='idle';renderTfa()}
async function tfaVerify(e){
  e.preventDefault();
  const btn=q('#tfaVerifyBtn');btn.disabled=true;q('#tfaErr').textContent='';
  try{
    const r=await call('/2fa/enable',{method:'POST',body:JSON.stringify({code:new FormData(e.currentTarget).get('code')})});
    tfaCodes=r.recoveryCodes;tfaSetup=null;tfaView='idle';
    settingsData.twoFactor={enabled:true,recoveryLeft:r.recoveryCodes.length};renderTfa();
  }catch(err){q('#tfaErr').textContent=err.message;btn.disabled=false}
}
async function tfaDisable(e){
  e.preventDefault();
  const btn=q('#tfaDisableBtn');btn.disabled=true;q('#tfaErr').textContent='';
  const f=new FormData(e.currentTarget);
  try{
    await call('/2fa/disable',{method:'POST',body:JSON.stringify({password:f.get('password'),code:f.get('code')})});
    settingsData.twoFactor={enabled:false,recoveryLeft:0};tfaView='idle';renderTfa();
  }catch(err){q('#tfaErr').textContent=err.message;btn.disabled=false}
}
async function openSettings(){tfaView="idle";tfaSetup=tfaCodes=null;q("#setErr").textContent="";q("#settingsVeil").classList.add("show");
try{settingsData=await call("/settings");renderHttpSec();renderTfa();renderUserSec()}catch(x){showAlert(x.message)}}
const closeSettings=()=>q("#settingsVeil").classList.remove("show");
const closeManage=()=>{q("#manageVeil").classList.remove("show");for(const f of["createForm","changeForm","renameForm","deleteForm"]){$(f).reset();hideAll(f)}};
const tabs=[...document.querySelectorAll(".tabs button")];
function showTab(id){for(const b of tabs){const on=b.dataset.form===id;b.className=b.dataset.form==="deleteForm"?"btn danger":on?"btn":"btn secondary";b.setAttribute("aria-selected",on);$(b.dataset.form).closest("section").hidden=!on;hideAll(b.dataset.form)}}
tabs.forEach(b=>b.onclick=()=>showTab(b.dataset.form));
$("manage").onclick=()=>{showTab("createForm");q("#manageVeil").classList.add("show");load().catch(()=>{})};$("manClose").onclick=closeManage;$("manageVeil").onclick=e=>{if(e.target===$("manageVeil"))closeManage()};
q("#set").onclick=openSettings;q("#setClose").onclick=closeSettings;q("#settingsVeil").onclick=e=>{if(e.target===q("#settingsVeil"))closeSettings()};
$("out").onclick=async()=>{await api("/logout",{});location.reload()};
load().catch(()=>{if($('user').value)$('pass').focus()})
</script></body></html>"""

def files():
    out = []
    for root, _, names in os.walk(VAULTS):
        out += [os.path.relpath(os.path.join(root, n), VAULTS) for n in names]
    return sorted(out)

def mounted():
    with open("/proc/mounts") as f:
        points = [l.split()[1].replace("\\040", " ") for l in f]
    return sorted({p[len(MNT) + 1:] for p in points if p.startswith(MNT + "/")})

def vc(args, stdin=None, timeout=300):
    try:
        r = subprocess.run(["veracrypt", "--text", "--non-interactive", *args], input=stdin,
                           capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stderr or r.stdout).strip()
    except subprocess.TimeoutExpired:
        return False, "VeraCrypt timed out"

def mount(d):
    f, pw, pim = d.get("file", ""), d.get("password", ""), str(d.get("pim") or "0")
    if f not in files() or not pw or not pim.isdigit():
        return "Choose a file and enter its password"
    if f == JOB["file"]:
        return "That volume is busy, wait for it to finish"
    name = re.sub(r"[^\w .-]", "_", os.path.splitext(os.path.basename(f))[0]).strip(". ") or "volume"
    if name in mounted():
        return f"'{name}' is already mounted"
    target = os.path.join(MNT, name)
    os.makedirs(target, exist_ok=True)
    args = ["--stdin", f"--pim={pim}", "--keyfiles=", "--protect-hidden=no"]
    if d.get("ro"):
        args.append("--mount-options=readonly")
    args += os.environ.get("VC_EXTRA", "").split()
    ok, err = vc(args + ["--mount", os.path.join(VAULTS, f), target], pw + "\n")
    return f"Mounted as {name}" if ok else f"Mount failed: {err}"

JOB = {"busy": False, "msg": "", "file": ""}
JOBLOCK = threading.Lock()
HASHES = ("", "SHA-512", "SHA-256", "BLAKE2s-256", "Whirlpool", "Streebog", "Argon2id")

def check_new(pw, pim):
    if not pw or "\n" in pw or not pim.isdigit():
        return "Enter a password. PIM must be digits only"
    if len(pw.encode()) < 20 and 0 < int(pim) < 485:
        return "Passwords under 20 characters need a PIM of 485 or more, or an empty PIM"

def start(file, label, work):
    with JOBLOCK:
        if JOB["busy"]:
            return {"msg": "Another create or password change is still running"}
        JOB.update(busy=True, msg=label + ". This can take a long time.", file=file)
    def go():
        try:
            msg = work()
        except Exception as e:
            msg = f"Failed: {e}"
        JOB.update(busy=False, msg=msg, file="")
    threading.Thread(target=go, daemon=True).start()
    return {"started": True}

def create(d):
    name, size, unit, fs = (str(d.get(k, "")) for k in ("name", "size", "unit", "fs"))
    pw, pim = str(d.get("password", "")), str(d.get("pim") or "0")
    name = name.strip()
    if not re.fullmatch(r"\w[\w .-]*", name) or not size.isdigit() or not int(size) or unit not in ("M", "G") or fs not in ("exFAT", "ext4", "NTFS", "FAT"):
        return {"msg": "Check the file name and size. Names use letters, numbers, spaces, dots and dashes"}
    if not name.lower().endswith(".hc"):
        name += ".hc"
    path = os.path.join(VAULTS, name)
    if check_new(pw, pim):
        return {"msg": check_new(pw, pim)}
    if os.path.exists(path):
        return {"msg": "A file with that name already exists"}

    def work():
        args = ["--create", path, "--stdin", f"--size={size}{unit}", "--volume-type=normal", "--encryption=AES",
                "--hash=SHA-512", f"--filesystem={fs}", f"--pim={pim}", "--keyfiles=", "--random-source=/dev/urandom"]
        args += os.environ.get("VC_EXTRA", "").split()
        existed = os.path.exists(path)
        ok, err = vc(args, pw + "\n", timeout=86400)
        if not ok and not existed and os.path.exists(path):
            os.remove(path)  # never leave a half-made volume behind
        return f"Created {name}" if ok else f"Create failed: {err[-400:]}"
    return start(name, f"Creating {name}", work)

def change(d):
    f, kdf = str(d.get("file", "")), str(d.get("hash", ""))
    old, oldpim = str(d.get("password", "")), str(d.get("pim") or "0")
    new, newpim = str(d.get("newPassword", "")), str(d.get("newPim") or "0")
    if f not in files() or not old or "\n" in old or not oldpim.isdigit() or kdf not in HASHES:
        return {"msg": "Choose a file and enter its current password"}
    if check_new(new, newpim):
        return {"msg": check_new(new, newpim)}
    if re.sub(r"[^\w .-]", "_", os.path.splitext(os.path.basename(f))[0]).strip(". ") in mounted():
        return {"msg": "Unmount the volume first"}

    def work():
        # VeraCrypt only reads a new password from its prompts, so answer them on stdin
        # (keeps both passwords out of the process list)
        args = ["veracrypt", "--text", "--change", os.path.join(VAULTS, f), f"--pim={oldpim}", f"--new-pim={newpim}",
                "--keyfiles=", "--new-keyfiles=", "--random-source=/dev/urandom"]
        if kdf:
            args.append(f"--hash={kdf}")
        confirm = "y\n" if len(new.encode()) < 20 else ""  # accepts the short password warning
        r = subprocess.run(args, input=f"{old}\n{new}\n{confirm}{new}\n", capture_output=True, text=True, timeout=3600)
        if r.returncode == 0:
            return f"Password changed for {f}"
        if "Incorrect password" in r.stdout + r.stderr:
            return "Change failed: wrong current password, PIM or hash algorithm"
        return f"Change failed: {(r.stderr or r.stdout).strip()[-400:]}"
    return start(f, f"Changing the password for {f}", work)

def delete(d):
    f = str(d.get("file", ""))
    with JOBLOCK:
        if f not in files() or d.get("confirm") != f:
            return {"msg": "Choose a file and type its name to confirm"}
        if f == JOB["file"]:
            return {"msg": "That volume is busy, wait for it to finish"}
        name = re.sub(r"[^\w .-]", "_", os.path.splitext(os.path.basename(f))[0]).strip(". ") or "volume"
        if name in mounted():
            return {"msg": "Unmount the volume first"}
        try:
            os.remove(os.path.join(VAULTS, f))
        except OSError as e:
            return {"msg": f"Delete failed: {e.strerror}"}
    return {"deleted": True, "msg": f"Deleted {f}"}

def rename(d):
    f, new = str(d.get("file", "")), str(d.get("name", "")).strip()
    with JOBLOCK:
        if f not in files():
            return {"msg": "Choose a volume file"}
        if not re.fullmatch(r"\w[\w .-]*", new):
            return {"msg": "Names use letters, numbers, spaces, dots and dashes"}
        if f == JOB["file"]:
            return {"msg": "That volume is busy, wait for it to finish"}
        stem, ext = os.path.splitext(os.path.basename(f))
        if (re.sub(r"[^\w .-]", "_", stem).strip(". ") or "volume") in mounted():
            return {"msg": "Unmount the volume first"}
        if not new.lower().endswith(ext.lower()):
            new += ext
        target = os.path.join(os.path.dirname(f), new)
        if os.path.lexists(os.path.join(VAULTS, target)):
            return {"msg": "A file with that name already exists"}
        try:
            os.rename(os.path.join(VAULTS, f), os.path.join(VAULTS, target))
        except OSError as e:
            return {"msg": f"Rename failed: {e.strerror}"}
    return {"renamed": True, "msg": f"Renamed {f} to {target}"}

def unmount(d):
    name = d.get("name", "")
    if name not in mounted():
        return "Not mounted"
    ok, err = vc(["--dismount", os.path.join(MNT, name)])
    return f"Unmounted {name}" if ok else f"Unmount failed (is a file open?): {err}"

class H(BaseHTTPRequestHandler):
    def send(self, body, kind="application/json", code=200, cookie=None):
        data = body.encode()
        self.send_response(code)
        if cookie:
            self.send_header("Set-Cookie", cookie + "; Path=/; HttpOnly; SameSite=Strict")
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def token(self):
        m = re.search(r"\bvc=([\w-]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else ""

    def via_https(self):
        return self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https"

    def blocked(self):
        if not CFG.get("blockHttp") or self.via_https() or os.environ.get("ALLOW_HTTP") == "true":
            return False
        self.send("HTTPS only", "text/plain", 403)
        return True

    def do_GET(self):
        if self.blocked():
            return
        if self.path == "/settings":
            if self.token() not in SESSIONS:
                return self.send("{}", code=401)
            tf = CFG.get("twoFactor")
            return self.send(json.dumps({
                "username": USER,
                "httpsOnly": {"enabled": bool(CFG.get("blockHttp")), "viaHttps": self.via_https(),
                              "overridden": bool(CFG.get("blockHttp")) and os.environ.get("ALLOW_HTTP") == "true"},
                "twoFactor": {"enabled": bool(tf), "recoveryLeft": len(tf["recovery"]) if tf else 0}}))
        if self.path == "/icon.svg":
            with open(os.path.join(os.path.dirname(__file__), "icon.svg"), encoding="utf-8") as f:
                return self.send(f.read(), "image/svg+xml")
        if self.path != "/state":
            return self.send(PAGE, "text/html")
        if self.token() not in SESSIONS:
            return self.send("{}", code=401)
        self.send(json.dumps({"files": files(), "mounted": mounted(), "job": {"busy": JOB["busy"], "msg": JOB["msg"]}}))

    def do_POST(self):
        if self.blocked():
            return
        if self.headers.get("X-VC") != "1":
            return self.send("{}", code=403)
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if self.path == "/login":
            with LOCK:  # one attempt at a time, to slow guessing
                ok = hmac.compare_digest(str(data.get("user", "")).encode(), USER.encode()) and hmac.compare_digest(
                    str(data.get("password", "")).encode(), PASS.encode())
                need = ok and "twoFactor" in CFG
                if need and data.get("code"):
                    ok = check_code(data["code"])
                    need = not ok
                if need and not data.get("code"):
                    return self.send('{"twofa": true}', code=401)
                if not ok:
                    time.sleep(2)
                    return self.send(json.dumps({"twofa": bool(need)}), code=401)
            token = secrets.token_urlsafe(32)
            SESSIONS.add(token)
            return self.send("{}", cookie="vc=" + token)
        if self.token() not in SESSIONS:
            return self.send("{}", code=401)
        if self.path == "/logout":
            SESSIONS.discard(self.token())
            return self.send("{}", cookie="vc=; Max-Age=0")
        if self.path == "/settings":
            on = bool(data.get("blockHttp"))
            if on and not self.via_https():
                return self.send('{"msg": "Use HTTPS first"}', code=400)
            with LOCK:
                CFG["blockHttp"] = on
                save()
            return self.send(json.dumps({"enabled": on}))
        if self.path == "/2fa/setup" and "twoFactor" not in CFG:
            secret = base64.b32encode(secrets.token_bytes(20)).decode()
            PENDING[self.token()] = secret
            out = io.BytesIO()
            uri = f"otpauth://totp/VeraCrypt?secret={secret}&issuer=VeraCrypt"
            qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).save(out)
            return self.send(json.dumps({"secret": secret, "qr": "data:image/svg+xml;base64," + base64.b64encode(out.getvalue()).decode()}))
        if self.path == "/2fa/enable" and self.token() in PENDING:
            secret = PENDING[self.token()]
            step = match_step(secret, str(data.get("code", "")).strip())
            if not step:
                return self.send('{"msg": "Wrong code"}', code=400)
            codes = [secrets.token_hex(5) for _ in range(8)]
            with LOCK:
                CFG["twoFactor"] = {"secret": secret, "last": step, "recovery": [digest(c) for c in codes]}
                save()
            PENDING.clear()
            SESSIONS.intersection_update({self.token()})
            return self.send(json.dumps({"recoveryCodes": codes}))
        if self.path == "/2fa/disable" and "twoFactor" in CFG:
            with LOCK:
                if not hmac.compare_digest(str(data.get("password", "")).encode(), PASS.encode()) or not check_code(data.get("code", "")):
                    time.sleep(2)
                    return self.send('{"msg": "Wrong password or code"}', code=400)
                del CFG["twoFactor"]
                save()
            return self.send("{}")
        if self.path in ("/create", "/change", "/delete", "/rename"):
            return self.send(json.dumps({"create": create, "change": change, "delete": delete, "rename": rename}[self.path[1:]](data)))
        action = {"/mount": mount, "/unmount": unmount}.get(self.path)
        if not action:
            return self.send("{}", code=404)
        self.send(json.dumps({"msg": action(data)}))

if __name__ == "__main__":
    if PASS in ("", "change-me"):
        raise SystemExit("Set UI_PASSWORD in docker-compose.yml")
    ThreadingHTTPServer(("", 8097), H).serve_forever()
