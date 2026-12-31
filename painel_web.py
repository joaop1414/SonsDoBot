import os
import re
import sqlite3
import secrets
import hashlib
import hmac
import base64
from functools import wraps
from contextlib import contextmanager
from pathlib import Path

from flask import Blueprint, abort, request, session, redirect, url_for, render_template_string, flash

try:
    from cryptography.fernet import Fernet, InvalidToken
except Exception:
    Fernet = None
    InvalidToken = Exception


painel = Blueprint("painel", __name__)
DB_PATH = Path(os.environ.get("SONS_USERS_DB", "data/usuarios_web.sqlite3")).expanduser()
VOZES_PADRAO = {
    "pt": [
        "4b02d057165c4798b0ceba194b765e90", "a4c03cb5d4b344c797c8db25e87606dc",
        "eb81775a43bc469dafda02de59d13cb7", "ecb37eaae11944719577bf7d3877eebd",
        "8301da3c6de141a188eb4b18a9adb787", "befa4b55cf55459a89c56dab73bbe8b0",
        "65ce08eac21b46bd8c9c29ab96b6f55a", "39ba7b1ab5d44e5dab4ab09d6a0354ad",
        "0ffee1af32254090b3630823baade12b"
    ],
    "en": [
        "933563129e564b19a115bedd57b7406a", "c4b91a220f7543a885b8a23744fa711b",
        "0d472141c45549ff993bb70198a3a89e", "705690224f264386b87fb598083ab022"
    ]
}

BASE = """
<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sons do Bot</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#10131b;color:#edf1f7;font:15px Arial,sans-serif}
main{max-width:760px;margin:40px auto;padding:24px}section{background:#1b2130;border:1px solid #30394d;border-radius:14px;padding:22px;margin:14px 0}
h1{margin:0 0 8px}p,.muted{color:#aeb9ca}label{display:block;margin:14px 0 6px}
input{width:100%;padding:12px;border-radius:8px;border:1px solid #46516a;background:#101722;color:white}
button{padding:11px 16px;border:0;border-radius:8px;background:#6d8cff;color:#fff;font-weight:bold;cursor:pointer;margin-top:14px}
a{color:#9eb4ff}.msg{padding:10px;background:#28354c;border-radius:8px;margin:10px 0}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.voice{display:flex;gap:8px;align-items:center;margin:8px 0}.voice input{width:auto}
small{color:#aeb9ca}@media(max-width:600px){main{margin:10px auto;padding:14px}.grid{grid-template-columns:1fr}}
</style></head><body><main><h1>Sons do Bot</h1>
{% with messages=get_flashed_messages() %}{% for m in messages %}<div class="msg">{{m}}</div>{% endfor %}{% endwith %}
{{conteudo|safe}}</main></body></html>
"""

def _db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS usuarios(
        id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,nome TEXT NOT NULL,
        senha_hash TEXT NOT NULL,senha_salt TEXT NOT NULL,criado TEXT DEFAULT CURRENT_TIMESTAMP)""")
    con.execute("""CREATE TABLE IF NOT EXISTS configuracoes(
        usuario_id TEXT PRIMARY KEY,fish_key TEXT NOT NULL DEFAULT '',
        vozes_pt TEXT NOT NULL,vozes_en TEXT NOT NULL,
        FOREIGN KEY(usuario_id) REFERENCES usuarios(id))""")
    con.commit()
    return con

@contextmanager
def _conexao():
    con = _db()
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def _segredo():
    return os.environ.get("SONS_SECRET_KEY", "").encode()

def _cifra():
    if Fernet is None:
        raise RuntimeError("Dependência cryptography ausente no servidor.")
    segredo = _segredo()
    if len(segredo) < 32:
        raise RuntimeError("Configure SONS_SECRET_KEY com pelo menos 32 caracteres na Altare.")
    chave = base64.urlsafe_b64encode(hashlib.sha256(segredo + b":fish-audio").digest())
    return Fernet(chave)

def _hash_senha(senha, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", senha.encode(), salt, 310000)
    return base64.b64encode(digest).decode(), base64.b64encode(salt).decode()

def _autenticado(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("usuario_id"):
            return redirect(url_for("painel.login"))
        return fn(*args, **kwargs)
    return wrapper

def _pagina(conteudo):
    if not session.get("_csrf"):
        session["_csrf"] = secrets.token_urlsafe(32)
    conteudo = conteudo.replace("{{csrf}}", session["_csrf"])
    return render_template_string(BASE, conteudo=conteudo)

@painel.before_request
def proteger_post():
    if request.method == "POST":
        token = request.form.get("_csrf", "")
        esperado = session.get("_csrf", "")
        if not token or not esperado or not hmac.compare_digest(token, esperado):
            abort(403)

@painel.context_processor
def injetar_csrf():
    if not session.get("_csrf"):
        session["_csrf"] = secrets.token_urlsafe(32)
    return {"csrf": session["_csrf"]}

@painel.route("/cadastro", methods=["GET", "POST"])
def cadastro():
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()[:60]
        email = request.form.get("email", "").strip().lower()[:190]
        senha = request.form.get("senha", "")
        if not nome or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(senha) < 10:
            flash("Informe nome, e-mail válido e senha com pelo menos 10 caracteres.")
        else:
            senha_hash, salt = _hash_senha(senha)
            uid = secrets.token_urlsafe(18)
            try:
                with _conexao() as con:
                    con.execute("INSERT INTO usuarios(id,email,nome,senha_hash,senha_salt) VALUES(?,?,?,?,?)",
                                (uid,email,nome,senha_hash,salt))
                    con.execute("INSERT INTO configuracoes(usuario_id,vozes_pt,vozes_en) VALUES(?,?,?)",
                                (uid, ",".join(VOZES_PADRAO["pt"]), ",".join(VOZES_PADRAO["en"])))
                session.clear()
                session["usuario_id"] = uid
                return redirect(url_for("painel.painel_usuario"))
            except sqlite3.IntegrityError:
                flash("Esse e-mail já está cadastrado.")
    html = """<section><h2>Criar conta</h2><form method="post"><input type="hidden" name="_csrf" value="{{csrf}}">
    <label>Nome</label><input name="nome" maxlength="60" required>
    <label>E-mail</label><input name="email" type="email" required>
    <label>Senha (mínimo 10 caracteres)</label><input name="senha" type="password" minlength="10" required>
    <button>Criar conta</button></form><p>Já tem conta? <a href="/login">Entrar</a></p></section>"""
    return _pagina(html)

@painel.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        senha = request.form.get("senha", "")
        with _conexao() as con:
            u = con.execute("SELECT * FROM usuarios WHERE email=?", (email,)).fetchone()
        if u:
            calc, _ = _hash_senha(senha, base64.b64decode(u["senha_salt"]))
            valido = hmac.compare_digest(calc, u["senha_hash"])
        else:
            _hash_senha(senha or "senha-invalida", secrets.token_bytes(16))
            valido = False
        if valido:
            session.clear()
            session["usuario_id"] = u["id"]
            return redirect(url_for("painel.painel_usuario"))
        flash("E-mail ou senha incorretos.")
    html = """<section><h2>Entrar</h2><form method="post"><input type="hidden" name="_csrf" value="{{csrf}}">
    <label>E-mail</label><input name="email" type="email" required>
    <label>Senha</label><input name="senha" type="password" required>
    <button>Entrar</button></form><p>Não tem conta? <a href="/cadastro">Criar conta</a></p></section>"""
    return _pagina(html)

@painel.route("/sair", methods=["POST"])
def sair():
    session.clear()
    return redirect(url_for("painel.login"))

@painel.route("/painel", methods=["GET", "POST"])
@_autenticado
def painel_usuario():
    uid = session["usuario_id"]
    with _conexao() as con:
        usuario = con.execute("SELECT nome,email FROM usuarios WHERE id=?", (uid,)).fetchone()
        cfg = con.execute("SELECT * FROM configuracoes WHERE usuario_id=?", (uid,)).fetchone()
    if not usuario or not cfg:
        session.clear()
        return redirect(url_for("painel.login"))
    if request.method == "POST":
        chave = request.form.get("fish_key", "").strip()
        manter = request.form.get("manter_chave") == "1"
        if manter and not chave:
            chave_cifrada = cfg["fish_key"]
        elif chave:
            try:
                chave_cifrada = _cifra().encrypt(chave.encode()).decode()
            except Exception as erro:
                flash(str(erro))
                chave_cifrada = cfg["fish_key"]
        else:
            chave_cifrada = ""
        pt = [v for v in request.form.getlist("vozes_pt") if v in VOZES_PADRAO["pt"]]
        en = [v for v in request.form.getlist("vozes_en") if v in VOZES_PADRAO["en"]]
        if not pt or not en:
            flash("Selecione pelo menos uma voz para cada idioma.")
        else:
            with _conexao() as con:
                con.execute("UPDATE configuracoes SET fish_key=?,vozes_pt=?,vozes_en=? WHERE usuario_id=?",
                            (chave_cifrada, ",".join(pt), ",".join(en), uid))
            flash("Configurações salvas.")
        with _conexao() as con:
            cfg = con.execute("SELECT * FROM configuracoes WHERE usuario_id=?", (uid,)).fetchone()
    try:
        tem_chave = bool(cfg["fish_key"] and _cifra().decrypt(cfg["fish_key"].encode()))
    except Exception:
        tem_chave = False
    pt_sel = set((cfg["vozes_pt"] or "").split(","))
    en_sel = set((cfg["vozes_en"] or "").split(","))
    def checks(lang, selected):
        return "".join(f'<label class="voice"><input type="checkbox" name="vozes_{lang}" value="{v}" {"checked" if v in selected else ""}><span>{lang.upper()} — Voz {i+1} <small>({v[:8]}…)</small></span></label>' for i,v in enumerate(VOZES_PADRAO[lang]))
    html = f"""<section><h2>Olá, {usuario['nome']}</h2><p>Conta: {usuario['email']}</p><p class="muted">ID da conta: <code>{uid}</code></p>
    <form method="post"><input type="hidden" name="_csrf" value="{{csrf}}"><h3>Fish Audio</h3><label>API key</label>
    <input name="fish_key" type="password" autocomplete="new-password" placeholder="Digite para substituir a chave salva">
    <label class="voice"><input type="checkbox" name="manter_chave" value="1" checked>Manter a chave salva se o campo ficar vazio</label>
    <p class="muted">A chave é criptografada no servidor e nunca é exibida novamente.</p>
    <h3>Vozes em português</h3>{checks("pt",pt_sel)}
    <h3>Vozes em inglês</h3>{checks("en",en_sel)}
    <button>Salvar configurações</button></form>
    <form method="post" action="/sair"><input type="hidden" name="_csrf" value="{{csrf}}"><button type="submit">Sair</button></form></section>"""
    return _pagina(html)

def carregar_configuracao_tts(usuario_id):
    """Retorna a chave e as vozes do perfil; a chave só existe no backend."""
    if not usuario_id:
        return None
    with _conexao() as con:
        cfg = con.execute("SELECT * FROM configuracoes WHERE usuario_id=?", (usuario_id,)).fetchone()
    if not cfg:
        return None
    try:
        chave = _cifra().decrypt(cfg["fish_key"].encode()).decode() if cfg["fish_key"] else ""
    except Exception:
        chave = ""
    return {
        "api_key": chave,
        "vozes_pt": [v for v in cfg["vozes_pt"].split(",") if v in VOZES_PADRAO["pt"]],
        "vozes_en": [v for v in cfg["vozes_en"].split(",") if v in VOZES_PADRAO["en"]]
    }
