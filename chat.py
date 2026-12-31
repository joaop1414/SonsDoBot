
import os
import platform
import sys
import subprocess
import socket
import tempfile

from dotenv import load_dotenv

# Carrega o .env ao lado deste arquivo sem sobrescrever variáveis da hospedagem.
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"), override=False)

import time
import base64
import queue
import threading
import requests
import pytchat
import shutil
import zipfile
import itertools
import random
import re
import unicodedata
import json
import logging
import uuid
from datetime import datetime, timezone

from flask import Flask, jsonify, Response, request
from flask_sock import Sock
# ============================================================
# PAINEL WEB EMBUTIDO (antes painel_web.py)
# ============================================================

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

# ============================================================
# FIM DO PAINEL WEB EMBUTIDO
# ============================================================
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.common.action_chains import ActionChains
from selenium.common.exceptions import TimeoutException, ElementClickInterceptedException


# ============================================================
# CONFIGURAÇÕES
# ============================================================

CANAL = "@jp1414"
BOT_CHANNEL_ID = "UCsB0k0xMKhsbUiOqydSrUNg"
SORTEIO_ADMIN_CHANNEL_ID = "UCc99udhXgbyA3C-nPr3D2Uw"
LIVE_ID = None
# Sinaliza quando o OBS informar uma transmissão pela URL /obs?v=ID.
evento_live_disponivel = threading.Event()
lock_live_obs = threading.Lock()

# Intervalo usado para aguardar a primeira conexão do OBS.
INTERVALO_VERIFICACAO_LIVE = 20
TIMEOUT_BUSCA_LIVE = 15

# "pytchat": leitor principal, com fallback automático para Selenium.
# "selenium": leitura direta do Chromium, sem Pytchat para mensagens.
LEITOR_CHAT = "pytchat"
INTERVALO_RETESTE_PYTCHAT = 30
INTERVALO_POLL_SELENIUM = 0.15
MAX_ERROS_PYTCHAT = 3

FIREBASE_URL = (
    "https://botdo-6db23-default-rtdb.firebaseio.com/"
)

PERFIL = os.path.expanduser(
    "~/youtube-client/perfis/conta1"
)

# Caminhos opcionais para instalações manuais. Se vazios, o Selenium
# procura um navegador no sistema e pode baixar Chrome for Testing automaticamente.
CHROMIUM = os.environ.get("CHROMIUM_PATH", "").strip() or None
CHROMEDRIVER = os.environ.get("CHROMEDRIVER_PATH", "").strip() or None

# Cache persistente do Selenium Manager (navegador e driver baixados).
SE_CACHE_PATH = os.environ.get(
    "SE_CACHE_PATH",
    os.path.join(os.path.expanduser("~"), ".cache", "selenium")
)
os.environ.setdefault("SE_CACHE_PATH", SE_CACHE_PATH)

VERSAO = "156.0.8078.79"

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/156.0.0.0 Safari/537.36"
)

RECOMPENSA = 1
INTERVALO_RECOMPENSA = 30
BONUS_POR_MENSAGENS = 15
MENSAGENS_PARA_BONUS = 10
LIMITE_RECOMPENSA_HORA = 120

RECOMPENSA_DIARIA = 25
INTERVALO_DIARIO = 86400

INTERVALO_PESCA = 60
INTERVALO_PESCA_COM_SORTE = 30
INTERVALO_TRABALHO = 300
INTERVALO_CACA = 120
INTERVALO_CACA_COM_BOOST = 60
PRECO_BOOST_CACA = 200
DURACAO_BOOST_CACA = 600
INTERVALO_SOM_GRATIS = 600
PRECO_BOOST_2X = 100
DURACAO_BOOST_2X = 600

PRECO_SORTE_PESCA = 200
DURACAO_SORTE_PESCA = 600

INTERVALO_COMANDO = 5
INTERVALO_SOM = 5
INTERVALO_CORRIDA = 60

# TTS - Fish Audio (somente modelo gratuito)
PRECO_TTS_POR_PALAVRA = 10
EXPIRACAO_TTS = 60
LIMITE_CARACTERES_TTS = 180
FISH_AUDIO_API_URL = "https://api.fish.audio/v1/tts"
FISH_AUDIO_MODEL = "s3-pro-free"
FISH_AUDIO_TIMEOUT = 60
FISH_API_KEY = os.getenv("FISH_API_KEY", "").strip()

# Catálogo de vozes escolhido pelo usuário.
VOZES_TTS = {
    "pt": [
        "4b02d057165c4798b0ceba194b765e90",
        "a4c03cb5d4b344c797c8db25e87606dc",
        "eb81775a43bc469dafda02de59d13cb7",
        "ecb37eaae11944719577bf7d3877eebd",
        "8301da3c6de141a188eb4b18a9adb787",
        "befa4b55cf55459a89c56dab73bbe8b0",
        "65ce08eac21b46bd8c9c29ab96b6f55a",
        "39ba7b1ab5d44e5dab4ab09d6a0354ad",
        "0ffee1af32254090b3630823baade12b"
    ],
    "en": [
        "933563129e564b19a115bedd57b7406a",
        "c4b91a220f7543a885b8a23744fa711b",
        "0d472141c45549ff993bb70198a3a89e",
        "705690224f264386b87fb598083ab022"
    ]
}
ultimo_reference_id = None
lock_vozes_tts = threading.Lock()

tts_pendentes = {}
lock_tts = threading.Lock()

# GitHub
CATALOGO_SONS_URL = (
    "https://raw.githubusercontent.com/"
    "joaop1414/SonsDoBot/main/catalogo_sons.json"
)

INTERVALO_CACHE_SONS = 300

# Preços dos sons armazenados no Realtime Database
FIREBASE_SONS_URL = FIREBASE_URL + "sons.json"

EXTENSOES_AUDIO = (
    ".mp3",
    ".wav",
    ".ogg",
    ".m4a",
    ".aac",
    ".webm"
)

# Flask / OBS
FLASK_HOST = "0.0.0.0"
FLASK_PORTA = 32843

SELETOR_CAMPO = (
    "yt-live-chat-text-input-field-renderer"
    "#input div#input[contenteditable]"
)

# Tempos de espera
TIMEOUT_FIREBASE = 5
TIMEOUT_ENVIO = 3

rodando = True
driver = None
chrome_process = None
xvfb_process = None

sessao = requests.Session()

fila_mensagens = queue.Queue()
fila_sons = queue.Queue()
fila_tts = queue.Queue()
fila_geracao_tts = queue.Queue()
clientes_websocket = []
lock_websocket = threading.Lock()

# Filas de saída separadas por ID de transmissão para não misturar overlays.
filas_obs_sons = {}
filas_obs_tts = {}

def obter_fila_obs(mapa, live_id):
    with lock_websocket:
        return mapa.setdefault(live_id, queue.Queue())

def validar_live_id_obs(live_id):
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{11}", str(live_id or "").strip()))
fila_eventos_chat = queue.Queue()
fila_recompensas = queue.Queue()

mensagens_processadas = {}
lock_mensagens_processadas = threading.Lock()

jogadores = {}

ultimo_help = {}
ultimo_moedas = {}
ultimo_som = {}
ultimo_diario = {}
ultimo_perfil = {}
ultimo_top = {}
ultimo_pesca = {}
ultimo_loja = {}
ultimo_trabalho = {}
ultimo_roubo = {}
ultimo_corrida = {}
ultimo_caca = {}
ultimo_som_gratis = {}
ultimo_dado = {}
ultimo_tempo = {}
ultimo_inventario = {}
LIVE_INICIO_TIMESTAMP = None
primeiro_espectador_premiado = False
lock_primeiro_espectador = threading.Lock()

sorteio_ativo = False
sorteio_premio = 0
sorteio_participantes = {}
sorteio_fim_timestamp = None
lock_sorteio = threading.Lock()
atividade_live = {}
comandos_live = {}
lock_atividade = threading.Lock()

bot_pausado = False
usuarios_bloqueados_tts = set()
estatisticas_tts = {"pedidos": 0, "gerados": 0, "falhas": 0, "palavras": 0, "moedas": 0}

lock_jogadores = threading.Lock()
lock_transacoes = threading.Lock()
lock_envio = threading.Lock()
lock_catalogo = threading.Lock()
lock_cooldown = threading.Lock()

contador_sons = itertools.count(1)

catalogo_cache = {
    "sons": {},
    "atualizado": 0
}



def registrar_atividade(channel_id, nome, mensagem):
    if not channel_id:
        return
    texto = (mensagem or "").strip()
    agora = int(time.time())
    comando = texto.split(maxsplit=1)[0].casefold() if texto.startswith(".") else None
    with lock_atividade:
        r = atividade_live.setdefault(channel_id, {"nome": nome, "mensagens": 0, "comandos": 0, "tts": 0, "palavras_tts": 0, "entrou_sorteio": False, "transferencias": 0, "jogos": 0, "ultima_atividade": agora, "ultimas_mensagens": []})
        r["nome"] = nome
        r["ultima_atividade"] = agora
        r["mensagens"] += 1
        if texto and not texto.startswith("."):
            r["ultimas_mensagens"].append(texto[:90])
            r["ultimas_mensagens"] = r["ultimas_mensagens"][-5:]
        if comando:
            r["comandos"] += 1
            comandos_live[comando] = comandos_live.get(comando, 0) + 1


def registrar_evento_atividade(channel_id, nome, campo, quantidade=1):
    if not channel_id:
        return
    with lock_atividade:
        r = atividade_live.setdefault(channel_id, {"nome": nome, "mensagens": 0, "comandos": 0, "tts": 0, "palavras_tts": 0, "entrou_sorteio": False, "transferencias": 0, "jogos": 0, "ultima_atividade": int(time.time()), "ultimas_mensagens": []})
        r["nome"] = nome
        r[campo] = True if campo == "entrou_sorteio" else r.get(campo, 0) + quantidade
        r["ultima_atividade"] = int(time.time())


def comando_tapar(channel_id, nome, argumento):
    if not argumento.strip():
        enviar_mensagem(f"{nome}, use .tapar usuario.")
        return
    alvo = resolver_usuario_chat(argumento.strip())
    if alvo is None:
        enviar_mensagem(f"{nome}, não encontrei esse usuário de forma única no chat.")
        return
    if alvo[0] == channel_id:
        enviar_mensagem(f"{nome} tentou se tapar, mas não alcançou.")
        return
    registrar_evento_atividade(channel_id, nome, "jogos")
    enviar_mensagem(f"{nome} deu um tapinha em {alvo[1]}!")


def comando_8ball(channel_id, nome, pergunta):
    if not pergunta.strip():
        enviar_mensagem(f"{nome}, use .8ball pergunta.")
        return
    respostas = ["Com certeza!", "É muito provável.", "Pode apostar que sim.", "Os sinais apontam que sim.", "Talvez.", "Pergunte novamente mais tarde.", "Não conte com isso.", "Minha resposta é não.", "Definitivamente não.", "As chances não parecem boas."]
    enviar_mensagem(f"{nome}, {random.choice(respostas)}")


def comando_ppt(channel_id, nome, escolha):
    escolha = normalizar_texto(escolha)
    if escolha not in {"pedra", "papel", "tesoura"}:
        enviar_mensagem(f"{nome}, use .ppt pedra, .ppt papel ou .ppt tesoura.")
        return
    bot = random.choice(["pedra", "papel", "tesoura"])
    if escolha == bot:
        resultado = "Empate!"
    elif (escolha, bot) in {("pedra", "tesoura"), ("papel", "pedra"), ("tesoura", "papel")}:
        resultado = "Você venceu!"
    else:
        resultado = "O bot venceu!"
    registrar_evento_atividade(channel_id, nome, "jogos")
    enviar_mensagem(f"{nome}: {escolha} | Bot: {bot}. {resultado}")


def comando_topmoedas(nome):
    try:
        resp = sessao.get(FIREBASE_URL + "jogadores.json", timeout=TIMEOUT_FIREBASE)
        resp.raise_for_status()
        dados = resp.json() or {}
        ranking = [(ler_int(v, "moedas"), str(v.get("nome") or k)) for k, v in dados.items() if isinstance(v, dict)] if isinstance(dados, dict) else []
        ranking.sort(key=lambda x: x[0], reverse=True)
        if not ranking:
            enviar_mensagem("Ainda não há jogadores no ranking de moedas.")
            return
        enviar_mensagem_dividida("Top moedas: " + " | ".join(f"{i}. {n}: {m}" for i, (m, n) in enumerate(ranking[:5], 1)))
    except Exception as erro:
        print("[RANKING] Erro:", erro)
        enviar_mensagem(f"{nome}, não consegui consultar o ranking agora.")


def comando_maisativo():
    with lock_atividade:
        ranking = sorted(((v["mensagens"], v["nome"]) for v in atividade_live.values()), reverse=True)[:5]
    if not ranking:
        enviar_mensagem("Ainda não há atividade registrada nesta live.")
        return
    enviar_mensagem_dividida("Mais ativos: " + " | ".join(f"{i}. {n} ({q} mensagens)" for i, (q, n) in enumerate(ranking, 1)))


def comando_ttsmaisusado():
    with lock_atividade:
        ranking = sorted(((v["tts"], v["nome"]) for v in atividade_live.values() if v["tts"]), reverse=True)[:5]
    if not ranking:
        enviar_mensagem("Ninguém usou TTS nesta live ainda.")
        return
    enviar_mensagem_dividida("Quem mais usou TTS: " + " | ".join(f"{i}. {n} ({q} usos)" for i, (q, n) in enumerate(ranking, 1)))


def comando_comandomaisusado():
    with lock_atividade:
        ranking = sorted(comandos_live.items(), key=lambda x: x[1], reverse=True)[:5]
    if not ranking:
        enviar_mensagem("Ainda não há comandos registrados nesta live.")
        return
    enviar_mensagem("Comandos mais usados: " + " | ".join(f"{c} ({q})" for c, q in ranking))


def comando_resumoatividadelive(channel_id, nome, argumento="", is_owner=False):
    alvo_id, alvo_nome = channel_id, nome
    if argumento.strip():
        if not is_owner:
            enviar_mensagem(f"{nome}, você só pode consultar seu próprio resumo.")
            return
        alvo = resolver_usuario_chat(argumento.strip())
        if alvo is None:
            enviar_mensagem(f"{nome}, não encontrei esse usuário de forma única no chat.")
            return
        alvo_id, alvo_nome = alvo
    with lock_atividade:
        d = dict(atividade_live.get(alvo_id, {}))
        recentes = list(d.get("ultimas_mensagens", []))
    if not d:
        enviar_mensagem(f"{alvo_nome}, ainda não tenho atividades registradas nesta live.")
        return
    resumo = f"Resumo de {alvo_nome}: {d.get('mensagens', 0)} mensagens, {d.get('comandos', 0)} comandos, {d.get('tts', 0)} usos de TTS ({d.get('palavras_tts', 0)} palavras), {d.get('transferencias', 0)} transferências e {d.get('jogos', 0)} jogos/interações"
    if d.get("entrou_sorteio"):
        resumo += ", participou do sorteio"
    if recentes:
        resumo += ". Mensagens recentes: " + " / ".join(recentes[-3:])
    enviar_mensagem_dividida(resumo)


def analisar_duracao_sorteio(texto):
    m = re.fullmatch(r"\s*(\d+(?:[.,]\d+)?)\s*(s|seg|segundo|segundos|min|m|minuto|minutos|h|hora|horas)\s*", texto.casefold())
    if not m:
        return None
    n = float(m.group(1).replace(",", "."))
    u = m.group(2)
    fator = 1 if u in {"s", "seg", "segundo", "segundos"} else (60 if u in {"min", "m", "minuto", "minutos"} else 3600)
    total = int(n * fator)
    return total if 1 <= total <= 604800 else None


def monitorar_tempo_sorteio(fim):
    while rodando:
        with lock_sorteio:
            if not sorteio_ativo or sorteio_fim_timestamp != fim:
                return
        restante = fim - time.time()
        if restante <= 0:
            print("[SORTEIO] Tempo esgotado; encerrando automaticamente.")
            comando_admin_sorteio("encerrar", "Temporizador", SORTEIO_ADMIN_CHANNEL_ID)
            return
        time.sleep(min(1, max(0.1, restante)))


# ============================================================
# FIREBASE
# ============================================================

def firebase_url(channel_id):

    return (
        FIREBASE_URL
        + "jogadores/"
        + channel_id
        + ".json"
    )


def firebase_buscar_jogador(channel_id):

    try:

        resposta = sessao.get(
            firebase_url(channel_id),
            timeout=TIMEOUT_FIREBASE
        )

        resposta.raise_for_status()

        dados = resposta.json()

        # Um jogador inexistente retorna null no Firebase.
        # Nesse caso, consideramos um registro vazio.
        if dados is None:
            return {}

        if not isinstance(dados, dict):
            return {}

        return dados

    except Exception as erro:

        print("[FIREBASE] Erro ao buscar jogador:", erro)

        # None significa que a consulta falhou.
        return None


def firebase_atualizar_jogador(channel_id, dados):

    try:

        resposta = sessao.patch(
            firebase_url(channel_id),
            json=dados,
            timeout=TIMEOUT_FIREBASE
        )

        resposta.raise_for_status()

        return True

    except Exception as erro:

        print("[FIREBASE] Erro ao atualizar jogador:", erro)

        return False


# ============================================================
# JOGADORES E MOEDAS
# ============================================================

def obter_jogador(channel_id, nome):

    with lock_jogadores:

        if channel_id in jogadores:

            jogador = jogadores[channel_id]
            jogador["nome"] = nome

            return jogador

    # Consulta o Firebase quando o jogador ainda não está
    # carregado na memória.
    dados = firebase_buscar_jogador(channel_id)
    if dados is None:
        return None

    try:
        moedas = int(dados.get("moedas", 0))
    except (ValueError, TypeError):
        moedas = 0

    try:
        ultima_mensagem = int(
            dados.get("ultima_mensagem", 0)
        )
    except (ValueError, TypeError):
        ultima_mensagem = 0

    jogador = {
        "nome": nome,
        "channelId": channel_id,
        "moedas": moedas,
        "ultima_mensagem": ultima_mensagem
    }

    with lock_jogadores:

        if channel_id in jogadores:
            return jogadores[channel_id]

        jogadores[channel_id] = jogador

    return jogador


def processar_jogador(channel_id, nome, mensagem):
    """
    Recompensa participação no chat:
    - 1 moeda a cada 30 segundos com mensagens válidas.
    - 15 moedas extras a cada 10 mensagens válidas.
    - No máximo 120 moedas efetivamente creditadas por hora.
    - Mensagens iguais consecutivas e mensagens enviadas em menos de
      3 segundos da última mensagem contada não avançam o contador.
    """

    if not channel_id:
        return

    jogador = obter_jogador(channel_id, nome)

    if jogador is None:
        return

    agora = int(time.time())
    texto = (mensagem or "").strip()
    texto_normalizado = texto.casefold()

    # Comandos e mensagens muito curtas não contam como participação.
    mensagem_valida = (
        len(texto) >= 2
        and not texto.startswith(".")
    )

    with lock_transacoes:

        dados = firebase_buscar_jogador(channel_id)

        if dados is None:
            print(
                "[MOEDAS] Recompensa cancelada: "
                "não foi possível consultar o Firebase."
            )
            return

        def inteiro(campo, padrao=0):
            try:
                return int(dados.get(campo, padrao) or padrao)
            except (ValueError, TypeError, OverflowError):
                return padrao

        saldo_atual = inteiro("moedas")
        ultima_mensagem = inteiro("ultima_mensagem")
        boost_ate = inteiro("boost_ate")
        inicio_hora = inteiro("recompensa_hora_inicio")
        total_hora = inteiro("recompensa_hora_total")
        mensagens_bonus = inteiro("mensagens_bonus")
        ultima_contada = inteiro("ultima_mensagem_contada")
        ultimo_texto = str(dados.get("ultima_mensagem_texto", "") or "").casefold()

        # Inicia uma nova janela de limite por hora.
        if inicio_hora <= 0 or agora < inicio_hora or agora - inicio_hora >= 3600:
            inicio_hora = agora
            total_hora = 0

        # A sequência de conversa é reiniciada após 2 minutos sem participação.
        if ultima_contada and agora - ultima_contada > 120:
            mensagens_bonus = 0

        mensagem_contada = False

        if mensagem_valida:
            intervalo_ok = (
                ultima_contada == 0
                or agora - ultima_contada >= 3
            )
            mensagem_repetida = (
                bool(ultimo_texto)
                and texto_normalizado == ultimo_texto
            )

            if intervalo_ok and not mensagem_repetida:
                mensagens_bonus += 1
                ultima_contada = agora
                ultimo_texto = texto_normalizado
                mensagem_contada = True

        # Calcula as duas fontes de recompensa.
        recompensa_tempo = 0
        if mensagem_valida and agora - ultima_mensagem >= INTERVALO_RECOMPENSA:
            recompensa_tempo = RECOMPENSA
            ultima_mensagem = agora

        recompensa_bonus = 0
        if mensagem_contada and mensagens_bonus >= MENSAGENS_PARA_BONUS:
            recompensa_bonus = BONUS_POR_MENSAGENS
            mensagens_bonus = 0

        recompensa_base = recompensa_tempo + recompensa_bonus
        multiplicador = 2 if boost_ate > agora else 1
        recompensa_solicitada = recompensa_base * multiplicador

        # O limite considera as moedas realmente creditadas, inclusive Boost 2x.
        restante_hora = max(0, LIMITE_RECOMPENSA_HORA - total_hora)
        moedas_creditadas = min(recompensa_solicitada, restante_hora)

        novas_moedas = saldo_atual + moedas_creditadas
        novo_total_hora = total_hora + moedas_creditadas

        atualizacao = {
            "nome": nome,
            "channelId": channel_id,
            "moedas": novas_moedas,
            "ultima_mensagem": ultima_mensagem,
            "boost_ate": boost_ate,
            "recompensa_hora_inicio": inicio_hora,
            "recompensa_hora_total": novo_total_hora,
            "mensagens_bonus": mensagens_bonus,
            "ultima_mensagem_contada": ultima_contada,
            "ultima_mensagem_texto": ultimo_texto
        }

        sucesso = firebase_atualizar_jogador(channel_id, atualizacao)

        if not sucesso:
            return

        with lock_jogadores:
            jogador["nome"] = nome
            jogador["moedas"] = novas_moedas
            jogador["ultima_mensagem"] = ultima_mensagem

    if moedas_creditadas:
        partes = []

        if recompensa_tempo:
            partes.append(f"{recompensa_tempo} por participação")

        if recompensa_bonus:
            partes.append(f"{recompensa_bonus} de bônus por mensagens")

        if multiplicador == 2:
            partes.append("Boost 2x")

        print(
            f"[MOEDAS] {nome} recebeu {moedas_creditadas} moeda(s) "
            f"({' + '.join(partes)}). "
            f"Limite da hora: {novo_total_hora}/{LIMITE_RECOMPENSA_HORA}. "
            f"Saldo: {novas_moedas}"
        )
    elif mensagem_contada and recompensa_base:
        print(
            f"[MOEDAS] Limite de {LIMITE_RECOMPENSA_HORA} moedas/hora "
            f"atingido para {nome}."
        )



def descontar_moedas(channel_id, nome, preco):

    # O mesmo lock usado pela recompensa impede que dois
    # processos leiam e sobrescrevam o saldo simultaneamente.
    with lock_transacoes:

        dados = firebase_buscar_jogador(channel_id)

        if dados is None:

            print(
                "[MOEDAS] Não foi possível consultar "
                "o saldo do jogador."
            )

            return None, 0

        try:
            saldo = int(dados.get("moedas", 0))

        except (ValueError, TypeError):
            saldo = 0

        if saldo < preco:
            return False, saldo

        novo_saldo = saldo - preco

        sucesso = firebase_atualizar_jogador(
            channel_id,
            {
                "nome": nome,
                "channelId": channel_id,
                "moedas": novo_saldo,
                "sons_tocados": ler_int(dados, "sons_tocados") + 1
            }
        )

        if not sucesso:
            return None, saldo

        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo
                jogadores[channel_id]["nome"] = nome

        return True, novo_saldo


# ============================================================
# CATÁLOGO DE SONS - FIREBASE + GITHUB
# ============================================================

def carregar_precos_firebase():

    resposta = sessao.get(
        FIREBASE_SONS_URL,
        timeout=TIMEOUT_FIREBASE
    )

    resposta.raise_for_status()

    precos = resposta.json()

    if not isinstance(precos, dict):
        raise ValueError(
            "O nó /sons do Firebase precisa conter um objeto JSON."
        )

    precos_normalizados = {}

    for nome, valor in precos.items():

        if not isinstance(nome, str) or not nome.strip():
            continue

        # bool é uma subclasse de int em Python, por isso é rejeitado.
        if isinstance(valor, bool):
            continue

        try:
            preco = int(valor)
        except (ValueError, TypeError, OverflowError):
            print(f"[SONS] Preço inválido para {nome}.")
            continue

        if preco < 0 or str(valor).strip() != str(preco):
            print(f"[SONS] Preço inválido para {nome}.")
            continue

        precos_normalizados[nome.casefold()] = preco

    return precos_normalizados


def carregar_catalogo(forcar=False):

    agora = time.time()

    with lock_catalogo:

        if (
            not forcar
            and catalogo_cache["sons"]
            and agora - catalogo_cache["atualizado"]
            < INTERVALO_CACHE_SONS
        ):

            return catalogo_cache["sons"]
        print("[SONS] Atualizando catálogo...")

        try:

            # Os preços agora vêm do Firebase.
            precos = carregar_precos_firebase()

            # Catálogo JSON estático no raw.githubusercontent.com.
            # Não consome a cota da API REST do GitHub.
            resposta = sessao.get(
                CATALOGO_SONS_URL,
                headers={"Cache-Control": "no-cache"},
                timeout=TIMEOUT_FIREBASE
            )
            resposta.raise_for_status()
            arquivos = resposta.json()

            if not isinstance(arquivos, list):
                raise ValueError("Catálogo de sons inválido.")

            novo_catalogo = {}

            for item in arquivos:

                nome_arquivo = item.get("name", "")
                nome_lower = nome_arquivo.lower()

                if not nome_lower.endswith(EXTENSOES_AUDIO):
                    continue

                nome_som = nome_arquivo.rsplit(".", 1)[0]
                chave = nome_som.casefold()

                preco = precos.get(chave)

                if preco is None:

                    print(
                        f"[SONS] Ignorando {nome_arquivo}: "
                        "preço não configurado no Firebase."
                    )
                    continue

                url = item.get("url")

                if not url:
                    continue

                novo_catalogo[chave] = {
                    "nome": nome_som,
                    "arquivo": nome_arquivo,
                    "preco": preco,
                    "url": url
                }

            catalogo_cache["sons"] = novo_catalogo
            catalogo_cache["atualizado"] = agora

            print(
                f"[SONS] {len(novo_catalogo)} áudio(s) carregado(s)."
            )

            return novo_catalogo

        except Exception as erro:

            print("[SONS] Erro ao carregar catálogo:", erro)

            if catalogo_cache["sons"]:

                print("[SONS] Utilizando catálogo em cache.")

                return catalogo_cache["sons"]

            return {}


# ============================================================
# USER AGENT
# ============================================================

def configurar_user_agent():

    metadata = {

        "brands": [
            {"brand": "Not:A-Brand", "version": "8"},
            {"brand": "Chromium", "version": "156"}
        ],

        "fullVersionList": [
            {"brand": "Not:A-Brand", "version": "8.0.0.0"},
            {"brand": "Chromium", "version": VERSAO}
        ],

        "platform": "Linux",
        "platformVersion": "6.8.0",
        "architecture": "x86",
        "model": "",
        "mobile": False,
        "bitness": "64",
        "wow64": False
    }

    driver.execute_cdp_cmd(
        "Network.setUserAgentOverride",
        {
            "userAgent": USER_AGENT,
            "acceptLanguage": "pt-BR,pt;q=0.9,en-US;q=0.8",
            "platform": "Linux",
            "userAgentMetadata": metadata
        }
    )

    print("[NAVEGADOR] User-Agent configurado.")


# ============================================================
# CHROMIUM
# ============================================================

def corrigir_permissoes_chrome(chrome_bin):
    """Garante permissão de execução do Crashpad distribuído com o Chrome."""
    pasta_chrome = os.path.dirname(os.path.abspath(chrome_bin))
    crashpad = os.path.join(pasta_chrome, "chrome_crashpad_handler")
    if os.path.isfile(crashpad):
        modo_atual = os.stat(crashpad).st_mode
        os.chmod(crashpad, modo_atual | 0o111)
        print("[NAVEGADOR] Permissão de execução corrigida: " + crashpad)
    else:
        print("[NAVEGADOR] chrome_crashpad_handler não encontrado; seguindo inicialização.")

def preparar_chrome_enviado():
    """
    Localiza Chrome for Testing já extraído na raiz ou em uma subpasta.
    Se encontrar apenas os ZIPs na raiz, também consegue extraí-los.
    """
    base_dir = os.path.dirname(os.path.abspath(__file__))

    # Primeiro procura pastas que o usuário pode já ter extraído manualmente.
    pares = [
        (
            os.path.join(base_dir, "chrome-linux64", "chrome"),
            os.path.join(base_dir, "chromedriver-linux64", "chromedriver"),
        ),
        (
            os.path.join(base_dir, "chrome-for-testing-uploaded", "chrome-linux64", "chrome"),
            os.path.join(base_dir, "chrome-for-testing-uploaded", "chromedriver-linux64", "chromedriver"),
        ),
        (
            os.path.join(base_dir, "chrome", "chrome-linux64", "chrome"),
            os.path.join(base_dir, "chrome", "chromedriver-linux64", "chromedriver"),
        ),
    ]

    for chrome_bin, driver_bin in pares:
        if os.path.isfile(chrome_bin) and os.path.isfile(driver_bin):
            for executavel in (chrome_bin, driver_bin):
                os.chmod(executavel, os.stat(executavel).st_mode | 0o111)
            corrigir_permissoes_chrome(chrome_bin)
            print(f"[NAVEGADOR] Chrome já extraído encontrado: {chrome_bin}")
            print(f"[NAVEGADOR] ChromeDriver já extraído encontrado: {driver_bin}")
            return chrome_bin, driver_bin

    # Compatibilidade: se os ZIPs ainda estiverem na raiz, extrai-os.
    chrome_zip = os.path.join(base_dir, "chrome-linux64.zip")
    driver_zip = os.path.join(base_dir, "chromedriver-linux64.zip")
    if not (os.path.isfile(chrome_zip) and os.path.isfile(driver_zip)):
        print(
            "[NAVEGADOR] Não encontrei os binários extraídos nem os dois ZIPs "
            "na raiz. Será usado o método automático."
        )
        return None, None

    destino = os.path.join(base_dir, "chrome-for-testing-uploaded")
    chrome_bin = os.path.join(destino, "chrome-linux64", "chrome")
    driver_bin = os.path.join(destino, "chromedriver-linux64", "chromedriver")

    if not (os.path.isfile(chrome_bin) and os.path.isfile(driver_bin)):
        os.makedirs(destino, exist_ok=True)
        print("[NAVEGADOR] Extraindo os ZIPs enviados na raiz do projeto...")
        for caminho_zip in (chrome_zip, driver_zip):
            with zipfile.ZipFile(caminho_zip, "r") as pacote:
                raiz = os.path.realpath(destino)
                for membro in pacote.infolist():
                    caminho_final = os.path.realpath(
                        os.path.join(destino, membro.filename)
                    )
                    if caminho_final != raiz and not caminho_final.startswith(raiz + os.sep):
                        raise RuntimeError(
                            f"Arquivo ZIP contém caminho inseguro: {membro.filename}"
                        )
                pacote.extractall(destino)

    for executavel in (chrome_bin, driver_bin):
        if not os.path.isfile(executavel):
            raise FileNotFoundError(
                f"Não encontrei o executável esperado após extrair os ZIPs: {executavel}"
            )
        os.chmod(executavel, os.stat(executavel).st_mode | 0o111)

    corrigir_permissoes_chrome(chrome_bin)
    print(f"[NAVEGADOR] Chrome enviado encontrado: {chrome_bin}")
    print(f"[NAVEGADOR] ChromeDriver enviado encontrado: {driver_bin}")
    return chrome_bin, driver_bin


def baixar_arquivo_chrome(url, destino, descricao):
    """Baixa um arquivo grande em blocos e só publica o arquivo quando completo."""
    temporario = destino + ".part"
    os.makedirs(os.path.dirname(destino), exist_ok=True)
    try:
        with sessao.get(url, stream=True, timeout=(30, 240)) as resposta:
            resposta.raise_for_status()
            total = int(resposta.headers.get("Content-Length", 0) or 0)
            recebido = 0
            with open(temporario, "wb") as arquivo:
                for bloco in resposta.iter_content(chunk_size=1024 * 1024):
                    if not bloco:
                        continue
                    arquivo.write(bloco)
                    recebido += len(bloco)
            if total and recebido != total:
                raise RuntimeError(
                    f"Download incompleto de {descricao}: {recebido}/{total} bytes."
                )
        os.replace(temporario, destino)
        print(f"[NAVEGADOR] {descricao} baixado ({recebido} bytes).")
    finally:
        if os.path.exists(temporario):
            try:
                os.remove(temporario)
            except OSError:
                pass


def baixar_chrome_for_testing():
    """Obtém navegador e driver oficiais quando o Selenium Manager falha."""
    arquitetura = os.uname().machine.lower() if hasattr(os, "uname") else ""
    if arquitetura not in ("x86_64", "amd64"):
        raise RuntimeError(
            f"Fallback Chrome for Testing não oferece suporte automático à arquitetura {arquitetura!r}."
        )

    print("[NAVEGADOR] Tentando baixar navegador e driver diretamente do Google...")
    indice_url = (
        "https://googlechromelabs.github.io/chrome-for-testing/"
        "last-known-good-versions-with-downloads.json"
    )
    resposta = sessao.get(indice_url, timeout=30)
    resposta.raise_for_status()
    dados = resposta.json()
    estavel = dados["channels"]["Stable"]
    versao = estavel["version"]
    downloads = estavel["downloads"]
    chrome_url = next(
        item["url"] for item in downloads["chrome"]
        if item["platform"] == "linux64"
    )
    driver_url = next(
        item["url"] for item in downloads["chromedriver"]
        if item["platform"] == "linux64"
    )

    pasta = os.path.join(SE_CACHE_PATH, "chrome-for-testing", versao)
    chrome_zip = os.path.join(pasta, "chrome-linux64.zip")
    driver_zip = os.path.join(pasta, "chromedriver-linux64.zip")
    chrome_bin = os.path.join(pasta, "chrome-linux64", "chrome")
    driver_bin = os.path.join(pasta, "chromedriver-linux64", "chromedriver")
    os.makedirs(pasta, exist_ok=True)

    if not (os.path.isfile(chrome_bin) and os.path.isfile(driver_bin)):
        baixar_arquivo_chrome(chrome_url, chrome_zip, "Chrome for Testing")
        baixar_arquivo_chrome(driver_url, driver_zip, "ChromeDriver")
        for arquivo_zip in (chrome_zip, driver_zip):
            with zipfile.ZipFile(arquivo_zip) as pacote:
                pacote.extractall(pasta)
        for executavel in (chrome_bin, driver_bin):
            if not os.path.isfile(executavel):
                raise FileNotFoundError(
                    f"O pacote oficial foi extraído, mas não encontrei {executavel}."
                )
            os.chmod(executavel, os.stat(executavel).st_mode | 0o111)
        for arquivo_zip in (chrome_zip, driver_zip):
            try:
                os.remove(arquivo_zip)
            except OSError:
                pass

    print(f"[NAVEGADOR] Chrome for Testing {versao}: {chrome_bin}")
    print(f"[NAVEGADOR] ChromeDriver: {driver_bin}")
    return chrome_bin, driver_bin


def limpar_bloqueios_perfil_chrome(perfil):
    """Remove locks órfãos do perfil, mas nunca enquanto um Chrome o estiver usando."""
    perfil_real = os.path.realpath(perfil)
    processos_ativos = []

    try:
        entradas = os.listdir("/proc")
    except OSError as erro:
        print("[NAVEGADOR] Não foi possível verificar processos para limpar o perfil:", erro)
        return False

    for entrada in entradas:
        if not entrada.isdigit():
            continue

        pid = int(entrada)
        if pid == os.getpid():
            continue

        try:
            with open(f"/proc/{pid}/cmdline", "rb") as arquivo:
                argumentos = arquivo.read().decode("utf-8", errors="replace").split("\0")
        except (OSError, ProcessLookupError):
            continue

        for argumento in argumentos:
            if not argumento.startswith("--user-data-dir="):
                continue

            perfil_processo = os.path.realpath(argumento.split("=", 1)[1])
            if perfil_processo == perfil_real:
                processos_ativos.append(pid)
                break

    if processos_ativos:
        print(
            "[NAVEGADOR] Perfil ainda está em uso pelos processos Chromium "
            + ", ".join(map(str, processos_ativos))
            + "; os arquivos de bloqueio serão preservados."
        )
        return False

    removidos = []
    for nome in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        caminho = os.path.join(perfil_real, nome)
        try:
            if os.path.lexists(caminho):
                os.unlink(caminho)
                removidos.append(nome)
        except OSError as erro:
            print(f"[NAVEGADOR] Não foi possível remover {nome}: {erro}")

    if removidos:
        print("[NAVEGADOR] Bloqueios órfãos removidos do perfil:", ", ".join(removidos))
    else:
        print("[NAVEGADOR] Nenhum bloqueio órfão encontrado no perfil.")

    return True


def testar_chrome_independente(chrome_bin):
    """Executa o Chrome diretamente e captura a causa de uma falha de inicialização."""
    perfil_temporario = tempfile.mkdtemp(prefix="chrome-preflight-")
    comando = [
        chrome_bin, "--headless=new", "--no-sandbox",
        "--disable-dev-shm-usage", "--disable-gpu",
        "--disable-notifications", "--disable-features=UseDBus",
        "--window-size=1280,900", "--lang=pt-BR",
        "--disable-crash-reporter", "--disable-breakpad",
        "--enable-logging=stderr", "--v=1",
        "--user-data-dir=" + perfil_temporario, "--dump-dom", "about:blank",
    ]
    try:
        resultado = subprocess.run(comando, capture_output=True, text=True, timeout=40, env=os.environ.copy())
        if resultado.returncode != 0:
            raise RuntimeError(
                "Chrome encerrou no teste direto. Código de saída: "
                + str(resultado.returncode)
                + " | STDOUT: " + (resultado.stdout or "")[-3000:]
                + " | STDERR: " + (resultado.stderr or "")[-10000:]
            )
        print("[NAVEGADOR] Teste direto do Chrome concluído com sucesso.")
        if resultado.stderr:
            print("[NAVEGADOR] Saída do Chrome (diagnóstico):")
            print(resultado.stderr[-2500:])
    except subprocess.TimeoutExpired as erro:
        raise RuntimeError("Chrome não concluiu o teste direto em 40 segundos: " + str(erro)[:5000]) from erro
    finally:
        shutil.rmtree(perfil_temporario, ignore_errors=True)


def iniciar_webdriver_com_log(opcoes, driver_bin):
    """Inicia o Selenium com log verbose persistente do ChromeDriver."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    log_path = os.path.join(base_dir, "chromedriver-verbose.log")
    servico = Service(executable_path=driver_bin, service_args=["--verbose"], log_output=log_path)
    try:
        return webdriver.Chrome(service=servico, options=opcoes)
    except Exception as erro:
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as arquivo:
                detalhe = arquivo.read()[-12000:]
        except Exception:
            detalhe = "(não foi possível ler o log verbose)"
        raise RuntimeError(
            str(erro) + "\n[CHROMEDRIVER] Log salvo em: " + log_path
            + "\n[CHROMEDRIVER] Final do log:\n" + detalhe
        ) from erro

def abrir_navegador():

    global driver, CHROMIUM, CHROMEDRIVER, chrome_process, xvfb_process

    print("[NAVEGADOR] Preparando Chrome normal para conexão remota do Selenium...")

    os.makedirs(PERFIL, exist_ok=True)
    os.makedirs(SE_CACHE_PATH, exist_ok=True)

    # Não inicia um segundo Chrome se já houver um processo nosso ativo.
    if chrome_process is not None and chrome_process.poll() is None and driver is not None:
        print("[NAVEGADOR] Chrome remoto já está conectado ao Selenium.")
        return driver

    limpar_bloqueios_perfil_chrome(PERFIL)

    if not CHROMIUM or not CHROMEDRIVER:
        chrome_enviado, driver_enviado = preparar_chrome_enviado()
        if chrome_enviado and not CHROMIUM:
            CHROMIUM = chrome_enviado
        if driver_enviado and not CHROMEDRIVER:
            CHROMEDRIVER = driver_enviado

    chrome_bin = CHROMIUM
    if chrome_bin:
        if not os.path.isfile(chrome_bin):
            raise FileNotFoundError(
                f"CHROMIUM_PATH aponta para um arquivo inexistente: {chrome_bin}"
            )
    else:
        for nome_binario in (
            "chromium", "chromium-browser", "google-chrome",
            "google-chrome-stable", "chrome"
        ):
            encontrado = shutil.which(nome_binario)
            if encontrado:
                chrome_bin = encontrado
                break

    if not chrome_bin:
        versao = os.environ.get("SE_BROWSER_VERSION", "stable").strip() or "stable"
        print(
            "[NAVEGADOR] Nenhum Chrome local encontrado. "
            "O Selenium Manager será usado apenas para localizar/baixar os binários."
        )
        chrome_bin, driver_bin = baixar_chrome_for_testing()
        if not CHROMEDRIVER:
            CHROMEDRIVER = driver_bin

    corrigir_permissoes_chrome(chrome_bin)
    print("[NAVEGADOR] Chrome selecionado:", chrome_bin)
    testar_chrome_independente(chrome_bin)

    # Usa display gráfico quando disponível. Em hospedagens sem DISPLAY e
    # sem Xvfb, inicia em headless moderno para manter o Selenium funcional.
    # Headless não oculta a automação nem garante aceitação do login pelo Google.
    ambiente_chrome = os.environ.copy()
    display_configurado = ambiente_chrome.get("DISPLAY", "").strip()
    display_forcado = os.environ.get("CHROME_DISPLAY", "").strip()
    modo_headless = os.environ.get("CHROME_HEADLESS", "").strip().lower() in (
        "1", "true", "yes", "sim"
    )

    if display_forcado:
        ambiente_chrome["DISPLAY"] = display_forcado
        display_configurado = display_forcado

    if not display_configurado:
        xvfb_bin = shutil.which("Xvfb")
        if xvfb_bin:
            display_numero = os.environ.get("CHROME_X_DISPLAY", ":99").strip() or ":99"
            xvfb_log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "xvfb.log")
            with open(xvfb_log, "a", encoding="utf-8") as log:
                xvfb_process = subprocess.Popen(
                    [
                        xvfb_bin, display_numero, "-screen", "0", "1280x900x24",
                        "-nolisten", "tcp", "-ac"
                    ],
                    stdout=log,
                    stderr=log,
                    env=ambiente_chrome
                )
            time.sleep(1)
            if xvfb_process.poll() is not None:
                raise RuntimeError(
                    "Xvfb encerrou ao iniciar. Consulte o arquivo xvfb.log."
                )
            ambiente_chrome["DISPLAY"] = display_numero
            print("[NAVEGADOR] Tela gráfica virtual iniciada:", display_numero)
        else:
            modo_headless = True
            print(
                "[NAVEGADOR] DISPLAY e Xvfb indisponíveis. "
                "Usando Chrome headless moderno."
            )
    else:
        print("[NAVEGADOR] Usando display gráfico:", display_configurado)

    porta_debug = int(os.environ.get("CHROME_REMOTE_DEBUGGING_PORT", "9222"))
    if not 1024 <= porta_debug <= 65535:
        raise ValueError("CHROME_REMOTE_DEBUGGING_PORT precisa estar entre 1024 e 65535.")

    # A porta de depuração escuta somente no próprio container.
    comando_chrome = [
        chrome_bin,
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-notifications",
        "--disable-features=UseDBus",
        "--disable-crash-reporter",
        "--disable-breakpad",
        "--no-first-run",
        "--no-default-browser-check",
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={porta_debug}",
        "--remote-allow-origins=*",
        "--user-data-dir=" + PERFIL,
        "--window-size=1280,900",
        "--lang=pt-BR",
        *(["--headless=new"] if modo_headless else []),
        "about:blank"
    ]

    chrome_log = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "chrome-remote-debugging.log"
    )
    with open(chrome_log, "a", encoding="utf-8") as log:
        chrome_process = subprocess.Popen(
            comando_chrome,
            stdout=log,
            stderr=log,
            env=ambiente_chrome
        )

    print("[NAVEGADOR] Chrome iniciado em modo headless." if modo_headless else "[NAVEGADOR] Chrome iniciado com interface gráfica.")
    print("[NAVEGADOR] Aguardando a porta local de depuração:", porta_debug)

    prazo = time.time() + 40
    conectado = False
    while time.time() < prazo:
        if chrome_process.poll() is not None:
            raise RuntimeError(
                "Chrome encerrou antes de abrir a porta de depuração. "
                "Consulte chrome-remote-debugging.log."
            )
        try:
            with socket.create_connection(("127.0.0.1", porta_debug), timeout=1):
                conectado = True
                break
        except OSError:
            time.sleep(0.5)

    if not conectado:
        raise RuntimeError(
            "Chrome não abriu a porta de depuração em 40 segundos. "
            "Consulte chrome-remote-debugging.log e xvfb.log."
        )

    opcoes = Options()
    opcoes.debugger_address = f"127.0.0.1:{porta_debug}"

    if CHROMEDRIVER:
        if not os.path.isfile(CHROMEDRIVER):
            raise FileNotFoundError(
                f"CHROMEDRIVER_PATH aponta para um arquivo inexistente: {CHROMEDRIVER}"
            )
        driver_bin = CHROMEDRIVER
    else:
        # Baixa/localiza um ChromeDriver compatível com o Chrome escolhido.
        _, driver_bin = baixar_chrome_for_testing()

    print("[NAVEGADOR] Conectando Selenium ao Chrome já aberto...")
    driver = iniciar_webdriver_com_log(opcoes, driver_bin)
    driver.set_page_load_timeout(60)

    configurar_user_agent()

    print("[NAVEGADOR] Selenium conectado ao Chrome headless." if modo_headless else "[NAVEGADOR] Selenium conectado ao Chrome com interface gráfica.")
    print("[NAVEGADOR] Perfil persistente:", PERFIL)
    return driver


# ============================================================
# ABRIR CHAT
# ============================================================

def abrir_chat(live_id=None):

    live_id = live_id or LIVE_ID

    url = (
        "https://www.youtube.com/live_chat"
        "?is_popout=1&v=" + live_id
    )

    print("[CHAT] Abrindo:", url)

    try:
        driver.get(url)

        # O YouTube altera a estrutura interna do campo de mensagem.
        # Testa seletores compatíveis, em vez de depender de um único DOM.
        seletores_campo = (
            SELETOR_CAMPO,
            "yt-live-chat-message-input-renderer #input[contenteditable='true']",
            "yt-live-chat-text-input-field-renderer #input[contenteditable='true']",
            "#input[contenteditable='true']",
            "[contenteditable='true'][aria-label]"
        )

        def localizar_campo(navegador):
            for seletor in seletores_campo:
                try:
                    elemento = navegador.find_element(By.CSS_SELECTOR, seletor)
                    if elemento.is_displayed():
                        return elemento
                except Exception:
                    continue
            return False

        espera = WebDriverWait(driver, 45, poll_frequency=0.5)
        campo = espera.until(localizar_campo)

        # O botão pode aparecer um pouco depois do campo.
        try:
            WebDriverWait(driver, 20, poll_frequency=0.5).until(
                EC.presence_of_element_located((By.CSS_SELECTOR, "#send-button"))
            )
        except TimeoutException:
            print("[CHAT] Campo de mensagem encontrado, mas #send-button não apareceu.")
            print("[CHAT] Isso pode indicar chat somente leitura, restrição da conta ou mudança no DOM.")

        print("[CHAT] Página carregada.")
        print("[CHAT] Título:", driver.title)
        print("[CHAT] URL atual:", driver.current_url)
        print("[CHAT] Seletor do campo:", next(
            (sel for sel in seletores_campo
             if driver.execute_script(
                 "return !!document.querySelector(arguments[0])", sel
             )),
            "localizado por seletor alternativo"
        ))
        print("[CHAT] Campo de mensagem pronto!")
        return campo

    except Exception as erro:
        # Registra evidências úteis para diferenciar login, live encerrada,
        # chat desativado, bloqueio do YouTube e seletor incompatível.
        base_dir = os.path.dirname(os.path.abspath(__file__))
        try:
            titulo = driver.title
        except Exception:
            titulo = "(indisponível)"
        try:
            url_atual = driver.current_url
        except Exception:
            url_atual = "(indisponível)"
        try:
            texto_pagina = driver.find_element(By.TAG_NAME, "body").text[:5000]
        except Exception:
            texto_pagina = "(texto da página indisponível)"
        try:
            caminho_print = os.path.join(base_dir, "youtube-chat-open-error.png")
            driver.save_screenshot(caminho_print)
            print("[CHAT/DEBUG] Screenshot salvo em:", caminho_print)
        except Exception as erro_print:
            print("[CHAT/DEBUG] Não foi possível salvar screenshot:", erro_print)
        try:
            caminho_html = os.path.join(base_dir, "youtube-chat-open-error.html")
            with open(caminho_html, "w", encoding="utf-8") as arquivo:
                arquivo.write(driver.page_source)
            print("[CHAT/DEBUG] HTML salvo em:", caminho_html)
        except Exception as erro_html:
            print("[CHAT/DEBUG] Não foi possível salvar HTML:", erro_html)

        raise RuntimeError(
            "Falha ao preparar o chat do YouTube."
            + "\\nEtapa: abertura/espera pelos elementos do chat."
            + "\\nTítulo: " + str(titulo)
            + "\\nURL final: " + str(url_atual)
            + "\\nTexto visível da página: " + str(texto_pagina)
            + "\\nErro original: " + repr(erro)
        ) from erro


# ============================================================
# LOCALIZAR CAMPO
# ============================================================

def encontrar_campo_mensagem():

    try:

        return driver.find_element(
            By.CSS_SELECTOR,
            SELETOR_CAMPO
        )

    except Exception:
        pass

    try:

        return driver.find_element(
            By.CSS_SELECTOR,
            "#input[contenteditable]"
        )

    except Exception:
        return None


# ============================================================
# DIAGNÓSTICO DE ERROS
# ============================================================

def diagnosticar_envio():

    global driver

    print("\n========== DIAGNÓSTICO DO ENVIO ==========")

    try:

        dialogos = driver.find_elements(
            By.CSS_SELECTOR,
            "yt-live-chat-upsell-dialog-renderer, "
            "yt-live-chat-channel-guidelines-dialog-renderer"
        )

        print(
            "[DEBUG] Quantidade de avisos:",
            len(dialogos)
        )

        for i, dialogo in enumerate(dialogos):

            print(f"\n[DEBUG] AVISO #{i + 1}")

            print(
                "[DEBUG] Texto:",
                repr(dialogo.text)
            )

            print(
                "[DEBUG] HTML:",
                dialogo.get_attribute("innerHTML")[:5000]
            )

        resultado = driver.execute_script("""
            const campo = document.querySelector(arguments[0]);

            if (!campo) return "Campo não encontrado";

            const alvo = document.querySelector("#send-button") || campo;
            const rect = alvo.getBoundingClientRect();

            const elemento = document.elementFromPoint(
                rect.left + rect.width / 2,
                rect.top + rect.height / 2
            );

            return elemento ? {
                tag: elemento.tagName,
                id: elemento.id,
                classe: typeof elemento.className === "string" ? elemento.className : "",
                texto: (elemento.innerText || "").slice(0, 500),
                alvo: alvo.id || alvo.tagName
            } : null;
        """, SELETOR_CAMPO)

        print("[DEBUG] Elemento:", resultado)

        caminho = "/sdcard/Download/chat_erro.png"

        driver.save_screenshot(caminho)

        print("[DEBUG] Screenshot salvo em:", caminho)

    except Exception as erro:

        print("[DEBUG] Erro no diagnóstico:", erro)

    print("==========================================\n")


# ============================================================
# FECHAR AVISOS QUE BLOQUEIAM O CHAT DO YOUTUBE
# ============================================================

def fechar_aviso_moderador():

    try:
        dialogos = driver.find_elements(
            By.CSS_SELECTOR,
            "yt-live-chat-upsell-dialog-renderer"
        )

        for dialogo in dialogos:
            try:
                if not dialogo.is_displayed():
                    continue

                botao_fechar = dialogo.find_element(
                    By.CSS_SELECTOR,
                    "#dismiss-button button[aria-label='Close'], "
                    "#dismiss-button button"
                )

                if botao_fechar.is_displayed() and botao_fechar.is_enabled():
                    try:
                        botao_fechar.click()
                    except ElementClickInterceptedException:
                        driver.execute_script(
                            "arguments[0].click();",
                            botao_fechar
                        )

                    WebDriverWait(
                        driver,
                        3,
                        poll_frequency=0.1
                    ).until(
                        lambda navegador: not dialogo.is_displayed()
                    )

                    print("[CHAT] Aviso de moderador fechado.")
            except TimeoutException:
                print("[CHAT] O aviso de moderador não fechou a tempo.")
            except Exception:
                # O aviso pode desaparecer sozinho durante a tentativa.
                continue

    except Exception as erro:
        print("[CHAT] Não foi possível verificar avisos do chat:", erro)


def aguardar_diretrizes_fecharem(timeout=60):
    """
    Aceita automaticamente somente o botão de confirmação explícito
    ('Got it' / 'Entendi') dentro do diálogo de diretrizes do YouTube.
    Não interage com outros botões ou avisos.
    """
    seletor = "yt-live-chat-channel-guidelines-dialog-renderer"
    seletores_botoes = (
        "button",
        "tp-yt-paper-button",
        "yt-button-shape button",
        "[role='button']"
    )
    limite = time.time() + timeout
    aviso_exibido = False

    try:
        while time.time() < limite:
            dialogos = driver.find_elements(By.CSS_SELECTOR, seletor)
            dialogo = next(
                (d for d in dialogos if d.is_displayed()),
                None
            )
            if dialogo is None:
                if aviso_exibido:
                    print("[CHAT] Diretrizes confirmadas; envio liberado.")
                return True

            if not aviso_exibido:
                print(
                    "[CHAT] Diretrizes do canal detectadas. "
                    "Procurando o botão 'Got it' para confirmar..."
                )
                aviso_exibido = True

            botao_confirmar = None
            for seletor_botao in seletores_botoes:
                for botao in dialogo.find_elements(
                    By.CSS_SELECTOR, seletor_botao
                ):
                    if not botao.is_displayed() or not botao.is_enabled():
                        continue
                    # O YouTube pode repetir o mesmo rótulo no texto interno
                    # e no aria-label. Verificamos cada origem separadamente.
                    rotulos = {
                        normalizar_texto(botao.text or ""),                        normalizar_texto(botao.get_attribute("aria-label") or ""),
                        normalizar_texto(botao.get_attribute("title") or "")
                    }
                    if rotulos.intersection({"got it", "entendi"}):
                        botao_confirmar = botao
                        break
                if botao_confirmar is not None:
                    break

            if botao_confirmar is not None:
                print("[CHAT] Confirmando diretrizes pelo botão explícito.")
                if not clicar_elemento_youtube(botao_confirmar):
                    print("[CHAT] Não consegui clicar no botão de confirmação.")
                    return False

                try:
                    WebDriverWait(
                        driver, 8, poll_frequency=0.2
                    ).until(
                        lambda navegador: not any(
                            d.is_displayed()
                            for d in navegador.find_elements(
                                By.CSS_SELECTOR, seletor
                            )
                        )
                    )
                    print("[CHAT] Diretrizes confirmadas; envio liberado.")
                    return True
                except TimeoutException:
                    print(
                        "[CHAT] O botão foi acionado, mas o diálogo "
                        "continua aberto. Não vou tentar enviar ainda."
                    )
                    return False

            time.sleep(0.25)

        print(
            "[CHAT] Não encontrei o botão 'Got it'/'Entendi' "
            "nas diretrizes. Mensagem não enviada."
        )
        return False

    except Exception as erro:
        print("[CHAT] Erro ao tratar diretrizes do canal:", erro)
        return False


# ============================================================
# ENVIAR MENSAGEM - OTIMIZADO
# ============================================================

def enviar_mensagem(mensagem):

    if not mensagem or not mensagem.strip():
        return False

    # O chat do YouTube limita o tamanho da mensagem.
    # Divide automaticamente textos longos em partes menores.
    if len(mensagem) > 180:
        enviar_mensagem_dividida(mensagem, limite=160)
        return True

    if not driver:
        print("[ENVIO] Navegador não iniciado.")
        return False

    with lock_envio:

        try:

            if not aguardar_diretrizes_fecharem():
                diagnosticar_envio()
                return False

            campo = encontrar_campo_mensagem()

            if not campo:
                print("[ENVIO] Campo não encontrado.")
                return False

            driver.execute_script(
                "arguments[0].focus();",
                campo
            )

            texto_atual = (
                campo.get_attribute("textContent") or ""
            )

            if texto_atual:

                campo.send_keys(
                    Keys.CONTROL,
                    "a"
                )

                campo.send_keys(Keys.BACKSPACE)

            # Insere o texto pelo protocolo CDP do Chromium.
            # Se falhar, usa a digitação tradicional como alternativa.
            try:
                driver.execute_cdp_cmd(
                    "Input.insertText",
                    {"text": mensagem}
                )
            except Exception as erro_cdp:
                print(
                    "[ENVIO] Inserção rápida falhou; "
                    "usando digitação tradicional:",
                    erro_cdp
                )
                campo.send_keys(mensagem)

            # Fecha avisos dispensáveis e aguarda a confirmação manual
            # das diretrizes do canal, caso o YouTube as tenha exibido.
            fechar_aviso_moderador()
            if not aguardar_diretrizes_fecharem():
                diagnosticar_envio()
                return False

            botao = driver.find_element(
                By.CSS_SELECTOR,
                "#send-button"
            )

            if not botao.is_displayed():
                print("[ENVIO] Botão não está visível.")
                diagnosticar_envio()
                return False

            try:
                botao.click()
            except ElementClickInterceptedException:
                # O aviso pode aparecer entre a verificação e o clique.
                fechar_aviso_moderador()
                if not aguardar_diretrizes_fecharem():
                    diagnosticar_envio()
                    return False

                botao = driver.find_element(
                    By.CSS_SELECTOR,
                    "#send-button"
                )

                WebDriverWait(
                    driver,
                    TIMEOUT_ENVIO,
                    poll_frequency=0.1
                ).until(
                    EC.element_to_be_clickable(
                        (By.CSS_SELECTOR, "#send-button")
                    )
                )

                botao.click()

            try:

                WebDriverWait(
                    driver,
                    TIMEOUT_ENVIO,
                    poll_frequency=0.1
                ).until(
                    lambda navegador: not (
                        navegador.find_element(
                            By.CSS_SELECTOR,
                            SELETOR_CAMPO
                        ).get_attribute("textContent") or ""
                    ).strip()
                )

                print("[ENVIO] Mensagem enviada!")
                return True

            except TimeoutException:

                print(
                    "[ENVIO] O envio não foi confirmado."
                )

                diagnosticar_envio()
                return False

        except Exception as erro:

            print("[ENVIO] Erro:", erro)
            diagnosticar_envio()
            return False

# ============================================================
# CONTROLE DE COOLDOWN
# ============================================================

def comando_disponivel(channel_id, tabela, intervalo):

    agora = time.time()

    with lock_cooldown:

        ultimo = tabela.get(channel_id, 0)

        if agora - ultimo < intervalo:
            return False

        tabela[channel_id] = agora

        return True


# ============================================================
# COMANDO .HELP
# ============================================================

def enviar_mensagem_dividida(mensagem, limite=180):
    palavras = str(mensagem).split()
    partes, atual = [], ""
    for palavra in palavras:
        candidato = palavra if not atual else atual + " " + palavra
        if len(candidato) > limite and atual:
            partes.append(atual)
            atual = palavra
        else:
            atual = candidato
    if atual:
        partes.append(atual)
    for parte in partes:
        enviar_mensagem(parte)


def normalizar_texto(texto):
    texto = unicodedata.normalize("NFKD", str(texto))
    return "".join(c for c in texto if not unicodedata.combining(c)).casefold().strip()


def comando_help(channel_id, nome, is_owner=False):

    if not comando_disponivel(
        channel_id,
        ultimo_help,
        INTERVALO_COMANDO
    ):
        return

    comandos = (
        f"{nome}, comandos: .moedas | .diario | .top | .topmoedas | .perfil | .pescar | .caçar | "
        ".trabalhar | .roubar | .corrida 1-4 | .pagar/.transferir | .dado | .8ball pergunta | .ppt pedra/papel/tesoura | "
        ".tapar usuario | .maisativo | .ttsmaisusado | .comandomaisusado | "
        ".resumoatividadelive | .tempo | .sorteio | .loja | .sons | .som nome | .somgratis | "
        ".tts texto | .ttsconfirmar/.ttsyes | .ttsrecusar/.ttsno | .inventário | .usar item | .descartar item"
    )
    if is_owner:
        comandos += (
            " | .8ball pergunta | .ppt pedra/papel/tesoura | .tapar usuario | .topmoedas | "
        ".transferir usuario quantidade | .maisativo | .ttsmaisusado | .comandomaisusado | "
        ".resumoatividadelive | "
        ".sorteio iniciar MOEDAS/tempo 5min/encerrar/cancelar/status/participantes/adicionar/remover | "
            ".darmoedas usuario quantidade | .tirarmoedas usuario quantidade | "
            ".botstatus | .botpausar | .botcontinuar | .botanuncio mensagem | "
            ".liveinfo | .maisrico | .gastostts | .usuariosativos | "
            ".bloqueartts usuario | .desbloqueartts usuario"
        )
    enviar_mensagem_dividida(comandos)


# ============================================================
# COMANDO .MOEDAS
# ============================================================

def comando_moedas(channel_id, nome):

    if not comando_disponivel(
        channel_id,
        ultimo_moedas,
        INTERVALO_COMANDO
    ):
        return

    dados = firebase_buscar_jogador(channel_id)

    if dados is None:
        enviar_mensagem(
            f"{nome}, não consegui consultar seu saldo."
        )

        return

    try:
        moedas = int(dados.get("moedas", 0))

    except (ValueError, TypeError):
        moedas = 0

    with lock_jogadores:

        if channel_id in jogadores:
            jogadores[channel_id]["moedas"] = moedas

    enviar_mensagem(
        f"{nome}, você tem {moedas} moedas!"
    )


# ============================================================
# COMANDO .SONS
# ============================================================

def comando_sons(channel_id, nome):

    catalogo = carregar_catalogo()

    if not catalogo:

        enviar_mensagem(
            "Não há sons disponíveis no momento."
        )

        return

    lista = sorted(
        catalogo.values(),
        key=lambda som: som["nome"].casefold()
    )

    partes = []
    mensagem_atual = "Sons disponíveis: "

    for som in lista:

        texto = (
            f'{som["nome"]} ({som["preco"]} moedas)'
        )

        if len(mensagem_atual) + len(texto) + 3 > 180:

            partes.append(mensagem_atual)
            mensagem_atual = texto

        else:

            if mensagem_atual != "Sons disponíveis: ":
                mensagem_atual += " | "

            mensagem_atual += texto

    if mensagem_atual.strip():
        partes.append(mensagem_atual)

    for parte in partes:
        enviar_mensagem(parte)


# ============================================================
# COMANDO .SOM
# ============================================================

def comando_tts(channel_id, nome, argumento):
    texto = (argumento or "").strip()
    if not FISH_API_KEY and not (carregar_configuracao_tts(os.environ.get("SONS_TTS_USER_ID", "").strip()) or {}).get("api_key"):
        enviar_mensagem(f"{nome}, o TTS está temporariamente indisponível: a chave do Fish Audio não foi configurada no bot.")
        return
    if not texto:
        enviar_mensagem(f"{nome}, use .tts texto para solicitar a leitura.")
        return
    with lock_tts:
        if channel_id in usuarios_bloqueados_tts:
            enviar_mensagem(f"{nome}, o uso do TTS está bloqueado para sua conta nesta live.")
            return
    if len(texto) > LIMITE_CARACTERES_TTS:
        enviar_mensagem(f"{nome}, seu texto passou do limite de {LIMITE_CARACTERES_TTS} caracteres.")
        return

    quantidade = len(texto.split())
    preco = quantidade * PRECO_TTS_POR_PALAVRA
    dados = firebase_buscar_jogador(channel_id)
    if dados is None:
        enviar_mensagem(f"{nome}, não consegui consultar seu saldo. Tente novamente.")
        return
    saldo = ler_int(dados, "moedas")
    if saldo < preco:
        enviar_mensagem(f"{nome}, seu TTS custa {preco} moedas ({quantidade} palavras), mas você tem apenas {saldo}.")
        return

    with lock_tts:
        tts_pendentes[channel_id] = {
            "nome": nome, "texto": texto, "preco": preco,
            "palavras": quantidade, "expira": time.time() + EXPIRACAO_TTS
        }
    enviar_mensagem(
        f"{nome}, você deseja confirmar? Isso vai te custar {preco} moedas. "
        "Confirme: .ttsconfirmar, .ttsconfirm, .ttsyes, .ttsaccept, .confirmtts, .ttssim, .ttsaceitar ou .confirmartts. " 
        "Recuse: .ttsrecusar, .ttsno, .ttscancel, .canceltts, .rejecttts, .ttsnao, .ttscancelar ou .cancelartts. "
        f"A confirmação expira em {EXPIRACAO_TTS} segundos."
    )


def comando_ttsconfirmar(channel_id, nome):
    if not FISH_API_KEY and not (carregar_configuracao_tts(os.environ.get("SONS_TTS_USER_ID", "").strip()) or {}).get("api_key"):
        enviar_mensagem(f"{nome}, o TTS está indisponível porque a chave do Fish Audio não foi configurada.")
        return

    with lock_tts:
        pedido = tts_pendentes.get(channel_id)
        if not pedido:
            enviar_mensagem(f"{nome}, você não tem nenhuma solicitação de TTS pendente.")
            return
        if time.time() > pedido["expira"]:
            tts_pendentes.pop(channel_id, None)
            enviar_mensagem(f"{nome}, sua solicitação de TTS expirou. Envie .tts novamente.")
            return
        tts_pendentes.pop(channel_id, None)

    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar seu saldo. Nenhuma moeda foi cobrada.")
            return
        saldo = ler_int(dados, "moedas")
        preco = pedido["preco"]
        if saldo < preco:
            enviar_mensagem(f"{nome}, seu saldo mudou e agora é insuficiente. Você tem {saldo}, mas precisa de {preco} moedas.")
            return
        novo_saldo = saldo - preco
        if not firebase_atualizar_jogador(channel_id, {
            "nome": nome, "channelId": channel_id, "moedas": novo_saldo
        }):
            enviar_mensagem(f"{nome}, não consegui concluir o pagamento. Nenhuma moeda foi cobrada.")
            return
        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo

    registrar_evento_atividade(channel_id, nome, "tts")
    registrar_evento_atividade(channel_id, nome, "palavras_tts", pedido["palavras"])
    pedido_geracao = {
        "live_id": LIVE_ID,
        "channel_id": channel_id,
        "jogador": nome,
        "texto": pedido["texto"],
        "preco": preco,
        "palavras": pedido["palavras"]
    }
    with lock_tts:
        estatisticas_tts["pedidos"] += 1
        estatisticas_tts["palavras"] += pedido["palavras"]
        estatisticas_tts["moedas"] += preco
    fila_geracao_tts.put(pedido_geracao)
    print(f"[TTS] {nome}: geração enviada à fila do Fish Audio ({FISH_AUDIO_MODEL}).")


def comando_ttsrecusar(channel_id, nome):
    with lock_tts:
        pedido = tts_pendentes.pop(channel_id, None)
    if not pedido:
        enviar_mensagem(f"{nome}, você não tem nenhuma solicitação de TTS pendente.")
        return
    enviar_mensagem(f"{nome}, solicitação de TTS cancelada. Nenhuma moeda foi cobrada.")


def comando_som(channel_id, nome, argumento):

    if not comando_disponivel(
        channel_id,
        ultimo_som,        INTERVALO_SOM
    ):        return
    if not argumento:

        enviar_mensagem(
            f"{nome}, use .som nome. Consulte .sons para ver os áudios."
        )

        return

    nome_pedido = argumento.strip().casefold()

    catalogo = carregar_catalogo()

    som = catalogo.get(nome_pedido)

    if not som:

        enviar_mensagem(
            f"{nome}, esse som não existe. Use .sons para consultar."
        )

        return

    preco = som["preco"]

    sucesso, saldo = descontar_moedas(
        channel_id,
        nome,
        preco
    )

    if sucesso is None:

        enviar_mensagem(
            f"{nome}, não consegui processar seu pagamento. Tente novamente."
        )

        return

    if sucesso is False:

        enviar_mensagem(
            f"{nome}, você precisa de {preco} moedas. "
            f"Seu saldo: {saldo}."
        )

        return

    pedido = {
        "id": next(contador_sons),
        "nome": som["nome"],
        "arquivo": som["arquivo"],
        "url": som["url"],
        "preco": preco,
        "jogador": nome
    }

    enviar_som_overlay(pedido)

    print(
        f'[SONS] {nome} pediu {som["nome"]} '
        f'por {preco} moedas. Saldo restante: {saldo}'
    )

    enviar_mensagem(
        f"{nome}, som {som['nome']} comprado por "
        f"{preco} moedas! Saldo: {saldo}."
    )


# ============================================================
# ECONOMIA, PERFIL, LOJA, PESCA E SORTEIO
# ============================================================

def ler_int(dados, chave, padrao=0):
    try:
        return int(dados.get(chave, padrao) or padrao)
    except (ValueError, TypeError):
        return padrao


def comando_diario(channel_id, nome):
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar sua conta.")
            return

        agora = int(time.time())
        ultimo = ler_int(dados, "ultimo_diario")
        restante = INTERVALO_DIARIO - (agora - ultimo)

        if restante > 0:
            horas = restante // 3600
            minutos = (restante % 3600) // 60
            enviar_mensagem(
                f"{nome}, você já resgatou seu diário! "
                f"Volte em {horas}h {minutos}min."
            )
            return

        boost_ate = ler_int(dados, "boost_ate")
        multiplicador = 2 if boost_ate > agora else 1
        ganho = RECOMPENSA_DIARIA * multiplicador
        saldo = ler_int(dados, "moedas") + ganho

        sucesso = firebase_atualizar_jogador(channel_id, {
            "nome": nome,
            "channelId": channel_id,
            "moedas": saldo,
            "ultimo_diario": agora
        })
        if not sucesso:
            enviar_mensagem(f"{nome}, não consegui entregar sua recompensa.")
            return

        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = saldo

    enviar_mensagem(
        f"🎁 {nome}, você recebeu {ganho} moedas do diário! "
        f"Saldo: {saldo}."
    )


def comando_top(channel_id, nome):
    if not comando_disponivel(channel_id, ultimo_top, 15):
        return

    try:
        resposta = sessao.get(
            FIREBASE_URL + "jogadores.json",
            timeout=TIMEOUT_FIREBASE
        )
        resposta.raise_for_status()
        dados = resposta.json()
        if not isinstance(dados, dict):
            dados = {}
    except Exception as erro:
        print("[TOP] Erro ao consultar ranking:", erro)
        enviar_mensagem("Não consegui carregar o ranking agora.")
        return

    ranking = []
    for jogador_id, info in dados.items():
        if not isinstance(info, dict):
            continue
        ranking.append((
            ler_int(info, "moedas"),
            str(info.get("nome", "Jogador"))
        ))

    ranking.sort(key=lambda item: item[0], reverse=True)
    if not ranking:
        enviar_mensagem("Ainda não há jogadores no ranking.")
        return

    linhas = [
        f"{i + 1}º {apelido}: {saldo}"
        for i, (saldo, apelido) in enumerate(ranking[:5])
    ]
    enviar_mensagem("🏆 TOP moedas: " + " | ".join(linhas))


def comando_perfil(channel_id, nome):
    if not comando_disponivel(channel_id, ultimo_perfil, 10):
        return

    dados = firebase_buscar_jogador(channel_id)
    if dados is None:
        enviar_mensagem(f"{nome}, não consegui carregar seu perfil.")
        return

    saldo = ler_int(dados, "moedas")
    pescarias = ler_int(dados, "pescarias")
    tesouros = ler_int(dados, "tesouros")
    moedas_pescando = ler_int(dados, "moedas_pescando")
    sons_tocados = ler_int(dados, "sons_tocados")
    agora = int(time.time())
    boost_ate = ler_int(dados, "boost_ate")
    sorte_ate = ler_int(dados, "sorte_pesca_ate")
    boost_texto = (
        f" | Boost 2x ativo por {(boost_ate - agora) // 60} min"
        if boost_ate > agora else ""
    )
    sorte_texto = (
        f" | 🍀 Sorte na pesca por {(sorte_ate - agora) // 60} min"
        if sorte_ate > agora else ""
    )
    caca_ate = ler_int(dados, "sorte_caca_ate")
    caca_texto = (
        f" | 🏹 Boost de caça por {(caca_ate - agora) // 60} min"
        if caca_ate > agora else ""
    )

    enviar_mensagem(
        f"👤 {nome} | 🪙 {saldo} moedas | 🎣 {pescarias} pescarias "
        f"({tesouros} tesouros, +{moedas_pescando} moedas) "
        f"| 🏹 {ler_int(dados, 'cacas')} caçadas "
        f"| 🔊 {sons_tocados} sons tocados{boost_texto}{sorte_texto}{caca_texto}"
    )


def comando_loja(channel_id, nome, argumento=""):
    if not comando_disponivel(channel_id, ultimo_loja, 5):
        return

    partes = argumento.strip().split()
    if not partes:
        enviar_mensagem(
            f"🛒 Loja: boost2x {PRECO_BOOST_2X} moedas (2x recompensas/10min); "
            f"sortepesca {PRECO_SORTE_PESCA} moedas (mais raros e baús/10min); "
            f"sorte_caca {PRECO_BOOST_CACA} moedas (mais itens na caça/10min). "
            f"Comprar: .loja comprar boost2x, sortepesca ou sorte_caca."
        )
        return

    if len(partes) != 2 or partes[0].casefold() != "comprar":
        enviar_mensagem(
            f"{nome}, use .loja ou .loja comprar boost2x/sortepesca/sorte_caca."
        )
        return

    item = partes[1].casefold()
    if item not in ("boost2x", "dobro", "sortepesca", "sorte", "sorte_caca", "caca"):
        enviar_mensagem(f"{nome}, esse item não existe. Consulte .loja.")
        return

    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar seu saldo.")
            return

        saldo = ler_int(dados, "moedas")
        agora = int(time.time())
        if item in ("boost2x", "dobro"):
            preco = PRECO_BOOST_2X
            campo_tempo = "boost_ate"
            duracao = DURACAO_BOOST_2X
            inicio = max(agora, ler_int(dados, campo_tempo))
            novo_tempo = inicio + duracao
            descricao = "Boost 2x"
        elif item in ("sorte_caca", "caca"):
            preco = PRECO_BOOST_CACA
            campo_tempo = "sorte_caca_ate"
            duracao = DURACAO_BOOST_CACA
            inicio = max(agora, ler_int(dados, campo_tempo))
            novo_tempo = inicio + duracao
            descricao = "Boost de caça"
        else:
            preco = PRECO_SORTE_PESCA
            campo_tempo = "sorte_pesca_ate"
            duracao = DURACAO_SORTE_PESCA
            inicio = max(agora, ler_int(dados, campo_tempo))
            novo_tempo = inicio + duracao
            descricao = "Sorte na pesca"

        if saldo < preco:
            enviar_mensagem(
                f"{nome}, {descricao} custa {preco} moedas. Você tem {saldo}."
            )
            return

        novo_saldo = saldo - preco

        if not firebase_atualizar_jogador(channel_id, {
            "nome": nome,
            "channelId": channel_id,
            "moedas": novo_saldo,
            campo_tempo: novo_tempo
        }):
            enviar_mensagem(f"{nome}, não consegui concluir a compra.")
            return

        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo

    enviar_mensagem(
        f"🛒 {nome} comprou {descricao} por {preco} moedas! "
        f"Duração: 10 minutos. Saldo: {novo_saldo}."
    )


def comando_pescar(channel_id, nome):
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui iniciar sua pescaria.")
            return

        saldo = ler_int(dados, "moedas")
        agora = time.time()
        boost_ate = ler_int(dados, "boost_ate")
        sorte_ate = ler_int(dados, "sorte_pesca_ate")
        multiplicador = 2 if boost_ate > agora else 1

        intervalo_pesca = (
            INTERVALO_PESCA_COM_SORTE
            if sorte_ate > agora
            else INTERVALO_PESCA
        )

        with lock_cooldown:
            ultimo = ultimo_pesca.get(channel_id, 0)
            restante = intervalo_pesca - (agora - ultimo)

            if restante > 0:
                segundos = max(1, int(restante + 0.999))
                enviar_mensagem(
                    f"{nome}, espere {segundos} segundos para pescar novamente."
                )
                return

            ultimo_pesca[channel_id] = agora

        if sorte_ate > agora:
            resultados = [
                ("comum", 34.7),
                ("raro", 35.0),
                ("bau", 15.0),
                ("lixo", 10.0),
                ("tubarao", 5.0),
                ("lendario", 0.3)
            ]
        else:
            resultados = [
                ("comum", 44.9),
                ("raro", 25.0),
                ("bau", 10.0),
                ("lixo", 15.0),
                ("tubarao", 5.0),
                ("lendario", 0.1)
            ]

        resultado = random.choices(
            [item[0] for item in resultados],
            weights=[item[1] for item in resultados],
            k=1
        )[0]

        ganho = 0
        perda = 0

        if resultado == "comum":
            ganho = random.randint(2, 5)
            mensagem = f"🐟 {nome} pescou um peixe comum e ganhou {ganho} moedas!"
        elif resultado == "raro":
            ganho = random.randint(6, 12)
            mensagem = f"🐠 {nome} pescou um peixe raro e ganhou {ganho} moedas!"
        elif resultado == "bau":
            ganho = random.randint(15, 30)
            mensagem = f"💎 {nome} encontrou um baú e ganhou {ganho} moedas!"
        elif resultado == "lixo":
            mensagem = f"👢 {nome} pescou uma bota velha. Que azar!"
        elif resultado == "tubarao":
            perda = min(saldo, random.randint(2, 5))
            mensagem = f"🦈 Um tubarão atacou {nome}! Você perdeu {perda} moedas!"
        else:
            ganho = 100
            mensagem = f"🌟 LENDÁRIO! {nome} pescou um peixe lendário e ganhou 100 moedas!"

        ganho *= multiplicador
        novo_saldo = saldo + ganho - perda
        pescarias = ler_int(dados, "pescarias") + 1
        tesouros = ler_int(dados, "tesouros") + (1 if resultado == "bau" else 0)
        moedas_pescando = ler_int(dados, "moedas_pescando") + ganho

        atualizacao = {
            "nome": nome,
            "channelId": channel_id,
            "moedas": novo_saldo,
            "pescarias": pescarias,
            "tesouros": tesouros,
            "moedas_pescando": moedas_pescando
        }

        if not firebase_atualizar_jogador(channel_id, atualizacao):
            enviar_mensagem(f"{nome}, houve um erro ao registrar sua pescaria.")
            return

        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo

    enviar_mensagem(mensagem + f" Saldo: {novo_saldo}.")



def comando_trabalhar(channel_id, nome):
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar sua conta.")
            return
        agora = int(time.time())
        restante = INTERVALO_TRABALHO - (agora - ler_int(dados, "ultimo_trabalho"))
        if restante > 0:
            enviar_mensagem(f"{nome}, você precisa descansar mais {restante} segundos.")
            return
        ganho = random.randint(20, 50)
        if ler_int(dados, "boost_ate") > agora:
            ganho *= 2
        saldo = ler_int(dados, "moedas") + ganho
        if not firebase_atualizar_jogador(channel_id, {"nome": nome, "channelId": channel_id, "moedas": saldo, "ultimo_trabalho": agora}):
            enviar_mensagem(f"{nome}, não consegui registrar seu trabalho.")
            return
        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = saldo
    enviar_mensagem(f"🧰 {nome} trabalhou e ganhou {ganho} moedas! Saldo: {saldo}.")


def comando_roubar(channel_id, nome):
    # 20% de chance de sucesso; 80% de chance de ser preso.
    # O prêmio maior compensa o risco elevado; o cooldown permanece em 5 minutos.
    with lock_transacoes:
        agora = int(time.time())

        with lock_cooldown:
            ultimo = ultimo_roubo.get(channel_id, 0)
            restante = 300 - (agora - ultimo)

        if restante > 0:
            enviar_mensagem(
                f"{nome}, a polícia ainda está de olho em você. "
                f"Tente roubar novamente em {restante} segundos."
            )
            return

        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar seu saldo.")
            return

        saldo_atual = max(0, ler_int(dados, "moedas"))
        sucesso = random.random() < 0.20

        if sucesso:
            ganho = random.randint(500, 1000)
            novo_saldo = saldo_atual + ganho
            mensagem = (
                f"💰 {nome} conseguiu realizar um grande roubo e fugiu com "
                f"{ganho} moedas! Saldo: {novo_saldo}."
            )
        else:
            perda = int(saldo_atual * 0.20)
            novo_saldo = saldo_atual - perda
            mensagem = (
                f"🚔 {nome} foi preso durante o roubo e perdeu 20% do dinheiro "
                f"({perda} moedas)! Saldo restante: {novo_saldo}."
            )

        if not firebase_atualizar_jogador(
            channel_id,
            {"nome": nome, "channelId": channel_id, "moedas": novo_saldo}
        ):
            enviar_mensagem(f"{nome}, não consegui registrar o resultado do roubo.")
            return

        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo

        with lock_cooldown:
            ultimo_roubo[channel_id] = agora

    registrar_evento_atividade(channel_id, nome, "jogos")
    enviar_mensagem(mensagem)



def comando_corrida(channel_id, nome, argumento):
    partes = argumento.strip().split()
    if len(partes) != 1 or partes[0] not in {"1", "2", "3", "4"}:
        enviar_mensagem(
            f"{nome}, escolha um cavalo de 1 a 4: .corrida 1 (ou .corridadecavalos 1)."
        )
        return

    escolha = int(partes[0])
    agora = time.time()

    with lock_cooldown:
        restante = INTERVALO_CORRIDA - (agora - ultimo_corrida.get(channel_id, 0))
        if restante > 0:
            enviar_mensagem(
                f"{nome}, espere {max(1, int(restante + 0.999))} segundos para apostar novamente."
            )
            return

    vencedor = random.randint(1, 4)
    if escolha != vencedor:
        with lock_cooldown:
            ultimo_corrida[channel_id] = agora
        registrar_evento_atividade(channel_id, nome, "jogos")
        enviar_mensagem(
            f"🏇 {nome}, o cavalo {vencedor} venceu! Você escolheu o {escolha}. Não foi dessa vez!"
        )
        return

    premio = random.randint(200, 250)
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar seu saldo. Tente novamente.")
            return

        saldo = max(0, ler_int(dados, "moedas"))
        novo_saldo = saldo + premio
        if not firebase_atualizar_jogador(
            channel_id,
            {"nome": nome, "channelId": channel_id, "moedas": novo_saldo}
        ):
            enviar_mensagem(f"{nome}, não consegui registrar seu prêmio. Tente novamente.")
            return

        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo

    with lock_cooldown:
        ultimo_corrida[channel_id] = agora

    registrar_evento_atividade(channel_id, nome, "jogos")
    enviar_mensagem(
        f"🏆 {nome} venceu a corrida! O cavalo {vencedor} chegou em primeiro. "
        f"Você ganhou {premio} moedas! Saldo: {novo_saldo}."
    )


def comando_pagar(channel_id, nome, argumento):
    partes = argumento.rsplit(maxsplit=1)
    if len(partes) < 2:
        enviar_mensagem(f"{nome}, use .pagar @usuario quantidade.")
        return
    alvo_nome = partes[0].strip().lstrip("@").strip(".,:;!?")
    try:
        quantidade = int(partes[1])
        if quantidade <= 0:
            raise ValueError
    except ValueError:
        enviar_mensagem(f"{nome}, informe uma quantidade válida.")
        return
    if normalizar_texto(alvo_nome) == normalizar_texto(nome):
        enviar_mensagem(f"{nome}, você não pode pagar a si mesmo.")
        return
    with lock_transacoes:
        try:
            resposta = sessao.get(FIREBASE_URL + "jogadores.json", timeout=TIMEOUT_FIREBASE)
            resposta.raise_for_status()
            todos = resposta.json() or {}
        except Exception as erro:
            print("[PAGAR] Erro ao localizar destinatário:", erro)
            enviar_mensagem(f"{nome}, não consegui localizar esse jogador.")
            return
        encontrados = [(cid, d) for cid, d in todos.items() if isinstance(d, dict) and normalizar_texto(d.get("nome", "")) == normalizar_texto(alvo_nome)]
        if not encontrados:
            enviar_mensagem(f"{nome}, não encontrei @{alvo_nome}. A pessoa precisa falar no chat primeiro.")
            return
        if len(encontrados) > 1:
            enviar_mensagem(f"{nome}, há mais de uma pessoa com esse nome. Use um nome único.")
            return
        destino_id, destino = encontrados[0]
        origem = firebase_buscar_jogador(channel_id)
        if origem is None:
            enviar_mensagem(f"{nome}, não consegui consultar seu saldo.")
            return
        saldo_origem = ler_int(origem, "moedas")
        if saldo_origem < quantidade:
            enviar_mensagem(f"{nome}, saldo insuficiente. Você tem {saldo_origem} moedas.")
            return
        novo_origem = saldo_origem - quantidade
        novo_destino = ler_int(destino, "moedas") + quantidade
        if not firebase_atualizar_jogador(channel_id, {"nome": nome, "channelId": channel_id, "moedas": novo_origem}):
            enviar_mensagem(f"{nome}, não consegui concluir a transferência.")
            return
        if not firebase_atualizar_jogador(destino_id, {"moedas": novo_destino}):
            firebase_atualizar_jogador(channel_id, {"moedas": saldo_origem})
            enviar_mensagem(f"{nome}, o crédito falhou e o débito foi revertido.")
            return
        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_origem
            if destino_id in jogadores:
                jogadores[destino_id]["moedas"] = novo_destino
    registrar_evento_atividade(channel_id, nome, "transferencias")
    enviar_mensagem(f"{nome} transferiu {quantidade} moedas para {destino.get('nome', alvo_nome)}.")


def comando_dado(channel_id, nome):
    if comando_disponivel(channel_id, ultimo_dado, INTERVALO_COMANDO):
        registrar_evento_atividade(channel_id, nome, "jogos")
        enviar_mensagem(f"{nome} tirou {random.randint(1, 6)} no dado!")


def comando_somgratis(channel_id, nome):
    if not comando_disponivel(channel_id, ultimo_som_gratis, INTERVALO_SOM_GRATIS):
        enviar_mensagem(f"{nome}, você poderá usar .somgratis novamente em 10 minutos.")
        return
    catalogo = carregar_catalogo()
    if not catalogo:
        enviar_mensagem(f"{nome}, não há sons disponíveis.")
        return
    som = random.choice(list(catalogo.values()))
    enviar_som_overlay({
        "id": next(contador_sons),
        "live_id": LIVE_ID,
        "nome": som["nome"],
        "arquivo": som["arquivo"],
        "url": som["url"],
        "preco": 0,
        "jogador": nome
    })
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is not None:
            firebase_atualizar_jogador(channel_id, {"nome": nome, "channelId": channel_id, "sons_tocados": ler_int(dados, "sons_tocados") + 1})
    enviar_mensagem(f"🎵 {nome} ganhou um som grátis aleatório: {som['nome']}!")


def comando_caçar(channel_id, nome):
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui iniciar sua caçada.")
            return
        agora = time.time()
        boost_caca = ler_int(dados, "sorte_caca_ate") > agora
        multiplicador = 2 if ler_int(dados, "boost_ate") > agora else 1
        intervalo = INTERVALO_CACA_COM_BOOST if boost_caca else INTERVALO_CACA
        with lock_cooldown:
            restante = intervalo - (agora - ultimo_caca.get(channel_id, 0))
            if restante > 0:
                enviar_mensagem(f"{nome}, espere {max(1, int(restante + 0.999))} segundos para caçar novamente.")
                return
            ultimo_caca[channel_id] = agora
        pesos = [("moedas", 45), ("item", 35 if boost_caca else 20), ("pote", 5 if boost_caca else 2), ("perigo", 5 if boost_caca else 8), ("nada", 10 if boost_caca else 25)]
        resultado = random.choices([x[0] for x in pesos], weights=[x[1] for x in pesos], k=1)[0]
        saldo = ler_int(dados, "moedas")
        inventario = dados.get("inventario", {})
        if not isinstance(inventario, dict):
            inventario = {}
        inventario = {str(k): ler_int({"v": v}, "v") for k, v in inventario.items() if ler_int({"v": v}, "v") > 0}
        ganho = perda = 0
        if resultado == "moedas":
            ganho = random.randint(5, 15) * multiplicador
            mensagem = f"🏹 {nome} caçou e encontrou {ganho} moedas!"
        elif resultado == "item":
            item = random.choice(["osso_antigo", "pele_rara", "gema"])
            inventario[item] = inventario.get(item, 0) + 1
            rotulos = {"osso_antigo": "osso antigo", "pele_rara": "pele rara", "gema": "gema"}
            mensagem = f"🎒 {nome} encontrou {rotulos[item]}! Veja .inventário."
        elif resultado == "pote":
            inventario["pote_moedas"] = inventario.get("pote_moedas", 0) + 1
            mensagem = f"🏺 {nome} encontrou um pote cheio de moedas! Use .usar pote_moedas para ganhar 500 moedas!"
        elif resultado == "perigo":
            perda = min(saldo, random.randint(2, 8))
            mensagem = f"🐺 {nome} foi atacado e perdeu {perda} moedas!"
        else:
            mensagem = f"🌿 {nome} não encontrou nada desta vez."
        novo_saldo = saldo + ganho - perda
        atualizacao = {"nome": nome, "channelId": channel_id, "moedas": novo_saldo, "cacas": ler_int(dados, "cacas") + 1, "moedas_cacando": ler_int(dados, "moedas_cacando") + ganho, "inventario": inventario}
        if not firebase_atualizar_jogador(channel_id, atualizacao):
            enviar_mensagem(f"{nome}, houve um erro ao registrar sua caçada.")
            return
        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo
    enviar_mensagem_dividida(mensagem + f" Saldo: {novo_saldo}.")


def comando_inventario(channel_id, nome):
    if not comando_disponivel(channel_id, ultimo_inventario, INTERVALO_COMANDO):
        return
    dados = firebase_buscar_jogador(channel_id)
    if dados is None:
        enviar_mensagem(f"{nome}, não consegui consultar seu inventário.")
        return
    inv = dados.get("inventario", {})
    if not isinstance(inv, dict):
        inv = {}
    rotulos = {"pote_moedas": "Pote cheio de moedas", "osso_antigo": "Osso antigo", "pele_rara": "Pele rara", "gema": "Gema"}
    itens = [f"{rotulos.get(k, k)} x{v}" for k, v in inv.items() if ler_int({"v": v}, "v") > 0]
    if not itens:
        enviar_mensagem(f"🎒 {nome}, seu inventário está vazio.")
    else:
        enviar_mensagem_dividida(f"🎒 Inventário de {nome}: " + " | ".join(itens))


def resolver_item(texto):
    chave = normalizar_texto(texto).replace(" ", "_")
    aliases = {"pote": "pote_moedas", "pote_cheio_de_moedas": "pote_moedas", "osso": "osso_antigo", "pele": "pele_rara"}
    return aliases.get(chave, chave)


def comando_usar_item(channel_id, nome, argumento):
    item = resolver_item(argumento)
    if item != "pote_moedas":
        enviar_mensagem(f"{nome}, esse item não pode ser usado. Você pode descartá-lo.")
        return
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar seu inventário.")
            return
        inv = dados.get("inventario", {})
        if not isinstance(inv, dict):
            inv = {}
        qtd = ler_int(inv, item)
        if qtd <= 0:
            enviar_mensagem(f"{nome}, você não tem esse item.")
            return
        if qtd == 1:
            inv.pop(item, None)
        else:
            inv[item] = qtd - 1
        saldo = ler_int(dados, "moedas") + 500
        if not firebase_atualizar_jogador(channel_id, {"nome": nome, "channelId": channel_id, "moedas": saldo, "inventario": inv}):
            enviar_mensagem(f"{nome}, não consegui usar o item.")
            return
        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = saldo
    enviar_mensagem(f"🏺 {nome} abriu o pote e recebeu 500 moedas! Saldo: {saldo}.")


def comando_descartar_item(channel_id, nome, argumento):
    item = resolver_item(argumento)
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome}, não consegui consultar seu inventário.")
            return
        inv = dados.get("inventario", {})
        if not isinstance(inv, dict):
            inv = {}
        qtd = ler_int(inv, item)
        if qtd <= 0:
            enviar_mensagem(f"{nome}, você não tem esse item.")
            return
        if qtd == 1:
            inv.pop(item, None)
        else:
            inv[item] = qtd - 1
        if not firebase_atualizar_jogador(channel_id, {"inventario": inv}):
            enviar_mensagem(f"{nome}, não consegui descartar o item.")
            return
    enviar_mensagem(f"🗑️ {nome} descartou 1 unidade de {item.replace('_', ' ')}.")


def comando_tempo(channel_id, nome):
    if not comando_disponivel(channel_id, ultimo_tempo, INTERVALO_COMANDO):
        return
    if not LIVE_INICIO_TIMESTAMP:
        enviar_mensagem(f"{nome}, ainda não consegui identificar o início da live.")
        return
    total = max(0, int(time.time() - LIVE_INICIO_TIMESTAMP))
    horas, resto = divmod(total, 3600)
    minutos, segundos = divmod(resto, 60)
    duracao = f"{horas}h {minutos}min" if horas else (f"{minutos}min {segundos}s" if minutos else f"{segundos}s")
    enviar_mensagem(f"⏱️ {nome}, esta live está no ar há {duracao}.")


def preparar_nova_live(video_id):
    global LIVE_ID, LIVE_INICIO_TIMESTAMP, primeiro_espectador_premiado
    LIVE_ID = video_id
    LIVE_INICIO_TIMESTAMP = time.time()
    primeiro_espectador_premiado = False
    try:
        resposta = sessao.get(f"https://www.youtube.com/watch?v={video_id}", headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT_BUSCA_LIVE)
        resposta.raise_for_status()
        datas = re.findall(r'"startTimestamp"\s*:\s*"([^"]+)"', resposta.text)
        if datas:
            inicio = datetime.fromisoformat(datas[0].replace("Z", "+00:00"))
            if inicio.tzinfo is None:
                inicio = inicio.replace(tzinfo=timezone.utc)
            LIVE_INICIO_TIMESTAMP = inicio.timestamp()
    except Exception as erro:
        print("[LIVE] Não consegui obter início exato da transmissão:", erro)
    with lock_atividade:
        atividade_live.clear()
        comandos_live.clear()
    print("[LIVE] Início da live registrado.")


def premiar_primeiro_espectador(channel_id, nome):
    global primeiro_espectador_premiado
    with lock_primeiro_espectador:
        if primeiro_espectador_premiado or not LIVE_ID:
            return
        url = FIREBASE_URL + f"lives/{LIVE_ID}.json"
        try:
            resposta = sessao.get(url, timeout=TIMEOUT_FIREBASE)
            resposta.raise_for_status()
            registro = resposta.json()
        except Exception as erro:
            # Se a regra do Firebase não permitir o nó /lives, ainda
            # premiamos o primeiro desta execução e evitamos repetir a consulta.
            print("[LIVE] Não consegui consultar o registro do primeiro espectador:", erro)
            registro = None
        if isinstance(registro, dict) and registro.get("primeiro_espectador"):
            primeiro_espectador_premiado = True
            return
        with lock_transacoes:
            dados = firebase_buscar_jogador(channel_id)
            if dados is None:
                return
            boost = max(int(time.time()), ler_int(dados, "boost_ate")) + DURACAO_BOOST_2X
            if not firebase_atualizar_jogador(channel_id, {"nome": nome, "channelId": channel_id, "boost_ate": boost}):
                return
        primeiro_espectador_premiado = True
        try:
            resposta = sessao.patch(url, json={"primeiro_espectador": {"channelId": channel_id, "nome": nome, "premiado_em": int(time.time())}}, timeout=TIMEOUT_FIREBASE)
            resposta.raise_for_status()
        except Exception as erro:
            print("[LIVE] Não consegui persistir o primeiro espectador:", erro)
        enviar_mensagem(f"🎉 {nome} foi a primeira pessoa no chat desta live e ganhou Boost 2x grátis por 10 minutos!")



def firebase_buscar_sorteio_global():
    try:
        resposta = sessao.get(
            FIREBASE_URL + "sorteio_global.json",
            timeout=TIMEOUT_FIREBASE
        )
        resposta.raise_for_status()
        dados = resposta.json()
        return dados if isinstance(dados, dict) else {}
    except Exception as erro:
        print("[SORTEIO] Erro ao consultar sorteio global:", erro)
        return None


def firebase_atualizar_sorteio_global(dados):
    try:
        resposta = sessao.patch(
            FIREBASE_URL + "sorteio_global.json",
            json=dados,
            timeout=TIMEOUT_FIREBASE
        )
        resposta.raise_for_status()
        return True
    except Exception as erro:
        print("[SORTEIO] Erro ao atualizar sorteio global:", erro)
        return False


def firebase_registrar_participante_sorteio(channel_id, participante):
    url = FIREBASE_URL + f"sorteio_global/participantes/{channel_id}.json"
    for _ in range(4):
        try:
            resposta = sessao.get(
                url,
                headers={"X-Firebase-ETag": "true"},
                timeout=TIMEOUT_FIREBASE
            )
            resposta.raise_for_status()
            atual = resposta.json()
            if atual is not None:
                return False, atual
            etag = resposta.headers.get("ETag", "null_etag")
            gravacao = sessao.put(
                url,
                json=participante,
                headers={"If-Match": etag},
                timeout=TIMEOUT_FIREBASE
            )
            if gravacao.status_code == 412:
                continue
            gravacao.raise_for_status()
            return True, participante
        except Exception as erro:
            if getattr(erro, "response", None) is not None and erro.response.status_code == 412:
                continue
            print("[SORTEIO] Erro ao registrar participante:", erro)
            return None, None
    return False, None


def monitorar_sorteio_global():
    ultimo_evento = None
    primeira_consulta = True
    while rodando:
        dados = firebase_buscar_sorteio_global()
        if dados is not None:
            evento = dados.get("evento") or {}
            evento_id = evento.get("id")
            if primeira_consulta:
                primeira_consulta = False
                if evento_id and not (dados.get("ativo") and evento.get("tipo") == "iniciado"):
                    ultimo_evento = evento_id
            if evento_id and evento_id != ultimo_evento:
                ultimo_evento = evento_id
                tipo = evento.get("tipo")
                if tipo == "iniciado":
                    enviar_mensagem(
                        f"🎉 SORTEIO GLOBAL ABERTO! {evento.get('premio', 0)} moedas de prêmio. "
                        "Digite .sorteio para participar! O sorteio acontece em todos os canais conectados."
                    )
                elif tipo == "encerrado":
                    if evento.get("vencedor"):
                        v = evento["vencedor"]
                        canal = v.get("canal_participacao") or {}
                        handle = canal.get("handle") or canal.get("nome") or "canal desconhecido"
                        enviar_mensagem(
                            f"🏆 Sorteio global encerrado! {v.get('nome', 'Participante')} ganhou "
                            f"{evento.get('premio', 0)} moedas! Participou pelo canal {handle}."
                        )
                    else:
                        enviar_mensagem("🎟️ Sorteio global encerrado sem participantes.")
                elif tipo == "cancelado":
                    enviar_mensagem("O sorteio global foi cancelado pelo organizador.")
        time.sleep(3)


def comando_sorteio(channel_id, nome):
    dados = firebase_buscar_sorteio_global()
    if dados is None:
        enviar_mensagem(f"{nome}, não consegui consultar o sorteio global agora.")
        return
    if not dados.get("ativo"):
        enviar_mensagem(f"{nome}, não há sorteio global ativo no momento.")
        return
    participante = {
        "channelId": channel_id,
        "nome": nome,
        "canal_participacao": {
            "live_id": LIVE_ID,
            "handle": CANAL
        },
        "participou_em": int(time.time())
    }
    sucesso, existente = firebase_registrar_participante_sorteio(channel_id, participante)
    if sucesso is None:
        enviar_mensagem(f"{nome}, não consegui registrar sua participação. Tente novamente.")
        return
    if not sucesso:
        enviar_mensagem(f"{nome}, você já está participando do sorteio global!")
        return
    atual = firebase_buscar_sorteio_global() or {}
    if not atual.get("ativo"):
        try:
            sessao.delete(
                FIREBASE_URL + f"sorteio_global/participantes/{channel_id}.json",
                timeout=TIMEOUT_FIREBASE
            )
        except Exception:
            pass
        enviar_mensagem(f"{nome}, o sorteio foi encerrado antes de confirmar sua participação.")
        return
    quantidade = len(atual.get("participantes") or {})
    registrar_evento_atividade(channel_id, nome, "entrou_sorteio")
    enviar_mensagem(f"🎟️ {nome} entrou no sorteio global! Participantes: {quantidade}.")


def resolver_usuario_chat(identificador):
    alvo = normalizar_texto(str(identificador).lstrip("@"))
    encontrados = []
    with lock_jogadores:
        for channel_id, jogador in jogadores.items():
            nome = str(jogador.get("nome", ""))
            if normalizar_texto(nome.lstrip("@")) == alvo:
                encontrados.append((channel_id, nome))
    if len(encontrados) == 1:
        return encontrados[0]
    return None


def comando_admin_moedas(nome_admin, argumento, adicionar=True):
    partes = argumento.split()
    verbo = "darmoedas" if adicionar else "tirarmoedas"
    if len(partes) != 2:
        enviar_mensagem(
            f"Uso: !{verbo} usuario quantidade"
        )
        return
    usuario = resolver_usuario_chat(partes[0])
    if usuario is None:
        enviar_mensagem(
            f"{nome_admin}, não encontrei esse usuário de forma única no chat. "
            "Peça para ele enviar uma mensagem e use o nome exibido."
        )
        return
    try:
        quantidade = int(partes[1])
        if quantidade <= 0 or quantidade > 1000000000:
            raise ValueError
    except ValueError:
        enviar_mensagem(f"{nome_admin}, informe uma quantidade positiva de moedas.")
        return

    channel_id, nome_usuario = usuario
    with lock_transacoes:
        dados = firebase_buscar_jogador(channel_id)
        if dados is None:
            enviar_mensagem(f"{nome_admin}, não consegui consultar o saldo de {nome_usuario}.")
            return
        saldo_atual = ler_int(dados, "moedas")
        novo_saldo = saldo_atual + quantidade if adicionar else saldo_atual - quantidade
        if novo_saldo < 0:
            enviar_mensagem(
                f"{nome_admin}, {nome_usuario} não tem moedas suficientes. "
                f"Saldo atual: {saldo_atual}."
            )
            return
        if not firebase_atualizar_jogador(channel_id, {
            "nome": nome_usuario,
            "channelId": channel_id,
            "moedas": novo_saldo
        }):
            enviar_mensagem(f"{nome_admin}, não consegui atualizar o saldo de {nome_usuario}.")
            return
        with lock_jogadores:
            if channel_id in jogadores:
                jogadores[channel_id]["moedas"] = novo_saldo

    acao = "recebeu" if adicionar else "perdeu"
    enviar_mensagem(
        f"{nome_usuario} {acao} {quantidade} moedas por ação do dono da live. "
        f"Novo saldo: {novo_saldo}."
    )


def comando_admin_sorteio(argumento, nome_admin, admin_channel_id):
    global sorteio_ativo, sorteio_premio, sorteio_participantes, sorteio_fim_timestamp
    if admin_channel_id != SORTEIO_ADMIN_CHANNEL_ID:
        enviar_mensagem(f"{nome_admin}, somente o canal autorizado pode controlar o sorteio global.")
        return

    partes = argumento.split()
    if not partes:
        enviar_mensagem(
            "Uso: .sorteio iniciar MOEDAS | .sorteio tempo 5min | "
            ".sorteio encerrar | .sorteio cancelar | .sorteio status | .sorteio participantes"
        )
        return

    acao = partes[0].casefold()
    dados = firebase_buscar_sorteio_global()
    if dados is None:
        enviar_mensagem("Não consegui consultar o sorteio global no Firebase.")
        return

    if acao == "iniciar":
        if len(partes) != 2:
            enviar_mensagem("Uso: .sorteio iniciar MOEDAS")
            return
        try:
            premio = int(partes[1])
            if premio < 0 or premio > 1000000000:
                raise ValueError
        except ValueError:
            enviar_mensagem("O prêmio precisa ser um número inteiro entre 0 e 1000000000.")
            return
        if dados.get("ativo"):
            enviar_mensagem("Já existe um sorteio global ativo.")
            return
        evento_id = uuid.uuid4().hex
        agora = int(time.time())
        novo = {
            "ativo": True,
            "premio": premio,
            "iniciado_por": SORTEIO_ADMIN_CHANNEL_ID,
            "iniciado_por_nome": nome_admin,
            "iniciado_em": agora,
            "fim_timestamp": None,
            "participantes": {},
            "vencedor": None,
            "evento": {"id": evento_id, "tipo": "iniciado", "premio": premio, "em": agora}
        }
        if not firebase_atualizar_sorteio_global(novo):
            enviar_mensagem("Não consegui iniciar o sorteio global.")
            return
        with lock_sorteio:
            sorteio_ativo = True
            sorteio_premio = premio
            sorteio_participantes = {}
            sorteio_fim_timestamp = None
        enviar_mensagem("O sorteio global foi iniciado. O anúncio será enviado aos canais conectados.")
        return

    if acao == "tempo":
        if len(partes) != 2:
            enviar_mensagem("Uso: .sorteio tempo 30s | 5min | 1h")
            return
        duracao = analisar_duracao_sorteio(partes[1])
        if duracao is None:
            enviar_mensagem("Tempo inválido. Use segundos, minutos ou horas, até 7 dias.")
            return
        if not dados.get("ativo"):
            enviar_mensagem("Inicie um sorteio antes de definir o tempo.")
            return
        fim = int(time.time()) + duracao
        if not firebase_atualizar_sorteio_global({"fim_timestamp": fim}):
            enviar_mensagem("Não consegui configurar o encerramento automático.")
            return
        with lock_sorteio:
            sorteio_ativo = True
            sorteio_fim_timestamp = fim
        threading.Thread(target=monitorar_tempo_sorteio, args=(fim,), daemon=True).start()
        enviar_mensagem(f"Sorteio global será encerrado automaticamente em {partes[1]}.")
        return

    if acao == "status":
        participantes = dados.get("participantes") or {}
        fim = dados.get("fim_timestamp")
        texto_fim = f" Prazo: {max(0, int(fim) - int(time.time()))}s restantes." if fim else ""
        enviar_mensagem(
            f"Sorteio global: {'aberto' if dados.get('ativo') else 'fechado'}. "
            f"Participantes: {len(participantes)}. Prêmio: {dados.get('premio', 0)} moedas.{texto_fim}"
        )
        return

    if acao == "participantes":
        participantes = dados.get("participantes") or {}
        if not participantes:
            enviar_mensagem("O sorteio global ainda não tem participantes.")
        else:
            nomes = [str(p.get("nome") or cid) for cid, p in participantes.items() if isinstance(p, dict)]
            enviar_mensagem_dividida("Participantes globais: " + ", ".join(nomes))
        return

    if acao in {"adicionar", "remover"}:
        if len(partes) < 2 or not dados.get("ativo"):
            enviar_mensagem(f"Uso: .sorteio {acao} usuario (é necessário haver um sorteio ativo).")
            return
        usuario = resolver_usuario_chat(" ".join(partes[1:]))
        if usuario is None:
            enviar_mensagem("Não encontrei esse usuário de forma única no chat.")
            return
        cid, nome_usuario = usuario
        url = FIREBASE_URL + f"sorteio_global/participantes/{cid}.json"
        try:
            if acao == "adicionar":
                participante = {
                    "channelId": cid, "nome": nome_usuario,
                    "canal_participacao": {"live_id": LIVE_ID, "handle": CANAL},
                    "participou_em": int(time.time())
                }
                resp = sessao.put(url, json=participante, timeout=TIMEOUT_FIREBASE)
            else:
                resp = sessao.delete(url, timeout=TIMEOUT_FIREBASE)
            resp.raise_for_status()
            enviar_mensagem(f"{nome_usuario} foi {'adicionado ao' if acao == 'adicionar' else 'removido do'} sorteio global.")
        except Exception as erro:
            print("[SORTEIO] Falha ao alterar participante:", erro)
            enviar_mensagem("Não consegui alterar a participação no sorteio.")
        return

    if acao in {"cancelar", "encerrar", "sortear"}:
        if not dados.get("ativo"):
            enviar_mensagem("Não há sorteio global ativo.")
            return
        participantes = dados.get("participantes") or {}
        premio = int(dados.get("premio") or 0)
        vencedor_id = None
        vencedor = None
        if acao != "cancelar" and participantes:
            vencedor_id, vencedor = random.choice(list(participantes.items()))
            vencedor = vencedor if isinstance(vencedor, dict) else {}
        if acao == "cancelar":
            evento = {"id": uuid.uuid4().hex, "tipo": "cancelado", "em": int(time.time())}
            atualizacao = {
                "ativo": False, "premio": 0, "fim_timestamp": None,
                "participantes": {}, "evento": evento
            }
        else:
            if vencedor:
                canal = vencedor.get("canal_participacao") or {}
                evento_vencedor = {
                    "channelId": vencedor_id,
                    "nome": vencedor.get("nome") or vencedor_id,
                    "canal_participacao": canal
                }
                entregue = premio == 0
                if premio > 0:
                    with lock_transacoes:
                        jogador = firebase_buscar_jogador(vencedor_id)
                        if jogador is not None:
                            saldo = ler_int(jogador, "moedas") + premio
                            entregue = firebase_atualizar_jogador(vencedor_id, {
                                "nome": evento_vencedor["nome"],
                                "channelId": vencedor_id,
                                "moedas": saldo
                            })
                            if entregue:
                                with lock_jogadores:
                                    if vencedor_id in jogadores:
                                        jogadores[vencedor_id]["moedas"] = saldo
                if not entregue:
                    enviar_mensagem("O sorteio foi encerrado, mas houve um erro ao entregar o prêmio. Verifique o Firebase.")
                    return
            else:
                evento_vencedor = None
            evento = {
                "id": uuid.uuid4().hex, "tipo": "encerrado",
                "premio": premio, "vencedor": evento_vencedor, "em": int(time.time())
            }
            historico_id = f"{int(time.time())}_{uuid.uuid4().hex[:8]}"
            historico = {
                "premio": premio,
                "vencedor": evento_vencedor,
                "quantidade_participantes": len(participantes),
                "encerrado_em": int(time.time())
            }
            try:
                resp_historico = sessao.put(
                    FIREBASE_URL + f"sorteio_global/historico/{historico_id}.json",
                    json=historico,
                    timeout=TIMEOUT_FIREBASE
                )
                resp_historico.raise_for_status()
            except Exception as erro:
                print("[SORTEIO] Não consegui salvar o histórico:", erro)
            atualizacao = {
                "ativo": False, "premio": 0, "fim_timestamp": None,
                "vencedor": evento_vencedor, "participantes": {},
                "evento": evento
            }
        if not firebase_atualizar_sorteio_global(atualizacao):
            enviar_mensagem("Não consegui finalizar o sorteio global no Firebase.")
            return
        with lock_sorteio:
            sorteio_ativo = False
            sorteio_premio = 0
            sorteio_participantes = {}
            sorteio_fim_timestamp = None
        enviar_mensagem("Comando de encerramento do sorteio global processado; o resultado será anunciado nos canais conectados.")
        return

    enviar_mensagem(
        "Ação inválida. Use iniciar MOEDAS, tempo 5min, encerrar, cancelar, status ou participantes."
    )



def comando_admin_controle(argumento, nome_admin):
    global bot_pausado
    partes = argumento.split(maxsplit=1)
    acao = partes[0].casefold() if partes else ""
    if acao == "status":
        with lock_sorteio:
            sorteio_status = "aberto" if sorteio_ativo else "fechado"
            participantes = len(sorteio_participantes)
            premio = sorteio_premio
        with lock_tts:
            pendentes = len(tts_pendentes)
            bloqueados = len(usuarios_bloqueados_tts)
        enviar_mensagem(f"BOT: {'pausado' if bot_pausado else 'ativo'} | Sorteio: {sorteio_status} ({participantes} participantes, prêmio {premio}) | Fila TTS: {fila_geracao_tts.qsize()} | TTS pendentes: {pendentes} | Contas bloqueadas: {bloqueados}.")
    elif acao == "pausar":
        bot_pausado = True
        enviar_mensagem("Bot pausado. O dono ainda pode usar comandos administrativos.")
    elif acao == "continuar":
        bot_pausado = False
        enviar_mensagem("Bot retomado.")
    elif acao == "anuncio":
        mensagem = partes[1].strip() if len(partes) > 1 else ""
        enviar_mensagem_dividida("Anúncio: " + mensagem) if mensagem else enviar_mensagem("Uso: .botanuncio mensagem")
    else:
        enviar_mensagem("Use .botstatus, .botpausar, .botcontinuar ou .botanuncio mensagem.")


def comando_admin_estatisticas(acao, nome_admin):
    if acao == "liveinfo":
        if LIVE_INICIO_TIMESTAMP:
            duracao = max(0, int(time.time() - LIVE_INICIO_TIMESTAMP))
            horas, resto = divmod(duracao, 3600)
            minutos, segundos = divmod(resto, 60)
            tempo = f"{horas}h {minutos}min" if horas else f"{minutos}min {segundos}s"
        else:
            tempo = "indisponível"
        enviar_mensagem(f"Live {LIVE_ID or 'não identificada'} | Duração: {tempo} | Jogadores carregados nesta sessão: {len(jogadores)}.")
    elif acao == "usuariosativos":
        with lock_jogadores:
            quantidade = len(jogadores)
        enviar_mensagem(f"Há {quantidade} usuário(s) carregado(s) na memória nesta sessão.")
    elif acao == "gastostts":
        with lock_tts:
            dados = dict(estatisticas_tts)
        enviar_mensagem(f"TTS nesta execução: {dados['pedidos']} pedido(s), {dados['gerados']} áudio(s), {dados['falhas']} falha(s), {dados['palavras']} palavra(s) e {dados['moedas']} moedas cobradas antes de eventuais reembolsos.")
    elif acao == "maisrico":
        try:
            resposta = sessao.get(FIREBASE_URL + "jogadores.json", timeout=TIMEOUT_FIREBASE)
            resposta.raise_for_status()
            registros = resposta.json() or {}
            if not isinstance(registros, dict):
                raise ValueError("formato inválido")
            ranking = []
            for channel_id, dados in registros.items():
                if isinstance(dados, dict):
                    ranking.append((ler_int(dados, "moedas"), str(dados.get("nome") or channel_id)))
            ranking.sort(key=lambda item: item[0], reverse=True)
            if ranking:
                linhas = [f"{i}. {nome}: {saldo} moedas" for i, (saldo, nome) in enumerate(ranking[:5], 1)]
                enviar_mensagem_dividida("Mais ricos: " + " | ".join(linhas))
            else:
                enviar_mensagem("Ainda não há jogadores registrados na economia.")
        except Exception as erro:
            print("[ADMIN] Erro ao consultar ranking:", erro)
            enviar_mensagem(f"{nome_admin}, não consegui consultar o ranking no Firebase.")


def comando_admin_tts(argumento, nome_admin, bloquear=True):
    verbo = "bloqueartts" if bloquear else "desbloqueartts"
    if not argumento.strip():
        enviar_mensagem(f"Uso: !{verbo} usuario")
        return
    usuario = resolver_usuario_chat(argumento.strip())
    if usuario is None:
        enviar_mensagem(f"{nome_admin}, não encontrei esse usuário de forma única no chat. Peça para ele enviar uma mensagem e use o nome exibido.")
        return
    channel_id, nome_usuario = usuario
    with lock_tts:
        if bloquear:
            usuarios_bloqueados_tts.add(channel_id)
        else:
            usuarios_bloqueados_tts.discard(channel_id)
    enviar_mensagem(f"{nome_usuario} foi {'bloqueado' if bloquear else 'desbloqueado'} para usar o TTS nesta execução.")


def controlar_sorteio_terminal(comando):
    global sorteio_ativo, sorteio_premio, sorteio_participantes

    partes = comando.strip().split()
    if len(partes) < 2:
        print("[SORTEIO] Use :sorteio iniciar <premio> ou :sorteio encerrar")
        return True

    acao = partes[1].casefold()
    if acao == "iniciar":
        if len(partes) < 3:
            print("[SORTEIO] Informe o prêmio. Exemplo: :sorteio iniciar 100")
            return True
        try:
            premio = int(partes[2])
            if premio < 0:
                raise ValueError
        except ValueError:
            print("[SORTEIO] O prêmio deve ser um número inteiro não negativo.")
            return True

        with lock_sorteio:
            if sorteio_ativo:
                print("[SORTEIO] Já existe um sorteio ativo.")
                return True
            sorteio_ativo = True
            sorteio_premio = premio
            sorteio_participantes = {}

        enviar_mensagem(
            f"🎉 SORTEIO ABERTO! Digite .sorteio para participar. "
            f"Prêmio: {premio} moedas!"
        )
        print("[SORTEIO] Sorteio iniciado.")
        return True

    if acao == "encerrar":
        with lock_sorteio:
            if not sorteio_ativo:
                print("[SORTEIO] Não há sorteio ativo.")
                return True
            participantes = list(sorteio_participantes.items())
            premio = sorteio_premio
            sorteio_ativo = False
            sorteio_participantes = {}

        if not participantes:
            enviar_mensagem("🎟️ Sorteio encerrado sem participantes.")
            return True

        vencedor_id, vencedor_nome = random.choice(participantes)
        if premio > 0:
            with lock_transacoes:
                dados = firebase_buscar_jogador(vencedor_id)
                if dados is not None:
                    saldo = ler_int(dados, "moedas") + premio
                    if firebase_atualizar_jogador(vencedor_id, {
                        "nome": vencedor_nome,
                        "channelId": vencedor_id,
                        "moedas": saldo
                    }):
                        with lock_jogadores:
                            if vencedor_id in jogadores:
                                jogadores[vencedor_id]["moedas"] = saldo
                    else:
                        print("[SORTEIO] Não foi possível entregar o prêmio.")
                else:
                    print("[SORTEIO] Não foi possível consultar o vencedor.")
        enviar_mensagem(
            f"🏆 O vencedor do sorteio é {vencedor_nome}! "
            f"Prêmio: {premio} moedas!"
        )
        print("[SORTEIO] Sorteio encerrado.")
        return True

    print("[SORTEIO] Use :sorteio iniciar <premio> ou :sorteio encerrar")
    return True


# ============================================================
# SELEÇÃO DE VOZES DO FISH AUDIO
# ============================================================

def detectar_idioma_tts(texto):
    """Detecta de forma simples se o texto parece português ou inglês."""
    palavras = re.findall(r"[a-zá-ú]+", (texto or "").casefold())

    marcadores_pt = {
        "a", "ao", "aos", "as", "com", "como", "da", "das", "de",
        "do", "dos", "e", "é", "em", "eu", "foi", "isso", "mais",
        "mas", "meu", "minha", "não", "nao", "no", "nos", "o", "os",
        "para", "por", "que", "se", "sou", "sua", "um", "uma", "você",
        "voce", "vocês", "voces", "está", "esta", "obrigado", "obrigada"
    }
    marcadores_en = {
        "a", "about", "am", "and", "are", "be", "but", "can", "do",
        "for", "from", "good", "have", "hello", "how", "i", "i'm",
        "im", "in", "is", "it", "my", "of", "on", "or", "please",
        "that", "the", "this", "to", "was", "we", "what", "when",
        "with", "you", "your", "thanks", "thank"
    }

    pontuacao_pt = sum(p in marcadores_pt for p in palavras)
    pontuacao_en = sum(p in marcadores_en for p in palavras)

    # Caracteres acentuados são um indício adicional de português.
    if re.search(r"[ãõçáéíóúâêô]", (texto or "").casefold()):
        pontuacao_pt += 2

    # Em caso de empate ou texto curto/ambíguo, usa português,
    # que é o idioma padrão do canal.
    return "en" if pontuacao_en > pontuacao_pt else "pt"


def selecionar_voz_tts(texto, vozes_config=None):
    global ultimo_reference_id

    idioma = detectar_idioma_tts(texto)
    catalogo = (vozes_config or {}).get("vozes_" + idioma) or VOZES_TTS[idioma]

    with lock_vozes_tts:
        opcoes = [
            voz for voz in catalogo
            if voz != ultimo_reference_id
        ]
        if not opcoes:
            opcoes = catalogo

        voz = random.choice(opcoes)
        ultimo_reference_id = voz

    return idioma, voz


# ============================================================
# FISH AUDIO - GERAR VOZ EM SEGUNDO PLANO
# ============================================================

def processar_fila_tts():
    print(f"[TTS] Worker Fish Audio iniciado. Modelo: {FISH_AUDIO_MODEL}")

    while rodando or not fila_geracao_tts.empty():
        try:
            pedido = fila_geracao_tts.get(timeout=0.3)
        except queue.Empty:
            continue

        if pedido is None:
            fila_geracao_tts.task_done()
            break

        try:
            perfil_tts = carregar_configuracao_tts(os.environ.get("SONS_TTS_USER_ID", "").strip())
            chave_tts = (perfil_tts or {}).get("api_key") or FISH_API_KEY
            if not chave_tts:
                raise RuntimeError("Nenhuma API key Fish Audio foi configurada para esta instância.")
            idioma_tts, voz_id = selecionar_voz_tts(pedido["texto"], perfil_tts)
            print(
                f"[TTS] Voz selecionada: idioma={idioma_tts}, "
                f"reference_id={voz_id}"
            )

            resposta = None
            ultimo_erro_api = None
            codigos_repetiveis = {408, 425, 429, 500, 502, 503, 504}
            for tentativa in range(1, 4):
                try:
                    resposta = requests.post(
                        FISH_AUDIO_API_URL,
                        headers={
                            "Authorization": f"Bearer {chave_tts}",
                            "Content-Type": "application/json",
                            "model": FISH_AUDIO_MODEL
                        },
                        json={"text": pedido["texto"], "reference_id": voz_id, "format": "mp3"},
                        timeout=(15, FISH_AUDIO_TIMEOUT)
                    )
                    if resposta.status_code in codigos_repetiveis:
                        detalhe = (resposta.text or "")[:350].replace("\\n", " ")
                        ultimo_erro_api = RuntimeError(f"HTTP {resposta.status_code}: {detalhe}")
                        if tentativa < 3:
                            try:
                                espera = float(resposta.headers.get("Retry-After", "0"))
                            except (TypeError, ValueError):
                                espera = 0
                            espera = min(15, max(2 ** (tentativa - 1), espera))
                            print(f"[TTS] Fish Audio HTTP {resposta.status_code}; tentativa {tentativa}/3, aguardando {espera:.1f}s.")
                            time.sleep(espera)
                            continue
                        raise ultimo_erro_api
                    if not resposta.ok:
                        detalhe = (resposta.text or "")[:500].replace("\\n", " ")
                        raise RuntimeError(f"Fish Audio HTTP {resposta.status_code}: {detalhe}")
                    if not resposta.content:
                        raise RuntimeError("Fish Audio retornou um áudio vazio.")
                    break
                except (requests.Timeout, requests.ConnectionError) as erro_api:
                    ultimo_erro_api = erro_api
                    if tentativa >= 3:
                        raise RuntimeError(f"Falha de conexão/timeout após 3 tentativas: {erro_api}") from erro_api
                    espera = 2 ** (tentativa - 1)
                    print(f"[TTS] Falha temporária de conexão ({erro_api}); tentativa {tentativa}/3, aguardando {espera}s.")
                    time.sleep(espera)
            if resposta is None or not resposta.ok or not resposta.content:
                raise RuntimeError("Fish Audio não gerou áudio válido: " + str(ultimo_erro_api or "resposta vazia"))

            audio_id = uuid.uuid4().hex
            live_id_tts = str(pedido.get("live_id") or LIVE_ID or "").strip()
            armazenar_audio_tts(audio_id, resposta.content, live_id_tts)
            enviar_tts_overlay({
                "live_id": live_id_tts,
                "jogador": pedido["jogador"],
                "texto": pedido["texto"],
                "audio_url": "/tts-audio/" + audio_id + "?v=" + live_id_tts,
                "formato": "audio/mpeg"
            })

            with lock_tts:
                estatisticas_tts["gerados"] += 1
            print(
                f"[TTS] Áudio gerado: {pedido['jogador']} "
                f"({len(resposta.content)} bytes)."
            )

        except Exception as erro:
            with lock_tts:
                estatisticas_tts["falhas"] += 1
            print(f"[TTS] Falha na geração para {pedido['jogador']}: {erro}")
            reembolso_ok = False

            with lock_transacoes:
                dados = firebase_buscar_jogador(pedido["channel_id"])
                if dados is not None:
                    saldo_atual = ler_int(dados, "moedas")
                    saldo_reembolsado = saldo_atual + pedido["preco"]
                    reembolso_ok = firebase_atualizar_jogador(
                        pedido["channel_id"],
                        {
                            "nome": pedido["jogador"],
                            "channelId": pedido["channel_id"],
                            "moedas": saldo_reembolsado
                        }
                    )
                    if reembolso_ok:
                        with lock_jogadores:
                            if pedido["channel_id"] in jogadores:
                                jogadores[pedido["channel_id"]]["moedas"] = saldo_reembolsado

            usuario_mencionado = "@" + str(pedido["jogador"]).lstrip("@")

            if reembolso_ok:
                fila_mensagens.put(
                    f"Desculpe, {usuario_mencionado}, mas ocorreu algum erro "
                    f"no Fish Audio e não conseguimos gerar o áudio, "
                    f"reembolso de {pedido['preco']} moedas."
                )
            else:
                fila_mensagens.put(
                    f"Desculpe, {usuario_mencionado}, mas ocorreu algum erro "
                    f"no Fish Audio e não conseguimos gerar o áudio. "
                    f"Não foi possível confirmar o reembolso de "
                    f"{pedido['preco']} moedas automaticamente; avise um moderador."
                )
                print(
                    f"[TTS] ATENÇÃO: reembolso manual necessário para "
                    f"{pedido['channel_id']} ({pedido['preco']} moedas)."
                )

        finally:
            fila_geracao_tts.task_done()


# ============================================================
# FLASK - PÁGINA DO OBS
# ============================================================

app = Flask(__name__)
app.secret_key = os.environ.get("SONS_SECRET_KEY") or os.urandom(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("SONS_COOKIE_SECURE", "0").strip() == "1")
app.register_blueprint(painel)
sock = Sock(app)



# ============================================================
# CONTROLE REMOTO DO SELENIUM (painel protegido por senha)
# ============================================================

SELENIUM_CONTROL_PASSWORD = os.environ.get("SELENIUM_CONTROL_PASSWORD", "").strip()
controle_login_falhas = {}
lock_controle_login = threading.Lock()
lock_controle_selenium = threading.RLock()


def _controle_autenticado():
    return bool(session.get("selenium_control_ok"))


def _controle_exigir_login():
    if not SELENIUM_CONTROL_PASSWORD:
        return Response(
            "Controle remoto desativado. Configure SELENIUM_CONTROL_PASSWORD no arquivo .env.",
            status=503,
            mimetype="text/plain"
        )
    if not _controle_autenticado():
        abort(401)
    return None


@app.route("/controle", methods=["GET", "POST"])
def selenium_controle():
    if not SELENIUM_CONTROL_PASSWORD:
        return _controle_exigir_login()

    if not session.get("_controle_csrf"):
        session["_controle_csrf"] = secrets.token_urlsafe(32)

    if request.method == "POST":
        token = request.form.get("_csrf", "")
        esperado = session.get("_controle_csrf", "")
        if not token or not esperado or not hmac.compare_digest(token, esperado):
            abort(403)

        ip = request.remote_addr or "desconhecido"
        agora = time.time()
        with lock_controle_login:
            falhas = controle_login_falhas.get(ip, {"quantidade": 0, "bloqueado_ate": 0})
            if agora < falhas["bloqueado_ate"]:
                return Response("Muitas tentativas. Aguarde 60 segundos.", status=429)
            senha_informada = request.form.get("senha", "")
            if hmac.compare_digest(senha_informada, SELENIUM_CONTROL_PASSWORD):
                controle_login_falhas.pop(ip, None)
                session.clear()
                session["selenium_control_ok"] = True
                session["_controle_csrf"] = secrets.token_urlsafe(32)
                return redirect("/controle")
            falhas["quantidade"] += 1
            if falhas["quantidade"] >= 5:
                falhas["quantidade"] = 0
                falhas["bloqueado_ate"] = agora + 60
            controle_login_falhas[ip] = falhas

    if not _controle_autenticado():
        return Response("""<!doctype html>
<html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Controle do Selenium</title>
<style>
body{margin:0;background:#10131b;color:#edf1f7;font:16px Arial;display:grid;min-height:100vh;place-items:center}
form{background:#1b2130;padding:28px;border-radius:14px;width:min(340px,85vw)}
input,button{box-sizing:border-box;width:100%;padding:13px;margin-top:12px;border-radius:8px}
input{background:#101722;color:white;border:1px solid #46516a}button{border:0;background:#6d8cff;color:white;font-weight:bold;cursor:pointer}
</style><form method="post"><h2>Controle remoto</h2><p>Digite a senha definida no arquivo .env.</p>
<input type="hidden" name="_csrf" value=""" + session["_controle_csrf"] + """>
<input name="senha" type="password" placeholder="Senha" autocomplete="current-password" required autofocus>
<button type="submit">Entrar</button></form></html>""", mimetype="text/html")

    csrf = session.get("_controle_csrf", "")
    pagina = r"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Controle do Selenium</title><style>
*{box-sizing:border-box}body{margin:0;background:#10131b;color:#edf1f7;font:14px Arial}
header{padding:12px 16px;background:#1b2130;display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap}
button,input{padding:9px;border-radius:7px;border:1px solid #46516a;background:#202a3d;color:white}
button{cursor:pointer}main{padding:12px;max-width:1200px;margin:auto}
#tela{display:block;width:auto;height:auto;max-width:100%;max-height:75vh;object-fit:contain;background:#080a0f;border:1px solid #46516a;cursor:crosshair;touch-action:none;margin:0 auto}
.barra{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.barra input{flex:1;min-width:180px}
#texto{min-width:200px;flex:1}#status{color:#aeb9ca;margin:8px 0}
</style></head><body>
<header><strong>Controle do Chrome / Selenium</strong><form method="post" action="/controle/sair"><input type="hidden" name="_csrf" value="__CSRF__"><button>Sair</button></form></header>
<main><p>Clique na tela para interagir. Use o campo abaixo para digitar. A imagem atualiza automaticamente.</p>
<div class="barra"><input id="url" placeholder="https://accounts.google.com/"><button id="abrir">Abrir endereço</button><button id="atualizar">Atualizar tela</button></div>
<img id="tela" src="/controle/tela" alt="Tela do Chrome">
<div class="barra"><input id="texto" placeholder="Texto para digitar no Chrome"><button id="digitar">Digitar</button><button id="enter">Enter</button><button id="tab">Tab</button><button id="esc">Esc</button></div>
<div id="status">Conectado ao painel.</div>
</main><script>
const csrf = "__CSRF__";
const tela = document.getElementById("tela");
const statusEl = document.getElementById("status");
let atualizando = false;
async function acao(dados){
 const r=await fetch("/controle/acao",{method:"POST",headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:JSON.stringify(dados)});
 const t=await r.text(); if(!r.ok) throw new Error(t||("HTTP "+r.status)); statusEl.textContent=t||"Comando enviado.";
}
function atualizar(){if(!atualizando){atualizando=true;tela.src="/controle/tela?t="+Date.now();}}
tela.onload=()=>{atualizando=false;};tela.onerror=()=>{atualizando=false;statusEl.textContent="Não foi possível capturar a tela.";};
setInterval(atualizar,1200);
tela.addEventListener("click",async e=>{const r=tela.getBoundingClientRect();if(!tela.naturalWidth||!tela.naturalHeight)return;const x=Math.round((e.clientX-r.left)*tela.naturalWidth/r.width);const y=Math.round((e.clientY-r.top)*tela.naturalHeight/r.height);try{await acao({acao:"click",x,y});}catch(x){statusEl.textContent=x.message;}});
tela.addEventListener("wheel",async e=>{e.preventDefault();try{await acao({acao:"scroll",delta:e.deltaY});}catch(x){statusEl.textContent=x.message;}},{passive:false});
document.getElementById("digitar").onclick=async()=>{try{await acao({acao:"type",texto:document.getElementById("texto").value});document.getElementById("texto").value="";}catch(x){statusEl.textContent=x.message;}};
document.getElementById("abrir").onclick=async()=>{try{await acao({acao:"navigate",url:document.getElementById("url").value});}catch(x){statusEl.textContent=x.message;}};
document.getElementById("atualizar").onclick=atualizar;
for(const [id,key] of [["enter","ENTER"],["tab","TAB"],["esc","ESCAPE"]])document.getElementById(id).onclick=async()=>{try{await acao({acao:"key",key});}catch(x){statusEl.textContent=x.message;}};
document.addEventListener("keydown",async e=>{if(e.target.tagName==="INPUT")return;const map={Enter:"ENTER",Tab:"TAB",Escape:"ESCAPE",Backspace:"BACKSPACE",ArrowUp:"ARROW_UP",ArrowDown:"ARROW_DOWN",ArrowLeft:"ARROW_LEFT",ArrowRight:"ARROW_RIGHT"};if(map[e.key]){e.preventDefault();try{await acao({acao:"key",key:map[e.key]});}catch(x){statusEl.textContent=x.message;}}});
</script></body></html>"""
    pagina = pagina.replace("__CSRF__", csrf)
    return Response(pagina, mimetype="text/html")


@app.route("/controle/sair", methods=["POST"])
def selenium_controle_sair():
    if not _controle_autenticado():
        return redirect("/controle")
    token = request.form.get("_csrf", "")
    esperado = session.get("_controle_csrf", "")
    if not token or not esperado or not hmac.compare_digest(token, esperado):
        abort(403)
    session.clear()
    return redirect("/controle")


@app.route("/controle/tela", methods=["GET"])
def selenium_controle_tela():
    bloqueio = _controle_exigir_login()
    if bloqueio:
        return bloqueio
    if driver is None:
        return Response("O Chrome ainda não foi iniciado.", status=503)
    try:
        with lock_controle_selenium:
            imagem = driver.get_screenshot_as_png()
        resposta = Response(imagem, mimetype="image/png")
        resposta.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        return resposta
    except Exception as erro:
        return Response("Falha ao capturar a tela: " + str(erro)[:300], status=503)


@app.route("/controle/acao", methods=["POST"])
def selenium_controle_acao():
    bloqueio = _controle_exigir_login()
    if bloqueio:
        return bloqueio
    token = request.headers.get("X-CSRF-Token", "")
    esperado = session.get("_controle_csrf", "")
    if not token or not esperado or not hmac.compare_digest(token, esperado):
        abort(403)
    if driver is None:
        return Response("O Chrome ainda não foi iniciado.", status=503)

    dados = request.get_json(silent=True) or {}
    acao = str(dados.get("acao", "")).lower()
    try:
        with lock_controle_selenium:
            if acao == "click":
                x = max(0, min(int(float(dados.get("x", 0))), driver.execute_script("return window.innerWidth") - 1))
                y = max(0, min(int(float(dados.get("y", 0))), driver.execute_script("return window.innerHeight") - 1))
                elemento = driver.execute_script(
                    "return document.elementFromPoint(arguments[0], arguments[1]);", x, y
                )
                if elemento is None:
                    return Response("Nenhum elemento encontrado nessa posição.", status=400)
                ret = driver.execute_script(
                    "const r=arguments[0].getBoundingClientRect();"
                    "return {left:r.left,top:r.top,width:r.width,height:r.height};",
                    elemento
                )
                desloc_x = int(round(x - ret["left"] - (ret["width"] / 2)))
                desloc_y = int(round(y - ret["top"] - (ret["height"] / 2)))
                ActionChains(driver).move_to_element_with_offset(
                    elemento, desloc_x, desloc_y
                ).click().perform()
            elif acao == "type":
                texto = str(dados.get("texto", ""))[:2000]
                driver.switch_to.active_element.send_keys(texto)
            elif acao == "key":
                permitidas = {
                    "ENTER": Keys.ENTER, "TAB": Keys.TAB, "ESCAPE": Keys.ESCAPE,
                    "BACKSPACE": Keys.BACKSPACE, "ARROW_UP": Keys.ARROW_UP,
                    "ARROW_DOWN": Keys.ARROW_DOWN, "ARROW_LEFT": Keys.ARROW_LEFT,
                    "ARROW_RIGHT": Keys.ARROW_RIGHT
                }
                tecla = str(dados.get("key", "")).upper()
                if tecla not in permitidas:
                    return Response("Tecla não permitida.", status=400)
                driver.switch_to.active_element.send_keys(permitidas[tecla])
            elif acao == "scroll":
                delta = max(-2000, min(2000, int(float(dados.get("delta", 0)))))
                driver.execute_script("window.scrollBy(0, arguments[0]);", delta)
            elif acao == "navigate":
                from urllib.parse import urlparse
                endereco = str(dados.get("url", "")).strip()
                parsed = urlparse(endereco)
                if parsed.scheme != "https" or not parsed.netloc:
                    return Response("Use um endereço HTTPS válido.", status=400)
                driver.get(endereco)
            else:
                return Response("Ação desconhecida.", status=400)
        return Response("Comando executado.")
    except Exception as erro:
        return Response("Falha ao executar comando: " + str(erro)[:400], status=500)


PAGINA_OBS = """
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>Sons do Bot</title>

<style>
* {
    box-sizing: border-box;
}

html, body {
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    overflow: hidden;
    background: transparent;
}

#nome {
    display: none;
    position: absolute;
    bottom: 50px;
    left: 50%;
    transform: translateX(-50%);
    padding: 4px 8px;
    background: transparent;
    color: white;
    font-family: Arial, sans-serif;
    font-size: 26px;
    font-weight: bold;
    white-space: pre-wrap;
    max-width: 80%;
    text-align: center;
    overflow-wrap: anywhere;    line-height: 1.25;
    -webkit-text-stroke: 1.5px #000;
    paint-order: stroke fill;
    text-shadow:
        -2px -2px 0 #000,
         0   -2px 0 #000,
         2px -2px 0 #000,
        -2px  0   0 #000,
         2px  0   0 #000,
        -2px  2px 0 #000,
         0    2px 0 #000,
         2px  2px 0 #000;
}
</style>
</head>

<body>

<div id="nome"></div>
<audio id="audio"></audio>

<script>
const audio = document.getElementById("audio");
const nomeElemento = document.getElementById("nome");

const filaLocal = [];
let reproduzindo = false;
let reconexao = 1000;
let socket = null;
let somAtualId = 0;

const TIMEOUT_CARREGAMENTO = 20000;
const TENTATIVAS_AUDIO = 3;

audio.preload = "auto";
audio.autoplay = false;

function conectarWebSocket() {
    if (socket && (
        socket.readyState === WebSocket.CONNECTING ||
        socket.readyState === WebSocket.OPEN
    )) return;

    const protocolo = location.protocol === "https:" ? "wss://" : "ws://";
    const conexao = new WebSocket(protocolo + location.host + "/ws" + location.search);
    socket = conexao;

    conexao.addEventListener("open", () => {
        console.log("[OBS] WebSocket conectado:", conexao.url);
        reconexao = 1000;
    });

    conexao.addEventListener("message", (evento) => {
        try {
            const dados = JSON.parse(evento.data);
            if (dados.tipo === "som" && dados.som) {
                console.log("[OBS] Evento de som recebido:", dados.som.nome);
                filaLocal.push(dados.som);
                reproduzirProximo();
            } else if (dados.tipo === "tts" && dados.tts) {
                console.log("[OBS] Evento TTS recebido:", dados.tts.jogador,
                    "URL:", dados.tts.audio_url);
                filaLocal.push({
                    tipo: "tts",
                    jogador: dados.tts.jogador,
                    texto: dados.tts.texto || "",
                    audio_url: dados.tts.audio_url,
                    formato: dados.tts.formato || "audio/mpeg"
                });
                reproduzirProximo();
            } else {
                console.warn("[OBS] Evento WebSocket desconhecido:", dados);
            }
        } catch (erro) {
            console.error("[OBS] Mensagem WebSocket inválida:", erro);
        }
    });

    conexao.addEventListener("close", (evento) => {
        if (socket === conexao) socket = null;
        console.warn("[OBS] WebSocket desconectado:", {
            code: evento.code,
            reason: evento.reason || "(sem motivo informado)",
            clean: evento.wasClean
        });
        const espera = reconexao;
        reconexao = Math.min(reconexao * 2, 15000);
        setTimeout(conectarWebSocket, espera);
    });

    conexao.addEventListener("error", (evento) => {
        console.error("[OBS] Erro na conexão WebSocket:", evento);
        try { conexao.close(); } catch (_) {}
    });
}

async function tocarAudioComTentativas(url, nome, id) {
    let ultimoErro = null;

    for (let tentativa = 1; tentativa <= TENTATIVAS_AUDIO; tentativa++) {
        if (id !== somAtualId) return;

        try {
            audio.pause();
            audio.removeAttribute("src");
            audio.load();

            // Instala os listeners antes de definir src/load para não perder
            // eventos canplay/error que ocorram muito rapidamente.
            await new Promise((resolve, reject) => {
                let concluido = false;
                let temporizador = null;

                const limpar = () => {
                    if (temporizador !== null) clearTimeout(temporizador);
                    audio.removeEventListener("canplay", pronto);
                    audio.removeEventListener("canplaythrough", pronto);
                    audio.removeEventListener("error", falhou);
                    audio.removeEventListener("abort", abortado);
                };

                const terminar = (erro) => {
                    if (concluido) return;
                    concluido = true;
                    limpar();
                    if (id !== somAtualId) {
                        reject(new Error("Áudio substituído por outro item da fila."));
                    } else if (erro) {
                        reject(erro);
                    } else {
                        resolve();
                    }
                };

                const pronto = () => terminar();
                const falhou = () => {
                    const erro = audio.error;
                    terminar(new Error(
                        "Falha ao carregar mídia (código " +
                        (erro ? erro.code : "desconhecido") + ")."
                    ));
                };
                const abortado = () => terminar(new Error("Carregamento de áudio abortado."));

                audio.addEventListener("canplay", pronto);
                audio.addEventListener("canplaythrough", pronto);
                audio.addEventListener("error", falhou);
                audio.addEventListener("abort", abortado);
                temporizador = setTimeout(
                    () => terminar(new Error("Timeout carregando áudio após " +
                        TIMEOUT_CARREGAMENTO + " ms.")),
                    TIMEOUT_CARREGAMENTO
                );

                audio.src = url;
                audio.load();

                if (audio.error) falhou();
                else if (audio.readyState >= HTMLMediaElement.HAVE_FUTURE_DATA) pronto();
            });

            if (id !== somAtualId) return;

            // Mantém a fila ocupada até o áudio terminar de tocar.
            await new Promise((resolve, reject) => {
                let concluido = false;
                let temporizador = null;

                const limpar = () => {
                    if (temporizador !== null) clearTimeout(temporizador);
                    audio.removeEventListener("ended", terminou);
                    audio.removeEventListener("error", falhou);
                };
                const finalizar = (erro) => {
                    if (concluido) return;
                    concluido = true;
                    limpar();
                    if (erro) reject(erro);
                    else resolve();
                };
                const terminou = () => finalizar();
                const falhou = () => {
                    const erro = audio.error;
                    finalizar(new Error("Erro durante reprodução (código " +
                        (erro ? erro.code : "desconhecido") + ")."));
                };

                audio.addEventListener("ended", terminou);
                audio.addEventListener("error", falhou);
                temporizador = setTimeout(
                    () => finalizar(new Error("Timeout aguardando fim do áudio.")),
                    120000
                );

                audio.play().then(() => {
                    console.log("[OBS] Reprodução iniciada:", nome);
                }).catch(erro => finalizar(erro));
            });

            return;
        } catch (erro) {
            ultimoErro = erro;
            console.warn(
                "[OBS] Falha no áudio " + nome + " (tentativa " +
                tentativa + "/" + TENTATIVAS_AUDIO + "):",
                erro
            );
            if (id !== somAtualId) return;
            audio.pause();
            if (tentativa < TENTATIVAS_AUDIO) {
                await new Promise(resolve => setTimeout(resolve, 500 * tentativa));
            }
        }
    }

    throw ultimoErro || new Error("Não foi possível reproduzir " + nome + ".");
}

async function reproduzirProximo() {
    if (reproduzindo || filaLocal.length === 0) return;

    const som = filaLocal.shift();
    reproduzindo = true;
    const id = ++somAtualId;

    const ehTts = som.tipo === "tts";
    const nome = ehTts
        ? ("TTS de " + (som.jogador || "usuário"))
        : (som.nome || "som");

    if (ehTts) {
        nomeElemento.textContent =
            (som.jogador || "Usuário") + " usou o TTS\\n" + (som.texto || "");
    } else {
        nomeElemento.textContent =
            (som.jogador || "Usuário") + " tocou " + (som.nome || "um som");
    }
    nomeElemento.style.display = "block";

    try {
        const url = ehTts
            ? new URL(som.audio_url || "", location.origin).href
            : som.url;

        if (!url || (ehTts && !som.audio_url)) {
            throw new Error("O evento não contém uma URL de áudio válida.");
        }

        await tocarAudioComTentativas(url, nome, id);
    } catch (erro) {
        console.error("[OBS] Áudio descartado após tentativas:", nome, erro);
    } finally {
        finalizarSom(id);
    }
}

function finalizarSom(id = somAtualId) {
    if (!reproduzindo || id !== somAtualId) return;

    reproduzindo = false;
    nomeElemento.style.display = "none";
    nomeElemento.textContent = "";
    audio.pause();
    audio.removeAttribute("src");
    audio.load();

    reproduzirProximo();
}

audio.addEventListener("error", () => {
    if (reproduzindo && audio.error) {
        console.warn("[OBS] Erro de mídia:", {
            code: audio.error.code,
            message: audio.error.message,
            source: audio.currentSrc
        });
    }
});

conectarWebSocket();
</script>

</body>
</html>
"""


@app.route("/")
def pagina_inicial():

    return Response(
        "Servidor do YouTube Bot está funcionando. "
        "Abra /obs?v=ID_DA_LIVE no navegador do OBS.",
        mimetype="text/plain"
    )


@app.route("/obs")
def pagina_obs():
    global LIVE_ID
    live_id = request.args.get("v", "").strip()
    if not validar_live_id_obs(live_id):
        return Response(
            "ID da live inválido. O OBS deve abrir /obs?v=ID_DA_LIVE (11 caracteres).",
            status=400,
            mimetype="text/plain"
        )

    # A própria requisição da fonte de navegador registra a live no backend.
    # Não depende de input() no console nem de uma chamada JavaScript separada.
    with lock_live_obs:
        live_anterior = LIVE_ID
        if live_anterior != live_id:
            LIVE_ID = live_id
            evento_live_disponivel.set()
            print(f"[OBS] ID de transmissão recebido: {live_id}")
    return Response(PAGINA_OBS, mimetype="text/html")


@sock.route("/ws")
def websocket_obs(ws):
    live_id = request.args.get("v", "").strip()
    cliente_id = str(uuid.uuid4())[:8]
    if not validar_live_id_obs(live_id):
        print(f"[WS] Cliente {cliente_id} recusado: parâmetro v ausente/inválido.")
        try:
            ws.close()
        except Exception:
            pass
        return

    cliente = {"ws": ws, "live_id": live_id}
    print(f"[WS] Cliente {cliente_id} conectando à live {live_id}.")

    with lock_websocket:
        clientes_websocket.append(cliente)
        total = len(clientes_websocket)
    print(f"[WS] Cliente {cliente_id} conectado à live {live_id}. Clientes ativos: {total}.")

    try:
        for mapa, tipo, campo in (
            (filas_obs_sons, "som", "som"),
            (filas_obs_tts, "tts", "tts")
        ):
            fila_live = obter_fila_obs(mapa, live_id)
            while True:
                try:
                    pedido = fila_live.get_nowait()
                except queue.Empty:
                    break
                try:
                    ws.send(json.dumps({"tipo": tipo, campo: pedido}, ensure_ascii=False))
                    rotulo = pedido.get("nome") or pedido.get("jogador") or "item"
                    print(f"[WS] {tipo.upper()} pendente enviado ao cliente {cliente_id} ({live_id}): {rotulo}.")
                except Exception:
                    fila_live.put(pedido)
                    raise

        while True:
            mensagem = ws.receive()
            if mensagem is None:
                print(f"[WS] Cliente {cliente_id} encerrou a conexão.")
                break
    except Exception as erro:
        print(f"[WS] Erro no cliente {cliente_id}: {type(erro).__name__}: {erro}")
    finally:
        with lock_websocket:
            try:
                clientes_websocket.remove(cliente)
            except ValueError:
                pass
            total = len(clientes_websocket)
        print(f"[WS] Cliente {cliente_id} desconectado da live {live_id}. Clientes ativos: {total}.")


audios_tts = {}
lock_audios_tts = threading.Lock()

def armazenar_audio_tts(audio_id, conteudo, live_id):
    agora = time.time()
    with lock_audios_tts:
        expirados = [k for k, v in audios_tts.items() if agora - v['criado'] > 300]
        for k in expirados:
            audios_tts.pop(k, None)
        audios_tts[audio_id] = {
            'conteudo': bytes(conteudo),
            'criado': agora,
            'live_id': live_id
        }
        while len(audios_tts) > 20:
            antigo = min(audios_tts, key=lambda k: audios_tts[k]['criado'])
            audios_tts.pop(antigo, None)

@app.route('/tts-audio/<audio_id>')
def api_audio_tts(audio_id):
    live_id = request.args.get("v", "").strip()
    if not validar_live_id_obs(live_id):
        return Response("Informe um ID de live válido no parâmetro v.", status=400)
    with lock_audios_tts:
        item = audios_tts.get(audio_id)
        if item is None or time.time() - item['criado'] > 300:
            audios_tts.pop(audio_id, None)
            return Response('Áudio não encontrado ou expirado.', status=404)
        if item.get("live_id") != live_id:
            return Response('Áudio não encontrado ou expirado.', status=404)
        conteudo = item['conteudo']
    return Response(conteudo, mimetype='audio/mpeg', headers={'Cache-Control': 'no-store', 'Content-Length': str(len(conteudo))})

def enviar_tts_overlay(pedido):
    live_id = str(pedido.get("live_id") or LIVE_ID or "").strip()
    if not validar_live_id_obs(live_id):
        print("[OBS] TTS descartado: ID da live ausente ou inválido.")
        return
    pedido["live_id"] = live_id
    if pedido.get("audio_url") and "?" not in pedido["audio_url"]:
        pedido["audio_url"] += "?v=" + live_id
    mensagem = json.dumps({"tipo": "tts", "tts": pedido}, ensure_ascii=False)
    enviados = 0
    desconectados = []
    with lock_websocket:
        for cliente in list(clientes_websocket):
            if cliente["live_id"] != live_id:
                continue
            try:
                cliente["ws"].send(mensagem)
                enviados += 1
            except Exception:
                desconectados.append(cliente)
        for cliente in desconectados:
            try:
                clientes_websocket.remove(cliente)
            except ValueError:
                pass
    if enviados == 0:
        obter_fila_obs(filas_obs_tts, live_id).put(pedido)


def enviar_som_overlay(pedido):
    live_id = str(pedido.get("live_id") or LIVE_ID or "").strip()
    if not validar_live_id_obs(live_id):
        print("[OBS] Som descartado: ID da live ausente ou inválido.")
        return
    pedido["live_id"] = live_id
    mensagem = json.dumps({"tipo": "som", "som": pedido}, ensure_ascii=False)
    enviados = 0
    desconectados = []
    with lock_websocket:
        for cliente in list(clientes_websocket):
            if cliente["live_id"] != live_id:
                continue
            try:
                cliente["ws"].send(mensagem)
                enviados += 1
            except Exception:
                desconectados.append(cliente)
        for cliente in desconectados:
            try:
                clientes_websocket.remove(cliente)
            except ValueError:
                pass
    if enviados == 0:
        obter_fila_obs(filas_obs_sons, live_id).put(pedido)


@app.route("/api/proximo")
def api_proximo():
    live_id = request.args.get("v", "").strip()
    if not validar_live_id_obs(live_id):
        return jsonify({"erro": "Informe um ID de live válido no parâmetro v."}), 400
    try:
        pedido = obter_fila_obs(filas_obs_sons, live_id).get_nowait()
        return jsonify({"som": pedido})
    except queue.Empty:
        return jsonify({"som": None})


@app.route("/api/status")
def api_status():
    live_id = request.args.get("v", "").strip()
    if live_id and not validar_live_id_obs(live_id):
        return jsonify({"erro": "ID de live inválido."}), 400
    with lock_websocket:
        clientes = list(clientes_websocket)
    if live_id:
        clientes_ativos = sum(1 for c in clientes if c["live_id"] == live_id)
        sons_pendentes = obter_fila_obs(filas_obs_sons, live_id).qsize()
        tts_pendentes = obter_fila_obs(filas_obs_tts, live_id).qsize()
    else:
        clientes_ativos = len(clientes)
        with lock_websocket:
            sons_pendentes = sum(f.qsize() for f in filas_obs_sons.values())
            tts_pendentes = sum(f.qsize() for f in filas_obs_tts.values())
    with lock_tts:
        estatisticas = dict(estatisticas_tts)
    with lock_audios_tts:
        audios_armazenados = len(audios_tts)

    return jsonify({
        "servidor": "online",
        "live_id": live_id or None,
        "websocket": {
            "conectado": clientes_ativos > 0,
            "clientes_ativos": clientes_ativos
        },
        "filas": {
            "sons_pendentes": sons_pendentes,
            "tts_pendentes_envio": tts_pendentes,
            "tts_aguardando_geracao": fila_geracao_tts.qsize()
        },
        "tts": {
            "gerados": estatisticas.get("gerados", 0),
            "falhas": estatisticas.get("falhas", 0),
            "audios_armazenados": audios_armazenados
        }
    })


# ============================================================
# INICIAR FLASK
# ============================================================

def iniciar_flask():

    def executar():

        # Desativa os logs de acesso do Werkzeug (GET /obs, WebSocket etc.).
        logging.getLogger("werkzeug").setLevel(logging.ERROR)

        print(
            f"[FLASK] Servidor iniciado na porta {FLASK_PORTA}."
        )
        app.run(
            host=FLASK_HOST,
            port=FLASK_PORTA,
            debug=False,
            use_reloader=False,
            threaded=True
        )

    thread = threading.Thread(
        target=executar,
        daemon=True
    )

    thread.start()

    time.sleep(0.5)


# ============================================================
# PROCESSAR RECOMPENSAS EM SEGUNDO PLANO
# ============================================================

def processar_recompensas():

    print("[MOEDAS] Processador de recompensas iniciado.")

    while rodando or not fila_recompensas.empty():

        try:
            item = fila_recompensas.get(timeout=0.2)

        except queue.Empty:
            continue

        if item is None:
            fila_recompensas.task_done()
            break

        try:
            processar_jogador(
                item["channel_id"],
                item["nome"],
                item.get("mensagem", "")
            )

        except Exception as erro:
            print("[MOEDAS] Erro ao processar recompensa:", erro)

        finally:
            fila_recompensas.task_done()


# ============================================================
# PROCESSAR EVENTOS DO CHAT
# ============================================================

def processar_eventos_chat():

    print("[CHAT] Processador de mensagens iniciado.")

    while rodando:

        try:

            item = fila_eventos_chat.get(timeout=0.2)

        except queue.Empty:
            continue

        if item is None:
            break

        try:

            channel_id = item["channel_id"]
            nome = item["nome"]
            mensagem = item["mensagem"]
            is_owner = bool(item.get("is_owner", False))

            premiar_primeiro_espectador(channel_id, nome)

            # Recompensas são tratadas em paralelo para que
            # operações no Firebase não atrasem os comandos.
            fila_recompensas.put({
                "channel_id": channel_id,
                "nome": nome,
                "mensagem": mensagem
            })

            texto = mensagem.strip()
            comando = texto.lower()
            registrar_atividade(channel_id, nome, texto)

            is_owner = bool(item.get("is_owner", False))

            if bot_pausado and not is_owner:
                if texto.startswith("."):
                    enviar_mensagem(f"{nome}, o bot está pausado pelo dono da live.")
                continue

            if comando == ".help":

                comando_help(
                    channel_id,
                    nome,
                    is_owner
                )

            elif comando in {
                ".ttsconfirmar", ".ttsconfirm", ".ttsyes", ".ttsaccept",
                ".confirmtts", ".ttssim", ".ttsaceitar", ".confirmartts"
            }:
                comando_ttsconfirmar(channel_id, nome)

            elif comando in {
                ".ttsrecusar", ".ttsno", ".ttscancel", ".canceltts",
                ".rejecttts", ".ttsnao", ".ttscancelar", ".cancelartts"
            }:
                comando_ttsrecusar(channel_id, nome)

            elif comando == ".tts" or comando.startswith(".tts "):
                partes = texto.split(maxsplit=1)
                argumento = partes[1] if len(partes) > 1 else ""
                comando_tts(channel_id, nome, argumento)

            elif comando == ".moedas":

                comando_moedas(
                    channel_id,
                    nome
                )

            elif comando == ".sons":

                comando_sons(
                    channel_id,
                    nome
                )

            elif comando == ".diario":
                comando_diario(channel_id, nome)

            elif comando == ".top":
                comando_top(channel_id, nome)

            elif comando == ".perfil":
                comando_perfil(channel_id, nome)

            elif comando == ".pescar":
                comando_pescar(channel_id, nome)

            elif comando in (".caçar", ".cacar"):
                comando_caçar(channel_id, nome)

            elif comando == ".trabalhar":
                comando_trabalhar(channel_id, nome)

            elif comando == ".roubar":
                comando_roubar(channel_id, nome)

            elif comando in {".corrida", ".corridadecavalos"} or comando.startswith((".corrida ", ".corridadecavalos ")):
                partes_corrida = texto.split(maxsplit=1)
                argumento_corrida = partes_corrida[1] if len(partes_corrida) > 1 else ""
                comando_corrida(channel_id, nome, argumento_corrida)

            elif comando == ".pagar" or comando.startswith(".pagar "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_pagar(channel_id, nome, argumento)

            elif comando == ".dado":
                comando_dado(channel_id, nome)

            elif comando == ".8ball" or comando.startswith(".8ball "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_8ball(channel_id, nome, argumento)

            elif comando == ".tapar" or comando.startswith(".tapar "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_tapar(channel_id, nome, argumento)

            elif comando == ".ppt" or comando.startswith(".ppt "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_ppt(channel_id, nome, argumento)

            elif comando == ".topmoedas":
                comando_topmoedas(nome)

            elif comando == ".maisativo":
                comando_maisativo()

            elif comando == ".ttsmaisusado":
                comando_ttsmaisusado()

            elif comando == ".comandomaisusado":
                comando_comandomaisusado()

            elif comando == ".resumoatividadelive" or comando.startswith(".resumoatividadelive "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_resumoatividadelive(channel_id, nome, argumento, is_owner)

            elif comando == ".transferir" or comando.startswith(".transferir "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_pagar(channel_id, nome, argumento)

            elif comando == ".tempo":
                comando_tempo(channel_id, nome)
            elif comando == ".somgratis":
                comando_somgratis(channel_id, nome)

            elif comando in (".inventário", ".inventario"):
                comando_inventario(channel_id, nome)

            elif comando == ".usar" or comando.startswith(".usar "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_usar_item(channel_id, nome, argumento)

            elif comando == ".descartar" or comando.startswith(".descartar "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                comando_descartar_item(channel_id, nome, argumento)

            elif comando == ".sorteio" or comando.startswith(".sorteio "):
                argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                if argumento and channel_id == SORTEIO_ADMIN_CHANNEL_ID:
                    comando_admin_sorteio(argumento, nome, channel_id)
                elif argumento:
                    enviar_mensagem(f"{nome}, somente o canal autorizado pode controlar o sorteio global.")
                else:
                    comando_sorteio(channel_id, nome)

            elif comando in {".botstatus", ".botpausar", ".botcontinuar"}:
                if is_owner:
                    comando_admin_controle(comando[4:], nome)
                else:
                    enviar_mensagem(f"{nome}, somente o dono da live pode usar esse comando.")

            elif comando == ".botanuncio" or comando.startswith(".botanuncio "):
                if is_owner:
                    argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                    comando_admin_controle("anuncio " + argumento, nome)
                else:
                    enviar_mensagem(f"{nome}, somente o dono da live pode usar esse comando.")

            elif comando in {".liveinfo", ".maisrico", ".gastostts", ".usuariosativos"}:
                if is_owner:
                    comando_admin_estatisticas(comando[1:], nome)
                else:
                    enviar_mensagem(f"{nome}, somente o dono da live pode usar esse comando.")

            elif comando == ".bloqueartts" or comando.startswith(".bloqueartts "):
                if is_owner:
                    argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                    comando_admin_tts(argumento, nome, True)
                else:
                    enviar_mensagem(f"{nome}, somente o dono da live pode usar esse comando.")

            elif comando == ".desbloqueartts" or comando.startswith(".desbloqueartts "):
                if is_owner:
                    argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                    comando_admin_tts(argumento, nome, False)
                else:
                    enviar_mensagem(f"{nome}, somente o dono da live pode usar esse comando.")

            elif comando == ".darmoedas" or comando.startswith(".darmoedas "):
                if is_owner:
                    argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                    comando_admin_moedas(nome, argumento, True)
                else:
                    enviar_mensagem(f"{nome}, somente o dono da live pode usar esse comando.")

            elif comando == ".tirarmoedas" or comando.startswith(".tirarmoedas "):
                if is_owner:
                    argumento = texto.split(maxsplit=1)[1] if " " in texto else ""
                    comando_admin_moedas(nome, argumento, False)
                else:
                    enviar_mensagem(f"{nome}, somente o dono da live pode usar esse comando.")

            elif comando == ".loja" or comando.startswith(".loja "):
                partes = texto.split(maxsplit=1)
                argumento = partes[1] if len(partes) > 1 else ""
                comando_loja(channel_id, nome, argumento)

            elif comando == ".som" or comando.startswith(".som "):

                partes = texto.split(maxsplit=1)

                argumento = (
                    partes[1]
                    if len(partes) > 1
                    else ""
                )

                comando_som(
                    channel_id,
                    nome,
                    argumento
                )

        except Exception as erro:

            print(
                "[CHAT] Erro ao processar mensagem:",
                erro
            )

        finally:
            fila_eventos_chat.task_done()


# ============================================================
# RECEBER CHAT - MAIS RÁPIDO
# ============================================================

def publicar_mensagem_chat(channel_id, nome, mensagem, is_owner=False, origem="desconhecida"):
    """Encaminha todos os leitores para o processador único do bot."""
    if not channel_id or channel_id == BOT_CHANNEL_ID:
        return

    texto = str(mensagem or "").strip()
    if not texto:
        return

    agora = time.time()
    chave = (str(channel_id), texto)
    with lock_mensagens_processadas:
        expiradas = [k for k, instante in mensagens_processadas.items() if agora - instante > 5]
        for k in expiradas:
            mensagens_processadas.pop(k, None)
        if chave in mensagens_processadas:
            return
        mensagens_processadas[chave] = agora

    print(f"[CHAT/{origem}] {nome} ({channel_id}): {texto}")
    fila_eventos_chat.put({
        "channel_id": str(channel_id),
        "nome": str(nome or "Usuário"),
        "mensagem": texto,
        "is_owner": bool(is_owner)
    })


def ler_chat(chat, sinal_falha):
    """Leitor Pytchat; sinaliza falha ao monitor principal."""
    print("[CHAT/PYTCHAT] Monitorando mensagens...")
    erros = 0

    while rodando:
        try:
            if not chat.is_alive():
                print("[CHAT/PYTCHAT] Conexão encerrada.")
                sinal_falha.set()
                return

            dados = chat.get()
            if chat.is_replay():
                time.sleep(0.05)
                continue

            for item in dados.sync_items():
                autor = getattr(item, "author", None)
                if autor is None:
                    continue
                publicar_mensagem_chat(
                    getattr(autor, "channelId", None),
                    getattr(autor, "name", "Usuário"),
                    getattr(item, "message", ""),
                    bool(getattr(autor, "isChatOwner", False)),
                    "PYTCHAT"
                )

            erros = 0
            time.sleep(0.05)

        except Exception as erro:
            erros += 1
            print(f"[CHAT/PYTCHAT] Erro ({erros}/{MAX_ERROS_PYTCHAT}): {erro}")
            if erros >= MAX_ERROS_PYTCHAT:
                print("[CHAT/PYTCHAT] Falhas consecutivas; solicitando fallback.")
                sinal_falha.set()
                return
            time.sleep(0.5)


SCRIPT_OBSERVADOR_CHAT = r"""
return (() => {
    if (window.__botChatObserver) {
        try { window.__botChatObserver.disconnect(); } catch (_) {}
    }

    window.__botChatQueue = [];
    window.__botChatSeen = new Set();

    const processar = (el) => {
        if (!el || !el.matches ||
            !el.matches('yt-live-chat-text-message-renderer')) return;

        const autor = el.querySelector('#author-name');
        const textoEl = el.querySelector('#message');
        const nome = (autor?.innerText || autor?.textContent || '').trim();
        const mensagem = (textoEl?.innerText || textoEl?.textContent || '').trim();

        let channelId = el.getAttribute('author-external-channel-id') || '';
        if (!channelId && autor) {
            channelId = autor.getAttribute('channel-external-id') ||
                        autor.getAttribute('data-channel-id') || '';
        }
        if (!channelId) {
            const link = el.querySelector('a[href*="/channel/"]');
            const match = (link?.getAttribute('href') || '').match(/\/channel\/(UC[\w-]+)/);
            if (match) channelId = match[1];
        }
        if (!nome || !mensagem || !channelId) return;

        const timestamp = (el.querySelector('#timestamp')?.innerText || '').trim();
        const messageId = el.getAttribute('data-id') ||
            [channelId, timestamp, nome, mensagem].join('|');

        if (window.__botChatSeen.has(messageId)) return;
        window.__botChatSeen.add(messageId);
        if (window.__botChatSeen.size > 1000) {
            window.__botChatSeen.clear();
            window.__botChatSeen.add(messageId);
        }

        const authorType = (el.getAttribute('author-type') || '').toLowerCase();
        const isOwner = authorType === 'owner' ||
            !!el.querySelector('yt-live-chat-author-badge-renderer[type="owner"]');

        window.__botChatQueue.push({
            channel_id: channelId,
            nome,
            mensagem,
            is_owner: isOwner
        });
        if (window.__botChatQueue.length > 300) {
            window.__botChatQueue.splice(0, window.__botChatQueue.length - 300);
        }
    };

    const observarNo = (no) => {
        if (!no || no.nodeType !== Node.ELEMENT_NODE) return;
        if (no.matches?.('yt-live-chat-text-message-renderer')) processar(no);
        no.querySelectorAll?.('yt-live-chat-text-message-renderer').forEach(processar);
    };

    const alvo = document.querySelector('yt-live-chat-item-list-renderer #items') ||
                 document.querySelector('#items') || document.body;

    window.__botChatObserver = new MutationObserver((mutacoes) => {
        for (const mutacao of mutacoes) {
            const alvoMutacao = mutacao.target;
            const elemento = alvoMutacao?.nodeType === Node.ELEMENT_NODE
                ? alvoMutacao
                : alvoMutacao?.parentElement;

            // Algumas versões do YouTube inserem o renderer primeiro e
            // preenchem autor/texto em mutações posteriores.
            const renderer = elemento?.closest?.('yt-live-chat-text-message-renderer');
            if (renderer) processar(renderer);

            for (const no of mutacao.addedNodes) observarNo(no);
        }
    });
    window.__botChatObserver.observe(alvo, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: ['author-external-channel-id', 'author-type']
    });

    return {instalado: true, alvo: alvo.id || alvo.tagName};
})()
"""


def iniciar_leitor_selenium():
    """Instala o MutationObserver no Chromium já aberto."""
    if not driver:
        raise RuntimeError("Chromium não está iniciado.")
    resultado = driver.execute_script(SCRIPT_OBSERVADOR_CHAT)
    if not resultado or not resultado.get("instalado"):
        raise RuntimeError("Não foi possível instalar o MutationObserver.")
    print(f"[CHAT/SELENIUM] Leitor ativado. Alvo observado: {resultado.get('alvo')}.")


def preparar_leitor_selenium(live_id=None):
    """Garante Chromium, abre a live correta e instala o observador do chat."""
    global driver
    if driver is None:
        abrir_navegador()
    abrir_chat(live_id or LIVE_ID)
    iniciar_leitor_selenium()


def preparar_navegador_envio(live_id=None):
    """Inicia o navegador e deixa o chat aberto para enviar respostas.

    A leitura continua independente e pode permanecer no Pytchat.
    """
    global driver
    if driver is None:
        abrir_navegador()
    alvo = live_id or LIVE_ID
    if not alvo:
        raise RuntimeError("Nenhuma live foi informada para abrir o chat.")
    if driver.current_url != (
        "https://www.youtube.com/live_chat?is_popout=1&v=" + alvo
    ):
        abrir_chat(alvo)
    else:
        # Confirma que o campo de envio continua disponível.
        encontrar_campo_mensagem()
    print("[ENVIO] Navegador pronto para enviar mensagens.")


def ler_chat_selenium():
    """Retira mensagens novas detectadas pelo MutationObserver."""
    if not driver:
        raise RuntimeError("Chromium não está disponível.")
    mensagens = driver.execute_script("""
        if (!window.__botChatQueue) return null;
        return window.__botChatQueue.splice(0, 100);
    """)
    if mensagens is None:
        iniciar_leitor_selenium()
        return
    for item in mensagens:
        publicar_mensagem_chat(
            item.get("channel_id"),
            item.get("nome"),
            item.get("mensagem"),
            item.get("is_owner", False),
            "SELENIUM"
        )


# ============================================================
# ENTRADA PELO TERMINAL
# ============================================================

def receber_mensagens():

    while rodando:

        try:

            mensagem = input()

            if mensagem.strip().lower().startswith(":sorteio"):
                controlar_sorteio_terminal(mensagem)
                continue

            if mensagem.strip().lower() == ":sair":

                fila_mensagens.put(None)

                break

            if mensagem.strip():
                fila_mensagens.put(mensagem)

        except EOFError:

            fila_mensagens.put(None)
            break

        except Exception as erro:

            print("[TERMINAL] Erro:", erro)
            break


# ============================================================
# MONITORAR LIVE
# ============================================================

def extrair_live_id(entrada):

    """Aceita ID puro ou link do YouTube e retorna o ID do vídeo."""

    import re
    from urllib.parse import urlparse, parse_qs

    texto = (entrada or "").strip()

    if not texto:
        return None

    if re.fullmatch(r"[a-zA-Z0-9_-]{11}", texto):
        return texto

    if "://" not in texto:
        texto = "https://" + texto

    try:
        url = urlparse(texto)
        host = (url.netloc or "").lower()
        caminho = url.path.strip("/")

        if host.endswith("youtu.be"):
            candidato = caminho.split("/")[0]
            if re.fullmatch(r"[a-zA-Z0-9_-]{11}", candidato):
                return candidato

        parametros = parse_qs(url.query)
        candidato = (parametros.get("v") or [None])[0]
        if candidato and re.fullmatch(r"[a-zA-Z0-9_-]{11}", candidato):
            return candidato

        partes = caminho.split("/")
        for marcador in ("live", "shorts", "embed", "v"):
            if marcador in partes:
                indice = partes.index(marcador)
                if indice + 1 < len(partes):
                    candidato = partes[indice + 1]
                    if re.fullmatch(r"[a-zA-Z0-9_-]{11}", candidato):
                        return candidato
    except Exception:
        pass

    return None


def live_esta_ativa(video_id):
    """
    Valida a live primeiro com Pytchat. Se ele falhar, usa o HTML público
    da página do vídeo para não bloquear o fallback Selenium na inicialização.
    """
    chat = None

    try:
        chat = pytchat.create(
            video_id=video_id,
            interruptable=False
        )

        if chat.is_alive():
            dados = chat.get()
            if not chat.is_replay():
                return True

    except Exception as erro:
        print(f"[LIVE] Pytchat não conseguiu validar {video_id}: {erro}")

    finally:
        if chat:
            try:
                chat.terminate()
            except Exception:
                pass

    # Fallback de validação: não lê mensagens; apenas confirma se a página
    # pública indica uma transmissão ativa.
    try:
        resposta = sessao.get(
            f"https://www.youtube.com/watch?v={video_id}",
            headers={
                "User-Agent": USER_AGENT,
                "Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8"
            },
            timeout=TIMEOUT_BUSCA_LIVE
        )
        resposta.raise_for_status()
        html = resposta.text

        indicadores_live = (
            r'"isLive"\s*:\s*true',
            r'"isLiveNow"\s*:\s*true',
            r'"status"\s*:\s*"LIVE"'
        )
        ativa = any(re.search(padrao, html, re.IGNORECASE) for padrao in indicadores_live)

        if ativa:
            print(f"[LIVE] {video_id} validada pelo HTML do YouTube.")
            return True

    except Exception as erro:
        print(f"[LIVE] Falha na validação alternativa de {video_id}: {erro}")

    return False

def pegar_live_id(handle):

    """
    Procura a live atual/mais recente do canal.
    Primeiro verifica /live (incluindo redirecionamentos); depois
    consulta /streams e /videos para localizar IDs no HTML.
    """

    import re
    from urllib.parse import urlparse, parse_qs

    canal = handle.strip().lstrip("@")
    base = f"https://www.youtube.com/@{canal}"

    cabecalhos = {
        "User-Agent": USER_AGENT,
        "Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8"
    }

    encontrados = []
    candidatos_verificados = set()

    for sufixo in ("/live", "/streams", "/videos"):

        try:
            resposta = sessao.get(
                base + sufixo,
                headers=cabecalhos,
                timeout=TIMEOUT_BUSCA_LIVE,
                allow_redirects=True
            )
            resposta.raise_for_status()

            # Se /live redirecionou diretamente para uma transmissão,
            # tenta extrair o ID da URL final.
            id_url = extrair_live_id(resposta.url)
            if id_url and id_url not in encontrados:
                encontrados.append(id_url)

            html = resposta.text
            padroes = (
                r'"videoId"\s*:\s*"([a-zA-Z0-9_-]{11})"',                r'"externalVideoId"\s*:\s*"([a-zA-Z0-9_-]{11})"',
                r'"video_id"\s*:\s*"([a-zA-Z0-9_-]{11})"',                r'watch\?v=([a-zA-Z0-9_-]{11})',
                r'/live/([a-zA-Z0-9_-]{11})'
            )

            ids_pagina = []
            for padrao in padroes:
                ids_pagina.extend(re.findall(padrao, html))

            # Mantém a ordem em que os IDs aparecem no HTML.
            for video_id_candidato in ids_pagina:
                if video_id_candidato not in encontrados:
                    encontrados.append(video_id_candidato)

        except Exception as erro:
            print(f"[LIVE] Erro ao consultar {sufixo}: {erro}")

        # Se /live trouxe um ID válido, não precisamos consultar
        # as páginas de vídeos antigos.
        if sufixo == "/live":
            for video_id_candidato in list(encontrados):
                if video_id_candidato in candidatos_verificados:
                    continue
                candidatos_verificados.add(video_id_candidato)
                if live_esta_ativa(video_id_candidato):
                    return video_id_candidato

    # Em /streams e /videos podem aparecer vídeos antigos.
    # Testa cada ID uma única vez, preservando a ordem encontrada.
    for video_id_candidato in encontrados:
        if video_id_candidato in candidatos_verificados:
            continue
        candidatos_verificados.add(video_id_candidato)
        if live_esta_ativa(video_id_candidato):
            return video_id_candidato

    return None


def selecionar_live_inicial():

    global LIVE_ID

    print()
    print("[LIVE] Informe o ID/link de uma live.")
    print("[LIVE] Pressione ENTER para detectar automaticamente a live mais recente.")

    try:
        entrada = input("ID ou link (ENTER = automático): ").strip()
    except (EOFError, KeyboardInterrupt):
        entrada = ""

    if entrada:
        live_id = extrair_live_id(entrada)

        if not live_id:
            raise ValueError("O ID/link informado não é válido.")

        if not live_esta_ativa(live_id):
            raise RuntimeError(
                "O ID informado não parece ser uma transmissão ao vivo ativa."
            )

        LIVE_ID = live_id
        print(f"[LIVE] Live manual selecionada: {LIVE_ID}")
        return False

    print(f"[LIVE] Modo automático ativado para {CANAL}.")
    while rodando and not LIVE_ID:
        live_id = pegar_live_id(CANAL)
        if live_id:
            LIVE_ID = live_id
            print(f"[LIVE] Live encontrada: {LIVE_ID}")
            break

        print(
            f"[LIVE] Nenhuma transmissão ativa encontrada. "
            f"Nova tentativa em {INTERVALO_VERIFICACAO_LIVE}s..."
        )
        time.sleep(INTERVALO_VERIFICACAO_LIVE)

    return True


def monitorar_live(modo_automatico=False):
    global rodando, LIVE_ID

    leitor_configurado = str(LEITOR_CHAT).strip().lower()
    if leitor_configurado not in {"pytchat", "selenium"}:
        raise ValueError('LEITOR_CHAT deve ser "pytchat" ou "selenium".')

    while rodando:
        id_conectado = LIVE_ID
        chat = None
        thread_chat = None
        sinal_falha = threading.Event()
        modo_atual = leitor_configurado
        proxima_verificacao = time.time() + INTERVALO_VERIFICACAO_LIVE
        proxima_tentativa_pytchat = time.time() + INTERVALO_RETESTE_PYTCHAT
        proxima_tentativa_selenium = 0
        erros_selenium = 0

        print(f"[CHAT] Leitor configurado: {leitor_configurado.upper()}.")

        if modo_atual == "pytchat":
            try:
                print(f"[LIVE] Conectando ao Pytchat: {LIVE_ID}")
                chat = pytchat.create(video_id=LIVE_ID, interruptable=False)
                if not chat.is_alive():
                    raise RuntimeError("Pytchat não iniciou uma conexão ativa.")
                thread_chat = threading.Thread(
                    target=ler_chat, args=(chat, sinal_falha), daemon=True
                )
                thread_chat.start()
                print("[CHAT/PYTCHAT] Leitor principal iniciado.")
            except Exception as erro:
                print("[CHAT/PYTCHAT] Falha ao iniciar:", erro)
                modo_atual = "selenium"

        if modo_atual == "selenium":
            try:
                iniciar_leitor_selenium()
            except Exception as erro:
                print("[CHAT/SELENIUM] Falha ao iniciar:", erro)
                proxima_tentativa_selenium = time.time() + 5

        trocar_live = False

        while rodando and not trocar_live:
            agora = time.time()

            # Se o OBS informar outra transmissão pela URL, troca o leitor
            # sem consultar o canal configurado nem pedir um ID no terminal.
            novo_id_obs = LIVE_ID
            if novo_id_obs and novo_id_obs != id_conectado:
                print(f"[OBS] Nova transmissão recebida: {novo_id_obs}")
                if chat:
                    try:
                        chat.terminate()
                    except Exception:
                        pass
                    chat = None
                preparar_nova_live(novo_id_obs)
                if modo_atual == "selenium":
                    try:
                        preparar_leitor_selenium(LIVE_ID)
                    except Exception as erro:
                        print("[CHAT/SELENIUM] Não foi possível abrir a nova live:", erro)
                        proxima_tentativa_selenium = time.time() + 5
                trocar_live = True
                break

            if modo_atual == "pytchat":
                try:
                    ativo = chat is not None and chat.is_alive()
                except Exception:
                    ativo = False

                if sinal_falha.is_set() or not ativo:
                    print("[CHAT] Pytchat falhou; ativando leitor Selenium.")
                    if chat:
                        try:
                            chat.terminate()
                        except Exception:
                            pass
                    chat = None
                    modo_atual = "selenium"
                    try:
                        preparar_leitor_selenium(LIVE_ID)
                        erros_selenium = 0
                    except Exception as erro:
                        print("[CHAT/SELENIUM] Falha ao ativar fallback:", erro)
                        proxima_tentativa_selenium = agora + 5

            elif leitor_configurado == "pytchat" and agora >= proxima_tentativa_pytchat:
                proxima_tentativa_pytchat = agora + INTERVALO_RETESTE_PYTCHAT
                candidato = None
                try:
                    print("[CHAT/PYTCHAT] Testando recuperação...")
                    candidato = pytchat.create(video_id=LIVE_ID, interruptable=False)
                    if candidato.is_alive():
                        chat = candidato
                        sinal_falha = threading.Event()
                        thread_chat = threading.Thread(
                            target=ler_chat, args=(chat, sinal_falha), daemon=True
                        )
                        thread_chat.start()
                        modo_atual = "pytchat"
                        print("[CHAT/PYTCHAT] Recuperado; voltando ao leitor principal.")
                    else:
                        candidato.terminate()
                        print("[CHAT/PYTCHAT] Ainda indisponível.")
                except Exception as erro:
                    if candidato:
                        try:
                            candidato.terminate()
                        except Exception:
                            pass
                    print("[CHAT/PYTCHAT] Ainda indisponível:", erro)

            # Selenium é consultado no thread principal, evitando concorrência
            # com outras operações do WebDriver usadas para enviar mensagens.
            if modo_atual == "selenium":
                try:
                    ler_chat_selenium()
                    erros_selenium = 0
                except Exception as erro:
                    erros_selenium += 1
                    if erros_selenium == 1 or erros_selenium % 10 == 0:
                        print(f"[CHAT/SELENIUM] Erro ao ler ({erros_selenium}): {erro}")
                    if agora >= proxima_tentativa_selenium:
                        proxima_tentativa_selenium = agora + 5
                        try:
                            preparar_leitor_selenium(LIVE_ID)
                        except Exception as erro2:
                            print("[CHAT/SELENIUM] Não foi possível reativar:", erro2)

            if modo_automatico and agora >= proxima_verificacao:
                proxima_verificacao = agora + INTERVALO_VERIFICACAO_LIVE
                novo_id = pegar_live_id(CANAL)
                if novo_id and novo_id != LIVE_ID:
                    print(f"[LIVE] Nova transmissão detectada: {novo_id}")
                    preparar_nova_live(novo_id)
                    if modo_atual == "selenium":
                        try:
                            preparar_leitor_selenium(LIVE_ID)
                        except Exception as erro:
                            print("[CHAT/SELENIUM] Erro ao abrir o chat da nova live:", erro)
                    trocar_live = True
                    break

            try:
                while True:
                    mensagem = fila_mensagens.get_nowait()
                    if mensagem is None:
                        rodando = False
                        break
                    enviar_mensagem(mensagem)
            except queue.Empty:
                pass

            time.sleep(INTERVALO_POLL_SELENIUM if modo_atual == "selenium" else 0.1)

        if chat:
            try:
                chat.terminate()
            except Exception:
                pass
        if thread_chat and thread_chat.is_alive():
            thread_chat.join(timeout=1)

        if not rodando:
            break
        if trocar_live:
            print(f"[LIVE] Leitor reiniciado para {LIVE_ID}.")
            continue

        if modo_automatico:
            novo_id = pegar_live_id(CANAL)
            if novo_id and novo_id != id_conectado:
                preparar_nova_live(novo_id)
                print(f"[LIVE] Mudando para a nova transmissão: {LIVE_ID}")
                if modo_atual == "selenium":
                    try:
                        preparar_leitor_selenium(LIVE_ID)
                    except Exception as erro:
                        print("[CHAT/SELENIUM] Erro ao abrir o chat da nova live:", erro)
                        time.sleep(5)
            elif not novo_id:
                print("[LIVE] Nenhuma live ativa encontrada; tentando novamente.")
                time.sleep(INTERVALO_VERIFICACAO_LIVE)
            else:
                print("[LIVE] A live atual continua ativa.")
                time.sleep(INTERVALO_VERIFICACAO_LIVE)
        else:
            print("[LIVE] Tentando reiniciar a leitura em 5 segundos...")
            time.sleep(5)


# ============================================================
# ENCERRAR
# ============================================================

def encerrar():

    global rodando
    global driver, chrome_process, xvfb_process

    rodando = False

    fila_eventos_chat.put(None)
    fila_recompensas.put(None)
    fila_geracao_tts.put(None)

    print("\n[ENCERRANDO] Finalizando bot...")

    if driver:

        try:
            driver.quit()
        except Exception:
            pass

        driver = None

    if chrome_process is not None:
        try:
            if chrome_process.poll() is None:
                chrome_process.terminate()
                chrome_process.wait(timeout=8)
        except Exception:
            try:
                chrome_process.kill()
            except Exception:
                pass
        chrome_process = None

    if xvfb_process is not None:
        try:
            if xvfb_process.poll() is None:
                xvfb_process.terminate()
                xvfb_process.wait(timeout=5)
        except Exception:
            try:
                xvfb_process.kill()
            except Exception:
                pass
        xvfb_process = None

    print("[ENCERRANDO] Bot finalizado.")


# ============================================================
# MAIN
# ============================================================

def main():

    # Diagnóstico do ambiente: ajuda a escolher o pacote correto do Chrome.
    arquitetura = platform.machine() or "desconhecida"
    sistema = platform.system() or "desconhecido"
    bits = f"{8 * __import__('struct').calcsize('P')}-bit"
    print(f"[SISTEMA] Plataforma: {sistema}")
    print(f"[SISTEMA] Arquitetura: {arquitetura}")
    print(f"[SISTEMA] Ambiente: {platform.platform()}")
    print(f"[SISTEMA] Python: {sys.version.split()[0]} ({bits})")
    print(f"[SISTEMA] Processador: {platform.processor() or 'não informado pelo sistema'}")

    print("======================================")
    print("       YOUTUBE CHAT BOT")
    print("======================================")

    print("[CONFIG] Canal:", CANAL)
    print("[CONFIG] Recompensa por participação:", RECOMPENSA, "moeda(s) a cada", INTERVALO_RECOMPENSA, "segundos")
    print("[CONFIG] Bônus:", BONUS_POR_MENSAGENS, "moedas a cada", MENSAGENS_PARA_BONUS, "mensagens válidas")
    print("[CONFIG] Limite:", LIMITE_RECOMPENSA_HORA, "moedas por jogador/hora")
    print("[CONFIG] Perfil:", PERFIL)
    print("[CONFIG] Leitor do chat:", LEITOR_CHAT)
    print("[TTS] Provedor: Fish Audio | Modelo gratuito:", FISH_AUDIO_MODEL)
    print("[TTS] Chave API:", "configurada" if FISH_API_KEY else "NÃO CONFIGURADA")

    try:
        # O painel e a fonte do OBS ficam disponíveis antes de qualquer
        # espera por uma transmissão. O primeiro GET /obs?v=ID seleciona a live.
        iniciar_flask()

        # Inicia o Chromium assim que o bot sobe, sem esperar o OBS informar
        # o ID da live. Quando o OBS enviar o ID, o navegador abrirá o live chat.
        try:
            abrir_navegador()
            print("[NAVEGADOR] Navegador iniciado automaticamente na inicialização.")
        except Exception as erro_navegador:
            print("[NAVEGADOR] Falha na abertura inicial; haverá nova tentativa ao receber a live:", erro_navegador)

        print(f"[LIVE] Aguardando o OBS informar a transmissão pela porta {FLASK_PORTA}...")
        print(f"[OBS] Configure a fonte de navegador com a URL: http://SEU_HOST:{FLASK_PORTA}/obs?v=ID_DA_LIVE")

        while rodando and not evento_live_disponivel.wait(timeout=1):
            pass

        if not rodando or not LIVE_ID:
            return

        live_id_inicial = LIVE_ID
        preparar_nova_live(live_id_inicial)
        print("[CONFIG] Live recebida do OBS:", LIVE_ID)

        # O Pytchat continua fazendo a leitura principal, mas o Selenium
        # também é necessário para enviar respostas no chat do YouTube.
        # No modo Selenium, o mesmo navegador também recebe o observador.
        try:
            if str(LEITOR_CHAT).strip().lower() == "selenium":
                preparar_leitor_selenium(LIVE_ID)
            else:
                preparar_navegador_envio(LIVE_ID)
        except Exception as erro:
            print("[ENVIO] Não foi possível iniciar o navegador:", erro)
            print(
                "[ENVIO] A leitura continuará pelo Pytchat, mas "
                "as respostas no chat ficarão indisponíveis até o navegador iniciar."
            )

        thread_processador = threading.Thread(
            target=processar_eventos_chat,
            daemon=True
        )
        thread_processador.start()

        thread_sorteio_global = threading.Thread(
            target=monitorar_sorteio_global,
            daemon=True
        )
        thread_sorteio_global.start()

        thread_recompensas = threading.Thread(
            target=processar_recompensas,
            daemon=True
        )
        thread_recompensas.start()

        thread_tts = threading.Thread(
            target=processar_fila_tts,
            daemon=True
        )
        thread_tts.start()

        thread_terminal = threading.Thread(
            target=receber_mensagens,
            daemon=True
        )
        thread_terminal.start()

        # O ID é controlado pela fonte do OBS; não há seleção manual/automática
        # pelo terminal nesta inicialização.
        monitorar_live(modo_automatico=False)

    except KeyboardInterrupt:
        print("\\n[MAIN] Interrompido pelo usuário.")

    except Exception as erro:
        print("[MAIN] Erro:", erro)

    finally:
        encerrar()


if __name__ == "__main__":
    main()