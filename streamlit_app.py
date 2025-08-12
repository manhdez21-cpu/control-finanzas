# streamlit_app.py — Control de Gastos y Ventas (login + roles + admin + refresco)
# Ejecuta:
#   pip install -r requirements.txt
#   pip install extra-streamlit-components bcrypt
#   streamlit run streamlit_app.py

from __future__ import annotations
import streamlit as st
st.set_page_config(page_title="Control de Gastos y Ventas", layout="wide")  # antes de cualquier widget

# ====== Imports básicos ======
from datetime import date, timedelta, datetime
import sqlite3
import pandas as pd
import numpy as np
from pathlib import Path
from io import BytesIO
import re
import gspread
from google.oauth2.service_account import Credentials
import os, json, hmac, base64, time, hashlib
import extra_streamlit_components as stx

# ---------------------------------------------------------
# Ajuste visual por defecto (se puede cambiar en Admin)
# ---------------------------------------------------------
ADJ_VENTAS_EFECTIVO = 455_500.0
DB_FILE = Path("finanzas.sqlite")

# ========== Sesiones persistentes (cookie) + login/roles ==========
APP_SECRET = os.environ.get("APP_SECRET", "cambia_esta_clave_larga_y_unica")
SESSION_COOKIE = "finz_sess"
SESSION_TTL_SECONDS = 7 * 24 * 3600  # 7 días

# CookieManager como widget (evita CachedWidgetWarning)
_cookie_widget = stx.CookieManager()
def _cookie_mgr():
    return _cookie_widget

# --- Password hashing (bcrypt -> fallback PBKDF2) ---
try:
    import bcrypt
    def hash_password(pw: str) -> str:
        return bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    def verify_password(pw: str, hashed: str) -> bool:
        try:
            return bcrypt.checkpw(pw.encode("utf-8"), hashed.encode("utf-8"))
        except Exception:
            return False
except Exception:
    def hash_password(pw: str) -> str:
        salt = os.urandom(16)
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 200_000)
        return "pbkdf2$" + base64.b64encode(salt + dk).decode("utf-8")
    def verify_password(pw: str, token: str) -> bool:
        if not token.startswith("pbkdf2$"):
            return False
        raw = base64.b64decode(token.split("$",1)[1].encode("utf-8"))
        salt, dk_old = raw[:16], raw[16:]
        dk_new = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 200_000)
        return hmac.compare_digest(dk_new, dk_old)

# --- Usuarios DEMO (en producción: tabla users) ---
# Estructura: usuario -> { "pw": hash, "role": "admin"|"user" }
USERS = {
    "admin": {"pw": hash_password("admin123"), "role": "admin"},   # cámbialo ya
    "user1": {"pw": hash_password("clave123"), "role": "user"},
}

def _sign(data: dict) -> str:
    payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).rstrip(b"=")
    sig = hmac.new(APP_SECRET.encode("utf-8"), b64, hashlib.sha256).digest()
    b64sig = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return (b64 + b"." + b64sig).decode("utf-8")

def _verify(token: str) -> dict | None:
    try:
        b64, b64sig = token.split(".")
        b = b64.encode("utf-8")
        sig = base64.urlsafe_b64decode(b64sig + "==")
        if not hmac.compare_digest(hmac.new(APP_SECRET.encode("utf-8"), b, hashlib.sha256).digest(), sig):
            return None
        data = json.loads(base64.urlsafe_b64decode(b + b"=="))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return data
    except Exception:
        return None

def _issue_session(username: str, role: str):
    data = {"sub": username, "role": role, "exp": int(time.time()) + SESSION_TTL_SECONDS}
    token = _sign(data)
    cm = _cookie_mgr(); cm.get_all()  # monta el widget
    expires_dt = datetime.now() + timedelta(seconds=SESSION_TTL_SECONDS)  # debe ser datetime
    cm.set(SESSION_COOKIE, token, expires_at=expires_dt, key="set_"+SESSION_COOKIE)
    st.session_state["auth_user"] = username
    st.session_state["auth_role"] = role

def _clear_session():
    cm = _cookie_mgr(); cm.get_all()
    cm.delete(SESSION_COOKIE)
    st.session_state.pop("auth_user", None)
    st.session_state.pop("auth_role", None)

def current_user() -> tuple[str | None, str | None]:
    """Devuelve (usuario, rol). Si la cookie vieja no trae rol, aplica fallback por nombre."""
    u = st.session_state.get("auth_user")
    r = st.session_state.get("auth_role")
    if u:
        if not r:
            r = "admin" if u == "admin" else "user"
            st.session_state["auth_role"] = r
        return u, r

    cm = _cookie_mgr()
    token = cm.get(SESSION_COOKIE)
    if not token:
        return None, None
    data = _verify(token)
    if not data:
        return None, None
    u = data.get("sub")
    r = data.get("role") or ("admin" if u == "admin" else "user")
    st.session_state["auth_user"] = u
    st.session_state["auth_role"] = r
    return u, r

def login_form() -> None:
    st.title("Iniciar sesión")
    with st.form("login_form"):
        col1, col2 = st.columns(2)
        username = col1.text_input("Usuario")
        password = col2.text_input("Contraseña", type="password")
        remember = st.checkbox("Recordarme por 7 días", value=True)
        ok = st.form_submit_button("Entrar", type="primary")
    if ok:
        u = USERS.get(username.strip())
        if u and verify_password(password, u["pw"]):
            global SESSION_TTL_SECONDS
            SESSION_TTL_SECONDS = 7*24*3600 if remember else 12*3600
            _issue_session(username.strip(), u.get("role", "user"))
            st.success("Bienvenido 👋"); st.rerun()
        else:
            st.error("Usuario o contraseña inválidos")
    st.stop()

def require_user() -> tuple[str, str]:
    u, r = current_user()
    if not u:
        login_form()  # stop
    return u, r

def is_admin() -> bool:
    return st.session_state.get("auth_role") == "admin"

# =========================================================
# Base de datos (sqlite3)
# =========================================================
SCHEMA = """
CREATE TABLE IF NOT EXISTS transacciones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fecha TEXT,
    cliente_nombre TEXT,
    costo REAL DEFAULT 0,
    venta REAL DEFAULT 0,
    ganancia REAL DEFAULT 0,
    debe_flag INTEGER DEFAULT 0,
    paga TEXT,
    abono1 REAL DEFAULT 0,
    abono2 REAL DEFAULT 0,
    observacion TEXT
);
CREATE TABLE IF NOT EXISTS consolidado_diario (
    fecha TEXT PRIMARY KEY,
    efectivo REAL DEFAULT 0,
    notas TEXT
);
CREATE TABLE IF NOT EXISTS gastos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fecha TEXT,
    concepto TEXT,
    valor REAL DEFAULT 0,
    notas TEXT
);
CREATE TABLE IF NOT EXISTS prestamos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT,
    valor REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS inventario (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    producto TEXT,
    valor_costo REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS deudores_ini (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT,
    valor REAL DEFAULT 0
);
"""

def get_conn():
    conn = sqlite3.connect(DB_FILE)
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn

def init_db():
    with get_conn() as conn:
        conn.executescript(SCHEMA)

init_db()

# =========================================================
# Utilidades meta
# =========================================================
def set_meta(key: str, value: str):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO meta(key,value) VALUES(?,?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
            """,
            (key, str(value))
        )

def get_meta(key: str, default: float|str|None=None):
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    if row and row[0] is not None:
        try:
            return float(row[0])
        except Exception:
            return row[0]
    return default

def set_corte_deudores(d: date):
    set_meta("CORTE_DEUDORES", d.isoformat())

# >>> Ajustes administrables cargados desde meta <<<
# (si no existen, usa los defaults)
ADJ_VENTAS_EFECTIVO = float(get_meta("ADJ_VENTAS_EFECTIVO", ADJ_VENTAS_EFECTIVO))

# =========================================================
# Lectores cacheados
# =========================================================
@st.cache_data(show_spinner=False)
def read_ventas() -> pd.DataFrame:
    with get_conn() as conn:
        df = pd.read_sql_query("SELECT * FROM transacciones", conn)
    if df.empty:
        cols = ['id','fecha','cliente_nombre','costo','venta','ganancia','debe_flag','paga','abono1','abono2','observacion']
        return pd.DataFrame(columns=cols)
    df['fecha'] = pd.to_datetime(df['fecha'], errors='coerce', dayfirst=True).dt.date
    for c in ['costo','venta','ganancia','abono1','abono2']:
        df[c] = pd.to_numeric(df[c], errors='coerce').fillna(0.0)
    df['debe_flag'] = df['debe_flag'].fillna(0).astype(int)
    df['observacion'] = (
        df['observacion']
          .str.strip()
          .str.upper()
          .replace({'NAN':'', 'NULL':'', 'NONE':'', 'NA':'', '<NA>':''})
    )
    return df

@st.cache_data(show_spinner=False)
def read_gastos() -> pd.DataFrame:
    with get_conn() as conn:
        df = pd.read_sql_query("SELECT * FROM gastos", conn)
    if df.empty:
        return pd.DataFrame(columns=['id','fecha','concepto','valor','notas'])
    df['fecha'] = pd.to_datetime(df['fecha'], errors='coerce', dayfirst=True).dt.date
    df['valor'] = pd.to_numeric(df['valor'], errors='coerce').fillna(0.0)
    return df

@st.cache_data(show_spinner=False)
def read_prestamos() -> pd.DataFrame:
    with get_conn() as conn:
        df = pd.read_sql_query("SELECT * FROM prestamos", conn)
    if df.empty:
        return pd.DataFrame(columns=['id','nombre','valor'])
    df['valor'] = pd.to_numeric(df['valor'], errors='coerce').fillna(0.0)
    return df

@st.cache_data(show_spinner=False)
def read_inventario() -> pd.DataFrame:
    with get_conn() as conn:
        df = pd.read_sql_query("SELECT * FROM inventario", conn)
    if df.empty:
        return pd.DataFrame(columns=['id','producto','valor_costo'])
    df['valor_costo'] = pd.to_numeric(df['valor_costo'], errors='coerce').fillna(0.0)
    return df

@st.cache_data(show_spinner=False)
def read_consolidado() -> pd.DataFrame:
    with get_conn() as conn:
        df = pd.read_sql_query("SELECT * FROM consolidado_diario", conn)
    if df.empty:
        return pd.DataFrame(columns=['fecha','efectivo','notas'])
    df['fecha_raw'] = df['fecha'].astype(str)
    df['fecha'] = pd.to_datetime(df['fecha'], errors='coerce', dayfirst=True).dt.date
    df['efectivo'] = pd.to_numeric(df['efectivo'], errors='coerce').fillna(0.0)
    return df

@st.cache_data(show_spinner=False)
def read_deudores_ini() -> pd.DataFrame:
    with get_conn() as conn:
        df = pd.read_sql_query("SELECT * FROM deudores_ini", conn)
    if df.empty:
        return pd.DataFrame(columns=['id','nombre','valor'])

    cols = {c.lower(): c for c in df.columns}
    if 'nombre' not in df.columns and cols.get('cliente'):
        df = df.rename(columns={cols['cliente']: 'nombre'})
    elif 'nombre' in df.columns and cols.get('cliente'):
        mask = df['nombre'].astype(str).str.strip().eq("")
        df.loc[mask, 'nombre'] = df.loc[mask, cols['cliente']].astype(str)

    if 'valor' not in df.columns and cols.get('saldo'):
        df = df.rename(columns={cols['saldo']: 'valor'})
    elif 'valor' in df.columns and cols.get('saldo'):
        v = pd.to_numeric(df['valor'], errors='coerce').fillna(0.0)
        s = pd.to_numeric(df[cols['saldo']], errors='coerce').fillna(0.0)
        if v.abs().sum() == 0 and s.abs().sum() > 0:
            df['valor'] = s

    if 'id' not in df.columns:
        df.insert(0, 'id', range(1, len(df) + 1))

    df['nombre'] = df['nombre'].astype(str).str.strip()
    df['valor']  = pd.to_numeric(df['valor'], errors='coerce').fillna(0.0)
    return df[['id','nombre','valor']]

# ========= Corte y unificación de deudores =========
def get_corte_deudores() -> date:
    v = get_meta("CORTE_DEUDORES", "")
    if not v: return date.today()
    s = str(v).strip()
    try:
        return date.fromisoformat(s)
    except Exception:
        pass
    try:
        return pd.to_datetime(s, errors="coerce", dayfirst=True).date()
    except Exception:
        return date.today()

def deudores_unificados(corte: date | None = None) -> tuple[pd.DataFrame, float]:
    if corte is None:
        corte = get_corte_deudores()

    ini = read_deudores_ini()
    ini_df = ini.copy()
    ini_df["CLIENTE"] = ini_df["nombre"].astype(str).str.strip().str.upper()
    ini_df = (ini_df.groupby("CLIENTE", as_index=False)["valor"].sum()
              .rename(columns={"valor": "INICIAL"}))

    v = read_ventas()
    if v.empty:
        return pd.DataFrame(columns=["CLIENTE", "NUEVO", "INICIAL", "TOTAL"]), 0.0

    mov = v[["fecha", "cliente_nombre", "venta", "abono1", "abono2", "debe_flag"]].copy()
    mov["CLIENTE"] = mov["cliente_nombre"].astype(str).str.strip().str.upper()
    for c in ["venta", "abono1", "abono2", "debe_flag"]:
        mov[c] = pd.to_numeric(mov[c], errors="coerce").fillna(0.0)

    mov = mov[mov["fecha"] >= corte]
    if mov.empty:
        return pd.DataFrame(columns=["CLIENTE", "NUEVO", "INICIAL", "TOTAL"]), 0.0

    ventas_credito = mov.loc[mov["debe_flag"] == 1].groupby("CLIENTE")["venta"].sum(min_count=1)
    abonos_total   = (mov["abono1"] + mov["abono2"]).groupby(mov["CLIENTE"]).sum(min_count=1)
    nuevo = (ventas_credito.fillna(0.0) - abonos_total.fillna(0.0)).clip(lower=0.0)

    out = ini_df.merge(nuevo.rename("NUEVO").reset_index(), on="CLIENTE", how="outer")
    out["INICIAL"] = pd.to_numeric(out["INICIAL"], errors="coerce").fillna(0.0)
    out["NUEVO"]   = pd.to_numeric(out["NUEVO"],   errors="coerce").fillna(0.0)
    out["TOTAL"]   = out["INICIAL"] + out["NUEVO"]

    out_pos = out[out["NUEVO"] > 0].copy().sort_values(["TOTAL", "INICIAL"], ascending=False)
    total_visual = float(out_pos["TOTAL"].sum()) if not out_pos.empty else 0.0
    return out_pos[["CLIENTE", "NUEVO", "INICIAL", "TOTAL"]], total_visual

# =========================================================
# Normalizadores y helpers
# =========================================================
SHEET_COLUMNS_MAP_VENTAS = {
    'FECHA':'fecha','CLIENTE':'cliente_nombre','COSTO':'costo','VENTA':'venta',
    'GANANCIA':'ganancia','DEBE':'debe_flag','PAGA':'paga',
    'ABONO 1':'abono1','ABONO1':'abono1','ABONO 2':'abono2','ABONO2':'abono2',
    'OBSERVACIÓN':'observacion','OBSERVACION':'observacion','OBS':'observacion'
}
RECO_BOOL = {"x":1,"X":1,"si":1,"sí":1,"true":1,True:1,1:1}

def _parse_pesos(cell) -> float:
    if pd.isna(cell): return 0.0
    if isinstance(cell, (int, float, np.integer, np.floating)):
        return float(round(float(cell)))
    s = str(cell).strip()
    if s == "": return 0.0
    s = s.replace(" ", "")
    has_dot = "." in s; has_com = "," in s
    if has_dot and has_com:
        s = s.replace(".", ""); s = s.split(",")[0]
    elif has_com and not has_dot:
        parts = s.split(",")
        if len(parts) > 1 and all(len(p) == 3 for p in parts[1:]): s = "".join(parts)
        else: s = parts[0]
    elif has_dot and not has_com:
        parts = s.split(".")
        if len(parts) > 1 and all(len(p) == 3 for p in parts[1:]): s = "".join(parts)
        else: s = parts[0]
    else:
        s = re.sub(r"\D", "", s)
    s = re.sub(r"\D", "", s)
    return float(s) if s else 0.0

def to_pesos_series(series: pd.Series) -> pd.Series:
    return series.apply(_parse_pesos).astype(float)

def normalize_ventas(df_raw: pd.DataFrame) -> pd.DataFrame:
    df = df_raw.copy()
    df.columns = [str(c).strip().upper() for c in df.columns]
    keep = [c for c in df.columns if c in SHEET_COLUMNS_MAP_VENTAS]
    df = df[keep].rename(columns=SHEET_COLUMNS_MAP_VENTAS)
    if 'fecha' in df:
        df['fecha'] = pd.to_datetime(df['fecha'], errors='coerce', dayfirst=True).dt.date
    for c in ['costo','venta','ganancia','abono1','abono2']:
        if c in df: df[c] = to_pesos_series(df[c])
    if 'debe_flag' in df:
        df['debe_flag'] = df['debe_flag'].map(lambda v: RECO_BOOL.get(v,0)).fillna(0).astype(int)
    if 'observacion' in df:
        df['observacion'] = df['observacion'].astype(str).str.strip().str.upper()
    for c in ['fecha','cliente_nombre','costo','venta','ganancia','debe_flag','paga','abono1','abono2','observacion']:
        if c not in df:
            df[c] = 0 if c in ['costo','venta','ganancia','abono1','abono2'] else (0 if c=='debe_flag' else '')
    return df[['fecha','cliente_nombre','costo','venta','ganancia','debe_flag','paga','abono1','abono2','observacion']]

def normalize_gastos(df_raw: pd.DataFrame) -> pd.DataFrame:
    df = df_raw.copy(); df.columns = [str(c).strip().upper() for c in df.columns]
    fecha_col = next((c for c in df.columns if c in ('FECHA','K','DIA','DÍA')), None)
    concepto_col = next((c for c in df.columns if c in ('CONCEPTO','DETALLE','DESCRIPCION','DESCRIPCIÓN')), None)
    valor_col = next((c for c in df.columns if c in ('VALOR','MONTO','IMPORTE')), None)
    notas_col = next((c for c in df.columns if 'OBS' in c or 'NOTA' in c or 'DESCRIP' in c), None)
    out = pd.DataFrame()
    out['fecha'] = pd.to_datetime(df[fecha_col], errors='coerce', dayfirst=True).dt.date if fecha_col else pd.NaT
    out['concepto'] = df[concepto_col].astype(str) if concepto_col else ''
    out['valor'] = to_pesos_series(df[valor_col]) if valor_col else 0.0
    out['notas'] = df[notas_col].astype(str) if notas_col else ''
    out = out.dropna(how='all')
    out['valor'] = out['valor'].fillna(0.0); out['notas'] = out['notas'].fillna('')
    if 'fecha' in out:
        out['fecha'] = pd.to_datetime(out['fecha'], errors='coerce', dayfirst=True).dt.date
    out = out[(out['concepto'].astype(str).str.strip()!='') | (out['valor'].ne(0))]
    return out[['fecha','concepto','valor','notas']]

def normalize_prestamos(df_raw: pd.DataFrame) -> pd.DataFrame:
    df = df_raw.copy(); df.columns = [str(c).strip().upper() for c in df.columns]
    nombre_col = 'NOMBRE' if 'NOMBRE' in df.columns else None
    valor_col = 'VALOR' if 'VALOR' in df.columns else None
    out = pd.DataFrame()
    out['nombre'] = df[nombre_col].astype(str) if nombre_col else ''
    out['valor'] = to_pesos_series(df[valor_col]) if valor_col else 0.0
    out = out[(out['nombre'].astype(str).str.strip()!='') & out['valor'].notna()]
    out['valor'] = out['valor'].fillna(0.0)
    return out[['nombre','valor']]

def normalize_inventario(df_raw: pd.DataFrame) -> pd.DataFrame:
    df = df_raw.copy(); df.columns = [str(c).strip().upper() for c in df.columns]
    prod_col = 'PRODUCTO' if 'PRODUCTO' in df.columns else None
    costo_col = next((c for c in df.columns if ('VALOR' in c and 'COSTO' in c) or c=='VALOR COSTO' or c=='COSTO'), None)
    out = pd.DataFrame()
    out['producto'] = df[prod_col].astype(str) if prod_col else ''
    out['valor_costo'] = to_pesos_series(df[costo_col]) if costo_col else 0.0
    out = out[out['producto'].astype(str).str.strip()!='']
    out['valor_costo'] = out['valor_costo'].fillna(0.0)
    return out[['producto','valor_costo']]

def extract_deudores_ini_from_xls(xls: pd.ExcelFile, sheet_name: str) -> pd.DataFrame:
    df = pd.read_excel(xls, sheet_name=sheet_name, header=None)
    if df.shape[1] < 6:
        return pd.DataFrame(columns=['nombre','valor'])
    nombres = df.iloc[:, 4].astype(str).fillna("").str.strip()
    valores = to_pesos_series(df.iloc[:, 5])
    out = pd.DataFrame({"nombre": nombres, "valor": valores})
    out = out[(out['nombre'] != "") & (out['valor'] > 0)]
    out = out.groupby('nombre', as_index=False)['valor'].sum()
    return out[['nombre','valor']]

# =========================================================
# Inserciones / Upserts
# =========================================================
def delete_consolidado(fecha_str: str):
    with get_conn() as conn:
        conn.execute("DELETE FROM consolidado_diario WHERE fecha=?", (fecha_str,))

def upsert_consolidado(fecha_str: str, efectivo: float, notas: str=""):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO consolidado_diario(fecha,efectivo,notas)
            VALUES(?,?,?)
            ON CONFLICT(fecha) DO UPDATE SET
                efectivo=excluded.efectivo,
                notas=excluded.notas
            """,
            (fecha_str, efectivo, notas)
        )

def get_efectivo_global_now() -> tuple[float, str]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT efectivo, notas FROM consolidado_diario WHERE UPPER(TRIM(fecha))='GLOBAL'"
        ).fetchone()
    if row:
        ef = float(row[0] or 0.0); nt = str(row[1] or ""); return ef, nt
    return 0.0, ""

def insert_venta(r: dict):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO transacciones
            (fecha, cliente_nombre, costo, venta, ganancia, debe_flag, paga, abono1, abono2, observacion)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                r.get('fecha'),
                r.get('cliente_nombre'),
                float(r.get('costo', 0.0)),
                float(r.get('venta', 0.0)),
                float(r.get('ganancia', 0.0)),
                int(r.get('debe_flag', 0)),
                r.get('paga', ''),
                float(r.get('abono1', 0.0)),
                float(r.get('abono2', 0.0)),
                r.get('observacion', '')
            )
        )

def insert_gasto(r: dict):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO gastos (fecha, concepto, valor, notas) VALUES (?, ?, ?, ?)",
            (r.get('fecha'), r.get('concepto'), r.get('valor',0.0), r.get('notas',''))
        )

def insert_prestamo(r: dict):
    with get_conn() as conn:
        conn.execute("INSERT INTO prestamos (nombre, valor) VALUES (?, ?)", (r.get('nombre'), r.get('valor',0.0)))

def insert_inventario(r: dict):
    with get_conn() as conn:
        conn.execute("INSERT INTO inventario (producto, valor_costo) VALUES (?, ?)", (r.get('producto'), r.get('valor_costo',0.0)))

def delete_venta_id(row_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM transacciones WHERE id=?", (int(row_id),))

def delete_gasto_id(row_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM gastos WHERE id=?", (int(row_id),))

def delete_prestamo_id(row_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM prestamos WHERE id=?", (int(row_id),))

def delete_inventario_id(row_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM inventario WHERE id=?", (int(row_id),))

# =========================================================
# Helpers UI
# =========================================================
def money(x: float) -> str:
    try:
        return f"$ {x:,.0f}"
    except Exception:
        return "$ 0"

def notify_ok(msg: str):
    st.success(msg)
    try:
        st.toast(msg, icon="✅")
    except Exception:
        pass

def currency_input(label: str, key: str, value: float = 0.0, help: str | None = None, in_form: bool = False) -> float:
    state_key = f"{key}_txt"
    if state_key not in st.session_state:
        st.session_state[state_key] = f"{int(round(float(value))):,.0f}"
    if in_form:
        st.text_input(label, value=st.session_state[state_key], key=state_key, help=help)
    else:
        def _fmt():
            raw = st.session_state[state_key]
            val = _parse_pesos(raw)
            st.session_state[state_key] = f"{int(round(val)):,.0f}"
        st.text_input(label, value=st.session_state[state_key], key=state_key, help=help, on_change=_fmt)
    return float(_parse_pesos(st.session_state[state_key]))

def df_format_money(df: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
    d = df.copy()
    for c in cols:
        if c in d.columns:
            d[c] = pd.to_numeric(d[c], errors='coerce').fillna(0.0).map(money)
    return d

# =========================
# Google Sheets Sync
# =========================
GOOGLE_SHEETS_ENABLED = True
GSERVICE_ACCOUNT_FILE = "service_account.json"
# Permite sobreescribir el ID desde Admin (meta)
GSPREADSHEET_ID = str(get_meta("GSHEET_ID", "1enT3dV2pC1wGohR7bmd_Mk0x6TUo0nmFJUQp-i1-3p0"))
GS_SCOPES = [
    "https://www.googleapis.com/auth/spreadsheets",
    "https://www.googleapis.com/auth/drive"
]

GSHEET_MAP = {
    "transacciones":      "Ventas",
    "gastos":             "Gastos",
    "prestamos":          "Prestamos",
    "inventario":         "Inventario",
    "consolidado_diario": "Consolidado",
    "deudores_ini":       "DeudoresIniciales",
}

@st.cache_resource(show_spinner=False)
def _gs_client():
    creds = Credentials.from_service_account_file(GSERVICE_ACCOUNT_FILE, scopes=GS_SCOPES)
    return gspread.authorize(creds)

def _gs_open_ws(title: str):
    client = _gs_client()
    sh = client.open_by_key(GSPREADSHEET_ID)
    try:
        return sh.worksheet(title)
    except gspread.WorksheetNotFound:
        return sh.add_worksheet(title=title, rows=1000, cols=30)

def _read_table_direct(table: str) -> pd.DataFrame:
    with get_conn() as conn:
        try:
            df = pd.read_sql_query(f"SELECT * FROM {table}", conn)
        except Exception:
            df = pd.DataFrame()
    if not df.empty:
        for c in df.columns:
            if pd.api.types.is_datetime64_any_dtype(df[c]) or pd.api.types.is_datetime64tz_dtype(df[c]):
                df[c] = pd.to_datetime(df[c], errors="coerce").dt.strftime("%Y-%m-%d")
            elif pd.api.types.is_object_dtype(df[c]):
                df[c] = df[c].astype(str)
    return df

def sync_tables_to_gsheet(tables: list[str]):
    if not GOOGLE_SHEETS_ENABLED:
        return
    for t in tables:
        try:
            ws_name = GSHEET_MAP.get(t)
            if not ws_name:
                continue
            df = _read_table_direct(t)
            ws = _gs_open_ws(ws_name)
            ws.clear()
            if df.empty:
                ws.update([["(vacío)"]]); continue
            values = [df.columns.tolist()] + df.astype(object).where(pd.notnull(df), "").values.tolist()
            ws.update(values, value_input_option="USER_ENTERED")
        except Exception as e:
            st.warning(f"No se pudo sincronizar '{t}' a Google Sheets: {e}")

# ========= Refresco estandarizado =========
def finish_and_refresh(msg: str = "Listo ✅", tables_to_sync: list[str] | None = None):
    try:
        notify_ok(msg)
        if tables_to_sync:
            sync_tables_to_gsheet(tables_to_sync)
    finally:
        st.cache_data.clear()
        st.rerun()

# =========================
# Backups automáticos (SQLite)
# =========================
BACKUP_DIR = Path("backups")
BACKUP_EVERY_HOURS = 8
KEEP_BACKUPS = 40

def make_db_backup() -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    backup_path = BACKUP_DIR / f"finanzas_{ts}.sqlite"
    with sqlite3.connect(DB_FILE) as src, sqlite3.connect(backup_path) as dst:
        src.backup(dst)
    try:
        files = sorted(BACKUP_DIR.glob("finanzas_*.sqlite"),
                       key=lambda p: p.stat().st_mtime,
                       reverse=True)
        for p in files[KEEP_BACKUPS:]:
            p.unlink(missing_ok=True)
    except Exception:
        pass
    return backup_path

def auto_backup_if_due():
    try:
        last_iso = get_meta("LAST_BACKUP_ISO", "")
        now = datetime.now()
        due = True
        if last_iso:
            try:
                last_dt = datetime.fromisoformat(str(last_iso))
                due = (now - last_dt) >= timedelta(hours=BACKUP_EVERY_HOURS)
            except Exception:
                due = True
        if due:
            path = make_db_backup()
            set_meta("LAST_BACKUP_ISO", now.isoformat(timespec="seconds"))
            notify_ok(f"Copia de seguridad creada: {path}")
    except Exception as e:
        st.warning(f"No se pudo crear la copia de seguridad: {e}")

auto_backup_if_due()

# =========================================================
# Sidebar (login primero)
# =========================================================
with st.sidebar:
    user, role = require_user()
    st.caption(f"Sesión: **{user}** · rol **{role}**")
    if st.button("🚪 Cerrar sesión"):
        _clear_session(); st.rerun()

    if st.button("🔄 Reiniciar estado y caché", key="SIDEBAR_RESET"):
        st.session_state.clear()
        st.rerun()

    if st.button("💾 Haz una copia de seguridad ahora", key="SIDEBAR_BACKUP_NOW"):
        try:
            p = make_db_backup()
            set_meta("LAST_BACKUP_ISO", datetime.now().isoformat(timespec="seconds"))
            finish_and_refresh(f"Backup creado: {p}")
        except Exception as e:
            st.error(f"No se pudo crear el backup: {e}")

# =========================================================
# Tabs (Admin solo para rol admin)
# =========================================================
base_tabs = [
    "🧮 Diario Consolidado", "📊 Panel de control", "🧾 Ventas",
    "💸 Gastos", "🤝 Préstamos", "📦 Inventario", "⬆️ Importar/Exportar", "👤 Deudores"
]
if is_admin():
    base_tabs.append("🛠️ Administración")

tabs = st.tabs(base_tabs)
if is_admin():
    (TAB_CONS, TAB_DASH, TAB_VENTAS, TAB_GASTOS, TAB_PREST, TAB_INV, TAB_IMPORT, TAB_DEUDORES, TAB_ADMIN) = tabs
else:
    (TAB_CONS, TAB_DASH, TAB_VENTAS, TAB_GASTOS, TAB_PREST, TAB_INV, TAB_IMPORT, TAB_DEUDORES) = tabs
    TAB_ADMIN = None

# ---------------------------------------------------------
# Diario consolidado
# ---------------------------------------------------------
with TAB_CONS:
    st.subheader("Diario consolidado")

    v_df = read_ventas(); g_df = read_gastos(); p_df = read_prestamos(); i_df = read_inventario(); c_df = read_consolidado()

    total_cuenta    = float(v_df.loc[v_df['observacion'].eq('CUENTA'),   'venta'].sum()) if not v_df.empty else 0.0
    total_efectivo  = float(v_df.loc[v_df['observacion'].eq('EFECTIVO'), 'venta'].sum()) if not v_df.empty else 0.0
    total_gastos    = float(g_df['valor'].sum()) if not g_df.empty else 0.0
    total_costos    = float(v_df['costo'].sum()) if not v_df.empty else 0.0
    total_prestamos = float(p_df['valor'].sum()) if not p_df.empty else 0.0
    total_inventario= float(i_df['valor_costo'].sum()) if not i_df.empty else 0.0

    d_ini = read_deudores_ini()
    total_deudores_ini = float(d_ini['valor'].sum()) if not d_ini.empty else 0.0

    # Ajuste visual para ventas efectivas
    total_efectivo_mostrar = total_efectivo + ADJ_VENTAS_EFECTIVO

    c1, c2, c3 = st.columns(3)
    c1.metric("TOTAL DE VENTAS CUENTA",   money(total_cuenta))
    c2.metric("TOTAL DE VENTAS EFECTIVAS", money(total_efectivo_mostrar))
    c3.metric("GASTOS TOTALES",           money(total_gastos))

    c4, c5, c6 = st.columns(3)
    c4.metric("COSTOS TOTALES (desde C3)", money(total_costos))
    c5.metric("TOTAL PRÉSTAMOS",           money(total_prestamos))
    c6.metric("INVENTARIO TOTAL",          money(total_inventario))

    st.metric("TOTAL DEUDORES", money(total_deudores_ini))

    corte_actual = get_corte_deudores()
    _, uni_total = deudores_unificados(corte_actual)

    c7, c8 = st.columns(2)
    c7.metric("DEUDORES NUEVOS (desde corte)", money(uni_total))
    c8.metric("DEUDORES TOTAL (inicial + nuevos)", money(total_deudores_ini + uni_total))

    st.markdown("### EFECTIVO (manual)")
    efectivo_ini, notas_ini = get_efectivo_global_now()
    metric_box = st.empty()
    metric_box.metric("EFECTIVO", money(efectivo_ini))

    colA, colB = st.columns([1, 2])
    with colA:
        CONS_efectivo = currency_input("Efectivo en caja", key="CONS_efectivo_input", value=float(efectivo_ini))
    with colB:
        CONS_notas = st.text_input("Notas", value=notas_ini, key="CONS_efectivo_notas")

    colS, colD = st.columns([1, 1])
    if colS.button("💾 Guardar / Reemplazar (global)", key="CONS_efectivo_save"):
        upsert_consolidado("GLOBAL", float(CONS_efectivo), CONS_notas)
        nuevo_ef, _ = get_efectivo_global_now()
        metric_box.metric("EFECTIVO", money(nuevo_ef))
        finish_and_refresh("Efectivo (GLOBAL) reemplazado.", ["consolidado_diario"])

    confirm_del = colD.checkbox("Confirmar eliminación", key="CONS_del_confirm")
    if colD.button("🗑️ Eliminar efectivo (global)", disabled=not confirm_del, key="CONS_efectivo_delete"):
        delete_consolidado("GLOBAL")
        metric_box.metric("EFECTIVO", money(0.0))
        finish_and_refresh("Efectivo (GLOBAL) eliminado.", ["consolidado_diario"])

    total_capital = (
        total_cuenta
        + total_efectivo_mostrar
        + total_prestamos
        + total_inventario
        + (total_deudores_ini + uni_total)
        + efectivo_ini
        - (total_gastos + total_costos)
    )
    st.metric("TOTAL DE CAPITAL", money(total_capital))

# ---------------------------------------------------------
# Dashboard
# ---------------------------------------------------------
with TAB_DASH:
    st.subheader("Resumen")
    v = read_ventas(); g = read_gastos()
    st.metric("Ventas registradas", len(v))
    st.metric("Gastos registrados", len(g))
    st.metric("Total VENTA", money(float(v['venta'].sum()) if not v.empty else 0.0))

# ---------------------------------------------------------
# Ventas
# ---------------------------------------------------------
with TAB_VENTAS:
    st.subheader("Registrar venta")

    f1c1, f1c2 = st.columns(2)
    VTA_fecha   = f1c1.date_input("Fecha", value=date.today(), key="VTA_fecha_rt")
    VTA_cliente = f1c2.text_input("Cliente", key="VTA_cliente_rt")

    f2c1, f2c2, f2c3 = st.columns(3)
    with f2c1:
        VTA_costo = currency_input("Costo", key="VTA_costo_rt", value=0.0)
    with f2c2:
        VTA_venta = currency_input("Venta", key="VTA_venta_rt", value=0.0)
    with f2c3:
        VTA_gan_calc = max(0.0, float(VTA_venta - VTA_costo))
        st.text_input("Ganancia", value=money(VTA_gan_calc), disabled=True, key="VTA_ganancia_view_rt")

    f3c1, f3c2 = st.columns(2)
    VTA_debe = f3c1.checkbox("DEBE", key="VTA_debe_rt")
    VTA_paga = f3c2.checkbox("PAGA (pagó hoy)", key="VTA_paga_rt")

    f4c1, f4c2 = st.columns(2)
    with f4c1:
        VTA_ab1 = currency_input("Abono 1", key="VTA_ab1_rt", value=0.0)
    with f4c2:
        VTA_ab2 = currency_input("Abono 2", key="VTA_ab2_rt", value=0.0)

    VTA_obs = st.selectbox("Observación", ["EFECTIVO","CUENTA",""], index=0, key="VTA_obs_rt")
    if st.button("💾 Guardar venta", type="primary", key="VTA_submit_rt"):
        insert_venta({
            'fecha': str(VTA_fecha),
            'cliente_nombre': VTA_cliente,
            'costo': float(VTA_costo),
            'venta': float(VTA_venta),
            'ganancia': float(VTA_gan_calc),
            'debe_flag': 1 if VTA_debe else 0,
            'paga': 'X' if VTA_paga else '',
            'abono1': float(VTA_ab1),
            'abono2': float(VTA_ab2),
            'observacion': VTA_obs,
        })
        finish_and_refresh("Venta guardada", ["transacciones"])

    st.divider()
    v = read_ventas()
    if not v.empty:
        v_num = v.copy()
        for col in ['costo','venta','ganancia']:
            v_num[col] = pd.to_numeric(v_num[col], errors='coerce').fillna(0.0)

        mask_obs = v_num['observacion'].fillna('').str.strip().ne('')
        v_valid = v_num[mask_obs]

        tot_costos   = float(v_valid['costo'].sum())
        tot_ventas   = float(v_valid['venta'].sum())
        tot_ganancia = float(v_valid['ganancia'].sum())
        tot_ventas_mostrar = tot_ventas + ADJ_VENTAS_EFECTIVO

        m1, m2, m3 = st.columns(3)
        m1.metric("Costos totales",  money(tot_costos))
        m2.metric("Ventas totales",  money(tot_ventas_mostrar))
        m3.metric("Ganancia total",  money(tot_ganancia))

        with st.expander("🔍 Detalle de ventas por observación", expanded=False):
            det = (v_valid.groupby("observacion", dropna=False)["venta"]
                   .sum().rename("VENTA").reset_index()
                   .sort_values("VENTA", ascending=False))
            det = df_format_money(det, ["VENTA"])
            st.dataframe(det, use_container_width=True)
            st.caption(f"Total sin ajuste: {money(float(v_valid['venta'].sum()))} | "
                       f"Con ajuste: {money(float(v_valid['venta'].sum()) + ADJ_VENTAS_EFECTIVO)}")

        cols = ['fecha','cliente_nombre','observacion','costo','venta','ganancia','debe_flag','paga','abono1','abono2']
        v_show = v.sort_values('fecha', ascending=False)[cols]
        v_show = df_format_money(v_show, ['costo','venta','ganancia','abono1','abono2'])
        st.dataframe(v_show, use_container_width=True)

        with st.expander("🗑️ Eliminar venta", expanded=False):
            vv = read_ventas()
            if vv.empty:
                st.info("No hay ventas para eliminar.")
            else:
                opts = vv.sort_values('fecha', ascending=False).copy()
                opts['label'] = opts.apply(
                    lambda r: f"#{int(r['id'])} • {r['fecha']} • {str(r['cliente_nombre'])[:25]} • {money(float(r['venta']))} • {'DEBE' if int(r['debe_flag'])==1 else ''}",
                    axis=1
                )
                choice = st.selectbox("Selecciona la venta a eliminar", opts['label'].tolist())
                sel_id = int(choice.split("•")[0].strip().lstrip("#"))
                confirm = st.checkbox("Confirmo eliminar esta venta")
                if st.button("Eliminar venta", type="primary", disabled=not confirm):
                    delete_venta_id(sel_id)
                    finish_and_refresh(f"Venta #{sel_id} eliminada.", ["transacciones"])

# ---------------------------------------------------------
# Gastos
# ---------------------------------------------------------
with TAB_GASTOS:
    st.subheader("Registrar gasto")
    with st.form(key="GTO_form"):
        c1, c2 = st.columns(2)
        GTO_fecha  = c1.date_input("Fecha", value=date.today(), key="GTO_fecha")
        GTO_conc   = c2.text_input("Concepto", key="GTO_concepto")
        c3, c4 = st.columns(2)
        with c3:
            GTO_valor = currency_input("Valor", key="GTO_valor", value=0.0, in_form=True)
        with c4:
            GTO_notas  = st.text_input("Notas", value="", key="GTO_notas")
        GTO_submit = st.form_submit_button("💾 Guardar gasto")
    if GTO_submit:
        insert_gasto({'fecha': str(GTO_fecha), 'concepto': GTO_conc, 'valor': float(GTO_valor), 'notas': GTO_notas})
        finish_and_refresh("Gasto guardado", ["gastos"])

    st.divider()
    g = read_gastos()
    if not g.empty:
        st.metric("TOTAL GASTOS", money(float(g['valor'].sum())))
        g_show = g.sort_values('fecha', ascending=False).copy()
        g_show = df_format_money(g_show, ['valor'])
        st.dataframe(g_show, use_container_width=True)

    with st.expander("🗑️ Eliminar gasto", expanded=False):
        gg = read_gastos()
        if gg.empty:
            st.info("No hay gastos para eliminar.")
        else:
            opts = gg.sort_values('fecha', ascending=False).copy()
            opts['label'] = opts.apply(
                lambda r: f"#{int(r['id'])} • {r['fecha']} • {str(r['concepto'])[:40]} • {money(float(r['valor']))}",
                axis=1
            )
            choice = st.selectbox("Selecciona el gasto a eliminar", opts['label'].tolist(), key="DEL_GTO_sel")
            sel_id = int(choice.split("•")[0].strip().lstrip("#"))
            confirm = st.checkbox("Confirmo eliminar este gasto", key="DEL_GTO_ok")
            if st.button("Eliminar gasto", type="primary", disabled=not confirm, key="DEL_GTO_btn"):
                delete_gasto_id(sel_id)
                finish_and_refresh(f"Gasto #{sel_id} eliminado.", ["gastos"])

# ---------------------------------------------------------
# Préstamos
# ---------------------------------------------------------
with TAB_PREST:
    st.subheader("Registrar préstamo")
    with st.form(key="PRE_form"):
        c1, c2 = st.columns(2)
        PRE_nombre = c1.text_input("Nombre", key="PRE_nombre")
        with c2:
            PRE_valor  = currency_input("Valor", key="PRE_valor", value=0.0, in_form=True)
        PRE_submit = st.form_submit_button("💾 Guardar préstamo")
    if PRE_submit:
        insert_prestamo({'nombre': PRE_nombre, 'valor': float(PRE_valor)})
        finish_and_refresh("Préstamo guardado", ["prestamos"])

    st.divider()
    p = read_prestamos()
    if not p.empty:
        st.metric("TOTAL PRÉSTAMOS", money(float(p['valor'].sum())))
        p_show = p.sort_values('id', ascending=False).copy()
        p_show = df_format_money(p_show, ['valor'])
        st.dataframe(p_show, use_container_width=True)

    with st.expander("🗑️ Eliminar préstamo", expanded=False):
        pp = read_prestamos()
        if pp.empty:
            st.info("No hay préstamos para eliminar.")
        else:
            opts = pp.sort_values('id', ascending=False).copy()
            opts['label'] = opts.apply(
                lambda r: f"#{int(r['id'])} • {str(r['nombre'])[:30]} • {money(float(r['valor']))}",
                axis=1
            )
            choice = st.selectbox("Selecciona el préstamo a eliminar", opts['label'].tolist(), key="DEL_PRE_sel")
            sel_id = int(choice.split("•")[0].strip().lstrip("#"))
            confirm = st.checkbox("Confirmo eliminar este préstamo", key="DEL_PRE_ok")
            if st.button("Eliminar préstamo", type="primary", disabled=not confirm, key="DEL_PRE_btn"):
                delete_prestamo_id(sel_id)
                finish_and_refresh(f"Préstamo #{sel_id} eliminado.", ["prestamos"])

# ---------------------------------------------------------
# Inventario
# ---------------------------------------------------------
with TAB_INV:
    st.subheader("Registrar inventario")
    with st.form(key="INV_form"):
        c1, c2 = st.columns(2)
        INV_prod  = c1.text_input("Producto", key="INV_producto")
        with c2:
            INV_costo = currency_input("Valor costo", key="INV_valor_costo", value=0.0, in_form=True)
        INV_submit = st.form_submit_button("💾 Guardar ítem")
    if INV_submit:
        insert_inventario({'producto': INV_prod, 'valor_costo': float(INV_costo)})
        finish_and_refresh("Ítem guardado", ["inventario"])

    st.divider()
    i = read_inventario()
    if not i.empty:
        st.metric("TOTAL INVENTARIO", money(float(i['valor_costo'].sum())))
        i_show = i.sort_values('id', ascending=False).copy()
        i_show = df_format_money(i_show, ['valor_costo'])
        st.dataframe(i_show, use_container_width=True)

    with st.expander("🗑️ Eliminar ítem de inventario", expanded=False):
        ii = read_inventario()
        if ii.empty:
            st.info("No hay ítems de inventario para eliminar.")
        else:
            opts = ii.sort_values('id', ascending=False).copy()
            opts['label'] = opts.apply(
                lambda r: f"#{int(r['id'])} • {str(r['producto'])[:40]} • {money(float(r['valor_costo']))}",
                axis=1
            )
            choice = st.selectbox("Selecciona el ítem a eliminar", opts['label'].tolist(), key="DEL_INV_sel")
            sel_id = int(choice.split("•")[0].strip().lstrip("#"))
            confirm = st.checkbox("Confirmo eliminar este ítem", key="DEL_INV_ok")
            if st.button("Eliminar ítem", type="primary", disabled=not confirm, key="DEL_INV_btn"):
                delete_inventario_id(sel_id)
                finish_and_refresh(f"Ítem #{sel_id} eliminado.", ["inventario"])

# ---------------------------------------------------------
# Deudores
# ---------------------------------------------------------
with TAB_DEUDORES:
    st.subheader("Cuentas por cobrar (Deudores)")

    d_ini = read_deudores_ini()
    if d_ini.empty:
        st.info("No hay saldos iniciales de deudores cargados. Importa tu Excel (Consolidado: columnas E/F).")
    else:
        st.metric("Total por cobrar (Iniciales)", money(float(d_ini['valor'].sum())))
        base = d_ini[['nombre','valor']].rename(columns={'nombre':'CLIENTE','valor':'SALDO'})
        base_show = df_format_money(base, ['SALDO'])
        st.dataframe(base_show.sort_values('SALDO', ascending=False), use_container_width=True)
        st.caption("Tabla principal = saldos iniciales importados; no se modifican.")

    corte_actual = get_corte_deudores()
    with st.expander("⚙️ Fecha de corte para nuevos deudores (desde esta fecha se suman ventas a crédito)", expanded=False):
        nueva_corte = st.date_input("Fecha de corte", value=corte_actual, key="CFG_CORTE_DEUDORES", format="DD/MM/YYYY")
        c1, c2 = st.columns(2)
        if c1.button("Guardar corte", type="primary"):
            set_corte_deudores(nueva_corte)
            set_meta("CORTE_DEUDORES", str(nueva_corte))
            finish_and_refresh(f"Corte guardado: {nueva_corte}")
        c2.caption("Deja la fecha en HOY para empezar a sumar desde ahora.")

    with st.expander("📊 Ver unificado (Iniciales + Ventas desde corte)", expanded=False):
        uni_df, _ = deudores_unificados(corte_actual)
        if not uni_df.empty:
            for c in ["NUEVO","INICIAL","TOTAL"]:
                uni_df[c] = pd.to_numeric(uni_df[c], errors="coerce").fillna(0.0)
            total_unificado = float(uni_df["TOTAL"].sum())
            total_nuevo = float(uni_df["NUEVO"].sum())
        else:
            total_unificado = 0.0; total_nuevo = 0.0

        cA, cB = st.columns(2)
        cA.metric("Total por cobrar (Unificado – solo NUEVO>0)", money(total_unificado))
        cB.metric("NUEVO acumulado (desde el corte)", money(total_nuevo))

        if not uni_df.empty:
            uni_show = df_format_money(uni_df, ['NUEVO','INICIAL','TOTAL'])
            st.dataframe(uni_show, use_container_width=True)
        else:
            st.write("Aún no hay nuevos saldos provenientes de Ventas desde la fecha de corte.")

# ---------------------------------------------------------
# Administración (solo admin)
# ---------------------------------------------------------
if TAB_ADMIN is not None:
    with TAB_ADMIN:
        st.subheader("Administración")
        c1, c2 = st.columns(2)

        # Ajuste visual de ventas efectivas
        adj_val = c1.number_input("Ajuste visual a Ventas Efectivas (+/-)", value=float(ADJ_VENTAS_EFECTIVO), step=100.0)
        if c1.button("Guardar ajuste"):
            set_meta("ADJ_VENTAS_EFECTIVO", float(adj_val))
            finish_and_refresh("Ajuste visual actualizado.")

        # Google Sheets ID editable
        gs_id_val = c2.text_input("Google Sheet ID", value=GSPREADSHEET_ID)
        if c2.button("Guardar Sheets ID"):
            set_meta("GSHEET_ID", gs_id_val.strip())
            finish_and_refresh("Google Sheet ID actualizado.")

        st.divider()
        c3, c4, c5 = st.columns(3)
        if c3.button("Sincronizar TODAS las tablas a Google Sheets"):
            sync_tables_to_gsheet(list(GSHEET_MAP.keys()))
            notify_ok("Sincronización enviada.")
        if c4.button("Limpiar caché y recargar ahora"):
            st.cache_data.clear(); st.rerun()
        if c5.button("Cerrar sesión (admin)"):
            _clear_session(); st.rerun()

# ---------------------------------------------------------
st.caption("Ajuste visual aplicado a 'Ventas efectivas' y 'Ventas totales'. Cálculos internos intactos. Google Sheets configurable desde Admin. Fechas D/M/Y (dayfirst=True).")
