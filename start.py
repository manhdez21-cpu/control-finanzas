import os, json, stat, pathlib, subprocess, sys
from datetime import datetime, timedelta

REPO_ROOT = pathlib.Path(__file__).parent.resolve()
SERVICE_JSON_PATH = REPO_ROOT / "service_account.json"

def write_service_account_from_env():
    """
    Toma el contenido del JSON de Google desde la env var GSERVICE_ACCOUNT_JSON
    y lo escribe en service_account.json con permisos 600.
    """
    raw = os.getenv("GSERVICE_ACCOUNT_JSON", "").strip()
    if not raw:
        print("[start] GSERVICE_ACCOUNT_JSON no está definido (usará el archivo local si existe).")
        return
    try:
        # Acepta JSON minificado o con espacios/lineas
        obj = json.loads(raw)
        SERVICE_JSON_PATH.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        os.chmod(SERVICE_JSON_PATH, stat.S_IRUSR | stat.S_IWUSR)  # 600
        print("[start] service_account.json escrito desde variables de entorno.")
    except Exception as e:
        print(f"[start] No se pudo escribir service_account.json desde env: {e}")

def run_migrations():
    """
    Ejecuta migraciones SQL de ./migrations en orden. Idempotente por archivo:
    registra cada archivo aplicado en la tabla migrations_applied.
    """
    import sqlite3
    db_path = (REPO_ROOT / "finanzas.sqlite").as_posix()
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS migrations_applied (
            version TEXT PRIMARY KEY,
            applied_at TEXT
        )
    """)
    # Archivos .sql ordenados
    mig_dir = REPO_ROOT / "migrations"
    mig_dir.mkdir(exist_ok=True)
    applied = {row[0] for row in conn.execute("SELECT version FROM migrations_applied")}
    for sql_file in sorted(mig_dir.glob("*.sql")):
        version = sql_file.name
        if version in applied:
            continue
        sql = sql_file.read_text(encoding="utf-8")
        # Ignora archivos vacíos o con solo comentarios
        if not sql.strip():
            conn.execute("INSERT INTO migrations_applied(version, applied_at) VALUES(?,?)",
                         (version, datetime.utcnow().isoformat()))
            conn.commit()
            print(f"[migrate] {version}: vacío (registrado).")
            continue
        try:
            print(f"[migrate] Ejecutando {version} ...")
            conn.executescript(sql)
            conn.execute("INSERT INTO migrations_applied(version, applied_at) VALUES(?,?)",
                         (version, datetime.utcnow().isoformat()))
            conn.commit()
            print(f"[migrate] OK {version}")
        except Exception as e:
            conn.rollback()
            print(f"[migrate] ERROR en {version}: {e}")
            raise
    conn.close()

if __name__ == "__main__":
    write_service_account_from_env()
    run_migrations()

    # Arranca Streamlit
    port = os.getenv("PORT", "8501")
    args = [
        sys.executable, "-m", "streamlit", "run",
        (REPO_ROOT / "streamlit_app.py").as_posix(),
        "--server.port", port,
        "--server.address", "0.0.0.0",
    ]
    # Deja el proceso de Streamlit como proceso principal
    os.execvp(args[0], args)
