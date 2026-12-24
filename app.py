
import sys
import subprocess
import atexit
import hmac
import os
import re
import secrets
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request as UpstreamRequest, urlopen
from werkzeug.security import check_password_hash, generate_password_hash
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    stream_with_context,
    url_for
)

app = Flask(
    __name__,
    template_folder="Master_Dashboard/templates",
    static_folder="Master_Dashboard/static"
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_REFRESH_EACH_REQUEST=False
)

AUTH_DATABASE_PATH = Path(app.instance_path) / "dashboard_auth.sqlite3"
DASHBOARD_USERNAME = None
DASHBOARD_PASSWORD = None
DASHBOARD_PASSWORD_HASH = None
AUTHENTICATION_CONFIGURED = False


def load_authentication():
    global DASHBOARD_USERNAME
    global DASHBOARD_PASSWORD
    global DASHBOARD_PASSWORD_HASH
    global AUTHENTICATION_CONFIGURED

    env_username = os.environ.get("DASHBOARD_USERNAME")
    env_password = os.environ.get("DASHBOARD_PASSWORD")
    env_secret_key = os.environ.get("DASHBOARD_SECRET_KEY")
    if env_username and env_password and env_secret_key:
        DASHBOARD_USERNAME = env_username
        DASHBOARD_PASSWORD = env_password
        DASHBOARD_PASSWORD_HASH = None
        app.secret_key = env_secret_key
        AUTHENTICATION_CONFIGURED = True
        return

    if AUTH_DATABASE_PATH.is_file():
        with closing(sqlite3.connect(AUTH_DATABASE_PATH)) as connection:
            row = connection.execute(
                "SELECT username, password_hash, secret_key "
                "FROM dashboard_auth WHERE id = 1"
            ).fetchone()
        if row:
            DASHBOARD_USERNAME, DASHBOARD_PASSWORD_HASH, app.secret_key = row
            DASHBOARD_PASSWORD = None
            AUTHENTICATION_CONFIGURED = True
            return

    DASHBOARD_USERNAME = None
    DASHBOARD_PASSWORD = None
    DASHBOARD_PASSWORD_HASH = None
    app.secret_key = secrets.token_urlsafe(32)
    AUTHENTICATION_CONFIGURED = False


load_authentication()

# Main project folder
BASE_DIR = Path(__file__).resolve().parent.parent

# Project application paths
PROJECTS = {
    "fire": (
        "Fire Detection",
        BASE_DIR / "Fire_Detection_Project" / "app.py",
        5001
    ),

    "number-plate": (
        "Number Plate Detection",
        BASE_DIR / "Number_Plate_Detection_Project" / "app.py",
        5002
    ),

    "intrusion": (
        "Intrusion Detection",
        BASE_DIR / "Intrusion_Detection_Project" / "app.py",
        5003
    ),

    "smart-factory": (
        "Smart Factory",
        BASE_DIR / "Smart_Factory_project" / "app.py",
        8000
    )
}

# Background process storage
processes = []
log_files = []


def authentication_is_configured():
    return AUTHENTICATION_CONFIGURED


def create_local_authentication(username, password):
    global DASHBOARD_USERNAME
    global DASHBOARD_PASSWORD
    global DASHBOARD_PASSWORD_HASH
    global AUTHENTICATION_CONFIGURED

    password_hash = generate_password_hash(password)
    secret_key = app.secret_key or secrets.token_urlsafe(32)
    AUTH_DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(AUTH_DATABASE_PATH)) as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS dashboard_auth ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), "
            "username TEXT NOT NULL, "
            "password_hash TEXT NOT NULL, "
            "secret_key TEXT NOT NULL)"
        )
        connection.execute("BEGIN IMMEDIATE")
        existing_auth = connection.execute(
            "SELECT id FROM dashboard_auth WHERE id = 1"
        ).fetchone()
        if existing_auth:
            connection.rollback()
            return False
        connection.execute(
            "INSERT INTO dashboard_auth "
            "(id, username, password_hash, secret_key) VALUES (1, ?, ?, ?)",
            (username, password_hash, secret_key)
        )
        connection.commit()

    DASHBOARD_USERNAME = username
    DASHBOARD_PASSWORD = None
    DASHBOARD_PASSWORD_HASH = password_hash
    app.secret_key = secret_key
    AUTHENTICATION_CONFIGURED = True
    return True


def safe_next_url(target):
    if not target:
        return url_for("home")

    parsed = urlsplit(target)
    if (
        target.startswith("/")
        and not target.startswith("//")
        and "\\" not in target
        and not parsed.scheme
        and not parsed.netloc
    ):
        return target

    return url_for("home")


def csrf_token_is_valid():
    expected = session.get("_csrf_token", "")
    submitted = request.form.get("csrf_token", "")
    return bool(expected) and bool(submitted) and hmac.compare_digest(
        expected.encode("utf-8"),
        submitted.encode("utf-8")
    )


@app.context_processor
def provide_csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return {"csrf_token": token}


@app.before_request
def require_login():
    if request.endpoint in {"login", "static"}:
        return None

    if not authentication_is_configured():
        next_url = request.full_path
        if next_url.endswith("?"):
            next_url = next_url[:-1]
        return redirect(url_for("login", next=next_url))

    if not session.get("authenticated"):
        next_url = request.full_path
        if next_url.endswith("?"):
            next_url = next_url[:-1]
        return redirect(url_for("login", next=next_url))

    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    if authentication_is_configured() and session.get("authenticated"):
        return redirect(url_for("home"))

    next_url = safe_next_url(request.values.get("next"))
    error = None
    status = 200

    if request.method == "POST":
        if not csrf_token_is_valid():
            error = "Your sign-in form expired. Refresh the page and try again."
            status = 400
        elif not authentication_is_configured():
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")
            if not username:
                error = "Enter a username."
            elif len(password) < 10:
                error = "Choose a password with at least 10 characters."
            elif password != confirm_password:
                error = "The passwords do not match."
            elif not create_local_authentication(username, password):
                load_authentication()
                return redirect(url_for("login", next=next_url))
            else:
                session.clear()
                session.permanent = False
                session["authenticated"] = True
                session["_csrf_token"] = secrets.token_urlsafe(32)
                return redirect(next_url)
        else:
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            username_matches = hmac.compare_digest(
                username.encode("utf-8"),
                DASHBOARD_USERNAME.encode("utf-8")
            )
            if DASHBOARD_PASSWORD is not None:
                password_matches = hmac.compare_digest(
                    password.encode("utf-8"),
                    DASHBOARD_PASSWORD.encode("utf-8")
                )
            else:
                password_matches = check_password_hash(
                    DASHBOARD_PASSWORD_HASH or "",
                    password
                )
            if username_matches and password_matches:
                session.clear()
                session.permanent = False
                session["authenticated"] = True
                session["_csrf_token"] = secrets.token_urlsafe(32)
                return redirect(next_url)

            error = "Incorrect username or password."
            status = 401

    return render_template(
        "login.html",
        error=error,
        next_url=next_url,
        setup_required=not authentication_is_configured()
    ), status


@app.route("/logout", methods=["POST"])
def logout():
    if not csrf_token_is_valid():
        abort(400, description="Your sign-out form expired. Refresh and try again.")

    session.clear()
    return redirect(url_for("login"))


def start_background_projects():
    python_launcher = shutil.which("py")
    default_python = None
    if python_launcher:
        result = subprocess.run(
            [python_launcher, "-c", "import sys; print(sys.executable)"],
            capture_output=True,
            text=True,
            check=False
        )
        if result.returncode == 0 and result.stdout.strip():
            default_python = result.stdout.strip()
        else:
            print(f"Could not resolve Python through the launcher: {result.stderr.strip()}")

    if default_python is None:
        default_python = shutil.which("python") or sys.executable

    for slug, (project_name, script_path, port) in PROJECTS.items():

        if not script_path.exists():
            print(f"{project_name} app.py not found: {script_path}")
            continue

        python_executable = default_python
        project_virtualenv = script_path.parent / ".venv" / "Scripts" / "python.exe"
        if project_virtualenv.exists():
            python_executable = str(project_virtualenv)

        # Create log folder
        log_folder = Path(__file__).resolve().parent / "logs"
        log_folder.mkdir(exist_ok=True)

        log_path = log_folder / (
            project_name.lower().replace(" ", "_") + ".log"
        )

        log_file = open(log_path, "a", encoding="utf-8")

        project_env = os.environ.copy()
        project_env["DASHBOARD_SECRET_KEY"] = app.secret_key

        # Start project in background
        process = subprocess.Popen(
            [python_executable, str(script_path)],
            cwd=str(script_path.parent),
            env=project_env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW
            if sys.platform == "win32" else 0
        )

        processes.append(process)
        log_files.append(log_file)

        print(f"{project_name} backend started on port {port}; open it through /{slug}/")


def stop_background_projects():

    for process in processes:
        if process.poll() is None:
            process.terminate()

    for process in processes:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()

    for log_file in log_files:
        log_file.close()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/<project>", defaults={"path": ""}, methods=[
    "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"
])
@app.route("/<project>/", defaults={"path": ""}, methods=[
    "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"
])
@app.route("/<project>/<path:path>", methods=[
    "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"
])
def proxy_project(project, path):
    project_config = PROJECTS.get(project)
    if project_config is None:
        return jsonify({"error": "Project not found"}), 404

    _, _, port = project_config
    upstream_path = f"/{path}" if path else "/"
    upstream_url = f"http://127.0.0.1:{port}{upstream_path}"
    if request.query_string:
        upstream_url += f"?{request.query_string.decode('latin-1')}"

    hop_by_hop_headers = {
        "connection",
        "content-length",
        "host",
        "transfer-encoding",
        "accept-encoding"
    }
    forwarded_headers = {
        name: value
        for name, value in request.headers.items()
        if name.lower() not in hop_by_hop_headers
    }
    body = request.get_data() if request.method not in {"GET", "HEAD"} else None
    upstream_request = UpstreamRequest(
        upstream_url,
        data=body,
        headers=forwarded_headers,
        method=request.method
    )

    try:
        timeout = None if path == "video_feed" else 30
        upstream_response = urlopen(upstream_request, timeout=timeout)
    except HTTPError as error:
        upstream_response = error
    except URLError as error:
        print(f"Project service {project} is unavailable: {error}")
        return jsonify({"error": "Project service is unavailable"}), 502
    except TimeoutError as error:
        print(f"Project service {project} timed out: {error}")
        return jsonify({"error": "Project service timed out"}), 504

    response_headers = []
    for name, value in upstream_response.headers.items():
        if name.lower() in hop_by_hop_headers:
            continue
        if name.lower() == "location":
            upstream_origin = f"http://127.0.0.1:{port}"
            if value.startswith(upstream_origin):
                value = value[len(upstream_origin):]
            if value.startswith("/"):
                value = f"/{project}{value}"
        response_headers.append((name, value))

    content_type = upstream_response.headers.get("Content-Type", "")
    media_type = content_type.split(";", 1)[0].lower()
    if media_type in {
        "text/html",
        "text/css",
        "application/javascript",
        "text/javascript"
    }:
        content = upstream_response.read()
        upstream_response.close()
        content = re.sub(
            rb"""(["'`])/(?!/)""",
            lambda match: match.group(1) + f"/{project}/".encode("ascii"),
            content
        )
        return Response(
            content,
            status=upstream_response.getcode(),
            headers=response_headers
        )

    def stream_response():
        try:
            chunk = upstream_response.read(64 * 1024)
            while chunk:
                yield chunk
                chunk = upstream_response.read(64 * 1024)
        finally:
            upstream_response.close()

    return Response(
        stream_with_context(stream_response()),
        status=upstream_response.getcode(),
        headers=response_headers
    )


if __name__ == "__main__":

    start_background_projects()

    atexit.register(stop_background_projects)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False
    )
