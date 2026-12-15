import os, sys, subprocess, threading, time, secrets, uuid, shutil, json, zipfile, io
from pathlib import Path

for mod in ('flask', 'psutil', 'cryptography'):
    try:
        __import__(mod)
    except ImportError:
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', mod])

import psutil
import socket, urllib.request, ipaddress
from flask import Flask, request, session, jsonify, send_from_directory, abort, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent / 'hosted_projects'
ROOT.mkdir(exist_ok=True)
STATE = ROOT.parent / '.xns_password'
PROJ_PASS_FILE = ROOT.parent / '.xns_proj_passwords.json'
LOGDIR = ROOT.parent / '.xns_logs'
LOGDIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config.update(
    MAX_CONTENT_LENGTH=256 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax'
)

TASKS = {}
LOCK = threading.RLock()

STROM_LOGO_SVG = '''<svg width="38" height="38" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="xnsGrad" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34f5c5"/>
      <stop offset="55%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
  </defs>
  <polygon points="32,3 57,17.5 57,46.5 32,61 7,46.5 7,17.5" fill="rgba(52,245,197,0.09)" stroke="url(#xnsGrad)" stroke-width="2.6"/>
  <polygon points="32,11 49,21 49,43 32,53 15,43 15,21" fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="1"/>
  <path d="M22 22L42 42M42 22L22 42" stroke="url(#xnsGrad)" stroke-width="4.4" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="3.5" fill="#ffffff"/>
</svg>'''

def load_proj_passwords():
    if PROJ_PASS_FILE.exists():
        try:
            return json.loads(PROJ_PASS_FILE.read_text(encoding='utf8'))
        except Exception:
            return {}
    return {}

def save_proj_passwords(data_dict):
    PROJ_PASS_FILE.write_text(json.dumps(data_dict, indent=2), encoding='utf8')
    try:
        os.chmod(PROJ_PASS_FILE, 0o600)
    except Exception:
        pass

def project_exists(p):
    if not p or p in ('.', '..') or not all(c.isalnum() or c in '-_' for c in p):
        return False
    base = (ROOT / p).resolve()
    return base.is_relative_to(ROOT.resolve()) and base.is_dir() and (p in load_proj_passwords())

def path(project, name=''):
    if not project or project in ('.', '..') or not all(c.isalnum() or c in '-_' for c in project):
        abort(400, 'Invalid project name')
    p = ROOT / project
    q = (p / name).resolve()
    if not q.is_relative_to(p.resolve()) or not p.resolve().is_relative_to(ROOT.resolve()):
        abort(400, 'Invalid path')
    return q


def sanitize_zip_folder_name(raw_name):
    stem = Path(raw_name.replace('\\', '/')).name
    if stem.lower().endswith('.zip'):
        stem = stem[:-4]
    clean = ''.join(c if (c.isalnum() or c in '-_. ') else '_' for c in stem).strip(' .')
    if not clean or clean in ('.', '..'):
        clean = 'zip_bundle_' + secrets.token_hex(3)
    return clean + '.zip'

def safe_extract_zip(p, file_storage):
    raw = file_storage.read()
    if not raw:
        abort(400, 'Empty ZIP file')
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        abort(400, 'Invalid or corrupted ZIP archive')

    entries = [i for i in zf.infolist() if not i.is_dir()]
    if not entries:
        abort(400, 'ZIP archive contains no files')

    folder_name = sanitize_zip_folder_name(file_storage.filename or 'archive.zip')
    target_dir = path(p, folder_name)
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    parts_list = [Path(i.filename.replace('\\', '/')).parts for i in entries]
    valid_parts = [pts for pts in parts_list if pts and not any(x.startswith('.') or x == '__MACOSX' for x in pts)]
    strip_root = False
    if len(valid_parts) >= 1 and len(valid_parts[0]) > 1:
        top = valid_parts[0][0]
        if all(len(pts) > 1 and pts[0] == top for pts in valid_parts):
            strip_root = True

    extracted = 0
    for info in entries:
        rel_str = info.filename.replace('\\', '/')
        pts = Path(rel_str).parts
        if not pts or any(x in ('', '.', '..') or x.startswith('.') or x == '__MACOSX' for x in pts):
            continue
        if strip_root:
            pts = pts[1:]
            if not pts:
                continue
        clean_rel = folder_name + '/' + '/'.join(pts)
        dest = path(p, clean_rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as zsrc, open(dest, 'wb') as zout:
            shutil.copyfileobj(zsrc, zout)
        extracted += 1
    return extracted, folder_name



SYS_LIBS_MARKER = ROOT.parent / '.xns_syslibs_ok'
SYS_LIBS_CMD = (
    'apt-get update && apt-get install -y --no-install-recommends '
    'libpixman-1-0 libcairo2 libpango-1.0-0 libpangocairo-1.0-0 '
    'libjpeg62-turbo libgif7 librsvg2-2 ffmpeg'
)

def ensure_node_syslibs_bg():
    if os.name == 'nt' or SYS_LIBS_MARKER.exists():
        return
    if not shutil.which('apt-get'):
        return
    def _worker():
        try:
            r = subprocess.run(['/bin/sh', '-c', f'({SYS_LIBS_CMD}) && touch "{SYS_LIBS_MARKER}"'],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
            if r.returncode == 0:
                print('[XNS-SYSTEM] Native Node/Canvas/FFmpeg libraries ready!')
        except Exception as ex:
            print('[XNS-SYSTEM] Syslibs check:', ex)
    threading.Thread(target=_worker, daemon=True).start()

def resolve_smart_shell(p, cmd, req_cwd=''):
    proj_root = path(p)
    resolved_cwd = ''
    if req_cwd:
        cand = path(p, req_cwd)
        if cand.is_dir():
            resolved_cwd = req_cwd

    low = cmd.strip().lower()
    zip_dirs = [d for d in sorted(proj_root.iterdir()) if d.is_dir() and not d.name.startswith('.')]
    parts = cmd.strip().split()

    if not resolved_cwd:
        if len(parts) >= 2 and parts[0].lower() in ('node', 'nodejs', 'python', 'python3', 'py', 'bash', 'sh'):
            target_arg = parts[1].strip("'\"")
            if not (proj_root / target_arg).exists():
                for zd in zip_dirs:
                    if (zd / target_arg).is_file():
                        resolved_cwd = zd.name
                        break
                    for sub in zd.iterdir():
                        if sub.is_dir() and (sub / target_arg).is_file():
                            resolved_cwd = f"{zd.name}/{sub.name}"
                            break
                    if resolved_cwd:
                        break

        if not resolved_cwd and parts and parts[0].lower() in ('npm', 'npx', 'yarn', 'pnpm'):
            if not (proj_root / 'package.json').is_file():
                for zd in zip_dirs:
                    if (zd / 'package.json').is_file():
                        resolved_cwd = zd.name
                        break
                    for sub in zd.iterdir():
                        if sub.is_dir() and (sub / 'package.json').is_file():
                            resolved_cwd = f"{zd.name}/{sub.name}"
                            break
                    if resolved_cwd:
                        break

        if not resolved_cwd and 'requirements.txt' in low and not (proj_root / 'requirements.txt').is_file():
            for zd in zip_dirs:
                if (zd / 'requirements.txt').is_file():
                    resolved_cwd = zd.name
                    break

    target_dir = path(p, resolved_cwd) if resolved_cwd else proj_root
    if parts and parts[0].lower() in ('npm', 'node', 'nodejs'):
        prefix_steps = []
        if os.name != 'nt' and not SYS_LIBS_MARKER.exists() and shutil.which('apt-get'):
            prefix_steps.append(f'({SYS_LIBS_CMD}) && touch "{SYS_LIBS_MARKER}"')
        if not low.startswith('npm install') and not low.startswith('npm i '):
            if (target_dir / 'package.json').is_file() and not (target_dir / 'node_modules').exists():
                prefix_steps.append('npm install --no-audit --no-fund')
        if prefix_steps:
            cmd = ' && '.join(prefix_steps) + f' && {cmd}'

    return resolved_cwd, cmd

def auto_install_dependencies(p, rel_folder=''):
    base = path(p, rel_folder) if rel_folder else path(p)
    if not base.is_dir():
        return None
    cmds = []
    search_dirs = [base] + [d for d in sorted(base.iterdir()) if d.is_dir() and not d.name.startswith('.')]
    for d in search_dirs:
        rel_sub = str(d.relative_to(base)).replace('\\', '/')
        prefix = f'cd "{rel_sub}" && ' if rel_sub != '.' else ''
        if (d / 'package.json').is_file():
            cmds.append(f'({prefix}npm install --no-audit --no-fund)')
        if (d / 'requirements.txt').is_file():
            cmds.append(f'({prefix}"{sys.executable}" -m pip install -r requirements.txt)')
    if not cmds:
        return None
    full_cmd = ' && '.join(cmds)
    args = ['cmd.exe', '/d', '/c', full_cmd] if os.name == 'nt' else ['/bin/sh', '-c', full_cmd]
    label = f'Auto-Install ({rel_folder or p})'
    return launch(p, label, args, cwd_rel=rel_folder)

def clear_project_files(p):
    base = path(p)
    if not base.exists():
        return 0
    count = 0
    for item in list(base.iterdir()):
        if item.name.startswith('.'):
            continue
        if item.is_dir():
            shutil.rmtree(item)
            count += 1
        elif item.is_file() or item.is_symlink():
            item.unlink()
            count += 1
    return count

IGNORED_DIRS = {
    'node_modules', '__pycache__', '.git', '.npm', '.cache',
    '.venv', 'venv', 'env', '.pytest_cache', '.mypy_cache', '.next', '.nuxt'
}

def iter_clean_project_files(base_dir):
    results = []
    if not base_dir.is_dir():
        return results
    for root, dirs, files in os.walk(base_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith('.') and d not in IGNORED_DIRS)
        for fn in sorted(files):
            if fn.startswith('.') or fn.endswith('.pyc'):
                continue
            full = Path(root) / fn
            if full.is_symlink():
                continue
            try:
                sz = full.stat().st_size
                rel = str(full.relative_to(base_dir)).replace('\\', '/')
                results.append({'name': rel, 'size': sz})
            except OSError:
                continue
    return results

def list_project_files(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    return iter_clean_project_files(base)

def data():
    return request.get_json(silent=True) or {}

def check_project_access(p):
    if not project_exists(p):
        unlocked = session.get('unlocked_projects', [])
        if p in unlocked:
            unlocked.remove(p)
            session['unlocked_projects'] = unlocked
        abort(404, 'Project does not exist or has been deleted by Admin')
    if p in session.get('unlocked_projects', []):
        if request.method not in ('GET', 'HEAD') and request.headers.get('X-CSRF') != session.get('csrf'):
            abort(403, 'Invalid session token, refresh page')
        return True
    abort(401, 'Project password required')

@app.before_request
def guard():
    public_endpoints = ('index', 'login', 'shared_project_page', 'shared_project_auth', 'ping', 'serve_bg_media')
    if request.endpoint in public_endpoints:
        return
    if request.endpoint and request.endpoint.startswith('proj_'):
        p = request.view_args.get('p')
        check_project_access(p)
        return
    if not session.get('auth'):
        abort(401, 'Admin login required')
    if request.method not in ('GET', 'HEAD') and request.headers.get('X-CSRF') != session.get('csrf'):
        abort(403, 'Invalid request token')

@app.errorhandler(Exception)
def error(e):
    return jsonify(error=str(e)), getattr(e, 'code', 500) or 500

@app.get('/ping')
def ping():
    return jsonify(status='alive', ts=int(time.time())), 200

# ================= PROCESS & INTERACTIVE STDIN ENGINE =================
def launch(p, n, cmd=None, cwd_rel=''):
    proj_root = path(p)
    if not proj_root.is_dir():
        abort(404, 'Project missing')
    work_dir = path(p, cwd_rel) if cwd_rel else proj_root
    if not work_dir.is_dir():
        work_dir = proj_root
    is_file_run = (cmd is None)
    if cmd is None:
        f = path(p, n)
        if not f.is_file():
            abort(404, 'File missing')
        work_dir = f.parent
        ext = f.suffix.lower()
        if ext not in ('.py', '.js', '.sh'):
            abort(400, 'Unsupported runtime')
        if ext == '.js':
            steps = []
            if os.name != 'nt' and not SYS_LIBS_MARKER.exists() and shutil.which('apt-get'):
                steps.append(f'({SYS_LIBS_CMD}) && touch "{SYS_LIBS_MARKER}"')
            if (work_dir / 'package.json').is_file() and not (work_dir / 'node_modules').exists():
                steps.append('npm install --no-audit --no-fund')
            if steps:
                steps.append(f'node "{f.name}"')
                sh_cmd = ' && '.join(steps)
                cmd = ['cmd.exe', '/d', '/c', sh_cmd] if os.name == 'nt' else ['/bin/sh', '-c', sh_cmd]
        elif ext == '.py' and (work_dir / 'requirements.txt').is_file() and not (work_dir / '.deps_ok').exists():
            sh_cmd = f'"{sys.executable}" -m pip install -r requirements.txt && touch .deps_ok && "{sys.executable}" -u "{f.name}"'
            cmd = ['cmd.exe', '/d', '/c', sh_cmd] if os.name == 'nt' else ['/bin/sh', '-c', sh_cmd]
        else:
            runtime = {'.py': [sys.executable, '-u'], '.js': ['node'], '.sh': ['bash']}[ext]
            cmd = runtime + [str(f)]
    tid = uuid.uuid4().hex
    log = LOGDIR / (tid + '.log')
    out = log.open('ab', buffering=0)
    proc = subprocess.Popen(
        cmd,
        cwd=work_dir,
        stdout=out,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE,
        bufsize=0,
        env={**os.environ, 'PYTHONUNBUFFERED': '1', 'FORCE_COLOR': '0'}
    )
    with LOCK:
        TASKS[tid] = dict(
            proc=proc, out=out, project=p, file=n, cmd=cmd,
            log=log, start=time.time(), is_file=is_file_run, cwd_rel=cwd_rel
        )
    return tid

def send_stdin(t, text):
    proc = t['proc']
    if proc.poll() is not None:
        abort(400, 'Process stopped/exited — click Restart or Run first before sending input')
    if not proc.stdin:
        abort(400, 'Process stdin is closed')
    try:
        payload = (text + '\n').encode('utf8')
        proc.stdin.write(payload)
        proc.stdin.flush()
        t['out'].write(f'> {text}\n'.encode('utf8'))
    except Exception as ex:
        abort(400, f'Failed to send input: {ex}')

def stop(t):
    proc = t['proc']
    if proc.poll() is None:
        try:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
            for x in children:
                x.terminate()
            parent.terminate()
            _, alive = psutil.wait_procs(children + [parent], timeout=2)
            for x in alive:
                x.kill()
        except psutil.NoSuchProcess:
            pass
    try:
        if t.get('out') and not t['out'].closed:
            t['out'].close()
    except Exception:
        pass

# ================= ADMIN ROUTES =================
@app.post('/login')
def login():
    if not STATE.exists() or not check_password_hash(STATE.read_text(), str(data().get('password', ''))):
        return jsonify(error='Wrong admin password'), 401
    unlocked = session.get('unlocked_projects', [])
    session.clear()
    session['auth'] = True
    session['unlocked_projects'] = unlocked
    session['csrf'] = secrets.token_hex(24)
    return jsonify(csrf=session['csrf'])

@app.get('/api/projects')
def projects():
    return jsonify(sorted(p.name for p in ROOT.iterdir() if p.is_dir() and not p.is_symlink()))

@app.post('/api/projects')
def create():
    d = data()
    name = str(d.get('name', '')).strip()
    pwd = str(d.get('password', '')).strip()
    if not pwd:
        abort(400, 'Project password is required')
    p = path(name)
    if p.exists():
        abort(400, 'Project already exists')
    p.mkdir(exist_ok=True)
    passwords = load_proj_passwords()
    passwords[name] = generate_password_hash(pwd)
    save_proj_passwords(passwords)
    return jsonify(ok=True)

@app.delete('/api/projects/<p>')
def delete_project(p):
    with LOCK:
        for tid, t in list(TASKS.items()):
            if t['project'] == p:
                stop(t)
                try:
                    t['log'].unlink(missing_ok=True)
                except Exception:
                    pass
                del TASKS[tid]
    target = path(p)
    if target.exists():
        shutil.rmtree(target)
    passwords = load_proj_passwords()
    if p in passwords:
        del passwords[p]
        save_proj_passwords(passwords)
    return jsonify(ok=True)

@app.route('/api/files/<p>', methods=['GET', 'POST', 'DELETE'])
def files(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    if request.method == 'DELETE':
        clear_project_files(p)
        return jsonify(ok=True, files=[])
    if request.method == 'POST':
        saved_names = []
        for f in request.files.getlist('files'):
            if not f.filename:
                continue
            fname = Path(f.filename.replace('\\', '/')).name
            dest = path(p, fname)
            f.save(dest)
            saved_names.append(fname)
        if any(x in ('package.json', 'requirements.txt') for x in saved_names):
            auto_install_dependencies(p, '')
    return jsonify(list_project_files(p))

@app.post('/api/upload-zip/<p>')
def upload_zip(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    zf = request.files.get('zipfile')
    if not zf or not zf.filename:
        abort(400, 'Select a .zip file first')
    extracted, folder_name = safe_extract_zip(p, zf)
    install_tid = auto_install_dependencies(p, folder_name)
    return jsonify(ok=True, extracted=extracted, folder=folder_name, install_tid=install_tid, files=list_project_files(p))

@app.route('/api/file/<p>/<path:n>', methods=['GET', 'POST', 'DELETE'])
def file(p, n):
    f = path(p, n)
    if request.method == 'POST':
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(data()['content'], encoding='utf8')
    elif request.method == 'DELETE':
        if f.is_dir():
            shutil.rmtree(f)
        elif f.exists() or f.is_symlink():
            f.unlink()
    else:
        return jsonify(content=f.read_text(encoding='utf8'))
    return jsonify(ok=True)

@app.get('/download/<p>/<path:n>')
def download(p, n):
    return send_from_directory(path(p), str(path(p, n).relative_to(path(p))), as_attachment=True)

@app.get('/hosted/<p>/<path:n>')
def hosted(p, n):
    r = send_from_directory(path(p), str(path(p, n).relative_to(path(p))))
    r.headers['Content-Security-Policy'] = "sandbox allow-scripts allow-forms allow-same-origin; default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;"
    return r

@app.post('/api/run')
def run():
    d = data()
    return jsonify(id=launch(d['project'], d['file']))

@app.post('/api/terminal')
def terminal():
    d = data()
    cmd = str(d.get('cmd', '')).strip()
    if not cmd:
        abort(400, 'Empty command')
    req_cwd = str(d.get('cwd', '')).strip()
    cwd_rel, final_cmd = resolve_smart_shell(d['project'], cmd, req_cwd)
    args = ['cmd.exe', '/d', '/c', final_cmd] if os.name == 'nt' else ['/bin/sh', '-c', final_cmd]
    prefix_lbl = f'[{cwd_rel}] ' if cwd_rel else ''
    return jsonify(id=launch(d['project'], f'{prefix_lbl}Terminal: {final_cmd}', args, cwd_rel=cwd_rel))

@app.post('/api/task/<tid>/input')
def task_input(tid):
    if tid not in TASKS:
        abort(404, 'Task not found')
    txt = str(data().get('input', ''))
    send_stdin(TASKS[tid], txt)
    return jsonify(ok=True)

@app.post('/api/task/<tid>/<action>')
def task(tid, action):
    if tid not in TASKS:
        abort(404, 'Task not found')
    t = TASKS[tid]
    stop(t)
    if action == 'restart':
        return jsonify(id=launch(t['project'], t['file'], None if t.get('is_file') else t['cmd'], t.get('cwd_rel', '')))
    if action == 'delete':
        with LOCK:
            try:
                t['log'].unlink(missing_ok=True)
            except Exception:
                pass
            TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.delete('/api/tasks/<p>')
def clear_admin_tasks(p):
    with LOCK:
        for tid, t in list(TASKS.items()):
            if t['project'] == p:
                stop(t)
                try:
                    t['log'].unlink(missing_ok=True)
                except Exception:
                    pass
                TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.get('/api/log/<tid>')
def logs(tid):
    if tid not in TASKS:
        abort(404, 'Log not found')
    t = TASKS[tid]
    with t['log'].open('rb') as f:
        f.seek(max(0, f.seek(0, 2) - 65536))
        return jsonify(
            log=f.read().decode('utf8', 'replace'),
            running=(t['proc'].poll() is None)
        )

@app.get('/api/status')
def status():
    rows = []
    now = time.time()
    for tid, t in list(TASKS.items()):
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        rows.append(dict(
            id=tid, project=t['project'], file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start']), is_file=bool(t.get('is_file'))
        ))
    return jsonify(
        cpu=psutil.cpu_percent(),
        ram=psutil.virtual_memory().percent,
        disk=psutil.disk_usage(str(ROOT)).percent,
        tasks=rows
    )

@app.get('/api/all_stats')
def all_stats():
    now = time.time()
    all_tasks = []
    for tid, t in list(TASKS.items()):
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        all_tasks.append(dict(
            id=tid, project=t['project'], file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start']),
            started_at=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t['start'])),
            is_file=bool(t.get('is_file'))
        ))

    proj_list = []
    for p_dir in sorted(ROOT.iterdir()):
        if not p_dir.is_dir() or p_dir.is_symlink():
            continue
        pname = p_dir.name
        p_files = iter_clean_project_files(p_dir)
        p_tasks = [tk for tk in all_tasks if tk['project'] == pname]
        running_tasks = [tk for tk in p_tasks if tk['running']]
        total_ram = round(sum(tk['ram'] for tk in running_tasks), 1)
        proj_list.append(dict(
            name=pname,
            file_count=len(p_files),
            files=p_files,
            tasks=p_tasks,
            running_count=len(running_tasks),
            total_ram=total_ram
        ))

    return jsonify(
        cpu=psutil.cpu_percent(),
        ram=psutil.virtual_memory().percent,
        disk=psutil.disk_usage(str(ROOT)).percent,
        total_projects=len(proj_list),
        active_users=sum(1 for x in proj_list if x['running_count'] > 0),
        total_running=sum(x['running_count'] for x in proj_list),
        projects=proj_list
    )

# ================= ASSIGNED PROJECT CLIENT ROUTES (/p/<p>) =================
@app.get('/p/<p>')
def shared_project_page(p):
    if not project_exists(p):
        return render_template_string(REVOKED_HTML, logo=STROM_LOGO_SVG), 404
    if p in session.get('unlocked_projects', []):
        if not session.get('csrf'):
            session['csrf'] = secrets.token_hex(24)
        return render_template_string(CLIENT_PANEL_HTML, project=p, csrf=session['csrf'], logo=STROM_LOGO_SVG)
    return render_template_string(SHARED_LOGIN_HTML, project=p, logo=STROM_LOGO_SVG)

@app.post('/p/<p>/unlock')
def shared_project_auth(p):
    if not project_exists(p):
        return jsonify(error='Project not found or deleted'), 404
    pwd = str(data().get('password', ''))
    passwords = load_proj_passwords()
    hashed = passwords.get(p)
    if not hashed or not check_password_hash(hashed, pwd):
        return jsonify(error='Wrong project password'), 401
    unlocked = session.get('unlocked_projects', [])
    if p not in unlocked:
        unlocked.append(p)
    session['unlocked_projects'] = unlocked
    if not session.get('csrf'):
        session['csrf'] = secrets.token_hex(24)
    return jsonify(ok=True, csrf=session['csrf'])

@app.post('/p/<p>/logout')
def proj_logout(p):
    unlocked = session.get('unlocked_projects', [])
    if p in unlocked:
        unlocked.remove(p)
        session['unlocked_projects'] = unlocked
    return jsonify(ok=True)

@app.route('/p/<p>/api/files', methods=['GET', 'POST', 'DELETE'])
def proj_files(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    if request.method == 'DELETE':
        clear_project_files(p)
        return jsonify(ok=True, files=[])
    if request.method == 'POST':
        saved_names = []
        for f in request.files.getlist('files'):
            if not f.filename:
                continue
            fname = Path(f.filename.replace('\\', '/')).name
            dest = path(p, fname)
            f.save(dest)
            saved_names.append(fname)
        if any(x in ('package.json', 'requirements.txt') for x in saved_names):
            auto_install_dependencies(p, '')
    return jsonify(list_project_files(p))

@app.post('/p/<p>/api/upload-zip')
def proj_upload_zip(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    zf = request.files.get('zipfile')
    if not zf or not zf.filename:
        abort(400, 'Select a .zip file first')
    extracted, folder_name = safe_extract_zip(p, zf)
    install_tid = auto_install_dependencies(p, folder_name)
    return jsonify(ok=True, extracted=extracted, folder=folder_name, install_tid=install_tid, files=list_project_files(p))

@app.route('/p/<p>/api/file/<path:n>', methods=['GET', 'POST', 'DELETE'])
def proj_file(p, n):
    f = path(p, n)
    if request.method == 'POST':
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(data()['content'], encoding='utf8')
    elif request.method == 'DELETE':
        if f.is_dir():
            shutil.rmtree(f)
        elif f.exists() or f.is_symlink():
            f.unlink()
    else:
        return jsonify(content=f.read_text(encoding='utf8'))
    return jsonify(ok=True)

@app.get('/p/<p>/download/<path:n>')
def proj_download(p, n):
    return send_from_directory(path(p), str(path(p, n).relative_to(path(p))), as_attachment=True)

@app.get('/p/<p>/hosted/<path:n>')
def proj_hosted(p, n):
    r = send_from_directory(path(p), str(path(p, n).relative_to(path(p))))
    r.headers['Content-Security-Policy'] = "sandbox allow-scripts allow-forms allow-same-origin; default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;"
    return r

@app.post('/p/<p>/api/run')
def proj_run(p):
    d = data()
    return jsonify(id=launch(p, d['file']))

@app.post('/p/<p>/api/terminal')
def proj_terminal(p):
    d = data()
    cmd = str(d.get('cmd', '')).strip()
    if not cmd:
        abort(400, 'Empty command')
    req_cwd = str(d.get('cwd', '')).strip()
    cwd_rel, final_cmd = resolve_smart_shell(p, cmd, req_cwd)
    args = ['cmd.exe', '/d', '/c', final_cmd] if os.name == 'nt' else ['/bin/sh', '-c', final_cmd]
    prefix_lbl = f'[{cwd_rel}] ' if cwd_rel else ''
    return jsonify(id=launch(p, f'{prefix_lbl}Terminal: {final_cmd}', args, cwd_rel=cwd_rel))

@app.post('/p/<p>/api/task/<tid>/input')
def proj_task_input(p, tid):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Task not found')
    txt = str(data().get('input', ''))
    send_stdin(TASKS[tid], txt)
    return jsonify(ok=True)

@app.post('/p/<p>/api/task/<tid>/<action>')
def proj_task(p, tid, action):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Task not found')
    t = TASKS[tid]
    stop(t)
    if action == 'restart':
        return jsonify(id=launch(t['project'], t['file'], None if t.get('is_file') else t['cmd'], t.get('cwd_rel', '')))
    if action == 'delete':
        with LOCK:
            try:
                t['log'].unlink(missing_ok=True)
            except Exception:
                pass
            TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.delete('/p/<p>/api/tasks')
def proj_clear_tasks(p):
    with LOCK:
        for tid, t in list(TASKS.items()):
            if t['project'] == p:
                stop(t)
                try:
                    t['log'].unlink(missing_ok=True)
                except Exception:
                    pass
                TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.get('/p/<p>/api/log/<tid>')
def proj_logs(p, tid):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Log not found')
    t = TASKS[tid]
    with t['log'].open('rb') as f:
        f.seek(max(0, f.seek(0, 2) - 65536))
        return jsonify(
            log=f.read().decode('utf8', 'replace'),
            running=(t['proc'].poll() is None)
        )

@app.get('/p/<p>/api/status')
def proj_status(p):
    rows = []
    now = time.time()
    for tid, t in list(TASKS.items()):
        if t['project'] != p:
            continue
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        rows.append(dict(
            id=tid, file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start'])
        ))
    return jsonify(tasks=rows)

@app.get('/')
def index():
    return render_template_string(HTML, csrf=session.get('csrf', ''), logo=STROM_LOGO_SVG)

@app.get('/<path:media_file>')
def serve_bg_media(media_file):
    if media_file not in ('1.mp4', '2.mp4'):
        abort(404)
    media_path = ROOT.parent / media_file
    if not media_path.is_file():
        abort(404)
    return send_from_directory(str(ROOT.parent), media_file)


# ================= NEXT-GEN ULTRA-GLASS UI (ZERO-LAG) =================
BASE_CSS = r'''
  :root{
    --bg:#03060e;
    --glass:linear-gradient(155deg, rgba(15,28,48,0.88), rgba(7,14,26,0.94));
    --glass-sub:rgba(5,11,21,0.82);
    --border:rgba(52,245,197,0.22);
    --border-bright:rgba(52,245,197,0.55);
    --accent:#34f5c5;
    --accent2:#38bdf8;
    --purple:#a855f7;
    --danger:#ff6b81;
    --warn:#fbbf24;
    --text:#f0f9ff;
    --muted:#8baac4;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{
    margin:0;min-height:100vh;color:var(--text);
    font:14px/1.5 'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
    background-color:#03060e;
    background-image:
      radial-gradient(circle at 12% 8%, rgba(56,189,248,0.18) 0%, transparent 42%),
      radial-gradient(circle at 88% 85%, rgba(52,245,197,0.15) 0%, transparent 45%),
      radial-gradient(circle at 50% 45%, rgba(168,85,247,0.11) 0%, transparent 55%);
    overflow-x:hidden;
    position:relative;
    -webkit-font-smoothing:antialiased;
    text-rendering:optimizeSpeed;
  }

  /* 120FPS Hardware-Accelerated Foggy XNS Watermark */
  .xns-fog-bg{
    position:fixed;inset:0;z-index:0;pointer-events:none;user-select:none;
    overflow:hidden;display:flex;flex-direction:column;justify-content:space-around;align-items:center;
    contain:strict;will-change:transform;transform:translate3d(0,0,0);
  }
  .xns-fog-row{
    white-space:nowrap;font-weight:900;letter-spacing:0.28em;
    font-size:clamp(68px, 16vw, 180px);line-height:1;
    color:rgba(180,235,255,0.03);
    text-shadow:0 0 32px rgba(52,245,197,0.08);
    transform:rotate(-8deg) translate3d(0,0,0);
  }
  .xns-fog-row.alt{
    color:rgba(168,85,247,0.026);
    text-shadow:0 0 36px rgba(168,85,247,0.08);
    transform:rotate(-8deg) translate3d(6%,0,0);
  }
  .xns-fog-mist{
    position:fixed;inset:0;z-index:0;pointer-events:none;
    background:radial-gradient(ellipse at 50% 45%, rgba(52,245,197,0.045) 0%, transparent 68%);
    contain:strict;transform:translate3d(0,0,0);
  }
  header, main, section, .grid, .box, .modal-bg, .xns-footer{position:relative;z-index:1}
  .modal-bg{z-index:999}

  .glass-card{
    background:var(--glass);
    border:1px solid var(--border);
    border-top-color:rgba(255,255,255,0.16);
    border-left-color:rgba(255,255,255,0.11);
    border-radius:18px;
    box-shadow:0 12px 28px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.10);
    contain:content;
  }

  header{
    margin:12px;padding:15px 20px;
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;
  }
  .brand{display:flex;align-items:center;gap:12px}
  .brand h1{
    margin:0;font-size:21px;letter-spacing:1.6px;font-weight:900;
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .brand .sub{font-size:11.5px;color:var(--muted);letter-spacing:0.4px;font-weight:600}
  .xns-crown{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;
    font-size:10px;font-weight:800;letter-spacing:1.1px;text-transform:uppercase;
    background:linear-gradient(90deg,rgba(52,245,197,0.16),rgba(168,85,247,0.16));
    border:1px solid rgba(52,245,197,0.38);color:#9bfbe2;margin-left:6px;vertical-align:middle;
  }

  .meters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .meter{
    background:rgba(5,10,18,0.9);border:1px solid rgba(52,245,197,0.22);
    border-radius:12px;padding:6px 11px;min-width:82px;
  }
  .meter-top{display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#b8f9e6;margin-bottom:4px}
  .meter-bar{height:4px;border-radius:99px;background:rgba(255,255,255,0.08);overflow:hidden}
  .meter-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#34f5c5,#38bdf8);transition:width .25s linear}

  .pill{
    padding:6px 13px;border-radius:999px;font-size:12px;font-weight:700;
    background:rgba(52,245,197,0.12);border:1px solid rgba(52,245,197,0.32);color:#9bfbe2;
  }
  .fps-pill{
    padding:5px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:0.5px;
    background:rgba(56,189,248,0.13);border:1px solid rgba(56,189,248,0.35);color:#7dd3fc;
    font-variant-numeric:tabular-nums;
  }
  .badge-live{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:700;background:rgba(52,245,197,0.14);color:#34f5c5;border:1px solid rgba(52,245,197,0.35);
  }
  .badge-idle{
    display:inline-block;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:600;background:rgba(255,255,255,0.06);color:var(--muted);
  }

  section{padding:16px;margin:12px}
  h2{
    margin:0 0 11px;font-size:11.5px;text-transform:uppercase;letter-spacing:1.3px;
    color:var(--accent);display:flex;align-items:center;gap:8px;font-weight:800;
  }
  h2::before{content:'';width:6px;height:6px;border-radius:50%;background:var(--accent);box-shadow:0 0 8px var(--accent)}

  input,textarea{
    font:inherit;background:var(--glass-sub);color:#f0f9ff;
    border:1px solid rgba(120,175,215,0.26);border-radius:12px;
    padding:10px 13px;margin:3px 0;outline:none;
  }
  input:focus,textarea:focus{border-color:var(--accent)}
  button{
    font:inherit;font-weight:600;font-size:12.5px;cursor:pointer;
    background:rgba(52,245,197,0.12);color:#85f7d7;
    border:1px solid rgba(52,245,197,0.32);border-radius:11px;
    padding:8px 13px;margin:2px;
    transition:transform .06s cubic-bezier(.2,.8,.2,1);
    will-change:transform;
  }
  button:active{transform:scale3d(0.96,0.96,1)}
  button.primary{
    background:linear-gradient(135deg,#34f5c5,#29b6f6);color:#031219;border:none;font-weight:700;
  }
  button.danger{
    background:rgba(255,107,129,0.14);color:#ff94a4;border-color:rgba(255,107,129,0.34);
  }
  button.share{
    background:rgba(56,189,248,0.14);color:#7dd3fc;border-color:rgba(56,189,248,0.36);
  }
  button.purple{
    background:rgba(168,85,247,0.16);color:#d8b4fe;border-color:rgba(168,85,247,0.4);
  }
  button.warn{
    background:rgba(251,191,36,0.14);color:#fde68a;border-color:rgba(251,191,36,0.38);
  }

  .term-wrap{
    background:#03070e;border:1px solid rgba(52,245,197,0.3);
    border-radius:14px;overflow:hidden;box-shadow:inset 0 2px 10px rgba(0,0,0,0.65);
  }
  .term-head{
    background:rgba(14,24,40,0.95);padding:8px 13px;
    border-bottom:1px solid rgba(255,255,255,0.08);
    display:flex;align-items:center;justify-content:space-between;gap:8px;
    font-size:11.5px;color:var(--muted);
  }
  .dots{display:flex;gap:5px}
  .dots i{width:9px;height:9px;border-radius:50%;display:inline-block}
  .term-wrap pre{
    margin:0;border:none;border-radius:0;background:transparent;
    height:245px;padding:13px;color:#d6eeff;
  }
  .stdin-bar{
    display:flex;align-items:center;gap:6px;padding:8px 10px;
    background:rgba(9,17,29,0.98);border-top:1px solid rgba(52,245,197,0.24);
  }
  .stdin-prompt{color:var(--accent);font-family:monospace;font-weight:800;font-size:14px;padding-left:4px}
  .stdin-bar input{
    flex:1;margin:0;border:none;background:transparent;padding:7px 8px;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:13px;color:#fff;
  }
  .stdin-bar input:focus{box-shadow:none}

  textarea,pre{
    width:100%;background:#03070e;border:1px solid rgba(120,175,215,0.22);
    border-radius:12px;padding:13px;white-space:pre-wrap;overflow:auto;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:12.5px;color:#cde6f7;
  }
  textarea{min-height:230px;margin-top:8px}
  [hidden]{display:none!important}

  .line{
    display:flex;flex-direction:column;align-items:stretch;gap:8px;
    background:rgba(8,15,28,0.78);
    border:1px solid rgba(255,255,255,0.08);
    border-radius:14px;padding:11px 13px;margin-top:8px;
    contain:layout style;
  }
  .line.active{border-color:var(--accent);background:rgba(13,29,46,0.94)}
  .line span{
    display:block;width:100%;overflow-wrap:anywhere;word-break:break-word;
    font-weight:600;font-size:13px;color:#e6f6ff;line-height:1.4;
  }
  .line-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .line-btns button{margin:0;padding:6px 11px;font-size:12px}

  .file-toolbar{
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
    margin-top:10px;padding:8px 12px;border-radius:13px;
    background:rgba(7,14,26,0.76);border:1px solid rgba(130,225,255,0.16);
  }
  .file-toolbar-info{font-size:12px;color:var(--muted);font-weight:600}
  .file-toolbar-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .row-inputs{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .row-inputs input{flex:1;min-width:130px}

  .zip-crumb{
    display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
    margin-top:8px;padding:9px 13px;border-radius:13px;
    background:linear-gradient(135deg, rgba(56,189,248,0.18), rgba(168,85,247,0.16));
    border:1px solid rgba(56,189,248,0.4);
  }
  .zip-crumb-path{font-size:12.5px;font-weight:700;color:#bae6fd;display:flex;align-items:center;gap:6px}
  .line.zip-folder{
    background:linear-gradient(135deg, rgba(16,32,58,0.84), rgba(11,22,42,0.9));
    border-color:rgba(56,189,248,0.36);
  }
  .zip-tag{
    display:inline-block;padding:2px 8px;border-radius:99px;font-size:10.5px;font-weight:700;
    background:rgba(56,189,248,0.18);color:#7dd3fc;border:1px solid rgba(56,189,248,0.38);
    margin-left:6px;vertical-align:middle;
  }

  .xns-footer{
    text-align:center;padding:14px 12px 22px;font-size:11.5px;font-weight:700;
    letter-spacing:1.4px;text-transform:uppercase;color:rgba(155,251,226,0.55);
  }
  .xns-footer b{
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }

  #toast{
    position:fixed;bottom:18px;right:18px;z-index:9999;
    padding:11px 16px;border-radius:12px;font-size:13px;font-weight:600;
    background:#0c1624;border:1px solid var(--accent);color:#fff;
    box-shadow:0 10px 25px rgba(0,0,0,0.6);
    transform:translate3d(0,80px,0);opacity:0;
    transition:transform .16s cubic-bezier(.2,.8,.2,1), opacity .16s linear;
    pointer-events:none;will-change:transform,opacity;
  }
  #toast.show{transform:translate3d(0,0,0);opacity:1}
'''

REVOKED_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>STROM HOST // ADMIN</title>
<style>
  :root{
    --base:#061611;--glow:#205747;--edge:#a0f5cf;--surface:#16382e;
    --accent:var(--edge);--accent2:#38bdf8;--purple:#a855f7;--muted:#b7cfc7;--text:#f5f8ff;
    --danger:#ff6b81;--warn:#fbbf24;--opacity:.59;--blur:14px;--speed:1;
    color-scheme:dark;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html{width:100%;overflow-x:hidden;scroll-padding-top:64px;scroll-padding-bottom:96px}
  body{
    margin:0;min-height:100vh;width:100%;max-width:1600px;margin-inline:auto;
    color:var(--text);font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
    background:radial-gradient(ellipse at 10% 0%,var(--glow),transparent 58%),var(--base);
    padding-bottom:calc(104px + env(safe-area-inset-bottom));
    overflow-x:hidden;-webkit-font-smoothing:antialiased;
  }
  body.locked-screen{
    background:transparent!important;
    min-height:100dvh;display:grid;place-items:center;padding:16px;
  }
  body.unlocked{
    background:transparent!important;
  }

  /* Hide top bar, island & bottom nav while on lockscreen */
  body.locked-screen #v5island,
  body.locked-screen header.glass-card,
  body.locked-screen #v5nav{
    display:none!important;
  }

  /* Dual Video Layers: 1.mp4 (Lock) -> smooth blend -> 2.mp4 (Unlocked) */
  #bgVideoStage{
    position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden;
    background:radial-gradient(ellipse at 10% 0%,var(--glow),transparent 58%),var(--base);
  }
  .bg-video-layer{
    position:absolute;inset:0;width:100%;height:100%;object-fit:cover;
    transition:opacity calc(1.25s / var(--speed,1)) cubic-bezier(.22,.8,.36,1);
    will-change:opacity;
  }
  #lockVideo{opacity:1;filter:brightness(.58) saturate(1.15)}
  #unlockVideo{opacity:0;filter:brightness(.48) saturate(1.15)}
  body.unlocked #lockVideo{opacity:0}
  body.unlocked #unlockVideo{opacity:1}
  #bgVideoStage::after{
    content:'';position:fixed;inset:0;pointer-events:none;
    background:linear-gradient(180deg,rgba(4,12,10,.32),rgba(4,12,10,.76));
  }

  .glass-card{
    position:relative;z-index:2;
    border-radius:26px;
    border:1px solid color-mix(in srgb,var(--edge) 35%,transparent);
    border-top-color:#ffffff80;
    background:linear-gradient(145deg,#ffffff16,transparent 48%),color-mix(in srgb,var(--surface) calc(var(--opacity)*100%),transparent);
    box-shadow:inset 0 1px 2px #ffffff55,0 8px 22px #0004;
  }
  header.glass-card{
    margin:12px;padding:16px 20px;display:flex;flex-wrap:wrap;
    align-items:center;justify-content:space-between;gap:14px;
  }
  .brand{display:flex;align-items:center;gap:12px;min-width:0;flex:1 1 260px}
  .brand h1{
    margin:0;font-size:clamp(20px,4.5vw,25px);font-weight:800;letter-spacing:-.4px;
    background:linear-gradient(100deg,#fff,var(--edge));-webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .brand .sub{font-size:11.5px;color:var(--muted);overflow-wrap:anywhere}
  .strom-crown{
    display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;
    font-size:10px;font-weight:800;letter-spacing:.9px;color:var(--edge);
    background:#ffffff0d;border:1px solid #ffffff30;vertical-align:middle;margin-left:6px;
  }
  .meters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .meter{
    background:linear-gradient(145deg,#ffffff12,#00000025);
    border:1px solid #ffffff22;border-radius:16px;padding:7px 11px;min-width:86px;flex:1;
  }
  .meter-top{display:flex;justify-content:space-between;font-size:11.5px;font-weight:700;color:var(--edge);margin-bottom:4px}
  .meter-bar{height:4px;border-radius:99px;background:#ffffff14;overflow:hidden}
  .meter-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,var(--glow),var(--edge));transition:width .25s linear}
  .fps-pill{
    padding:6px 11px;border-radius:999px;font-size:11px;font-weight:800;
    color:var(--edge);background:#ffffff0d;border:1px solid #ffffff30;font-variant-numeric:tabular-nums;
  }
  .badge-live{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:700;background:rgba(160,245,207,0.14);color:var(--edge);border:1px solid rgba(160,245,207,0.35);
  }
  .badge-idle{
    display:inline-block;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:600;background:rgba(255,255,255,0.08);color:var(--muted);
  }

  section{margin:12px;padding:18px}
  h2{
    margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:.9px;
    color:#e9f7f0;display:flex;align-items:center;gap:8px;font-weight:800;
  }
  h2::before{content:'';width:6px;height:6px;border-radius:50%;background:var(--edge)}
  input,textarea,select{
    font:inherit;font-size:15px;color:var(--text);background:#0006;
    border:1px solid #ffffff30;border-radius:14px;padding:10px 13px;outline:none;max-width:100%;
  }
  input:focus,textarea:focus,select:focus{border-color:var(--edge)}
  button{
    font:inherit;font-size:13px;font-weight:650;cursor:pointer;min-height:38px;
    padding:8px 14px;margin:2px;border-radius:999px;
    border:1px solid #ffffff40;border-top-color:#ffffff85;
    background:linear-gradient(155deg,#ffffff28,#ffffff08);color:#edf9f5;
    transition:transform calc(.32s / var(--speed,1)) cubic-bezier(.18,1.45,.35,1);
    touch-action:manipulation;
  }
  button.primary{background:linear-gradient(145deg,#f1fff8,var(--edge));color:#09251b;border-color:#ffffffa0;font-weight:750}
  button.danger{color:#ffc0cb}
  button.share{color:#bae6fd}
  button.purple{color:#e9d5ff}
  button.warn{color:#fde68a}
  button:active{transform:scale(1.05,.92)}

  main{position:relative;z-index:2;display:grid;grid-template-columns:minmax(280px,360px) minmax(0,1fr);align-items:start}
  @media(max-width:880px){main{display:block}}
  #auth{width:min(100%,420px);margin:0 auto;text-align:center;padding:28px 22px}
  #auth input,#auth button{width:100%;margin-top:10px}
  .row-inputs{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .row-inputs input{flex:1;min-width:130px}

  .line{
    display:flex;flex-direction:column;gap:8px;margin-top:8px;padding:11px 13px;
    border-radius:18px;background:linear-gradient(145deg,#ffffff12,#00000025);border:1px solid #ffffff20;
  }
  .line.active{border-color:var(--edge)}
  .line span{overflow-wrap:anywhere;font-weight:600}
  .line-btns{display:flex;flex-wrap:wrap;gap:6px}
  .line-btns button{margin:0;padding:6px 11px;font-size:12px;min-height:34px}

  .file-toolbar{
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
    margin-top:10px;padding:8px 12px;border-radius:16px;
    background:rgba(0,0,0,0.28);border:1px solid #ffffff20;
  }
  .file-toolbar-info{font-size:12px;color:var(--muted);font-weight:600}
  .file-toolbar-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}

  .zip-crumb{
    display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
    margin-top:8px;padding:9px 13px;border-radius:16px;
    background:rgba(56,189,248,0.16);border:1px solid rgba(56,189,248,0.38);
  }
  .zip-crumb-path{font-size:12.5px;font-weight:700;color:#bae6fd;display:flex;align-items:center;gap:6px}
  .line.zip-folder{border-color:rgba(56,189,248,0.38)}
  .zip-tag{
    display:inline-block;padding:2px 8px;border-radius:99px;font-size:10.5px;font-weight:700;
    background:rgba(56,189,248,0.18);color:#7dd3fc;border:1px solid rgba(56,189,248,0.38);margin-left:6px;
  }

  .v7summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:12px 0}
  .v7summary div{padding:10px;border:1px solid #ffffff25;border-radius:15px;background:#ffffff08;text-align:center}
  .v7summary small{display:block;color:var(--muted);font-size:11px}
  .v7summary b{font-size:18px;color:var(--edge)}
  .v7tools{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
  .v7tools input{flex:1 1 150px}
  .v7filtered{display:none!important}
  .v7compact .line{padding:8px;gap:5px}

  .term-wrap{background:#03070e;border:1px solid #ffffff30;border-radius:20px;overflow:hidden}
  .term-head,.stdin-bar{padding:8px 12px;background:var(--surface);display:flex;align-items:center;gap:8px}
  .term-head{justify-content:space-between;font-size:12px;color:var(--muted)}
  .dots{display:flex;gap:5px}
  .dots i{width:9px;height:9px;border-radius:50%;display:inline-block}
  .stdin-bar{border-top:1px solid #ffffff25}
  .stdin-bar input{flex:1;border:none;background:transparent;padding:6px;font-family:monospace}
  pre{margin:0;padding:13px;height:230px;overflow:auto;font-family:monospace;font-size:12.5px;color:#b5f5ce;white-space:pre-wrap;overflow-wrap:anywhere}
  textarea{width:100%;min-height:200px;margin-top:8px;font-family:monospace}
  [hidden]{display:none!important}

  #v5island{
    position:relative;z-index:2;display:block;margin:10px auto;padding:8px 16px;
    border-radius:40px;background:#050a08;border:1px solid #ffffff30;color:#e9fff5;cursor:pointer;
  }
  #v5island span{color:var(--edge)}
  #v5nav{
    position:fixed;z-index:30;bottom:max(12px,env(safe-area-inset-bottom));left:50%;
    transform:translateX(-50%);width:min(calc(100% - 20px),520px);display:flex;
    padding:5px;border-radius:40px;background:var(--surface);border:1px solid #ffffff55;
  }
  #v5nav button{flex:1;z-index:1;background:none;border:0;margin:0;padding:9px 2px;font-size:11px}
  #v5bubble{
    position:absolute;left:5px;top:5px;bottom:5px;width:calc((100% - 10px)/5);
    border-radius:40px;background:linear-gradient(145deg,#ffffff40,#ffffff10);
    border:1px solid #ffffff65;pointer-events:none;transition:transform .35s cubic-bezier(.2,1.3,.3,1);
  }

  .modal-bg{
    position:fixed;inset:0;z-index:999;background:#000a;
    backdrop-filter:blur(var(--blur));-webkit-backdrop-filter:blur(var(--blur));
    display:flex;align-items:center;justify-content:center;padding:14px;overflow-y:auto;
  }
  .modal-card{width:min(100%,460px);max-height:86dvh;overflow:auto;padding:20px;margin:auto}
  .modal-wide{width:min(100%,860px);max-height:90dvh;overflow:auto;padding:20px;margin:auto}
  .share-box{display:flex;gap:8px;margin:14px 0}
  .share-box input{flex:1;font-size:13px;color:var(--edge)}
  .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .stat-box{background:rgba(0,0,0,0.35);border:1px solid #ffffff22;border-radius:16px;padding:12px;text-align:center}
  .stat-box .num{font-size:20px;font-weight:800;color:var(--edge)}
  .stat-box .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.8px}
  .user-card{background:rgba(0,0,0,0.3);border:1px solid #ffffff20;border-radius:16px;padding:14px;margin-bottom:12px}
  .user-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
  .user-title{font-size:16px;font-weight:700;color:#fff;display:flex;align-items:center;gap:8px}

  .setting-row{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:12px 0}
  .setting-row input[type=range]{width:48%;accent-color:var(--edge);padding:0}
  .strom-footer{
    position:relative;z-index:2;text-align:center;padding:12px 12px 24px;
    font-size:11.5px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;color:var(--muted);
  }
  #toast{
    position:fixed;bottom:76px;right:16px;z-index:1000;padding:10px 15px;border-radius:16px;
    background:#10251e;border:1px solid var(--edge);color:#fff;opacity:0;
    transform:translate3d(0,30px,0);transition:transform .2s,opacity .2s;pointer-events:none;
  }
  #toast.show{opacity:1;transform:translate3d(0,0,0)}
  .strom-lite .glass-card,.strom-lite .modal-bg{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;box-shadow:none!important}
  @media(prefers-reduced-motion:reduce){.bg-video-layer{transition:none!important}}
</style>
</head>
<body class="locked-screen">
<div id="bgVideoStage" aria-hidden="true">
  <video id="lockVideo" class="bg-video-layer" src="1.mp4" autoplay loop muted playsinline preload="auto"></video>
  <video id="unlockVideo" class="bg-video-layer" src="2.mp4" loop muted playsinline preload="auto"></video>
</div>

<button id="v5island" onclick="toast('STROM Cloud Active')"><span>●</span> STROM Cloud · <b id="v5activity">System Online</b></button>
<div id="toast"></div>

<header class="glass-card">
  <div class="brand">
    <div>
      <h1>STROM HOST <span class="strom-crown">ADMIN</span></h1>
      <div class="sub">STROM CLOUD · {{ request.host_url }}</div>
    </div>
  </div>
  <div class="meters">
    <div class="meter"><div class="meter-top"><span>CPU</span><span id="cpuTxt">0%</span></div><div class="meter-bar"><div class="meter-fill" id="cpuBar" style="width:0%"></div></div></div>
    <div class="meter"><div class="meter-top"><span>RAM</span><span id="ramTxt">0%</span></div><div class="meter-bar"><div class="meter-fill" id="ramBar" style="width:0%"></div></div></div>
    <div class="meter"><div class="meter-top"><span>DISK</span><span id="diskTxt">0%</span></div><div class="meter-bar"><div class="meter-fill" id="diskBar" style="width:0%"></div></div></div>
    <span class="fps-pill" id="fpsBadge">60 FPS</span>
    <button id="btnAllStats" class="purple" hidden onclick="openAllStats()">📊 Stats</button>
    <button onclick="openSettings()">⚙ Settings</button>
  </div>
</header>

<section id="auth" class="glass-card">
  <h2 style="justify-content:center">Admin Login</h2>
  <input id="pw" type="password" placeholder="Enter admin password">
  <button id="login" class="primary">Unlock Panel</button>
</section>

<main id="panel" hidden>
  <div>
    <section class="glass-card">
      <h2>Projects & Access</h2>
      <div class="row-inputs">
        <input id="pn" placeholder="Project name (e.g. client1)">
        <input id="ppw" type="password" placeholder="Assign project password">
      </div>
      <button id="create" class="primary" style="width:100%;margin-top:8px">+ Create & Lock Project</button>
      <div class="v7summary">
        <div><small>Projects</small><b id="v7pc">0</b></div>
        <div><small>Files</small><b id="v7fc">0</b></div>
        <div><small>Tasks</small><b id="v7tc">0</b></div>
      </div>
      <div class="v7tools">
        <input id="v7projectSearch" type="search" placeholder="Search projects">
        <button id="v7compact">Compact</button>
      </div>
      <div id="projects" style="margin-top:8px"></div>
    </section>
  </div>

  <div>
    <section class="glass-card">
      <h2 id="title">File Manager</h2>
      <div class="row-inputs">
        <input type="file" id="upload" multiple>
        <button id="up" class="primary">Upload File</button>
        <input type="file" id="uploadZip" accept=".zip,application/zip" hidden>
        <button id="upZip" class="share">📦 Upload ZIP</button>
        <button id="new">+ New File</button>
      </div>
      <div class="file-toolbar">
        <span class="file-toolbar-info" id="adminFileCountLabel">0 items</span>
        <div class="file-toolbar-btns">
          <button id="toggleHideFiles" class="warn">👁 Hide Files</button>
          <button id="deleteAllFiles" class="danger">🗑 Delete All</button>
        </div>
      </div>
      <div id="adminZipCrumb" class="zip-crumb" hidden>
        <span class="zip-crumb-path" id="adminZipCrumbText">📦 archive.zip</span>
        <button id="adminZipBackBtn" class="share">⬅ Back to Main</button>
      </div>
      <div class="v7tools">
        <input id="v7fileSearch" type="search" placeholder="Search files">
      </div>
      <div id="files" style="margin-top:6px"></div>
      <div id="edit" hidden style="margin-top:12px">
        <input id="fn" placeholder="Filename (e.g. index.html or bot.py)" style="width:100%">
        <textarea id="content" placeholder="Write code here..."></textarea>
        <button id="save" class="primary">Save File</button>
        <button onclick="$('edit').hidden=true">Close Editor</button>
      </div>
    </section>

    <section class="glass-card">
      <h2>Shell Command</h2>
      <div class="row-inputs">
        <input id="cmd" placeholder="npm start | node index.js | python bot.py">
        <button id="exec" class="primary">Run Command</button>
      </div>
    </section>

    <section class="glass-card">
      <h2>Running Tasks</h2>
      <div class="file-toolbar" style="margin-top:0;margin-bottom:8px">
        <span class="file-toolbar-info" id="adminTaskToolbarLabel">0 processes</span>
        <div class="file-toolbar-btns">
          <button id="toggleHideTasks" class="warn">👁 Hide</button>
          <button id="deleteAllTasks" class="danger">🗑 Delete All</button>
        </div>
      </div>
      <div id="tasks"></div>

      <h2 style="margin-top:16px">Live Terminal</h2>
      <div class="term-wrap">
        <div class="term-head">
          <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
          <span id="adminTermTarget">No process selected</span>
          <div>
            <button id="v7copy" style="min-height:30px;padding:4px 10px">Copy</button>
            <button id="v7download" style="min-height:30px;padding:4px 10px">Save</button>
          </div>
        </div>
        <pre id="log">Select a running task to view logs or send stdin input...</pre>
        <div class="stdin-bar">
          <span>&gt;_</span>
          <input id="adminStdinInput" placeholder="Type input for running script & press Enter...">
          <button id="adminSendStdin" class="primary">Send</button>
        </div>
      </div>
    </section>
  </div>
</main>
<div class="strom-footer">STROM HOST · CONTROL PANEL</div>

<!-- Settings Modal -->
<div id="settingsModal" class="modal-bg" hidden onclick="if(event.target===this)this.hidden=true">
  <div class="glass-card modal-card">
    <h2>Settings</h2>
    <label class="setting-row">
      <span>Theme</span>
      <select id="setTheme">
        <option value="emerald">Emerald</option>
        <option value="sapphire">Sapphire</option>
        <option value="amoled">AMOLED Dark</option>
      </select>
    </label>
    <label class="setting-row">
      <span id="lblBlur">Popup Blur · 14px</span>
      <input id="setBlur" type="range" min="0" max="24" step="1" value="14">
    </label>
    <label class="setting-row">
      <span id="lblOpacity">Glass Opacity · 59%</span>
      <input id="setOpacity" type="range" min="15" max="90" step="1" value="59">
    </label>
    <label class="setting-row">
      <span>Ultra Lite Mode</span>
      <input id="setLite" type="checkbox">
    </label>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:16px">
      <button onclick="resetSettings()">Reset</button>
      <button class="primary" onclick="$('settingsModal').hidden=true">Done</button>
    </div>
  </div>
</div>

<!-- Share Link Modal -->
<div id="shareModal" class="modal-bg" hidden onclick="if(event.target===this)this.hidden=true">
  <div class="glass-card modal-card">
    <h2>Assign & Share Project</h2>
    <p style="color:var(--muted);font-size:13px;margin:0">
      Share this URL for <b style="color:#fff" id="shareProjName"></b>. Opening this link will require the assigned password:
    </p>
    <div class="share-box">
      <input id="shareUrlInput" readonly>
      <button class="primary" onclick="copyShareUrl()">Copy</button>
    </div>
    <div style="display:flex;justify-content:flex-end;gap:8px">
      <button class="share" onclick="window.open($('shareUrlInput').value,'_blank')">Open Link ↗</button>
      <button onclick="$('shareModal').hidden=true">Close</button>
    </div>
  </div>
</div>

<!-- All Stats Modal -->
<div id="allStatsModal" class="modal-bg" hidden onclick="if(event.target===this)closeAllStats()">
  <div class="glass-card modal-wide">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px">
      <h2 style="margin:0">Global Activity & Project Stats</h2>
      <button class="danger" onclick="closeAllStats()">✕ Close</button>
    </div>
    <div class="stat-grid" id="globalCards"></div>
    <div id="allUsersList"></div>
  </div>
</div>

<!-- Project Inspector Modal -->
<div id="inspectModal" class="modal-bg" hidden onclick="if(event.target===this)closeInspect()">
  <div class="glass-card modal-wide">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px">
      <div>
        <h2 style="margin:0" id="inspectTitle">Project Inspector</h2>
        <div style="font-size:12px;color:var(--muted)" id="inspectSub">Live Console, Running Processes, Uptime & Files</div>
      </div>
      <button class="danger" onclick="closeInspect()">✕ Close</button>
    </div>

    <h2 style="margin-top:10px">Running Processes & Uptime</h2>
    <div id="inspectTasks"></div>

    <h2 style="margin-top:16px">Live Console</h2>
    <div class="term-wrap">
      <div class="term-head">
        <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
        <span id="inspectTermTarget">Inspector Console</span>
      </div>
      <pre id="inspectLog" style="height:210px">Select "Console" on any process...</pre>
      <div class="stdin-bar">
        <span>&gt;_</span>
        <input id="inspectStdinInput" placeholder="Send input directly to running script...">
        <button id="inspectSendStdin" class="primary">Send</button>
      </div>
    </div>

    <h2 style="margin-top:16px">Project Files</h2>
    <div id="inspectFiles"></div>

    <div id="inspectCodeBox" hidden style="margin-top:12px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
        <span style="font-size:12px;color:var(--accent);font-weight:700" id="inspectCodeName"></span>
        <button onclick="$('inspectCodeBox').hidden=true">Hide Code</button>
      </div>
      <pre id="inspectCodeContent" style="height:200px"></pre>
    </div>
  </div>
</div>

<nav id="v5nav" aria-label="Navigation">
  <div id="v5bubble"></div>
  <button onclick="v5go(0)">Top</button>
  <button onclick="v5go(1)">Projects</button>
  <button onclick="v5go(2)">Files</button>
  <button onclick="v5go(3)">Terminal</button>
  <button onclick="v5go(4)">⚙ Settings</button>
</nav>

<script>
const $=id=>document.getElementById(id);
let csrf={{csrf|tojson}},project='',selected='',editingProject='',lastTasksJson='',lastLogText='',filesHidden=false,tasksHidden=false,currentZip='';
let statsOpen=false,inspectProj='',inspectTaskId='',lastInspectLog='',compact=false,pauseTimer=null;
const enc=encodeURIComponent;

function syncLockVideo(){
  const locked=!$('auth').hidden;
  document.body.classList.toggle('unlocked',!locked);
  document.body.classList.toggle('locked-screen',locked);
  const v1=$('lockVideo'), v2=$('unlockVideo');
  clearTimeout(pauseTimer);
  if(locked){
    if(v1){v1.play().catch(()=>{});}
    if(v2){pauseTimer=setTimeout(()=>v2.pause(),1300);}
  }else{
    if(v2){v2.play().catch(()=>{});}
    if(v1){pauseTimer=setTimeout(()=>v1.pause(),1300);}
  }
}

function openSettings(){$('settingsModal').hidden=false}
function resetSettings(){
  $('setTheme').value='emerald';$('setBlur').value=14;$('setOpacity').value=59;$('setLite').checked=false;
  applySettings();toast('Settings reset');
}
function applySettings(){
  const themes={
    emerald:['#061611','#205747','#a0f5cf','#16382e'],
    sapphire:['#071328','#294c78','#a4d3ff','#20364f'],
    amoled:['#050505','#242424','#e5e7eb','#1a1a1a']
  };
  const [base,glow,edge,surface]=themes[$('setTheme').value]||themes.emerald;
  const r=document.documentElement;
  r.style.setProperty('--base',base);r.style.setProperty('--glow',glow);
  r.style.setProperty('--edge',edge);r.style.setProperty('--surface',surface);
  r.style.setProperty('--blur',$('setBlur').value+'px');
  r.style.setProperty('--opacity',$('setOpacity').value/100);
  r.classList.toggle('strom-lite',$('setLite').checked);
  $('lblBlur').textContent=`Popup Blur · ${$('setBlur').value}px`;
  $('lblOpacity').textContent=`Glass Opacity · ${$('setOpacity').value}%`;
  try{localStorage.setItem('strom_ui_prefs',JSON.stringify({
    theme:$('setTheme').value,blur:$('setBlur').value,opacity:$('setOpacity').value,lite:$('setLite').checked
  }))}catch(e){}
}
['setTheme','setBlur','setOpacity','setLite'].forEach(id=>$(id).addEventListener('input',applySettings));
try{
  const savedPrefs=JSON.parse(localStorage.getItem('strom_ui_prefs')||'null');
  if(savedPrefs){
    if(savedPrefs.theme)$('setTheme').value=savedPrefs.theme;
    if(savedPrefs.blur!==undefined)$('setBlur').value=savedPrefs.blur;
    if(savedPrefs.opacity!==undefined)$('setOpacity').value=savedPrefs.opacity;
    if(savedPrefs.lite!==undefined)$('setLite').checked=!!savedPrefs.lite;
    applySettings();
  }
}catch(e){}

function v5go(i){
  $('v5bubble').style.transform=`translateX(${i*100}%)`;
  if(i===4)return openSettings();
  const targets=[document.querySelector('header'),document.querySelector('#projects'),document.querySelector('#files'),document.querySelector('#log')];
  targets[i]?.scrollIntoView({behavior:'smooth',block:'start'});
}

function fmtUp(s){
  let h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;
  return (h?h+'h ':'')+(m||h?m+'m ':'')+sec+'s';
}

function toast(t){
  const el=$('toast');el.textContent=t;el.classList.add('show');
  $('v5activity').textContent=String(t).slice(0,36);
  clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove('show'),2600);
}

async function api(url,method='GET',body){
  let headers={'X-CSRF':csrf};
  if(body&&!(body instanceof FormData)){
    headers['Content-Type']='application/json';
    body=JSON.stringify(body);
  }
  let r=await fetch(url,{method,headers,body});
  let d=await r.json();
  if(!r.ok)throw Error(d.error||r.status);
  return d;
}

function act(fn){return async()=>{try{await fn()}catch(e){toast(e.message)}}}
function button(label,fn,cls=''){
  let b=document.createElement('button');b.textContent=label;if(cls)b.className=cls;b.onclick=act(fn);return b;
}
function row(box,label,isActive=false){
  let d=document.createElement('div');d.className='line'+(isActive?' active':'');
  let s=document.createElement('span');s.textContent=label;
  let bWrap=document.createElement('div');bWrap.className='line-btns';
  d.append(s,bWrap);box.append(d);
  d._btns=bWrap;
  d.append=(...nodes)=>bWrap.append(...nodes);
  return d;
}
function requireProject(){
  if(!project)throw Error('Create or select a project first');
  return enc(project);
}

function updateSummaryCounts(projCount,fileCount,taskCount){
  if(projCount!==null)$('v7pc').textContent=projCount;
  if(fileCount!==null)$('v7fc').textContent=fileCount;
  if(taskCount!==null)$('v7tc').textContent=taskCount;
}

function applyFilter(containerId,query){
  const root=$(containerId);
  for(const el of root.children){
    el.classList.toggle('v7filtered',!!query&&!el.textContent.toLowerCase().includes(query));
  }
}

$('v7projectSearch').addEventListener('input',()=>applyFilter('projects',$('v7projectSearch').value.trim().toLowerCase()));
$('v7fileSearch').addEventListener('input',()=>applyFilter('files',$('v7fileSearch').value.trim().toLowerCase()));
$('v7compact').onclick=()=>{compact=!compact;document.documentElement.classList.toggle('v7compact',compact)};
$('v7copy').onclick=()=>navigator.clipboard?.writeText($('log').textContent).then(()=>toast('Logs copied')).catch(()=>toast('Copy failed'));
$('v7download').onclick=()=>{
  const u=URL.createObjectURL(new Blob([$('log').textContent],{type:'text/plain'}));
  const a=document.createElement('a');a.href=u;a.download='strom-logs.txt';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);
};

function openShareModal(p){
  const url=window.location.origin+'/p/'+enc(p);
  $('shareProjName').textContent=p;
  $('shareUrlInput').value=url;
  $('shareModal').hidden=false;
}
function copyShareUrl(){
  const inp=$('shareUrlInput');inp.select();
  navigator.clipboard?.writeText(inp.value);
  toast('Copied link: '+inp.value);
}

async function openAllStats(){
  statsOpen=true;
  $('allStatsModal').hidden=false;
  await refreshAllStats();
}
function closeAllStats(){
  statsOpen=false;
  $('allStatsModal').hidden=true;
}

async function openInspect(pname){
  inspectProj=pname;
  inspectTaskId='';
  lastInspectLog='';
  $('inspectCodeBox').hidden=true;
  $('inspectTitle').textContent='Project Inspector // '+pname;
  $('inspectModal').hidden=false;
  await refreshInspect();
}
function closeInspect(){
  inspectProj='';
  inspectTaskId='';
  $('inspectModal').hidden=true;
}

$('inspectStdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('inspectSendStdin').click()});
$('inspectSendStdin').onclick=act(async()=>{
  if(!inspectTaskId)throw Error('Select a running process first');
  let val=$('inspectStdinInput').value;
  $('inspectStdinInput').value='';
  await api('/api/task/'+inspectTaskId+'/input','POST',{input:val});
  await refreshInspect();
});

async function refreshAllStats(){
  if(!statsOpen && !inspectProj)return;
  let data=await api('/api/all_stats');

  if(statsOpen){
    $('globalCards').innerHTML=`
      <div class="stat-box"><div class="num">${data.active_users} / ${data.total_projects}</div><div class="lbl">Active Projects</div></div>
      <div class="stat-box"><div class="num">${data.total_running}</div><div class="lbl">Running Scripts</div></div>
      <div class="stat-box"><div class="num">${data.cpu}%</div><div class="lbl">Server CPU</div></div>
      <div class="stat-box"><div class="num">${data.ram}%</div><div class="lbl">Server RAM</div></div>
    `;
    const list=$('allUsersList');
    list.replaceChildren();
    if(!data.projects.length){
      list.innerHTML='<div style="color:var(--muted);text-align:center;padding:20px">No projects created yet.</div>';
    }
    for(let pr of data.projects){
      let card=document.createElement('div');
      card.className='user-card';
      let badge=pr.running_count>0
        ? `<span class="badge-live">● ${pr.running_count} ACTIVE · ${pr.total_ram} MB</span>`
        : `<span class="badge-idle">IDLE · ${pr.file_count} Files</span>`;

      let head=document.createElement('div');
      head.className='user-head';
      head.innerHTML=`<div class="user-title">${pr.name} ${badge}</div>`;
      head.append(button('👁 View Console & Files',()=>openInspect(pr.name),'primary'));
      card.append(head);

      let runningList=pr.tasks.filter(t=>t.running);
      if(runningList.length){
        for(let t of runningList){
          let r=row(card,`▶ ${t.file}  |  Uptime: ${fmtUp(t.uptime)}  |  RAM: ${t.ram} MB  |  PID: ${t.pid}`,true);
          if(t.is_file){
            r.append(button('⬇ Download',()=>window.open('/download/'+enc(pr.name)+'/'+t.file.split('/').map(enc).join('/')),'share'));
          }
          r.append(
            button('👁 View',async()=>{await openInspect(pr.name);inspectTaskId=t.id;lastInspectLog='';await refreshInspect()}),
            button('Kill',async()=>{
              await api('/api/task/'+t.id+'/stop','POST');
              toast('Killed '+t.file);
              await refreshAllStats();
            },'danger')
          );
        }
      }else{
        let empty=document.createElement('div');
        empty.style.cssText='font-size:12.5px;color:var(--muted);padding:4px 2px';
        empty.textContent=pr.file_count ? `No active scripts running (${pr.file_count} files uploaded)` : 'Empty project folder';
        card.append(empty);
      }
      list.append(card);
    }
  }

  if(inspectProj){
    let pr=data.projects.find(x=>x.name===inspectProj);
    if(!pr){
      closeInspect();
      toast('Project no longer exists');
      return;
    }
    await renderInspectData(pr);
  }
}

async function refreshInspect(){
  if(!inspectProj)return;
  let data=await api('/api/all_stats');
  let pr=data.projects.find(x=>x.name===inspectProj);
  if(pr)await renderInspectData(pr);
}

async function renderInspectData(pr){
  const tBox=$('inspectTasks');
  tBox.replaceChildren();
  if(!inspectTaskId && pr.tasks.length){
    let activeOne=pr.tasks.find(x=>x.running)||pr.tasks[0];
    inspectTaskId=activeOne.id;
  }
  let curT=pr.tasks.find(x=>x.id===inspectTaskId);
  $('inspectTermTarget').textContent=curT ? `${pr.name} / ${curT.file} (${curT.status})` : 'No process selected';

  if(!pr.tasks.length){
    tBox.innerHTML='<div style="color:var(--muted);font-size:13px">No processes started in this project yet.</div>';
    $('inspectLog').textContent='No active or past task logs available.';
  }else{
    for(let t of pr.tasks){
      let statusTxt=t.running ? `🟢 Running · Uptime: ${fmtUp(t.uptime)} (since ${t.started_at})` : `🔴 ${t.status}`;
      let r=row(tBox,`${t.file}  |  ${statusTxt}  |  RAM: ${t.ram} MB`,t.id===inspectTaskId);
      r.append(
        button('Console',async()=>{inspectTaskId=t.id;lastInspectLog='';await refreshInspect();$('inspectStdinInput').focus()}),
        button('Kill',async()=>{
          await api('/api/task/'+t.id+'/stop','POST');
          toast('Process killed');
          await refreshInspect();
        },'danger'),
        button('Restart',async()=>{
          inspectTaskId=(await api('/api/task/'+t.id+'/restart','POST')).id;
          lastInspectLog='';
          toast('Process restarted');
          await refreshInspect();
        },'share')
      );
    }
    if(inspectTaskId){
      try{
        let lg=(await api('/api/log/'+inspectTaskId)).log;
        if(lg!==lastInspectLog){
          lastInspectLog=lg;
          let box=$('inspectLog'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
          box.textContent=lg||'(No output yet...)';
          if(bottom)box.scrollTop=box.scrollHeight;
        }
      }catch(e){}
    }
  }

  const fBox=$('inspectFiles');
  fBox.replaceChildren();
  if(!pr.files.length){
    fBox.innerHTML='<div style="color:var(--muted);font-size:13px">No files uploaded in this project.</div>';
  }else{
    let pEnc=enc(pr.name);
    for(let f of pr.files){
      let nEnc=f.name.split('/').map(enc).join('/');
      let r=row(fBox,`${f.name} · ${f.size} B`);
      r.append(
        button('View Code',async()=>{
          let res=await api('/api/file/'+pEnc+'/'+nEnc);
          $('inspectCodeName').textContent=pr.name+' / '+f.name;
          $('inspectCodeContent').textContent=res.content;
          $('inspectCodeBox').hidden=false;
        }),
        button('⬇ Download',()=>window.open('/download/'+pEnc+'/'+nEnc),'primary')
      );
    }
  }
}

async function load(){
  let ps=await api('/api/projects');
  $('projects').replaceChildren();
  updateSummaryCounts(ps.length,null,null);
  if(!ps.includes(project))project=ps[0]||'';
  for(let p of ps){
    let isSel=(p===project);
    let d=row($('projects'),(isSel?'● ':'')+p,isSel);
    d.append(
      button('Open',async()=>{project=p;currentZip='';$('edit').hidden=true;await load()}),
      button('👁 View',()=>openInspect(p),'purple'),
      button('Share',()=>openShareModal(p),'share'),
      button('Delete',async()=>{
        if(confirm('Delete '+p+'? All running tasks, API access & files will be permanently removed!')){
          await api('/api/projects/'+enc(p),'DELETE');
          lastTasksJson='';await load();await refresh();
          toast('Project removed');
        }
      },'danger')
    );
  }
  applyFilter('projects',$('v7projectSearch').value.trim().toLowerCase());
  await files();
}

function fmtSize(b){
  if(b<1024)return b+' B';
  if(b<1048576)return (b/1024).toFixed(1)+' KB';
  return (b/1048576).toFixed(2)+' MB';
}

function renderAdminFileRow(p, f){
  let n=f.name.split('/').map(enc).join('/');
  let label=currentZip ? f.name.slice(currentZip.length+1) : f.name;
  let d=row($('files'),`${label} · ${fmtSize(f.size)}`);
  d.append(
    button('Edit',async()=>{
      let a=await api('/api/file/'+p+'/'+n);
      editingProject=project;$('fn').value=f.name;$('content').value=a.content;$('edit').hidden=false;
    }),
    button('Download',()=>window.open('/download/'+p+'/'+n)),
    button('Delete',async()=>{
      if(confirm('Delete '+label+'?')){await api('/api/file/'+p+'/'+n,'DELETE');await files();toast('Deleted')}
    },'danger')
  );
  if(/\.(py|js|sh)$/i.test(f.name)){
    d.append(button('▶ Run',async()=>{
      selected=(await api('/api/run','POST',{project,file:f.name})).id;
      lastTasksJson='';lastLogText='';await refresh();toast('Started '+label);
      $('adminStdinInput').focus();
    },'primary'));
  }
  if(/\.html?$/i.test(f.name)){
    d.append(button('Preview',()=>window.open('/hosted/'+p+'/'+n),'share'));
  }
}

async function files(){
  $('files').replaceChildren();
  $('title').textContent='File Manager / '+(project||'No project selected');
  if(!project){
    $('adminFileCountLabel').textContent='0 items';
    $('adminZipCrumb').hidden=true;
    updateSummaryCounts(null,0,null);
    return;
  }
  let p=enc(project);
  let list=await api('/api/files/'+p);
  updateSummaryCounts(null,list.length,null);

  if(currentZip){
    let inside=list.filter(f=>f.name.startsWith(currentZip+'/'));
    if(!inside.length){
      currentZip='';
    }else{
      $('adminZipCrumb').hidden=false;
      $('adminZipCrumbText').textContent='📦 Inside: '+currentZip+' ('+inside.length+' files)';
      $('adminFileCountLabel').textContent=inside.length+' files in '+currentZip+(filesHidden?' (Hidden)':'');
      for(let f of inside)renderAdminFileRow(p, f);
      applyFilter('files',$('v7fileSearch').value.trim().toLowerCase());
      return;
    }
  }

  $('adminZipCrumb').hidden=true;
  let zipGroups=new Map();
  let rootFiles=[];
  for(let f of list){
    let slash=f.name.indexOf('/');
    if(slash>0){
      let top=f.name.slice(0,slash);
      if(!zipGroups.has(top))zipGroups.set(top,{count:0,size:0});
      let g=zipGroups.get(top);g.count++;g.size+=f.size;
    }else{
      rootFiles.push(f);
    }
  }

  let totalItems=zipGroups.size+rootFiles.length;
  $('adminFileCountLabel').textContent=totalItems+(totalItems===1?' item':' items')+(filesHidden?' (Hidden)':'');
  if(!totalItems){
    $('files').innerHTML='<div style="color:var(--muted);font-size:13px;padding:8px">No files yet. Upload files, upload a .zip, or create a file above.</div>';
    return;
  }

  for(let [zname,info] of zipGroups.entries()){
    let d=document.createElement('div');
    d.className='line zip-folder';
    let s=document.createElement('span');
    s.innerHTML=`📦 <b>${zname}</b> <span class="zip-tag">${info.count} files · ${fmtSize(info.size)}</span>`;
    s.style.cursor='pointer';
    s.onclick=()=>{currentZip=zname;files()};
    let bWrap=document.createElement('div');bWrap.className='line-btns';
    bWrap.append(
      button('📂 Open',()=>{currentZip=zname;files()},'share'),
      button('🗑 Delete',async()=>{
        if(confirm('Delete entire ZIP folder '+zname+' and its '+info.count+' files?')){
          await api('/api/file/'+p+'/'+enc(zname),'DELETE');
          await files();
          toast('Deleted '+zname);
        }
      },'danger')
    );
    d.append(s,bWrap);
    $('files').append(d);
  }

  for(let f of rootFiles)renderAdminFileRow(p, f);
  applyFilter('files',$('v7fileSearch').value.trim().toLowerCase());
}

$('pw').addEventListener('keydown',e=>{if(e.key==='Enter')$('login').click()});
$('login').onclick=act(async()=>{
  csrf=(await api('/login','POST',{password:$('pw').value})).csrf;
  $('pw').value='';await init();
});

$('create').onclick=act(async()=>{
  let name=$('pn').value.trim(),password=$('ppw').value.trim();
  if(!name)throw Error('Enter project name');
  if(!password)throw Error('Set a password for this project');
  await api('/api/projects','POST',{name,password});
  project=name;$('pn').value='';$('ppw').value='';
  await load();toast('Project created & locked');
});

$('up').onclick=act(async()=>{
  let p=requireProject(),fd=new FormData();
  for(let f of $('upload').files)fd.append('files',f);
  if(!$('upload').files.length)throw Error('Select files first');
  await api('/api/files/'+p,'POST',fd);
  $('upload').value='';await files();toast('Upload complete');
});

$('upZip').onclick=act(()=>{
  requireProject();
  $('uploadZip').click();
});
$('uploadZip').onchange=act(async()=>{
  const zf=$('uploadZip').files[0];
  if(!zf)return;
  let p=requireProject();
  toast('Extracting '+zf.name+'...');
  let fd=new FormData();
  fd.append('zipfile',zf);
  try{
    let res=await api('/api/upload-zip/'+p,'POST',fd);
    currentZip='';
    await files();
    if(res.install_tid){
      selected=res.install_tid;
      lastTasksJson='';lastLogText='';
      await refresh();
      toast('ZIP extracted & installing dependencies...');
    }else{
      toast('ZIP added: '+(res.folder||'archive.zip')+' ('+(res.extracted||0)+' files)');
    }
  }finally{
    $('uploadZip').value='';
  }
});

$('toggleHideFiles').onclick=()=>{
  filesHidden=!filesHidden;
  $('files').hidden=filesHidden;
  $('toggleHideFiles').textContent=filesHidden?'👁 Show Files':'👁 Hide Files';
  files();
};

$('adminZipBackBtn').onclick=()=>{currentZip='';files()};

$('deleteAllFiles').onclick=act(async()=>{
  let p=requireProject();
  if(!confirm('Delete ALL uploaded & extracted files in '+project+'?'))return;
  currentZip='';
  await api('/api/files/'+p,'DELETE');
  await files();
  toast('All files deleted');
});

$('toggleHideTasks').onclick=()=>{
  tasksHidden=!tasksHidden;
  $('tasks').hidden=tasksHidden;
  $('toggleHideTasks').textContent=tasksHidden?'👁 Show':'👁 Hide';
  lastTasksJson='';
  refresh();
};

$('deleteAllTasks').onclick=act(async()=>{
  let p=requireProject();
  if(!confirm('Stop and delete ALL processes & logs in '+project+'?'))return;
  await api('/api/tasks/'+p,'DELETE');
  selected='';lastTasksJson='';lastLogText='';
  $('log').textContent='All processes cleared.';
  await refresh();
  toast('All processes deleted');
});

$('new').onclick=act(()=>{
  requireProject();editingProject=project;$('fn').value='';$('content').value='';$('edit').hidden=false;
});

$('save').onclick=act(async()=>{
  let n=$('fn').value.trim();
  if(!n)throw Error('Enter filename');
  await api('/api/file/'+enc(editingProject)+'/'+n.split('/').map(enc).join('/'),'POST',{content:$('content').value});
  await files();toast('File saved');
});

$('exec').onclick=act(async()=>{
  requireProject();let cmd=$('cmd').value.trim();
  if(!cmd)return;
  selected=(await api('/api/terminal','POST',{project,cmd,cwd:currentZip})).id;
  $('cmd').value='';lastTasksJson='';lastLogText='';await refresh();toast('Running: '+cmd);
});

$('adminStdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('adminSendStdin').click()});
$('adminSendStdin').onclick=act(async()=>{
  if(!selected)throw Error('Select or run a process first');
  let val=$('adminStdinInput').value;
  $('adminStdinInput').value='';
  await api('/api/task/'+selected+'/input','POST',{input:val});
  await refresh();
});

let busy=false;
async function refresh(){
  if(busy)return;busy=true;
  try{
    let s=await api('/api/status');
    $('cpuTxt').textContent=s.cpu+'%'; $('cpuBar').style.width=s.cpu+'%';
    $('ramTxt').textContent=s.ram+'%'; $('ramBar').style.width=s.ram+'%';
    $('diskTxt').textContent=s.disk+'%'; $('diskBar').style.width=s.disk+'%';
    updateSummaryCounts(null,null,s.tasks.length);

    let activeTask=s.tasks.find(x=>x.id===selected);
    $('adminTermTarget').textContent=activeTask ? `${activeTask.project} / ${activeTask.file} (${activeTask.status})` : 'No process selected';

    $('adminTaskToolbarLabel').textContent=s.tasks.length+(s.tasks.length===1?' process':' processes')+(tasksHidden?' (Hidden)':'');
    let snap=JSON.stringify({tasks:s.tasks,selected,tasksHidden});
    if(snap!==lastTasksJson){
      lastTasksJson=snap;
      $('tasks').replaceChildren();
      if(!s.tasks.length){
        $('tasks').innerHTML='<div style="color:var(--muted);font-size:13px;padding:6px">No running or recent processes.</div>';
      }
      for(let t of s.tasks){
        let d=row($('tasks'),`${t.project} / ${t.file} | PID ${t.pid} | ${t.status} | Up: ${fmtUp(t.uptime)} | ${t.ram} MB`,t.id===selected);
        d.append(
          button('Console',async()=>{selected=t.id;lastTasksJson='';lastLogText='';await refresh();$('adminStdinInput').focus()}),
          button('Kill',async()=>{await api('/api/task/'+t.id+'/stop','POST');lastTasksJson='';await refresh();toast('Killed')},'danger'),
          button('Restart',async()=>{selected=(await api('/api/task/'+t.id+'/restart','POST')).id;lastTasksJson='';lastLogText='';await refresh();toast('Restarted')},'share'),
          button('Delete',async()=>{
            await api('/api/task/'+t.id+'/delete','POST');
            if(selected===t.id){selected='';lastLogText='';$('log').textContent='Process deleted.';}
            lastTasksJson='';await refresh();toast('Process removed');
          },'danger')
        );
      }
    }
    if(selected){
      let lg=(await api('/api/log/'+selected)).log;
      if(lg!==lastLogText){
        lastLogText=lg;
        let box=$('log'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
        box.textContent=lg||'(Waiting for output...)';
        if(bottom)box.scrollTop=box.scrollHeight;
      }
    }
    if(statsOpen || inspectProj){
      await refreshAllStats();
    }
  }finally{busy=false}
}

let timer;
async function init(){
  await load();
  $('auth').hidden=true;
  $('panel').hidden=false;
  $('btnAllStats').hidden=false;
  syncLockVideo();
  await refresh();
  if(!timer)timer=setInterval(()=>{if(!document.hidden)refresh().catch(e=>toast(e.message))},2000);
}

(function startFpsEngine(){
  let frames=0,last=0,low=0;
  function tick(now){
    if(!last)last=now;frames++;
    if(now-last>=1000){
      const fps=Math.round(frames*1000/(now-last));
      const el=$('fpsBadge');
      if(el)el.textContent=fps+' FPS';
      low=fps<48?low+1:0;
      if(low>=3)document.documentElement.classList.add('strom-lite');
      frames=0;last=now;
    }
    if(!document.hidden)requestAnimationFrame(tick);
  }
  document.addEventListener('visibilitychange',()=>{if(!document.hidden){last=0;frames=0;requestAnimationFrame(tick);}});
  requestAnimationFrame(tick);
})();

syncLockVideo();
if(csrf)init().catch(e=>toast(e.message));
</script>
</body>
</html>"""

HTML = REVOKED_HTML

SHARED_LOGIN_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>STROM HOST // {{ project }}</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:#050b14;color:#f0f9ff;font:14px/1.5 system-ui,sans-serif;padding:16px}
  .card{width:min(100%,400px);background:#0c1829;border:1px solid rgba(52,245,197,0.3);border-radius:18px;padding:24px;text-align:center}
  h2{margin:0 0 8px;color:#34f5c5;font-size:18px}
  p{margin:0 0 16px;color:#94b4cc;font-size:13px}
  input{width:100%;box-sizing:border-box;padding:11px 13px;border-radius:12px;border:1px solid rgba(148,180,204,0.3);background:#050b14;color:#fff;margin-bottom:12px;outline:none}
  button{width:100%;padding:11px;border-radius:12px;border:none;background:linear-gradient(135deg,#34f5c5,#38bdf8);color:#041118;font-weight:700;cursor:pointer}
  .err{color:#ff6b81;font-size:12.5px;margin-top:10px;min-height:18px}
</style>
</head>
<body>
  <div class="card">
    <div style="margin-bottom:10px">{{ logo|safe }}</div>
    <h2>Project: {{ project }}</h2>
    <p>Enter assigned project password to access files & console</p>
    <input id="pwd" type="password" placeholder="Project password">
    <button id="btn">Unlock Project</button>
    <div class="err" id="err"></div>
  </div>
<script>
const $=id=>document.getElementById(id);
async function unlock(){
  $('err').textContent='';
  const r=await fetch('/p/{{ project }}/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('pwd').value})});
  const d=await r.json();
  if(!r.ok){$('err').textContent=d.error||'Access denied';return;}
  location.reload();
}
$('pwd').addEventListener('keydown',e=>{if(e.key==='Enter')unlock()});
$('btn').onclick=unlock;
</script>
</body>
</html>"""

CLIENT_PANEL_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>STROM CLIENT // {{ project }}</title>
<style>
  body{margin:0;min-height:100vh;background:#050b14;color:#f0f9ff;font:14px/1.5 system-ui,sans-serif;padding:14px}
  .wrap{max-width:960px;margin:0 auto}
  .top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;background:#0c1829;border:1px solid rgba(52,245,197,0.28);border-radius:16px;padding:14px 18px;margin-bottom:14px}
  .box{background:#0c1829;border:1px solid rgba(52,245,197,0.22);border-radius:16px;padding:16px;margin-bottom:14px}
  h3{margin:0 0 10px;color:#34f5c5;font-size:13px;text-transform:uppercase;letter-spacing:1px}
  input{padding:9px 12px;border-radius:10px;border:1px solid rgba(148,180,204,0.3);background:#050b14;color:#fff;outline:none}
  button{padding:8px 13px;border-radius:10px;border:1px solid rgba(52,245,197,0.35);background:rgba(52,245,197,0.14);color:#8dfbe0;font-weight:600;cursor:pointer;margin:2px}
  button.primary{background:linear-gradient(135deg,#34f5c5,#38bdf8);color:#041118;border:none}
  button.danger{background:rgba(255,107,129,0.15);color:#ff94a4;border-color:rgba(255,107,129,0.35)}
  pre{background:#03070e;border:1px solid rgba(148,180,204,0.2);border-radius:12px;padding:12px;height:220px;overflow:auto;font-family:monospace;font-size:12.5px;color:#b5f5ce;white-space:pre-wrap}
  .item{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:9px 12px;border-radius:12px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.08);margin-top:8px}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div style="display:flex;align-items:center;gap:10px">{{ logo|safe }}<div><b>Project: {{ project }}</b><div style="font-size:12px;color:#94b4cc">Assigned Client Workspace</div></div></div>
    <button class="danger" onclick="logout()">Lock / Logout</button>
  </div>
  <div class="box">
    <h3>Files</h3>
    <input type="file" id="upFiles" multiple>
    <button class="primary" onclick="uploadFiles()">Upload</button>
    <div id="fileList"></div>
  </div>
  <div class="box">
    <h3>Run Command</h3>
    <input id="cmdInp" placeholder="e.g. python main.py or node index.js" style="width:70%;max-width:420px">
    <button class="primary" onclick="runCmd()">Run</button>
    <div id="taskList" style="margin-top:10px"></div>
    <pre id="logOut" style="margin-top:10px">Select or run a task to see logs...</pre>
    <div style="display:flex;gap:8px;margin-top:8px">
      <input id="stdinInp" placeholder="Send stdin input..." style="flex:1">
      <button class="primary" onclick="sendStdin()">Send</button>
    </div>
  </div>
</div>
<script>
const $=id=>document.getElementById(id);
const P={{ project|tojson }};
let csrf={{ csrf|tojson }}, curTid='';
const enc=encodeURIComponent;
async function api(url,method='GET',body){
  let h={'X-CSRF':csrf};
  if(body&&!(body instanceof FormData)){h['Content-Type']='application/json';body=JSON.stringify(body);}
  const r=await fetch(url,{method,headers:h,body});
  const d=await r.json();
  if(!r.ok)throw Error(d.error||r.status);
  return d;
}
async function logout(){await api('/p/'+enc(P)+'/logout','POST');location.reload();}
async function loadFiles(){
  const list=await api('/p/'+enc(P)+'/api/files');
  $('fileList').innerHTML='';
  for(const f of list){
    const div=document.createElement('div');div.className='item';
    div.innerHTML=`<span>${f.name} (${f.size} B)</span><div></div>`;
    const bWrap=div.lastElementChild;
    if(/\.(py|js|sh)$/i.test(f.name)){
      const b=document.createElement('button');b.className='primary';b.textContent='Run';
      b.onclick=async()=>{curTid=(await api('/p/'+enc(P)+'/api/run','POST',{file:f.name})).id;await poll();};
      bWrap.appendChild(b);
    }
    const del=document.createElement('button');del.className='danger';del.textContent='Delete';
    del.onclick=async()=>{await api('/p/'+enc(P)+'/api/file/'+f.name.split('/').map(enc).join('/'),'DELETE');await loadFiles();};
    bWrap.appendChild(del);
    $('fileList').appendChild(div);
  }
}
async function uploadFiles(){
  const fd=new FormData();
  for(const f of $('upFiles').files)fd.append('files',f);
  if(!$('upFiles').files.length)return;
  await api('/p/'+enc(P)+'/api/files','POST',fd);$('upFiles').value='';await loadFiles();
}
async function runCmd(){
  const cmd=$('cmdInp').value.trim();if(!cmd)return;
  curTid=(await api('/p/'+enc(P)+'/api/terminal','POST',{cmd})).id;$('cmdInp').value='';await poll();
}
async function sendStdin(){
  if(!curTid)return;
  await api('/p/'+enc(P)+'/api/task/'+curTid+'/input','POST',{input:$('stdinInp').value});
  $('stdinInp').value='';await poll();
}
async function poll(){
  const s=await api('/p/'+enc(P)+'/api/status');
  $('taskList').innerHTML='';
  for(const t of s.tasks){
    const div=document.createElement('div');div.className='item';
    div.innerHTML=`<span>${t.file} · ${t.status} · ${t.ram} MB</span><div></div>`;
    const bWrap=div.lastElementChild;
    const view=document.createElement('button');view.textContent='Logs';view.onclick=()=>{curTid=t.id;poll();};
    const stop=document.createElement('button');stop.className='danger';stop.textContent='Stop';
    stop.onclick=async()=>{await api('/p/'+enc(P)+'/api/task/'+t.id+'/stop','POST');poll();};
    bWrap.append(view,stop);$('taskList').appendChild(div);
  }
  if(curTid){
    try{const lg=await api('/p/'+enc(P)+'/api/log/'+curTid);$('logOut').textContent=lg.log||'(No output)';}catch(e){}
  }
}
loadFiles();poll();setInterval(poll,2500);
</script>
</body>
</html>"""

def start_auto_pinger(fallback_port):
    def _ping_loop():
        time.sleep(20)
        while True:
            try:
                ext_url = os.environ.get('RENDER_EXTERNAL_URL', '').strip().rstrip('/')
                if not ext_url:
                    ext_url = os.environ.get('APP_URL', '').strip().rstrip('/')
                target = (ext_url + '/ping') if ext_url else f'http://127.0.0.1:{fallback_port}/ping'

                req = urllib.request.Request(target, headers={'User-Agent': 'XNS-KeepAlive/1.0'})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp.read(64)
                print(f'[AUTO-PING] OK -> {target}')
            except Exception as ex:
                print(f'[AUTO-PING] Failed -> {ex}')
            time.sleep(480)

    t = threading.Thread(target=_ping_loop, daemon=True)
    t.start()

if __name__ == '__main__':
    if not STATE.exists():
        STATE.write_text(generate_password_hash('Xnshost2007'))
        try:
            os.chmod(STATE, 0o600)
        except Exception:
            pass

    ensure_node_syslibs_bg()
    host = os.environ.get('XNS_BIND', '0.0.0.0')

    def find_free_port(preferred):
        for cand in [preferred] + [secrets.randbelow(45000) + 15000 for _ in range(40)]:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind((host, cand))
                return cand
            except OSError:
                continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((host, 0))
            return s.getsockname()[1]

    if 'PORT' in os.environ or 'RENDER' in os.environ:
        pref_port = int(os.environ.get('PORT', 10000))
        port = find_free_port(pref_port)
        start_auto_pinger(port)
        print(f'Running on Cloud/Render HTTP port {port} | Admin Password: Xnshost2007')
        print(f'Local URL: http://127.0.0.1:{port}')
        app.config['SESSION_COOKIE_SECURE'] = False
        app.run(host=host, port=port, threaded=True, debug=False)
    else:
        lan = '127.0.0.1'
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(('8.8.8.8', 80))
                lan = sock.getsockname()[0]
        except OSError:
            pass

        public = None
        try:
            with urllib.request.urlopen('https://api.ipify.org', timeout=4) as response:
                public = str(ipaddress.IPv4Address(response.read(64).decode().strip()))
        except Exception:
            pass

        candidates = [int(os.environ['XNS_PORT'])] if 'XNS_PORT' in os.environ else [443, 8443, 8080]
        for port in candidates:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.bind((host, port))
                break
            except OSError:
                continue
        else:
            port = find_free_port(18080)

        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from datetime import datetime, timedelta, timezone

        domain = os.environ.get('XNS_DOMAIN', '').strip()
        names = [x509.DNSName('localhost')] + [
            x509.IPAddress(ipaddress.ip_address(a))
            for a in sorted(set(filter(None, ['127.0.0.1', lan, public])))
        ]
        if domain:
            names.append(x509.DNSName(domain))

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain or lan)])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(key, hashes.SHA256())
        )

        certpath = ROOT.parent / '.xns_cert.pem'
        keypath = ROOT.parent / '.xns_key.pem'
        certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        fd = os.open(str(keypath), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            ))

        suffix = '' if port == 443 else ':' + str(port)
        print('Admin Panel Password: Xnshost2007')
        print('Local: https://127.0.0.1' + suffix)
        print('LAN: https://' + lan + suffix)
        if public:
            print('Public (if reachable): https://' + public + suffix)
        if domain:
            print('Domain (DNS must point to VPS): https://' + domain + suffix)

        app.config['SESSION_COOKIE_SECURE'] = True
        app.run(host=host, port=port, ssl_context=(str(certpath), str(keypath)), threaded=True, debug=False)
