"""يشغّل أكواد المستخدم: بيئة مستقلة لكل بوت، تنزيل المكتبات، وإعادة تشغيل تلقائية."""
import ast
import asyncio
import json
import os
import re
import shutil
import signal
import sys
import time
import uuid
import resource
from pathlib import Path

DATA = Path(os.environ.get("DATA_DIR", "data")).resolve()
BOTS = DATA / "bots"
# بايثون النظام: يجب أن يكون متاحاً لمستخدمي الأكواد غير المميزين
PYTHON = shutil.which("python3", path="/usr/local/bin:/usr/bin")
UID_BASE = 20000
LOG_LIMIT = 300_000

# اسم الاستيراد -> اسم الحزمة على PyPI (عند اختلافهما)
PACKAGES = {
    "telebot": "pyTelegramBotAPI", "telegram": "python-telegram-bot", "discord": "discord.py",
    "cv2": "opencv-python-headless", "PIL": "Pillow", "bs4": "beautifulsoup4", "yaml": "PyYAML",
    "dotenv": "python-dotenv", "sklearn": "scikit-learn", "skimage": "scikit-image",
    "Crypto": "pycryptodome", "Cryptodome": "pycryptodomex", "jwt": "PyJWT", "serial": "pyserial",
    "dateutil": "python-dateutil", "OpenSSL": "pyOpenSSL", "nacl": "PyNaCl", "fitz": "PyMuPDF",
    "docx": "python-docx", "pptx": "python-pptx", "magic": "python-magic", "psycopg2": "psycopg2-binary",
    "MySQLdb": "mysqlclient", "googleapiclient": "google-api-python-client", "github": "PyGithub",
    "socks": "PySocks", "speech_recognition": "SpeechRecognition", "websocket": "websocket-client",
    "attr": "attrs", "bidi": "python-bidi", "pyrogram": "pyrogram", "telethon": "Telethon",
    "vk_api": "vk-api", "whatsapp": "whatsapp-python", "flask_cors": "Flask-Cors",
}
DOTTED = {
    "google.generativeai": "google-generativeai", "google.genai": "google-genai",
    "google.cloud.storage": "google-cloud-storage", "google.oauth2": "google-auth",
    "google.auth": "google-auth",
}


def detect_packages(code: str) -> dict[str, str]:
    """{اسم الوحدة: اسم الحزمة} لكل استيراد ليس من مكتبة بايثون القياسية."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return {}
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module == "google":
                names += [f"google.{a.name}" for a in node.names]
            else:
                names.append(node.module)
    found = {}
    for full in names:
        top = full.split(".")[0]
        if top in sys.stdlib_module_names or top == "main":
            continue
        if top == "google":
            for prefix, package in DOTTED.items():
                if full == prefix or full.startswith(prefix + "."):
                    found[prefix] = package
            continue
        found[top] = PACKAGES.get(top, top)
    return found


def parse_requirements(text: str) -> list[str]:
    parts = re.split(r"[\n,،]+", text)
    result = []
    for part in parts:
        part = part.split("#")[0].strip()
        part = re.sub(r"^pip3?\s+install\s+", "", part)
        # "flask requests" على سطر واحد
        items = part.split() if not re.search(r"[<>=!~;@\[]", part) else [part]
        result += [i for i in items if i and not i.startswith("-")]
    return result


# يعمل بصلاحيات البوت نفسه، فلا يستطيع رابط رمزي خبيث توجيه الخادم إلى ملفات غيره
FILE_HELPER = r"""
import io, json, os, sys, zipfile
root = os.path.realpath(sys.argv[2]); os.makedirs(root, exist_ok=True)
op = sys.argv[1]
if op == "list":
    out = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".cache", ".local")]
        for f in files:
            p = os.path.join(base, f)
            if not os.path.islink(p) and len(out) < 500:
                out.append({"path": os.path.relpath(p, root), "size": os.path.getsize(p)})
    print(json.dumps(out))
    sys.exit()
if op == "unpack":
    with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as archive:
        for name in archive.namelist():
            path = os.path.realpath(os.path.join(root, name))
            if path.startswith(root + os.sep):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:
                    f.write(archive.read(name))
    sys.exit()
path = os.path.realpath(os.path.join(root, sys.argv[3]))
if not path.startswith(root + os.sep):
    sys.exit(3)
if op == "read":
    if not os.path.isfile(path) or os.path.getsize(path) > 20_000_000:
        sys.exit(4)
    with open(path, "rb") as f:
        sys.stdout.buffer.write(f.read())
elif op == "write":
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(sys.stdin.buffer.read())
elif op == "delete":
    os.remove(path)
"""


def limits():
    resource.setrlimit(resource.RLIMIT_NPROC, (200, 200))
    resource.setrlimit(resource.RLIMIT_FSIZE, (200_000_000, 200_000_000))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class Bot:
    """meta: صف البوت من قاعدة البيانات."""

    def __init__(self, meta: dict):
        self.meta = meta
        self.dir = BOTS / meta["id"]          # ملك الخادم: السجل
        self.home = self.dir / "home"          # ملك البوت: ملفاته وبيئته
        self.files = self.home / "files"
        self.uid = UID_BASE + meta["num"]
        self.status = "stopped"
        self.restarts = 0
        self.started_at = None
        self.proc = None
        self.task: asyncio.Task | None = None

    def prepare(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o711)
        self.home.mkdir(mode=0o700, exist_ok=True)
        os.chown(self.home, self.uid, self.uid)

    @property
    def log_path(self):
        return self.dir / "output.log"

    def log(self, data: bytes | str):
        if isinstance(data, str):
            data = f"[{time.strftime('%H:%M:%S')}] {data}\n".encode()
        with open(os.open(self.log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "ab") as f:
            f.write(data)
        if self.log_path.stat().st_size > LOG_LIMIT:
            self.log_path.write_bytes(self.log_path.read_bytes()[-LOG_LIMIT // 2:])

    def read_log(self) -> str:
        if not self.log_path.exists():
            return ""
        return self.log_path.read_bytes()[-40_000:].decode(errors="replace")

    def spawn_options(self):
        # بيئة نظيفة ومستخدم مستقل لكل بوت: لا يرى أسرار الخادم ولا ملفات غيره
        return {
            "cwd": self.home,
            "user": self.uid, "group": self.uid, "extra_groups": [],
            "start_new_session": True, "preexec_fn": limits, "umask": 0o077,
            "env": {
                "PATH": f"{self.home / 'venv' / 'bin'}:/usr/local/bin:/usr/bin:/bin",
                "HOME": str(self.files),
                "TMPDIR": str(self.home / "tmp"),
                "LANG": "C.UTF-8",
                "PYTHONUNBUFFERED": "1",
                "PYTHONIOENCODING": "utf-8",
            },
        }

    async def file_op(self, op: str, path: str = "", data: bytes = b"") -> bytes:
        self.prepare()
        proc = await asyncio.create_subprocess_exec(
            PYTHON, "-I", "-c", FILE_HELPER, op, str(self.files), path,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, **self.spawn_options())
        out, _ = await asyncio.wait_for(proc.communicate(data), 30)
        if proc.returncode:
            raise OSError("تعذّر تنفيذ العملية على الملف")
        return out

    def kill_all(self):
        """يقتل كل عمليات هذا البوت، حتى التي انفصلت عن مجموعته."""
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                try:
                    if entry.stat().st_uid == self.uid:
                        os.kill(int(entry.name), signal.SIGKILL)
                except (FileNotFoundError, ProcessLookupError):
                    pass

    async def exec(self, *cmd: str, interactive: bool = False) -> int:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE if interactive else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            **{**self.spawn_options(), "cwd": self.files})
        if interactive:
            self.proc = proc
        try:
            while chunk := await proc.stdout.read(4096):
                self.log(chunk)
            return await proc.wait()
        finally:
            self.proc = None
            self.kill_all()

    async def send(self, text: str):
        proc = self.proc
        if not proc or proc.returncode is not None:
            raise ValueError("الكود ليس قيد التشغيل الآن")
        self.log(f"⌨️ {text}")
        proc.stdin.write((text + "\n").encode())
        try:
            await asyncio.wait_for(proc.stdin.drain(), 2)
        except (asyncio.TimeoutError, ConnectionError):
            raise ValueError("الكود لا يستقبل المدخلات")

    async def install(self) -> bool:
        venv = self.home / "venv"
        python = str(venv / "bin" / "python")
        if not (venv / "ready").exists():
            self.log("⚙️ تجهيز بيئة بايثون…")
            await self.exec("rm", "-rf", str(venv))
            if await self.exec(PYTHON, "-m", "venv", str(venv)):
                return False
            await self.exec("touch", str(venv / "ready"))
        pip = [python, "-m", "pip", "install", "--no-cache-dir", "--disable-pip-version-check", "-q"]
        ok = True
        for package in parse_requirements(self.meta["requirements"]):
            self.log(f"📦 تنزيل {package}")
            if await self.exec(*pip, package):
                self.log(f"❌ تعذّر تنزيل {package}")
                ok = False
        check = "import importlib.util,sys; sys.exit(importlib.util.find_spec(sys.argv[1]) is None)"
        for module, package in detect_packages(self.meta["code"]).items():
            if await self.exec(python, "-c", check, module) == 0:
                continue
            self.log(f"🔎 اكتُشفت المكتبة {module} ← تنزيل {package}")
            if await self.exec(*pip, package):
                self.log(f"❌ تعذّر تنزيل {package}")
                ok = False
        return ok

    async def supervise(self):
        delay = 2
        try:
            self.status = "installing"
            self.prepare()
            await self.file_op("write", "main.py", self.meta["code"].encode())
            await self.exec("mkdir", "-p", str(self.home / "tmp"))
            for attempt in range(3):
                if await self.install():
                    break
                if attempt < 2:
                    self.log("🔁 إعادة محاولة التنزيل بعد 15 ثانية")
                    await asyncio.sleep(15)
            while True:
                self.status = "running"
                self.started_at = time.time()
                self.log("▶️ بدأ التشغيل")
                code = await self.exec(str(self.home / "venv" / "bin" / "python"), "-u", "main.py", interactive=True)
                delay = 2 if time.time() - self.started_at > 60 else min(delay * 2, 60)
                self.restarts += 1
                self.status = "restarting"
                self.started_at = None
                self.log(f"⏹ توقف الكود (رمز {code}) — إعادة التشغيل بعد {delay} ثانية")
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            self.status = "error"
            self.log(f"❌ خطأ في المشغّل: {error}")

    def start(self):
        if self.task is None or self.task.done():
            self.restarts = 0
            self.status = "installing"
            self.task = asyncio.create_task(self.supervise())

    async def stop(self):
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None
        self.status = "stopped"
        self.started_at = None

    def view(self):
        return {
            "id": self.meta["id"], "name": self.meta["name"], "enabled": bool(self.meta["enabled"]),
            "status": self.status,
            "restarts": self.restarts,
            "uptime": int(time.time() - self.started_at) if self.started_at else None,
        }


class Manager:
    def __init__(self, db):
        self.db = db
        self.bots: dict[str, Bot] = {}
        self.lock = asyncio.Lock()

    def load(self):
        BOTS.mkdir(parents=True, exist_ok=True)
        os.chmod(BOTS, 0o711)
        rows = self.db.all("SELECT bots.*, users.disabled FROM bots JOIN users ON users.id = bots.user_id")
        for row in rows:
            disabled = row.pop("disabled")
            bot = Bot(row)
            bot.kill_all()
            self.bots[row["id"]] = bot
            if row["enabled"] and not disabled:
                bot.start()

    def owned(self, user_id: int) -> list[Bot]:
        return sorted((b for b in self.bots.values() if b.meta["user_id"] == user_id),
                      key=lambda b: b.meta["created"], reverse=True)

    async def save(self, bot_id: str | None, user_id: int, name: str, code: str, requirements: str,
                   files: bytes = b"") -> Bot:
        async with self.lock:
            if bot_id:
                bot = self.bots[bot_id]
                await bot.stop()
                self.db.run("UPDATE bots SET name=?, code=?, requirements=?, enabled=1 WHERE id=?",
                            name, code, requirements, bot_id)
            else:
                bot_id = uuid.uuid4().hex[:10]
                self.db.run("INSERT INTO bots (id, user_id, name, code, requirements, enabled, created) "
                            "VALUES (?,?,?,?,?,1,?)", bot_id, user_id, name, code, requirements, time.time())
                bot = self.bots[bot_id] = Bot({"id": bot_id, "num": 0})
            bot.meta = self.db.one("SELECT * FROM bots WHERE id=?", bot_id)
            bot.uid = UID_BASE + bot.meta["num"]
            bot.prepare()
            bot.log_path.unlink(missing_ok=True)
            if files:
                try:
                    await bot.file_op("unpack", data=files)
                except (OSError, TimeoutError):
                    bot.log("❌ تعذّر فك بعض ملفات السورس")
            bot.start()
            return bot

    async def set_enabled(self, bot_id: str, enabled: bool):
        async with self.lock:
            bot = self.bots[bot_id]
            await bot.stop()
            bot.meta["enabled"] = int(enabled)
            self.db.run("UPDATE bots SET enabled=? WHERE id=?", int(enabled), bot_id)
            if enabled:
                bot.start()

    async def set_user_active(self, user_id: int, active: bool):
        async with self.lock:
            for bot in self.owned(user_id):
                if not active:
                    await bot.stop()
                elif bot.meta["enabled"]:
                    bot.start()

    async def delete(self, bot_id: str):
        async with self.lock:
            bot = self.bots.pop(bot_id)
            await bot.stop()
            self.db.run("DELETE FROM bots WHERE id=?", bot_id)
            shutil.rmtree(bot.dir, ignore_errors=True)

    async def shutdown(self):
        await asyncio.gather(*(b.stop() for b in self.bots.values()))
