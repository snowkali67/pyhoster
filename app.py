import asyncio
import base64
import binascii
import hmac
import os
import re
import tempfile
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

from db import db
from runner import Manager
from zipsource import read_source

COOKIE = "pyhoster_session"
SESSION = 60 * 60 * 24 * 30
MAX_BOTS = 5
manager = Manager(db)
attempts: dict[str, list[float]] = defaultdict(list)


@asynccontextmanager
async def lifespan(_):
    db.open()
    manager.load()
    yield
    await manager.shutdown()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def client_ip(request: Request) -> str:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "")


def limited(key: str, count: int, window: int) -> list[float]:
    now = time.time()
    attempts[key] = recent = [t for t in attempts[key] if now - t < window]
    if len(recent) >= count:
        raise HTTPException(429, "محاولات كثيرة، انتظر قليلاً")
    return recent


def sign(user: dict, expiry: str) -> str:
    # ربط التوقيع بكلمة المرور: تغييرها يُنهي الجلسات القديمة
    message = f"{user['id']}.{expiry}.{user['hash']}".encode()
    return hmac.new(db.setting("secret").encode(), message, "sha256").hexdigest()


def current_user(request: Request) -> dict | None:
    parts = request.cookies.get(COOKIE, "").split(".")
    if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit() or int(parts[1]) < time.time():
        return None
    user = db.one("SELECT * FROM users WHERE id=?", int(parts[0]))
    if not user or user["disabled"] or not hmac.compare_digest(parts[2].encode(), sign(user, parts[1]).encode()):
        return None
    return user


def csrf(request: Request):
    # ترويسة مخصصة لا يستطيع موقع آخر إرسالها دون إذن
    if request.headers.get("x-pyhoster") != "1":
        raise HTTPException(403)


def guard(request: Request) -> dict:
    user = current_user(request)
    if not user:
        raise HTTPException(401, "سجّل الدخول أولاً")
    if request.method != "GET":
        csrf(request)
    return user


def admin(user: dict = Depends(guard)) -> dict:
    if not user["is_admin"]:
        raise HTTPException(403, "للأدمن فقط")
    return user


def set_cookie(request: Request, response: Response, value: str, age: int):
    secure = request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
    # None + Partitioned حتى يعمل الدخول داخل إطار المعاينة أيضاً
    flags = "SameSite=None; Secure; Partitioned" if secure else "SameSite=Lax"
    response.headers.append("set-cookie", f"{COOKIE}={value}; Path=/; HttpOnly; Max-Age={age}; {flags}")


def start_session(request: Request, response: Response, user: dict):
    expiry = str(int(time.time()) + SESSION)
    set_cookie(request, response, f"{user['id']}.{expiry}.{sign(user, expiry)}", SESSION)


class Credentials(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=200)


class BotInput(BaseModel):
    name: str = Field(max_length=60)
    code: str = Field(max_length=500_000)
    requirements: str = Field(default="", max_length=5_000)


class ZipInput(BaseModel):
    name: str = Field(default="", max_length=60)
    requirements: str = Field(default="", max_length=5_000)
    data: str = Field(max_length=14_000_000)  # base64، حتى 10 ميغابايت تقريباً


class Line(BaseModel):
    text: str = Field(max_length=4_000)


class FileBody(BaseModel):
    path: str = Field(min_length=1, max_length=200)
    data: str = Field(max_length=14_000_000)  # base64، حتى 10 ميغابايت تقريباً


class NewPassword(BaseModel):
    password: str = Field(min_length=6, max_length=200)


class Flag(BaseModel):
    value: bool


@app.api_route("/", methods=["GET", "HEAD"])
def index():
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/api/session")
def session(request: Request):
    user = current_user(request)
    return {
        "user": user and {"id": user["id"], "username": user["username"], "admin": bool(user["is_admin"])},
        "registration": db.setting("registration") == "1",
    }


@app.post("/api/register", dependencies=[Depends(csrf)])
def register(body: Credentials, request: Request, response: Response):
    if db.setting("registration") != "1":
        raise HTTPException(403, "التسجيل مغلق حالياً")
    name = body.username.strip().lower()
    if not re.fullmatch(r"[\w.\-]{3,32}", name):
        raise HTTPException(400, "اسم المستخدم من 3 إلى 32 حرفاً أو رقماً دون مسافات")
    if len(body.password) < 6:
        raise HTTPException(400, "كلمة المرور 6 أحرف على الأقل")
    recent = limited("register:" + client_ip(request), 5, 3600)
    if name == "admin" or db.one("SELECT 1 FROM users WHERE username=?", name):
        raise HTTPException(409, "اسم المستخدم محجوز")
    user_id = db.create_user(name, body.password)
    recent.append(time.time())
    start_session(request, response, db.one("SELECT * FROM users WHERE id=?", user_id))
    return {"ok": True}


@app.post("/api/login", dependencies=[Depends(csrf)])
def login(body: Credentials, request: Request, response: Response):
    name = body.username.strip().lower()
    recent = limited(f"login:{client_ip(request)}:{name}", 10, 300)
    user = db.one("SELECT * FROM users WHERE username=?", name)
    if not db.verify(user, body.password):
        recent.append(time.time())
        raise HTTPException(401, "اسم المستخدم أو كلمة المرور غير صحيحة")
    if user["disabled"]:
        raise HTTPException(403, "هذا الحساب موقوف")
    start_session(request, response, user)
    return {"ok": True}


@app.post("/api/logout", dependencies=[Depends(csrf)])
def logout(request: Request, response: Response):
    set_cookie(request, response, "", 0)
    return {"ok": True}


def access(bot_id: str, user: dict = Depends(guard)):
    """البوت متاح لصاحبه وللأدمن فقط."""
    bot = manager.bots.get(bot_id)
    if not bot or (bot.meta["user_id"] != user["id"] and not user["is_admin"]):
        raise HTTPException(404, "البوت غير موجود")
    return bot


def target(user: dict, user_id: int | None) -> dict:
    """الحساب المقصود: الأدمن يستطيع الدخول إلى أي حساب."""
    if user_id is None or user_id == user["id"]:
        return user
    other = user["is_admin"] and db.one("SELECT * FROM users WHERE id=?", user_id)
    if not other:
        raise HTTPException(403, "غير مسموح")
    return other


def check(body: BotInput):
    if not body.code.strip():
        raise HTTPException(400, "اكتب الكود أو ارفع ملفاً أولاً")
    try:
        compile(body.code, "main.py", "exec")
    except (SyntaxError, ValueError) as e:
        line = getattr(e, "lineno", None)
        raise HTTPException(400, f"خطأ في الكود{f' (السطر {line})' if line else ''}: {getattr(e, 'msg', e)}")


@app.get("/api/bots")
def list_bots(user_id: int | None = None, user: dict = Depends(guard)):
    return [b.view() for b in manager.owned(target(user, user_id)["id"])]


@app.post("/api/bots")
async def create(body: BotInput, user_id: int | None = None, user: dict = Depends(guard)):
    owner = target(user, user_id)
    check(body)
    if not user["is_admin"] and len(manager.owned(owner["id"])) >= MAX_BOTS:
        raise HTTPException(400, f"الحد الأقصى {MAX_BOTS} أكواد لكل حساب")
    name = body.name.strip() or "بوت جديد"
    return (await manager.save(None, owner["id"], name, body.code, body.requirements)).view()


async def from_zip(body: ZipInput) -> tuple[BotInput, bytes]:
    try:
        data = base64.b64decode(body.data, validate=True)
        code, requirements, files = await asyncio.to_thread(read_source, data)
    except binascii.Error:
        raise HTTPException(400, "ملف غير صالح")
    except ValueError as e:
        raise HTTPException(400, str(e))
    requirements = "\n".join(filter(None, [body.requirements.strip(), requirements]))
    if len(code) > 500_000 or len(requirements) > 5_000:
        raise HTTPException(400, "ملف التشغيل أو قائمة المكتبات أكبر من المسموح")
    source = BotInput(name=body.name, code=code, requirements=requirements)
    check(source)
    return source, files


@app.post("/api/bots/zip")
async def create_zip(body: ZipInput, user_id: int | None = None, user: dict = Depends(guard)):
    owner = target(user, user_id)
    if not user["is_admin"] and len(manager.owned(owner["id"])) >= MAX_BOTS:
        raise HTTPException(400, f"الحد الأقصى {MAX_BOTS} أكواد لكل حساب")
    source, files = await from_zip(body)
    name = source.name.strip() or "بوت جديد"
    return (await manager.save(None, owner["id"], name, source.code, source.requirements, files)).view()


@app.put("/api/bots/{bot_id}/zip")
async def update_zip(body: ZipInput, bot=Depends(access)):
    owner = db.one("SELECT * FROM users WHERE id=?", bot.meta["user_id"])
    if owner["disabled"]:
        raise HTTPException(400, "الحساب موقوف")
    source, files = await from_zip(body)
    name = source.name.strip() or "بوت"
    return (await manager.save(bot.meta["id"], owner["id"], name, source.code, source.requirements, files)).view()


@app.get("/api/bots/{bot_id}")
def get_bot(bot=Depends(access)):
    return {**bot.view(), "requirements": bot.meta["requirements"], "code": bot.meta["code"]}


@app.put("/api/bots/{bot_id}")
async def update(body: BotInput, bot=Depends(access)):
    check(body)
    owner = db.one("SELECT * FROM users WHERE id=?", bot.meta["user_id"])
    if owner["disabled"]:
        raise HTTPException(400, "الحساب موقوف")
    name = body.name.strip() or "بوت"
    return (await manager.save(bot.meta["id"], owner["id"], name, body.code, body.requirements)).view()


@app.delete("/api/bots/{bot_id}")
async def delete(bot=Depends(access)):
    await manager.delete(bot.meta["id"])
    return {"ok": True}


@app.get("/api/bots/{bot_id}/logs")
def logs(bot=Depends(access)):
    return {"log": bot.read_log()}


@app.post("/api/bots/{bot_id}/input")
async def send_input(body: Line, bot=Depends(access)):
    try:
        await bot.send(body.text)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


async def file_op(bot, *args):
    try:
        return await bot.file_op(*args)
    except (OSError, TimeoutError, ValueError):
        raise HTTPException(400, "تعذّر تنفيذ العملية على الملف")


@app.get("/api/bots/{bot_id}/files")
async def files(bot=Depends(access)):
    return Response(await file_op(bot, "list"), media_type="application/json")


@app.get("/api/bots/{bot_id}/file")
async def download(path: str, bot=Depends(access)):
    data = await file_op(bot, "read", path)
    disposition = f"attachment; filename*=UTF-8''{quote(Path(path).name)}"
    return Response(data, media_type="application/octet-stream", headers={"content-disposition": disposition})


@app.put("/api/bots/{bot_id}/file")
async def upload(body: FileBody, bot=Depends(access)):
    try:
        data = base64.b64decode(body.data, validate=True)
    except binascii.Error:
        raise HTTPException(400, "ملف غير صالح")
    await file_op(bot, "write", body.path, data)
    return {"ok": True}


@app.delete("/api/bots/{bot_id}/file")
async def remove_file(path: str, bot=Depends(access)):
    await file_op(bot, "delete", path)
    return {"ok": True}


@app.post("/api/bots/{bot_id}/{action}")
async def action(action: str, bot=Depends(access)):
    if action not in ("start", "stop"):
        raise HTTPException(404)
    owner = db.one("SELECT * FROM users WHERE id=?", bot.meta["user_id"])
    if action == "start" and owner["disabled"]:
        raise HTTPException(400, "الحساب موقوف")
    await manager.set_enabled(bot.meta["id"], action == "start")
    return {"ok": True}


@app.get("/api/admin/users", dependencies=[Depends(admin)])
def users():
    rows = db.all("SELECT id, username, is_admin, disabled, created FROM users ORDER BY id")
    for row in rows:
        owned = manager.owned(row["id"])
        row.update(bots=len(owned), running=sum(b.status == "running" for b in owned))
    return rows


def account(user_id: int) -> dict:
    user = db.one("SELECT * FROM users WHERE id=?", user_id)
    if not user:
        raise HTTPException(404, "الحساب غير موجود")
    if user["is_admin"]:
        raise HTTPException(400, "حساب الأدمن يُدار من متغير ADMIN_PASSWORD")
    return user


@app.post("/api/admin/users/{user_id}/password", dependencies=[Depends(admin)])
def reset_password(user_id: int, body: NewPassword):
    db.set_password(account(user_id)["id"], body.password)
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/disabled", dependencies=[Depends(admin)])
async def disable(user_id: int, body: Flag):
    account(user_id)
    db.run("UPDATE users SET disabled=? WHERE id=?", int(body.value), user_id)
    await manager.set_user_active(user_id, not body.value)
    return {"ok": True}


@app.post("/api/admin/registration", dependencies=[Depends(admin)])
def registration(body: Flag):
    db.run("UPDATE settings SET value=? WHERE key='registration'", "1" if body.value else "0")
    return {"ok": True}


@app.get("/api/admin/backup", dependencies=[Depends(admin)])
def backup():
    handle, path = tempfile.mkstemp(suffix=".db")
    os.close(handle)
    db.backup(path)
    return FileResponse(path, filename="pyhoster.db", background=BackgroundTask(os.unlink, path))
