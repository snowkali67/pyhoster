"""يقرأ سورس بوت مضغوطاً (zip): ملف التشغيل والمكتبات وباقي الملفات."""
import io
import zipfile
import zlib

from runner import detect_packages, parse_requirements

MAX_FILES = 400
MAX_TOTAL = 50_000_000
ENTRIES = ("main.py", "bot.py", "app.py", "run.py", "start.py", "index.py")
SKIP = {"__MACOSX", "__pycache__", ".git", ".venv", "venv", "node_modules", ".DS_Store"}


def read_source(data: bytes) -> tuple[str, str, bytes]:
    """يعيد (كود التشغيل، المكتبات، zip منظّف لباقي الملفات)، أو ValueError برسالة للمستخدم."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            items = []
            for info in archive.infolist():
                parts = [p for p in info.filename.replace("\\", "/").split("/") if p not in ("", ".")]
                if info.is_dir() or not parts or SKIP.intersection(parts):
                    continue
                if ".." in parts:
                    raise ValueError("الملف المضغوط يحتوي مسارات غير آمنة")
                items.append((parts, info))
            if len(items) > MAX_FILES:
                raise ValueError(f"عدد الملفات أكبر من {MAX_FILES}")
            if sum(info.file_size for _, info in items) > MAX_TOTAL:
                raise ValueError("حجم الملفات بعد فك الضغط أكبر من 50 ميغابايت")
            # أغلب السورسات داخل مجلد واحد: نتجاوزه
            while items and all(len(p) > 1 and p[0] == items[0][0][0] for p, _ in items):
                items = [(p[1:], info) for p, info in items]
            files = {"/".join(p): archive.read(info) for p, info in items}
    except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, EOFError):
        raise ValueError("ملف zip تالف أو محمي بكلمة مرور")

    scripts = [name for name in files if name.endswith(".py") and "/" not in name]
    entry = next((name for name in ENTRIES if name in files), scripts[0] if len(scripts) == 1 else None)
    if not entry:
        raise ValueError("لم أجد ملف التشغيل: سمِّه main.py أو bot.py وضعه في أول المجلد")
    try:
        code = files[entry].decode("utf-8-sig")
        if "requirements.txt" in files:
            requirements = "\n".join(parse_requirements(files["requirements.txt"].decode("utf-8-sig")))
        else:
            requirements = "\n".join(extra_packages(files, entry))
    except UnicodeDecodeError:
        raise ValueError("ملف التشغيل و requirements.txt يجب أن يكونا بترميز UTF-8")

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as clean:
        for name, content in files.items():
            if name != "main.py":
                clean.writestr(name, content)
    return code, requirements, out.getvalue()


def extra_packages(files: dict[str, bytes], entry: str) -> list[str]:
    """مكتبات تستوردها الملفات الأخرى (ملف التشغيل يحلله المشغّل)، دون وحدات المشروع نفسه."""
    local = {part.removesuffix(".py") for name in files for part in name.split("/")}
    found = set()
    for name, content in files.items():
        if name.endswith(".py") and name != entry:
            imports = detect_packages(content.decode("utf-8-sig", errors="replace"))
            found |= {package for module, package in imports.items() if module.split(".")[0] not in local}
    return sorted(found)
