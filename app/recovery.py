"""恢复端 Flask 应用：只接受交接包与交接口令，不接触原库。

该进程与 `app.web` 是两套独立入口：Docker Compose 里恢复端不挂载原库
数据卷，进程内也没有读取原库 SQLite 的代码路径。恢复端只做三件事：
  1. 接收上传的交接包（JSON 外层容器）与交接口令；
  2. 用口令派生密钥解包，逐成员核对原始文件名、字节数与 SHA-256；
  3. 全部成员校验通过后，才提供一份 ZIP 下载。

任一口令错误、缺件、内容损坏都会在解包阶段失败：页面只显示错误，
不会返回任何成员明文、也不会生成 ZIP。
"""
from __future__ import annotations

import io
import os
import secrets
import threading
import time
import zipfile

from flask import Flask, jsonify, render_template, request, send_file

from .handoff import HandoffError, unpack_package

# 一次解包成功的结果只在内存中保留很短时间，且只允许下载一次
DOWNLOAD_TTL_SECONDS = float(
    os.environ.get("RECOVERY_DOWNLOAD_TTL_SECONDS", "600"))
MAX_UPLOAD_BYTES = int(
    os.environ.get("RECOVERY_MAX_UPLOAD_BYTES", str(64 * 1024 * 1024)))
# 连续解包失败后对该客户端做短暂冷却，抵挡口令在线穷举
FAILS_BEFORE_COOLDOWN = 5
COOLDOWN_SECONDS = 30.0


def build_zip(members: list[dict]) -> bytes:
    """把已核验的成员打成 ZIP：原文件名 + 原始字节，全部 STORED 不改内容。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for member in members:
            info = zipfile.ZipInfo(member["filename"], date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o600 << 16
            zf.writestr(info, member["plaintext"])
    return buf.getvalue()


class _TokenStore:
    """解包成功后按一次性令牌暂存 ZIP；下载一次即失效，超时即清理。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, dict] = {}
        self._failures: dict[str, list] = {}  # 客户端 IP -> [次数, 直到时间]

    def put(self, package_id: str, members: list[dict], zip_bytes: bytes) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._expire(now)
            self._items[token] = {
                "package_id": package_id,
                "zip_bytes": zip_bytes,
                "created_at": now,
                "expires_at": now + DOWNLOAD_TTL_SECONDS,
            }
        return token

    def take(self, token: str) -> dict | None:
        now = time.time()
        with self._lock:
            self._expire(now)
            # pop：一次性使用
            return self._items.pop(token, None)

    def in_cooldown(self, client: str) -> float:
        """返回剩余冷却秒数；不在冷却中返回 0。"""
        now = time.time()
        with self._lock:
            entry = self._failures.get(client)
            if not entry:
                return 0.0
            count, until = entry
            if until > now:
                return until - now
            if count >= FAILS_BEFORE_COOLDOWN:
                self._failures.pop(client, None)
            return 0.0

    def note_failure(self, client: str) -> None:
        now = time.time()
        with self._lock:
            count, until = self._failures.get(client, (0, 0.0))
            if until and until <= now:
                count = 0
            count += 1
            until = now + COOLDOWN_SECONDS if count >= FAILS_BEFORE_COOLDOWN else 0.0
            self._failures[client] = [count, until]

    def note_success(self, client: str) -> None:
        with self._lock:
            self._failures.pop(client, None)

    def _expire(self, now: float) -> None:
        expired = [t for t, v in self._items.items() if v["expires_at"] <= now]
        for token in expired:
            self._items.pop(token, None)


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates")
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    store = _TokenStore()

    def _client_key() -> str:
        return request.remote_addr or "unknown"

    @app.get("/")
    def index():
        return render_template("recovery.html",
                               max_upload_mb=MAX_UPLOAD_BYTES // (1024 * 1024))

    def _error(message: str, status: int = 400):
        return jsonify({"error": message}), status

    @app.post("/api/handoff/unpack")
    def api_unpack():
        client = _client_key()
        remaining = store.in_cooldown(client)
        if remaining:
            return _error(
                f"连续解包失败次数过多，请 {int(remaining) + 1} 秒后再试", 429)

        upload = request.files.get("package")
        passphrase = request.form.get("passphrase", "")
        if upload is None or upload.filename == "":
            return _error("请选择交接包文件")
        raw = upload.read()
        if not raw:
            return _error("交接包为空")
        if len(raw) > MAX_UPLOAD_BYTES:
            return _error("交接包超出大小限制", 413)
        # 口令只走请求体，不拼进 URL / 日志；解包失败一律只回错误，
        # 不回传任何成员文件名、明文或部分结果。
        try:
            result = unpack_package(raw, passphrase)
        except HandoffError as exc:
            store.note_failure(client)
            return _error(str(exc), 422)
        except Exception:  # 未预期的解析异常也不得泄漏内容
            store.note_failure(client)
            return _error("交接包无法解包", 422)

        store.note_success(client)
        members = result["members"]
        zip_bytes = build_zip(members)
        token = store.put(result["package_id"], members, zip_bytes)
        return jsonify({
            "package_id": result["package_id"],
            "created_at": result.get("created_at"),
            "verified_members": [
                {"filename": m["filename"], "sha256": m["sha256"],
                 "size": m["size"]}
                for m in members
            ],
            "zip_token": token,
            "zip_download_url": f"/api/handoff/download/{token}",
            "expires_in_seconds": int(DOWNLOAD_TTL_SECONDS),
        })

    @app.get("/api/handoff/download/<token>")
    def api_download(token: str):
        item = store.take(token)
        if item is None:
            return _error("下载链接已失效，请重新解包", 404)
        package_id = item["package_id"]
        return send_file(
            io.BytesIO(item["zip_bytes"]),
            mimetype="application/zip",
            as_attachment=True,
            download_name=f"restored-{package_id}.zip",
        )

    @app.errorhandler(413)
    def too_large(_exc):
        return _error("交接包超出大小限制", 413)

    @app.errorhandler(500)
    def internal_error(_exc):
        return _error("服务器内部错误，未能解包", 500)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8001)
