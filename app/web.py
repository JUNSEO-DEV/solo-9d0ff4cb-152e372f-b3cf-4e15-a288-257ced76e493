"""Flask 应用：密钥轮换演练台（原库入口）。"""
from __future__ import annotations

import io
import logging
import os

from flask import Flask, jsonify, render_template, request, send_file

from . import db, handoff, worker
from .crypto import InvalidToken

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("web")


def create_app() -> Flask:
    app = Flask(__name__)
    os.makedirs(os.path.dirname(db.config.DB_PATH) or ".", exist_ok=True)
    db.init_db(seed=True)
    worker.start_worker()

    # ---------------- 页面 ---------------- #
    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/state")
    def api_state():
        return jsonify(db.get_state())

    # ---------------- 轮换控制 ---------------- #
    @app.post("/api/rotation/start")
    def api_start():
        try:
            result = db.start_rotation()
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify(result), 201

    @app.post("/api/rotation/retry")
    def api_retry():
        try:
            result = db.retry_failed()
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify(result)

    # ---------------- 单包控制 ---------------- #
    @app.post("/api/archives/<archive_id>/pause")
    def api_pause(archive_id):
        paused = _flag(request, "paused", default=True)
        try:
            db.set_paused(archive_id, paused)
        except LookupError:
            return jsonify({"error": "归档不存在"}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify({"ok": True})

    @app.post("/api/archives/<archive_id>/fail")
    def api_fail(archive_id):
        enabled = _flag(request, "enabled", default=True)
        try:
            db.set_fail_simulation(archive_id, enabled)
        except LookupError:
            return jsonify({"error": "归档不存在"}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify({"ok": True})

    # ---------------- 下载 ---------------- #
    @app.get("/archives/<archive_id>/download")
    def api_download(archive_id):
        try:
            plaintext, row = db.open_archive(archive_id)
        except LookupError:
            return jsonify({"error": "归档不存在"}), 404
        except (InvalidToken, ValueError) as exc:
            log.error("download failed for %s: %s", archive_id, exc)
            return jsonify({"error": f"解密失败: {exc}"}), 500
        return send_file(
            io.BytesIO(plaintext),
            mimetype=row["content_type"],
            as_attachment=True,
            download_name=row["filename"],
        )

    # ---------------- 停用密钥 ---------------- #
    @app.post("/api/keys/<key_id>/retire")
    def api_retire(key_id):
        try:
            result = db.retire_key(key_id)
        except LookupError:
            return jsonify({"error": "密钥不存在"}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify(result)

    # ---------------- 交接包（原库 -> 恢复机） ---------------- #
    @app.post("/api/handoff/build")
    def api_handoff_build():
        """值班员勾选归档 + 输入交接口令，当场生成加密交接包。

        1. 逐份用各自当前密钥解密并核对原始 SHA-256；
        2. 用口令派生密钥重新加密，交接包不携带任何原库密钥；
        3. 任一份校验失败（缺件、密钥不匹配、哈希不符）-> 不生成交接包（503）。
        轮换与停用旧密钥不因此暂停：每个包都按它那一刻依赖的密钥读取。
        口令只从请求体读取，不写日志、不落盘。
        """
        payload = request.get_json(silent=True) or {}
        archive_ids = payload.get("archive_ids")
        passphrase = payload.get("passphrase", "")
        if (not isinstance(archive_ids, list) or not archive_ids
                or not all(isinstance(a, str) for a in archive_ids)):
            return jsonify({"error": "请至少勾选一份归档"}), 400
        try:
            handoff.validate_passphrase(passphrase)
        except handoff.HandoffBuildError as exc:
            return jsonify({"error": str(exc)}), 400

        # 归档逐行按各自当前密钥解密并核对哈希；制包与自验都只操作内存中
        # 的明文快照，不会出现“读到一半库被改”。
        try:
            members = db.read_archives_for_handoff(archive_ids)
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        except (InvalidToken, ValueError) as exc:
            log.error("handoff rejected, archive verification failed: %s", exc)
            return jsonify({"error": f"归档校验失败，未生成交接包: {exc}"}), 503
        try:
            package_bytes, summary = handoff.build_package(members, passphrase)
        except handoff.HandoffVerifyError as exc:
            log.error("handoff rejected: %s", exc)
            return jsonify({"error": f"归档校验失败，未生成交接包: {exc}"}), 503
        except handoff.HandoffBuildError as exc:
            return jsonify({"error": str(exc)}), 409
        return send_file(
            io.BytesIO(package_bytes),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=f"handoff-{summary['package_id']}.json",
            max_age=0,
        )

    @app.errorhandler(500)
    def internal_error(exc):
        log.exception("internal error")
        return jsonify({"error": "服务器内部错误"}), 500

    return app


def _flag(req, name: str, *, default: bool) -> bool:
    """同时兼容 JSON body 与表单参数。"""
    if req.is_json:
        payload = req.get_json(silent=True) or {}
        if name in payload:
            return bool(payload[name])
    value = req.form.get(name)
    if value is None:
        value = req.args.get(name)
    if value is None:
        return default
    return value.lower() in ("1", "true", "yes", "on")


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
