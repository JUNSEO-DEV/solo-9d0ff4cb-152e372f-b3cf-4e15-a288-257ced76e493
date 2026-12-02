"""交接包端到端自测：原库入口 + 恢复端入口，真实 HTTP 服务器。

覆盖：
  1. 制包 -> 恢复端解包 -> ZIP 内原文件名/原始字节与基线一致
  2. 交接包不包含原库密钥材料，恢复端不读原库数据库
  3. 轮换进行中制包：新旧密钥并存时逐份按当前密钥校验，内容仍一致
  4. 停用旧密钥后仍可制包/解包
  5. 口令错误、缺件、成员内容损坏、外层损坏 -> 恢复端只报错、不产出 ZIP
  6. 任一归档原始 SHA-256 校验失败 -> 原库不给出交接包
  7. ZIP 下载一次性、重新解包可再取
运行：python tests/handoff_selftest.py
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASS, FAIL = 0, 0
PASSPHRASE = "交接口令-2026-correct horse"


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {detail}")


def request(method: str, url: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            if ctype.startswith("application/json"):
                return resp.status, json.loads(raw), dict(resp.headers)
            return resp.status, raw, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw), dict(exc.headers)
        except json.JSONDecodeError:
            return exc.code, raw, dict(exc.headers)


def start_app(app) -> tuple:
    from werkzeug.serving import make_server
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def build_package(base: str, archive_ids: list[str],
                  passphrase: str = PASSPHRASE) -> tuple[int, object]:
    return request("POST", base + "/api/handoff/build",
                   {"archive_ids": archive_ids, "passphrase": passphrase})[:2]


def unpack(base: str, package_bytes: bytes,
           passphrase: str = PASSPHRASE) -> tuple[int, dict]:
    boundary = "----selftestboundary"
    parts = []
    parts.append(f"--{boundary}\r\n"
                 'Content-Disposition: form-data; name="package"; '
                 'filename="handoff.json"\r\n'
                 "Content-Type: application/octet-stream\r\n\r\n".encode())
    parts.append(package_bytes)
    parts.append(f"\r\n--{boundary}\r\n"
                 'Content-Disposition: form-data; name="passphrase"\r\n\r\n'
                 .encode())
    parts.append(passphrase.encode())
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    body = b"".join(parts)
    req = urllib.request.Request(
        base + "/api/handoff/unpack", data=body, method="POST",
        headers={"Content-Type":
                 f"multipart/form-data; boundary={boundary}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def download_zip(base: str, url: str) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(base + url, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def wait_state(base: str, predicate, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, last, _ = request("GET", base + "/api/state")
        if predicate(last):
            return last
        time.sleep(0.15)
    raise AssertionError(f"等待状态超时: {last}")


def vault_download(base: str, archive_id: str) -> bytes:
    # 归档可能是 application/json 内容类型，这里按原始字节读取
    with urllib.request.urlopen(
            f"{base}/archives/{archive_id}/download", timeout=30) as resp:
        assert resp.status == 200, f"下载失败 {resp.status}"
        return resp.read()


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="handoff-selftest-")
    db_path = os.path.join(tmp, "test.db")
    os.environ["ARCHIVE_DB_PATH"] = db_path
    os.environ["ROTATION_TICK_SECONDS"] = "0.2"
    os.environ["SEED_SAMPLES"] = "5"

    from app.web import app as vault_app
    from app.recovery import create_app as create_recovery_app

    vault, vault_base = start_app(vault_app)
    recovery_app = create_recovery_app()
    recovery, recovery_base = start_app(recovery_app)
    print(f"原库入口: {vault_base}   恢复端入口: {recovery_base}")
    print(f"数据库(仅原库使用): {db_path}")

    # ---------- 0. 基线 ---------- #
    print("\n[0] 基线")
    _, state, _ = request("GET", vault_base + "/api/state")
    archives = state["archives"]
    check("种子归档 5 份", len(archives) == 5)
    baseline = {}
    for a in archives:
        blob = vault_download(vault_base, a["id"])
        baseline[a["id"]] = blob
        check(f"基线 {a['filename']} SHA-256 与库记录一致",
              hashlib.sha256(blob).hexdigest() == a["plaintext_sha256"])
    ids = [a["id"] for a in archives]
    names = {a["id"]: a["filename"] for a in archives}

    # ---------- 1. 制包 / 解包 / ZIP ---------- #
    print("\n[1] 制包 -> 恢复端解包 -> ZIP 逐字节一致")
    status, pkg = build_package(vault_base, ids)
    check("制包成功返回文件 200", status == 200, str(pkg)[:200])
    check("交接包是二进制字符串", isinstance(pkg, bytes))
    assert isinstance(pkg, bytes)
    outer = json.loads(pkg)
    check("交接包格式标识正确", outer.get("format") == "backup-handoff-v1")
    check("交接包含 5 个成员密文", len(outer["tokens"]) == 5)

    status, body = unpack(recovery_base, pkg)
    check("恢复端解包成功 200", status == 200, str(body)[:200])
    check("恢复端回报 5 份成员全部校验通过",
          len(body.get("verified_members", [])) == 5)
    zip_url = body["zip_download_url"]
    status, zbytes = download_zip(recovery_base, zip_url)
    check("ZIP 下载 200", status == 200)
    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
        members = zf.namelist()
        check("ZIP 内文件名与原始文件名一致（无序）",
              sorted(members) == sorted(names.values()), str(members))
        for aid in ids:
            data = zf.read(names[aid])
            check(f"ZIP 内 {names[aid]} 原始字节一致",
                  data == baseline[aid] and
                  hashlib.sha256(data).hexdigest() ==
                  next(a["plaintext_sha256"] for a in archives if a["id"] == aid))
    check("ZIP 为 STORED 未改动内容", zipfile.ZipFile(io.BytesIO(zbytes)).getinfo(
        names[ids[0]]).compress_type == zipfile.ZIP_STORED)

    # 一次性下载
    status2, _ = download_zip(recovery_base, zip_url)
    check("同一 ZIP 链接只能用一次（第二次 404）", status2 == 404, str(status2))
    # 重新解包可重新取
    status, body2 = unpack(recovery_base, pkg)
    check("重新解包可再次获得下载", status == 200)
    status, _ = download_zip(recovery_base, body2["zip_download_url"])
    check("重新解包的链接可下载", status == 200)

    # ---------- 2. 原库密钥不入包，恢复端无原库依赖 ---------- #
    print("\n[2] 密钥隔离")
    conn = sqlite3.connect(db_path)
    key_materials = [r[0] for r in conn.execute(
        "SELECT material FROM keys").fetchall()]
    conn.close()
    check("交接包不含任何原库密钥材料",
          all(k.encode() not in pkg for k in key_materials))
    check("交接包不含密钥 ID 明文", b"key-v1" not in pkg)
    check("交接包不解 flate 压缩（明文不以原归档字节出现）",
          all(blob not in pkg for blob in baseline.values()))

    # 恢复端在完全拿不到原库的环境里单独启动（独立进程，DB 路径指向
    # 不存在的位置），仍然可以解包：证明它不依赖原库。
    pkg_file = os.path.join(tmp, "isolation-package.json")
    with open(pkg_file, "wb") as fh:
        fh.write(pkg)
    probe = r'''
import json, sys
from app.recovery import create_app
app = create_app()
client = app.test_client()
with open(sys.argv[1], "rb") as fh:
    resp = client.post(
        "/api/handoff/unpack",
        data={"package": (fh, "handoff.json"),
              "passphrase": sys.argv[2]},
        content_type="multipart/form-data")
print(json.dumps({
    "status": resp.status_code,
    "imported_db": "app.db" in sys.modules,
    "members": len((resp.get_json(silent=True) or {}).get(
        "verified_members", [])),
}))
'''
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT), env.get("PYTHONPATH", "")]).strip(os.pathsep)
    env["ARCHIVE_DB_PATH"] = os.path.join(tmp, "nonexistent", "no-such.db")
    import subprocess
    proc = subprocess.run(
        [sys.executable, "-c", probe, pkg_file, PASSPHRASE],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    check("恢复端独立进程解包成功", proc.returncode == 0 and
          json.loads(proc.stdout.strip().splitlines()[-1])["status"] == 200,
          (proc.stdout + proc.stderr)[-400:])
    if proc.returncode == 0:
        probe_out = json.loads(proc.stdout.strip().splitlines()[-1])
        check("恢复端独立进程未导入原库数据层", not probe_out["imported_db"])
        check("恢复端独立进程校验 5 份成员", probe_out["members"] == 5)

    # ---------- 3. 轮换进行中制包 ---------- #
    print("\n[3] 轮换进行中制包")
    status, rnd, _ = request("POST", vault_base + "/api/rotation/start")
    check("轮换启动 201", status == 201, str(rnd))
    new_key = rnd["new_key_id"]
    # 不等待，立即制包：此时新旧密钥并存的概率很高
    status, pkg_rot = build_package(vault_base, ids)
    check("轮换进行中制包成功 200", status == 200, str(pkg_rot)[:200])
    assert isinstance(pkg_rot, bytes)
    status, body = unpack(recovery_base, pkg_rot)
    check("轮换中交接包解包成功", status == 200, str(body)[:200])
    status, zbytes = download_zip(recovery_base, body["zip_download_url"])
    check("轮换中 ZIP 下载 200", status == 200)
    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
        ok = all(zf.read(names[aid]) == baseline[aid] for aid in ids)
    check("轮换中交接内容与原基线逐字节一致", ok)
    # 至少验证一次读取确实跨了新旧密钥（等轮换收尾后看 key 分布）
    state = wait_state(vault_base, lambda s: s["active_round"] is None)
    check("轮换已收尾且全部切到新密钥",
          all(a["key_id"] == new_key for a in state["archives"]))
    # 轮换结束前后各制一次包，内容都应一致（覆盖旧/新密钥读取路径）
    status, pkg_after = build_package(vault_base, ids)
    check("轮换收尾后制包成功 200", status == 200, str(pkg_after)[:200])
    status, body = unpack(recovery_base, pkg_after)
    check("轮换收尾后交接包解包成功", status == 200)
    status, zbytes = download_zip(recovery_base, body["zip_download_url"])
    check("轮换收尾后 ZIP 下载 200", status == 200)
    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
        ok = all(zf.read(names[aid]) == baseline[aid] for aid in ids)
    check("轮换收尾后交接内容逐字节一致", ok)

    # ---------- 4. 停用旧密钥后制包 ---------- #
    print("\n[4] 停用旧密钥后制包/解包")
    status, body, _ = request("POST", f"{vault_base}/api/keys/key-v1/retire")
    check("停用旧密钥成功 200", status == 200, str(body))
    status, pkg_retired = build_package(vault_base, ids)
    check("停用旧密钥后制包成功 200", status == 200, str(pkg_retired)[:200])
    status, body = unpack(recovery_base, pkg_retired)
    check("停用旧密钥后解包成功", status == 200, str(body)[:200])
    status, zbytes = download_zip(recovery_base, body["zip_download_url"])
    check("停用旧密钥后 ZIP 下载 200", status == 200)
    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
        ok = all(zf.read(names[aid]) == baseline[aid] for aid in ids)
    check("停用旧密钥后交接内容逐字节一致", ok)

    # ---------- 5. 恢复端失败路径：口令错 / 损坏 / 缺件 ---------- #
    print("\n[5] 恢复端失败路径")
    status, body = unpack(recovery_base, pkg_retired, "wrong-passphrase")
    check("口令错误 -> 422 且只报错", status == 422 and "error" in body,
          f"{status} {body}")
    check("口令错误不含 zip 下载链接", "zip_download_url" not in body)
    check("口令错误不泄漏成员文件名",
          all(fn not in json.dumps(body, ensure_ascii=False)
              for fn in names.values()))

    # 缺件：删掉一个成员密文
    outer = json.loads(pkg_retired)
    outer["tokens"] = outer["tokens"][:-1]
    missing_pkg = json.dumps(outer, ensure_ascii=False).encode()
    status, body = unpack(recovery_base, missing_pkg)
    check("缺件 -> 422 报错且无 ZIP", status == 422 and
          "zip_download_url" not in body, f"{status} {body}")

    # 成员内容损坏：翻转密文最后一字节
    outer = json.loads(pkg_retired)
    import base64
    token = bytearray(base64.urlsafe_b64decode(outer["tokens"][0]
                                               .encode()))
    token[-1] ^= 0x01
    outer["tokens"][0] = base64.urlsafe_b64encode(bytes(token)).decode()
    tampered = json.dumps(outer, ensure_ascii=False).encode()
    status, body = unpack(recovery_base, tampered)
    check("成员密文损坏 -> 422 报错且无 ZIP", status == 422 and
          "zip_download_url" not in body, f"{status} {body}")

    # 外层损坏：截断 JSON
    truncated = pkg_retired[: len(pkg_retired) // 2]
    status, body = unpack(recovery_base, truncated)
    check("交接包外层损坏 -> 422 报错且无 ZIP", status == 422 and
          "zip_download_url" not in body, f"{status} {body}")

    # 清单损坏（换 manifest_token 一个字节）
    outer = json.loads(pkg_retired)
    mt = bytearray(base64.urlsafe_b64decode(outer["manifest_token"].encode()))
    mt[len(mt) // 2] ^= 0x01
    outer["manifest_token"] = base64.urlsafe_b64encode(bytes(mt)).decode()
    status, body = unpack(recovery_base,
                          json.dumps(outer, ensure_ascii=False).encode())
    check("清单损坏 -> 422 报错且无 ZIP", status == 422 and
          "zip_download_url" not in body, f"{status} {body}")

    # ---------- 6. 原库侧：任一归档校验失败 -> 不给出交接包 ---------- #
    print("\n[6] 原库归档校验失败时不给出交接包")
    conn = sqlite3.connect(db_path)
    original = conn.execute(
        "SELECT ciphertext FROM archives WHERE id=?", (ids[0],)).fetchone()[0]
    bad = bytearray(original)
    bad[3] ^= 0x01
    conn.execute("UPDATE archives SET ciphertext=? WHERE id=?",
                 (bytes(bad), ids[0]))
    conn.commit()
    conn.close()
    status, body = build_package(vault_base, ids)
    check("任一归档损坏 -> 制包被拒（非 200）", status != 200,
          f"{status} {str(body)[:160]}")
    check("拒绝信息说明未生成交接包", isinstance(body, dict) and
          "未生成交接包" in body.get("error", ""), str(body)[:200])
    # 缩小选择也能确认该归档确实失败
    status, body = build_package(vault_base, [ids[0]])
    check("单份损坏归档制包同样被拒", status != 200)

    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE archives SET ciphertext=? WHERE id=?",
                 (original, ids[0]))
    conn.commit()
    conn.close()
    status, pkg_ok = build_package(vault_base, ids)
    check("恢复归档后制包重新成功", status == 200)

    # 口令太短 -> 400
    status, body = build_package(vault_base, ids, "short")
    check("制包口令过短 -> 400", status == 400, str(body))

    # 未勾选 -> 400
    status, body = build_package(vault_base, [])
    check("未勾选归档 -> 400", status == 400, str(body))

    # ---------- 7. 恢复端口令连续失败冷却 ---------- #
    print("\n[7] 恢复端连续失败冷却")
    for _ in range(5):
        status, _ = unpack(recovery_base, pkg_ok, "wrong-passphrase")
    status, body = unpack(recovery_base, pkg_ok)
    check("连续口令错误后短暂冷却（429）", status == 429, f"{status} {body}")

    vault.shutdown()
    recovery.shutdown()
    print(f"\n结果: {PASS} 通过, {FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
