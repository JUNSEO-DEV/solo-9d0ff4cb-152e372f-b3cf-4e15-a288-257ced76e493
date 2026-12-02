"""交接包格式：用交接口令加密的离线交付容器。

设计目标：
  * 交接包与原库密钥完全无关——恢复机没有、也不需要原库的 Fernet 秘钥；
  * 每份归档在制包前都用其当前依赖的原库密钥解密并核对原始 SHA-256；
  * 交接包内的每份成员都在制包时再次核对明文哈希；
  * 解包必须全部成员校验通过，才产出 ZIP，绝不返回部分结果；
  * 口令错误、缺件、内容损坏统一按失败处理，不泄漏细节。

交接包外层是 JSON（只含 KDF 参数与不透明密文）：

    {
      "format": "backup-handoff-v1",
      "package_id": "...",
      "created_at": "...",
      "kdf": {"name": "PBKDF2-HMAC-SHA256",
              "iterations": 600000, "salt_b64": "..."},
      "manifest_token": "<Fernet(manifest JSON)>",
      "tokens": ["<Fernet(member plaintext)>", ...]
    }

manifest（同样用口令派生密钥加密）列出每个成员的原始文件名、原始 SHA-256、
原始字节数以及对应密文 token 的 SHA-256/长度。因此：

  * 口令错误 / manifest 或成员密文损坏 -> Fernet 认证失败；
  * 缺件（tokens 数量与 manifest 不符、token 哈希不符）-> 解包失败；
  * 所有成员逐一解密并核对原始 SHA-256 后，才生成 ZIP。

不做来源签名：能拿到口令的人可以重新制包。这是演练程序的已知限制。
"""
from __future__ import annotations

import base64
import json
import os
import uuid
from datetime import datetime, timezone

from .crypto import (
    PASSPHRASE_KDF_ITERATIONS,
    PASSPHRASE_SALT_BYTES,
    InvalidToken,
    decrypt_blob,
    derive_passphrase_key,
    encrypt_blob,
    safe_member_filename,
    sha256_hex,
)

FORMAT = "backup-handoff-v1"
KDF_NAME = "PBKDF2-HMAC-SHA256"
MIN_KDF_ITERATIONS = 100_000
MAX_KDF_ITERATIONS = 2_000_000
MAX_MEMBERS = 10_000
MIN_PASSPHRASE_CHARS = 8

_GENERIC_UNPACK_ERROR = "交接口令错误，或交接包缺件/内容损坏，未能解包"


class HandoffError(Exception):
    """交接包构建或解包失败（可直接展示给值班员）。"""


class HandoffBuildError(HandoffError):
    pass


class HandoffVerifyError(HandoffError):
    """原库归档校验失败，按规则不生成交接包。"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: object) -> bytes:
    if not isinstance(text, str):
        raise ValueError("expected base64 string")
    try:
        return base64.b64decode(text, validate=True)
    except Exception as exc:
        raise ValueError("invalid base64") from exc


def validate_passphrase(passphrase: object) -> str:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise HandoffBuildError(
            f"交接口令至少需要 {MIN_PASSPHRASE_CHARS} 个字符")
    return passphrase


def build_package(members: list[dict], passphrase: str) -> tuple[bytes, dict]:
    """构建交接包。

    members 每项: {"filename": str, "plaintext": bytes, "sha256": str}
    制包前再次核对传入明文的 SHA-256；不一致立即失败（不生成任何输出）。
    返回 (package_bytes, summary)。
    """
    passphrase = validate_passphrase(passphrase)
    if not members:
        raise HandoffBuildError("至少选择一个归档")
    if len(members) > MAX_MEMBERS:
        raise HandoffBuildError(f"单个交接包最多 {MAX_MEMBERS} 份归档")

    salt = os.urandom(PASSPHRASE_SALT_BYTES)
    key = derive_passphrase_key(passphrase, salt, PASSPHRASE_KDF_ITERATIONS)

    manifest_members: list[dict] = []
    tokens: list[str] = []
    seen_names: set[str] = set()
    for index, member in enumerate(members):
        filename = safe_member_filename(member["filename"])
        if filename in seen_names:
            raise HandoffBuildError(
                f"所选归档文件名重复，无法保证原文件名唯一: {filename}")
        seen_names.add(filename)

        plaintext: bytes = member["plaintext"]
        actual_sha = sha256_hex(plaintext)
        expected_sha = member.get("sha256")
        if expected_sha is not None and expected_sha != actual_sha:
            raise HandoffVerifyError(
                f"归档 {filename} 明文 SHA-256 校验失败，未生成交接包")
        if expected_sha is None:
            expected_sha = actual_sha

        token = encrypt_blob(key, plaintext)
        # 写进包的密文立即回读校验，确认能用口令派生的密钥解开且哈希一致
        if sha256_hex(decrypt_blob(key, token)) != expected_sha:
            raise HandoffBuildError(
                f"归档 {filename} 交接包密文自检失败，未生成交接包")

        tokens.append(_b64e(token))
        manifest_members.append({
            "index": index,
            "filename": filename,
            "sha256": expected_sha,
            "size": len(plaintext),
            "token_sha256": sha256_hex(token),
            "token_size": len(token),
        })

    manifest = {"member_count": len(manifest_members),
                "members": manifest_members}
    manifest_token = encrypt_blob(
        key,
        json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
        .encode("utf-8"),
    )
    package_id = uuid.uuid4().hex
    outer = {
        "format": FORMAT,
        "package_id": package_id,
        "created_at": _now(),
        "kdf": {
            "name": KDF_NAME,
            "iterations": PASSPHRASE_KDF_ITERATIONS,
            "salt_b64": _b64e(salt),
        },
        "manifest_token": _b64e(manifest_token),
        "tokens": tokens,
    }
    package_bytes = json.dumps(
        outer, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    summary = {
        "package_id": package_id,
        "created_at": outer["created_at"],
        "member_count": len(manifest_members),
        "member_filenames": [m["filename"] for m in manifest_members],
        "member_sha256": {m["filename"]: m["sha256"] for m in manifest_members},
    }
    return package_bytes, summary


def _load_outer(package_bytes: bytes) -> dict:
    try:
        outer = json.loads(package_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandoffError("交接包格式无法识别") from exc
    if not isinstance(outer, dict) or outer.get("format") != FORMAT:
        raise HandoffError("交接包格式无法识别")
    if not isinstance(outer.get("package_id"), str):
        raise HandoffError("交接包缺少 package_id")

    kdf = outer.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("name") != KDF_NAME:
        raise HandoffError("交接包 KDF 参数不支持")
    iterations = kdf.get("iterations")
    if (not isinstance(iterations, int) or isinstance(iterations, bool)
            or not MIN_KDF_ITERATIONS <= iterations <= MAX_KDF_ITERATIONS):
        raise HandoffError("交接包 KDF 迭代次数不合法")
    try:
        salt = _b64d(kdf.get("salt_b64"))
    except ValueError as exc:
        raise HandoffError("交接包 KDF 盐值损坏") from exc
    if not 8 <= len(salt) <= 64:
        raise HandoffError("交接包 KDF 盐值长度异常")
    if not isinstance(outer.get("manifest_token"), str):
        raise HandoffError("交接包缺少清单")
    if not isinstance(outer.get("tokens"), list):
        raise HandoffError("交接包缺少成员密文")
    return outer


def unpack_package(package_bytes: bytes, passphrase: str) -> dict:
    """解包并校验全部成员。

    只有在所有成员都解密成功、原始 SHA-256 与字节数全部一致后才返回
    明文；任一失败都抛 HandoffError，调用方不得输出任何部分结果。
    """
    outer = _load_outer(package_bytes)
    if not isinstance(passphrase, str) or not passphrase:
        raise HandoffError(_GENERIC_UNPACK_ERROR)

    try:
        salt = _b64d(outer["kdf"]["salt_b64"])
        key = derive_passphrase_key(
            passphrase, salt, outer["kdf"]["iterations"])
    except (ValueError, TypeError) as exc:
        raise HandoffError("交接包 KDF 参数损坏") from exc

    try:
        manifest_raw = decrypt_blob(key, _b64d(outer["manifest_token"]))
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (InvalidToken, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandoffError(_GENERIC_UNPACK_ERROR) from exc

    if not isinstance(manifest, dict):
        raise HandoffError(_GENERIC_UNPACK_ERROR)
    members = manifest.get("members")
    member_count = manifest.get("member_count")
    if (not isinstance(members, list)
            or not isinstance(member_count, int)
            or isinstance(member_count, bool)
            or member_count != len(members)
            or member_count > MAX_MEMBERS):
        raise HandoffError(_GENERIC_UNPACK_ERROR)

    tokens = outer["tokens"]
    if len(tokens) != member_count:
        raise HandoffError("交接包缺件：成员密文数量与清单不一致")

    results: list[dict] = []
    seen_names: set[str] = set()
    for index, member in enumerate(members):
        if not isinstance(member, dict) or member.get("index") != index:
            raise HandoffError("交接包清单顺序异常")
        try:
            filename = safe_member_filename(member.get("filename"))
            expected_sha = member["sha256"]
            expected_size = member["size"]
            expected_token_sha = member["token_sha256"]
            expected_token_size = member["token_size"]
            if not isinstance(expected_sha, str):
                raise ValueError("sha256 type")
            if not isinstance(expected_size, int) or isinstance(expected_size, bool):
                raise ValueError("size type")
            if not isinstance(expected_token_sha, str):
                raise ValueError("token sha type")
            if not isinstance(expected_token_size, int) or isinstance(expected_token_size, bool):
                raise ValueError("token size type")
            token = _b64d(tokens[index])
        except (ValueError, TypeError, KeyError) as exc:
            raise HandoffError("交接包缺件或清单损坏") from exc

        if len(token) != expected_token_size or sha256_hex(token) != expected_token_sha:
            raise HandoffError(f"交接包缺件或内容损坏：{filename}")
        try:
            plaintext = decrypt_blob(key, token)
        except InvalidToken as exc:
            raise HandoffError(_GENERIC_UNPACK_ERROR) from exc
        if len(plaintext) != expected_size or sha256_hex(plaintext) != expected_sha:
            raise HandoffError(f"归档 {filename} 原始 SHA-256 校验失败")
        if filename in seen_names:
            raise HandoffError(f"交接包内文件名重复: {filename}")
        seen_names.add(filename)
        results.append({
            "filename": filename,
            "plaintext": plaintext,
            "sha256": expected_sha,
            "size": expected_size,
        })

    return {
        "package_id": outer["package_id"],
        "created_at": outer.get("created_at"),
        "members": results,
    }


__all__ = [
    "FORMAT",
    "HandoffError",
    "HandoffBuildError",
    "HandoffVerifyError",
    "validate_passphrase",
    "build_package",
    "unpack_package",
]
