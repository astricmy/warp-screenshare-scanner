"""Leitura estática de APK em Python puro, sem aapt, apksigner, ADB ou root.

Extrai apenas identidade técnica: pacote do manifesto binário, nomes de
bibliotecas nativas e o SHA-256 do certificado do primeiro signatário (bloco
v2/v3 ou PKCS#7 v1). Nenhum código do APK é executado ou extraído para disco.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import zipfile

MAX_MANIFEST = 4 * 1024 * 1024
MAX_SIGNING_BLOCK = 16 * 1024 * 1024
MAX_V1_SIGNATURE = 512 * 1024
_SIG_MAGIC = b"APK Sig Block 42"
_SCHEMES = {0xF05368C0: "v3", 0x1B93AD61: "v3.1", 0x7109871A: "v2"}
PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")
# Biblioteca principal do cliente Android do Roblox.
ROBLOX_LIBRARY = "libroblox.so"


class ApkError(ValueError):
    pass


# --------------------------------------------------------------------------- AXML

def _string_pool(data: bytes, offset: int) -> list[str]:
    _, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
    count, _style_count, flags, strings_start, _ = struct.unpack_from("<IIIII", data, offset + 8)
    if count > 200000 or offset + chunk_size > len(data):
        raise ApkError("Pool de strings inválido")
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from("<%dI" % count, data, offset + header_size)
    base = offset + strings_start
    result = []
    for item in offsets:
        position = base + item
        try:
            if utf8:
                length = data[position]
                position += 2 if length & 0x80 else 1
                size = data[position]
                if size & 0x80:
                    size = ((size & 0x7F) << 8) | data[position + 1]
                    position += 2
                else:
                    position += 1
                result.append(data[position:position + size].decode("utf-8", "replace"))
            else:
                size = struct.unpack_from("<H", data, position)[0]
                position += 2
                if size & 0x8000:
                    size = ((size & 0x7FFF) << 16) | struct.unpack_from("<H", data, position)[0]
                    position += 2
                result.append(data[position:position + size * 2].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            result.append("")
    return result


def parse_manifest(data: bytes) -> dict:
    """Lê o manifesto binário até a tag <application>; nunca interpreta recursos."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ApkError("Manifesto binário ausente")
    strings: list[str] = []
    info = {"package": "", "debuggable": None, "version_code": "", "shared_user_id": "", "permissions": []}
    offset = struct.unpack_from("<H", data, 2)[0]
    seen_tags = 0
    while offset + 8 <= len(data):
        kind, header_size, size = struct.unpack_from("<HHI", data, offset)
        if size < 8 or offset + size > len(data):
            break
        if kind == 0x0001:
            strings = _string_pool(data, offset)
        elif kind == 0x0102:
            seen_tags += 1
            name_index = struct.unpack_from("<I", data, offset + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, offset + 24)
            tag = strings[name_index] if name_index < len(strings) else ""
            for number in range(min(attr_count, 256)):
                base = offset + 16 + attr_start + number * attr_size
                if base + 20 > offset + size:
                    break
                _ns, attr_name, raw, _sz, _res, data_type, value = struct.unpack_from("<IIIHBBI", data, base)
                name = strings[attr_name] if attr_name < len(strings) else ""
                text = strings[raw] if raw != 0xFFFFFFFF and raw < len(strings) else ""
                if tag == "manifest" and name == "package":
                    info["package"] = text
                elif tag == "manifest" and name == "versionCode" and data_type in (0x10, 0x11):
                    info["version_code"] = str(value)
                elif tag == "manifest" and name == "sharedUserId":
                    info["shared_user_id"] = text[:128]
                elif tag == "application" and name == "debuggable" and data_type == 0x12:
                    info["debuggable"] = value != 0
                elif tag in ("uses-permission", "uses-permission-sdk-23") and name == "name" and text:
                    if len(info["permissions"]) < 256 and text not in info["permissions"]:
                        info["permissions"].append(text[:160])
            if tag == "application" or seen_tags > 512:
                break
        offset += size
    if not PACKAGE_RE.fullmatch(info["package"] or ""):
        info["package"] = ""
    return info


# ------------------------------------------------------------------- assinatura

def _prefixed(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ApkError("Sequência truncada")
    size = struct.unpack_from("<I", data, offset)[0]
    end = offset + 4 + size
    if end > len(data):
        raise ApkError("Sequência truncada")
    return data[offset + 4:end], end


def _sequence(data: bytes) -> list[bytes]:
    items, offset = [], 0
    while offset < len(data) and len(items) < 64:
        item, offset = _prefixed(data, offset)
        items.append(item)
    return items


def _first_certificate(scheme_value: bytes) -> bytes | None:
    signers = _sequence(_prefixed(scheme_value, 0)[0])
    for signer in signers:
        signed_data, _ = _prefixed(signer, 0)
        _digests, offset = _prefixed(signed_data, 0)
        certificates, _ = _prefixed(signed_data, offset)
        for certificate in _sequence(certificates):
            if certificate[:1] == b"\x30":
                return certificate
    return None


def _end_of_central_directory(handle, size: int) -> tuple[int, int]:
    window = min(size, 65536 + 22)
    handle.seek(size - window)
    tail = handle.read(window)
    position = tail.rfind(b"PK\x05\x06")
    if position < 0 or position + 22 > len(tail):
        raise ApkError("ZIP sem diretório central")
    cd_size, cd_offset = struct.unpack_from("<II", tail, position + 12)
    if cd_offset + cd_size > size:
        raise ApkError("Diretório central inválido")
    return cd_offset, cd_size


def signing_block_certificates(handle, size: int) -> dict:
    """Retorna {'scheme': 'v2'|'v3'|..., 'certificate': bytes} do bloco de assinatura."""
    cd_offset, _ = _end_of_central_directory(handle, size)
    if cd_offset < 32:
        return {}
    handle.seek(cd_offset - 24)
    footer = handle.read(24)
    if footer[8:] != _SIG_MAGIC:
        return {}
    block_size = struct.unpack_from("<Q", footer, 0)[0]
    if not 24 <= block_size <= MAX_SIGNING_BLOCK or block_size + 8 > cd_offset:
        raise ApkError("Bloco de assinatura inválido")
    handle.seek(cd_offset - block_size - 8)
    block = handle.read(block_size + 8)
    if struct.unpack_from("<Q", block, 0)[0] != block_size:
        raise ApkError("Bloco de assinatura inconsistente")
    pairs = block[8:-24]
    offset, found = 0, {}
    while offset + 12 <= len(pairs):
        length = struct.unpack_from("<Q", pairs, offset)[0]
        if length < 4 or offset + 8 + length > len(pairs):
            break
        pair_id = struct.unpack_from("<I", pairs, offset + 8)[0]
        if pair_id in _SCHEMES:
            found[_SCHEMES[pair_id]] = pairs[offset + 12:offset + 8 + length]
        offset += 8 + length
    for scheme in ("v3.1", "v3", "v2"):
        if scheme in found:
            try:
                certificate = _first_certificate(found[scheme])
            except ApkError:
                continue
            if certificate:
                return {"scheme": scheme, "certificate": certificate}
    return {}


def _der(data: bytes, offset: int) -> tuple[int, int, int]:
    """Retorna (tag, início do conteúdo, fim) de um elemento DER."""
    if offset + 2 > len(data):
        raise ApkError("DER truncado")
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or start + count > len(data):
            raise ApkError("Comprimento DER inválido")
        length = int.from_bytes(data[start:start + count], "big")
        start += count
    end = start + length
    if end > len(data):
        raise ApkError("DER truncado")
    return tag, start, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    items, offset = [], start
    while offset < end and len(items) < 32:
        tag, content, stop = _der(data, offset)
        items.append((tag, offset, content, stop))
        offset = stop
    return items


def pkcs7_first_certificate(data: bytes) -> bytes | None:
    """ContentInfo → SignedData → certificates [0] → primeiro Certificate."""
    tag, start, end = _der(data, 0)
    if tag != 0x30:
        return None
    content_info = _children(data, start, end)
    if len(content_info) < 2 or content_info[1][0] != 0xA0:
        return None
    _, _, inner_start, inner_end = content_info[1]
    tag, signed_start, signed_end = _der(data, inner_start)
    if tag != 0x30:
        return None
    for child_tag, offset, content, stop in _children(data, signed_start, signed_end):
        if child_tag == 0xA0:
            for cert_tag, cert_offset, _, cert_stop in _children(data, content, stop):
                if cert_tag == 0x30:
                    return data[cert_offset:cert_stop]
    return None


# --------------------------------------------------------------------- inspeção

def inspect_handle(handle, size: int, *, read_manifest=True) -> dict:
    """Inspeciona um APK aberto (somente leitura, seekable)."""
    result = {"package": "", "debuggable": None, "version_code": "", "libraries": [],
              "roblox_library": False, "dex_count": 0, "certificate_sha256": "",
              "signature_scheme": "", "manifest_read": False, "entries": 0}
    try:
        block = signing_block_certificates(handle, size)
    except (ApkError, struct.error, OSError):
        block = {}
    if block:
        result["certificate_sha256"] = hashlib.sha256(block["certificate"]).hexdigest()
        result["signature_scheme"] = block["scheme"]
    handle.seek(0)
    with zipfile.ZipFile(handle) as archive:
        infos = archive.infolist()
        result["entries"] = len(infos)
        libraries = set()
        v1 = None
        for info in infos[:20000]:
            name = info.filename.replace("\\", "/")
            if name.startswith("lib/") and name.endswith(".so"):
                libraries.add(name.rsplit("/", 1)[-1][:120])
            elif re.fullmatch(r"classes[0-9]*\.dex", name):
                result["dex_count"] += 1
            elif v1 is None and re.fullmatch(r"META-INF/[^/]+\.(?:RSA|DSA|EC)", name, re.I):
                v1 = info
        result["libraries"] = sorted(libraries)[:64]
        result["roblox_library"] = ROBLOX_LIBRARY in libraries
        if read_manifest:
            try:
                info = archive.getinfo("AndroidManifest.xml")
                if info.file_size <= MAX_MANIFEST:
                    manifest = parse_manifest(archive.read(info))
                    result.update(package=manifest["package"], debuggable=manifest["debuggable"],
                                  version_code=manifest["version_code"], manifest_read=bool(manifest["package"]))
            except (KeyError, ApkError, struct.error, IndexError, zipfile.BadZipFile, RuntimeError):
                pass
        if not result["certificate_sha256"] and v1 is not None and v1.file_size <= MAX_V1_SIGNATURE:
            try:
                certificate = pkcs7_first_certificate(archive.read(v1))
                if certificate:
                    result["certificate_sha256"] = hashlib.sha256(certificate).hexdigest()
                    result["signature_scheme"] = "v1"
            except (ApkError, zipfile.BadZipFile, RuntimeError):
                pass
    return result


def inspect_bundle(handle) -> dict:
    """XAPK/APKS: somente nomes de entradas e manifest.json (pacote declarado)."""
    result = {"package": "", "roblox_library": False, "apks": [], "bundle": True}
    with zipfile.ZipFile(handle) as archive:
        names = [info.filename for info in archive.infolist()[:5000]]
        result["apks"] = [name.rsplit("/", 1)[-1][:120] for name in names if name.lower().endswith(".apk")][:32]
        result["roblox_library"] = any(name.endswith("/" + ROBLOX_LIBRARY) for name in names)
        for candidate in ("manifest.json", "info.json", "meta.sai_v2.json"):
            try:
                info = archive.getinfo(candidate)
            except KeyError:
                continue
            if info.file_size > 256 * 1024:
                continue
            try:
                meta = json.loads(archive.read(info).decode("utf-8", "replace"))
            except (ValueError, RuntimeError, zipfile.BadZipFile):
                continue
            if isinstance(meta, dict):
                value = meta.get("package_name") or meta.get("package") or meta.get("packageName") or ""
                if isinstance(value, str) and PACKAGE_RE.fullmatch(value):
                    result["package"] = value
                    break
        if not result["package"]:
            for apk in result["apks"]:
                stem = apk[:-4]
                if PACKAGE_RE.fullmatch(stem) and not stem.startswith("config."):
                    result["package"] = stem
                    break
    return result


def inspect_bytes(data: bytes) -> dict:
    return inspect_handle(io.BytesIO(data), len(data))


def roblox_identity(info: dict, official_package="com.roblox.client") -> str:
    """'oficial-pacote', 'biblioteca' ou '' conforme o APK se apresenta como Roblox."""
    if info.get("package") == official_package:
        return "pacote"
    if info.get("roblox_library"):
        return "biblioteca"
    return ""


STORE_INSTALLERS = {"com.android.vending", "com.sec.android.app.samsungapps", "com.amazon.venezia",
                    "com.huawei.appmarket", "com.xiaomi.mipicks", "com.heytap.market", "com.vivo.appstore"}
OFFICIAL_PACKAGES = {"com.roblox.client", "com.roblox.client.vnggames"}
_CLONE_TOKENS = re.compile(r"(?i)(client|exec|delta|arceus|codex|fluxus|hydrogen|mod|hack|inject|cheat|menu|exploit)")


def roblox_package_kind(package: str, official=OFFICIAL_PACKAGES) -> str:
    """'clone' imita o identificador oficial; 'suspeito' cita Roblox com termo de mod; '' para o resto.

    Apps de fãs (skins, quizzes, wallpapers) citam Roblox no identificador e não
    são clientes: só o prefixo oficial ou um termo de modificação contam.
    """
    if package in official:
        return ""
    low = package.casefold()
    if low.startswith("com.roblox"):
        return "clone"
    if "roblox" in low and _CLONE_TOKENS.search(low.replace("roblox", " ")):
        return "suspeito"
    return ""


def official_certificates(signatures: dict) -> set[str]:
    values = signatures.get("roblox", {}).get("official_certificates_sha256", [])
    return {v.replace(":", "").lower() for v in values
            if isinstance(v, str) and re.fullmatch(r"[a-fA-F0-9]{64}", v.replace(":", ""))}


def assess(info: dict, official: set[str]) -> tuple[str, str, str] | None:
    """Classifica um APK que se apresenta como Roblox. None = sem relação ou oficial."""
    identity = roblox_identity(info)
    if not identity:
        return None
    certificate = info.get("certificate_sha256", "")
    package = info.get("package", "")
    if identity == "biblioteca" and package and package not in OFFICIAL_PACKAGES:
        return ("PROVÁVEL", "modded_client",
                "APK com o motor do Roblox sob outro identificador de pacote (cliente modificado ou clonado)")
    if certificate and official and certificate not in official:
        return ("PROVÁVEL", "modded_client",
                "APK do Roblox assinado por certificado não oficial (cliente modificado)")
    if info.get("debuggable") and certificate not in official:
        return ("INDÍCIO", "hint", "APK do Roblox compilado como depurável")
    return None
