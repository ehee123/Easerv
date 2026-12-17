# -*- coding: utf-8 -*-
"""EaServ —— Windows 托盘式 HTTPS 静态网页托管服务

功能：
    * 托盘常驻，一键启动/重启 HTTPS 静态站点（多线程，浏览器并发加载不卡）
    * 生成自签名证书（自动写入 SAN，支持附加 IP/域名，可一键装进本机信任区）
    * 导入已有证书（crt/pem/cer + key），或导入 PFX/P12（自动拆分并保留证书链）
    * 证书信息查看、开机自启
    * 访问日志：记录来访 IP、客户端名称、访问/离开时间与停留时长（access_log.csv）
"""

from __future__ import annotations

import csv
import datetime
import functools
import importlib
import ipaddress
import json
import logging
import os
import queue
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

# ==================== 路径 / 常量 ====================
def _application_dir():
    """程序数据目录。

    源码运行时用 py 文件所在目录；PyInstaller 打包成 exe 后必须用 exe 所在目录，
    否则配置、日志、证书会被写进临时解包目录（_MEIPASS，退出即删除）。
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = _application_dir()
CFG_PATH = os.path.join(BASE_DIR, "config.json")
LOG_PATH = os.path.join(BASE_DIR, "easerv.log")
DEFAULT_CERT_DIR = os.path.join(BASE_DIR, "certs")

APP_TITLE = "EaServ"
APP_VERSION = "1.1.0"

MIN_PY = (3, 10)
CERT_FILE = "server.crt"
KEY_FILE = "server.key"

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


# ==================== 依赖自动安装（清华源） ====================
def install_package(pkg: str) -> None:
    subprocess.check_call([
        sys.executable, "-m", "pip", "install",
        "-i", "https://pypi.tuna.tsinghua.edu.cn/simple",
        pkg,
    ])


def ensure_dependencies() -> None:
    if getattr(sys, "frozen", False):
        # 打包成 exe 后依赖已经在 exe 里，sys.executable 是 exe 本身，不能再调 pip。
        return
    required = {
        "cryptography": "cryptography",
        "pystray": "pystray",
        "PIL": "pillow",
    }
    for import_name, pip_name in required.items():
        try:
            importlib.import_module(import_name)
        except ImportError:
            print(f"【自动安装】缺失包：{import_name}，正在安装 {pip_name} ...")
            install_package(pip_name)


ensure_dependencies()

import tkinter as tk  # noqa: E402
from tkinter import filedialog, messagebox, simpledialog  # noqa: E402

from PIL import Image, ImageDraw  # noqa: E402
from pystray import Icon, Menu, MenuItem  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

try:
    import winreg
except ImportError:  # 非 Windows 环境只用于自测
    winreg = None


# ==================== 日志 ====================
_logger = None


def log():
    """文件日志：pythonw 没有控制台，出问题时看 easerv.log。"""
    global _logger
    if _logger is not None:
        return _logger
    lg = logging.getLogger("easerv")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 2 * 1024 * 1024:
            os.replace(LOG_PATH, LOG_PATH + ".old")
    except OSError:
        pass
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    try:
        fh = logging.FileHandler(LOG_PATH, encoding="utf-8")
        fh.setFormatter(fmt)
        lg.addHandler(fh)
    except OSError:
        pass
    if sys.stderr is not None:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(fmt)
        lg.addHandler(sh)
    if not lg.handlers:
        lg.addHandler(logging.NullHandler())
    _logger = lg
    return lg


# ==================== 配置 ====================
DEFAULT_CFG = {
    "easerv_web_root": BASE_DIR,
    "easerv_listen_ip": "0.0.0.0",
    "easerv_browser_host": "",
    "easerv_port": 8080,
    "easerv_cert_path": "",
    "easerv_key_path": "",
    "easerv_auto_start": False,
}

# Legacy keys remain readable so existing config.json files keep working.
LEGACY_CFG_KEYS = {
    "web_root": "easerv_web_root",
    "listen_ip": "easerv_listen_ip",
    "browser_host": "easerv_browser_host",
    "port": "easerv_port",
    "cert_path": "easerv_cert_path",
    "key_path": "easerv_key_path",
    "auto_start": "easerv_auto_start",
}

cfg = dict(DEFAULT_CFG)
msg_queue = queue.Queue()

_httpd = None
_server_thread = None
_server_lock = threading.Lock()
_tray_icon = None
_tk_root = None


def default_host():
    try:
        return socket.gethostname()
    except OSError:
        return "localhost"


def abs_path(path):
    """相对路径统一按程序目录解析，避免受当前工作目录影响。"""
    if not path:
        return ""
    path = os.path.expanduser(str(path))
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    return os.path.normpath(path)


def load_config():
    data = {}
    if os.path.isfile(CFG_PATH):
        try:
            # utf-8-sig：兼容记事本/PowerShell 写出的带 BOM 的 UTF-8 文件
            with open(CFG_PATH, "r", encoding="utf-8-sig") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
        except Exception as exc:
            log().warning("配置文件读取失败，使用默认配置：%s", exc)
    cfg_data = dict(DEFAULT_CFG)
    cfg_data["easerv_browser_host"] = default_host()
    for key, value in data.items():
        if key in DEFAULT_CFG:
            cfg_data[key] = value
        elif key in LEGACY_CFG_KEYS and LEGACY_CFG_KEYS[key] not in data:
            cfg_data[LEGACY_CFG_KEYS[key]] = value
    try:
        cfg_data["easerv_port"] = int(cfg_data.get("easerv_port") or 8080)
    except (TypeError, ValueError):
        cfg_data["easerv_port"] = 8080
    cfg_data["easerv_web_root"] = abs_path(cfg_data.get("easerv_web_root") or BASE_DIR)
    cfg_data["easerv_cert_path"] = abs_path(cfg_data.get("easerv_cert_path") or "")
    cfg_data["easerv_key_path"] = abs_path(cfg_data.get("easerv_key_path") or "")
    cfg_data["easerv_auto_start"] = bool(cfg_data.get("easerv_auto_start"))
    cfg_data["easerv_browser_host"] = cfg_data.get("easerv_browser_host") or default_host()
    if not os.path.isfile(CFG_PATH) or any(key in data for key in LEGACY_CFG_KEYS):
        save_config(cfg_data)
    return cfg_data


def save_config(cfg_data):
    tmp = CFG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg_data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CFG_PATH)


# ==================== 证书工具 ====================
def _split_tokens(text):
    return [tok for tok in re.split(r"[,;\s]+", text or "") if tok]


def build_san_list(host, extra="", include_loopback=True):
    """构造 SAN 列表：主机名（自动识别是否为 IP）+ 附加 IP + 回环地址。"""
    host = (host or "").strip()
    if not host:
        raise ValueError("主机名不能为空")

    items = []

    def add(value):
        value = (value or "").strip()
        if not value:
            return
        try:
            items.append(x509.IPAddress(ipaddress.ip_address(value)))
        except ValueError:
            items.append(x509.DNSName(value))

    add(host)
    if host.lower() != "localhost":
        add("localhost")
    for token in _split_tokens(extra):
        try:
            ipaddress.ip_address(token)
        except ValueError:
            raise ValueError(f"IP 地址格式错误：{token}") from None
        add(token)
    if include_loopback:
        add("127.0.0.1")
        add("::1")

    result, seen = [], set()
    for item in items:
        key = (type(item).__name__, str(item.value))
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def san_to_text(san_list):
    parts = []
    for item in san_list:
        kind = "DNS" if isinstance(item, x509.DNSName) else "IP"
        parts.append(f"{kind}:{item.value}")
    return ", ".join(parts)


def cert_not_before(cert):
    try:
        return cert.not_valid_before_utc
    except AttributeError:
        return cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)


def cert_not_after(cert):
    try:
        return cert.not_valid_after_utc
    except AttributeError:
        return cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)


def _key_to_pem(private_key):
    if isinstance(private_key, rsa.RSAPrivateKey):
        fmt = serialization.PrivateFormat.TraditionalOpenSSL
    else:
        fmt = serialization.PrivateFormat.PKCS8
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=fmt,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _write_bytes(path, data):
    folder = os.path.dirname(os.path.abspath(path))
    if folder:
        os.makedirs(folder, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def _normalize_cert_bytes(data):
    if b"-----BEGIN CERTIFICATE-----" in data:
        return data
    try:
        cert = x509.load_der_x509_certificate(data)
    except ValueError:
        raise ValueError("无法识别的证书文件（需要 PEM 或 DER 格式）") from None
    return cert.public_bytes(serialization.Encoding.PEM)


def _normalize_key_bytes(data):
    if b"-----BEGIN" in data:
        return data
    try:
        private_key = serialization.load_der_private_key(data, password=None)
    except Exception:
        raise ValueError("无法识别的私钥文件（需要 PEM 或 DER 格式）") from None
    return _key_to_pem(private_key)


def verify_cert_key(cert_path, key_path):
    """用 Python ssl 实际加载一次，确认证书/私钥可用且互相匹配。"""
    if not os.path.isfile(cert_path):
        raise ValueError(f"证书文件不存在：{cert_path}")
    if not os.path.isfile(key_path):
        raise ValueError(f"私钥文件不存在：{key_path}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    except ssl.SSLError as exc:
        raise ValueError(f"证书与私钥不匹配或格式不受支持：{exc}") from exc
    except OSError as exc:
        raise ValueError(f"证书/私钥文件无法读取：{exc}") from exc


def generate_self_signed_cert(host, extra_ips="", days=3650, out_dir=None,
                             overwrite=True, key_size=2048):
    """生成自签名证书 + 私钥，返回证书信息字典。失败时抛异常。"""
    host = (host or "").strip()
    if not host:
        raise ValueError("主机名不能为空")
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise ValueError("有效期必须是整数天数") from None
    if days < 1:
        raise ValueError("有效期必须大于 0 天")

    out_dir = os.path.abspath(out_dir or DEFAULT_CERT_DIR)
    os.makedirs(out_dir, exist_ok=True)
    crt_path = os.path.join(out_dir, CERT_FILE)
    key_path = os.path.join(out_dir, KEY_FILE)
    if not overwrite and (os.path.exists(crt_path) or os.path.exists(key_path)):
        raise FileExistsError(f"{out_dir} 中已存在 {CERT_FILE} / {KEY_FILE}")

    san_list = build_san_list(host, extra_ips)
    now = datetime.datetime.now(datetime.timezone.utc)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=int(key_size))
    public_key = private_key.public_key()

    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, host[:64]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "EaServ"),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))  # 容忍客户端时钟偏差
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    )
    cert = builder.sign(private_key, hashes.SHA256())

    _write_bytes(crt_path, cert.public_bytes(serialization.Encoding.PEM))
    _write_bytes(key_path, _key_to_pem(private_key))
    verify_cert_key(crt_path, key_path)

    info = {
        "cert_path": crt_path,
        "key_path": key_path,
        "host": host,
        "san": san_to_text(san_list),
        "not_after": cert_not_after(cert),
        "serial": format(cert.serial_number, "x"),
    }
    log().info("已生成自签证书：%s（SAN：%s）", crt_path, info["san"])
    return info


def read_cert_info(cert_path):
    """读取证书信息（支持 PEM / DER）。"""
    if not cert_path or not os.path.isfile(cert_path):
        raise ValueError(f"证书文件不存在：{cert_path}")
    with open(cert_path, "rb") as f:
        data = f.read()
    try:
        cert = x509.load_pem_x509_certificate(data)
    except ValueError:
        cert = x509.load_der_x509_certificate(data)

    cn = "(无)"
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        cn = attr.value
        break
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_text = san_to_text(list(san))
    except x509.ExtensionNotFound:
        san_text = "(无)"
    not_after = cert_not_after(cert)
    return {
        "path": cert_path,
        "cn": cn,
        "san": san_text,
        "not_before": cert_not_before(cert),
        "not_after": not_after,
        "days_left": (not_after - datetime.datetime.now(datetime.timezone.utc)).days,
        "serial": format(cert.serial_number, "x"),
        "issuer": cert.issuer.rfc4514_string(),
        "cert": cert,
    }


def import_cert_and_key(cert_file, key_file, out_dir=None, overwrite=True):
    """导入外部 crt/pem + key：校验通过后复制到目标目录。"""
    if not os.path.isfile(cert_file):
        raise ValueError(f"证书文件不存在：{cert_file}")
    if not os.path.isfile(key_file):
        raise ValueError(f"私钥文件不存在：{key_file}")
    with open(cert_file, "rb") as f:
        cert_data = _normalize_cert_bytes(f.read())
    with open(key_file, "rb") as f:
        key_data = _normalize_key_bytes(f.read())

    out_dir = os.path.abspath(out_dir or os.path.dirname(os.path.abspath(cert_file)))
    os.makedirs(out_dir, exist_ok=True)
    crt_path = os.path.join(out_dir, CERT_FILE)
    key_path = os.path.join(out_dir, KEY_FILE)
    if not overwrite and (os.path.exists(crt_path) or os.path.exists(key_path)):
        raise FileExistsError(f"{out_dir} 中已存在 {CERT_FILE} / {KEY_FILE}")

    _write_bytes(crt_path, cert_data)
    _write_bytes(key_path, key_data)
    verify_cert_key(crt_path, key_path)

    info = read_cert_info(crt_path)
    info["cert_path"] = crt_path
    info["key_path"] = key_path
    log().info("已导入证书：%s", crt_path)
    return info


def import_pfx(pfx_file, password="", out_dir=None, overwrite=True):
    """导入 PFX/P12：自动拆分为 cert(含证书链) + key。"""
    if not os.path.isfile(pfx_file):
        raise ValueError(f"PFX/P12 文件不存在：{pfx_file}")
    with open(pfx_file, "rb") as f:
        data = f.read()
    pwd = password.encode("utf-8") if password else None
    try:
        private_key, cert, extra = pkcs12.load_key_and_certificates(data, pwd)
    except ValueError as exc:
        raise ValueError(f"PFX/P12 解析失败（密码错误或文件损坏）：{exc}") from exc
    if private_key is None or cert is None:
        raise ValueError("该 PFX/P12 文件里没有找到证书或私钥")

    out_dir = os.path.abspath(out_dir or DEFAULT_CERT_DIR)
    os.makedirs(out_dir, exist_ok=True)
    crt_path = os.path.join(out_dir, CERT_FILE)
    key_path = os.path.join(out_dir, KEY_FILE)
    if not overwrite and (os.path.exists(crt_path) or os.path.exists(key_path)):
        raise FileExistsError(f"{out_dir} 中已存在 {CERT_FILE} / {KEY_FILE}")

    chain = [cert] + list(extra or [])
    cert_pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain)
    _write_bytes(crt_path, cert_pem)
    _write_bytes(key_path, _key_to_pem(private_key))
    verify_cert_key(crt_path, key_path)

    info = read_cert_info(crt_path)
    info["cert_path"] = crt_path
    info["key_path"] = key_path
    info["chain_len"] = len(chain)
    log().info("已导入 PFX：%s（证书链 %d 张）", crt_path, len(chain))
    return info


# ==================== Windows 证书信任区 ====================
def _certutil(*args):
    return subprocess.run(
        ["certutil", "-user"] + list(args),
        capture_output=True,
        text=True,
        errors="replace",
        creationflags=NO_WINDOW,
    )


def _norm_serial(serial):
    return str(serial).strip().lstrip("0").lower()


def is_cert_trusted(cert_path):
    """查询证书是否已安装到当前用户的受信任根证书颁发机构。"""
    try:
        info = read_cert_info(cert_path)
    except Exception:
        return False
    serial = _norm_serial(info["serial"])
    for selector in (info["serial"], info["cn"]):
        if not selector:
            continue
        proc = _certutil("-store", "Root", str(selector))
        if proc.returncode != 0:
            continue
        flat = re.sub(r"\s+", "", (proc.stdout or "")).lower()
        if serial and serial in flat:
            return True
    return False


def install_cert_to_trust_store(cert_path):
    """把证书装进当前用户的 Root 存储（无需管理员权限）。"""
    if not os.path.isfile(cert_path):
        raise ValueError(f"证书文件不存在：{cert_path}")
    proc = _certutil("-addstore", "-f", "Root", cert_path)
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    log().info("certutil addstore rc=%s %s", proc.returncode, output)
    if proc.returncode != 0:
        raise RuntimeError(f"安装证书失败（certutil 返回 {proc.returncode}）：\n{output}")
    return True


def remove_cert_from_trust_store(cert_path):
    """从当前用户 Root 存储中删除该证书（按序列号）。"""
    info = read_cert_info(cert_path)
    proc = _certutil("-delstore", "Root", info["serial"])
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    log().info("certutil delstore rc=%s %s", proc.returncode, output)
    if proc.returncode != 0:
        raise RuntimeError(f"删除证书失败（certutil 返回 {proc.returncode}）：\n{output}")
    return True



# ==================== 访问日志 ====================
ACCESS_LOG_PATH = os.path.join(BASE_DIR, "access_log.csv")
ACCESS_LOG_MAX_BYTES = 5 * 1024 * 1024
ACCESS_LOG_HEADER = [
    "来访IP", "客户端名称", "访问时间", "离开时间",
    "停留时长", "停留秒数", "请求数", "客户端信息(User-Agent)",
]

VISIT_PING_PATH = "/__easerv_visit__"
LEGACY_VISIT_PING_PATH = "/__pt_visit__"
VISIT_PING_INTERVAL = 5      # 网页心跳间隔（秒），用来统计真实停留时长
VISIT_IDLE_SECONDS = 30      # 超过该时间无请求/心跳，判定访客已离开并写日志
VISIT_MONITOR_INTERVAL = 2   # 后台清理超时会话的间隔（秒）

_visit_lock = threading.Lock()
_visit_sessions = {}         # ip -> 当前在线访客会话
_visit_file_lock = threading.Lock()
_visit_monitor_stop = threading.Event()
_visit_monitor_thread = None

_client_name_lock = threading.Lock()
_client_names = {}           # ip -> 客户端名称（空串表示解析中或解析失败）

# 注入到每个 HTML 页面末尾的计数脚本：打开即上报，之后定时心跳，关闭页面时再补一次
VISIT_BEACON_SCRIPT = (
    b"<script data-easerv-visit=\"1\">(function(){"
    b"if(window.__easervVisitBeacon)return;window.__easervVisitBeacon=true;"
    b"function p(){try{var u=\"/__easerv_visit__?t=\"+Date.now();"
    b"if(window.fetch){fetch(u,{cache:\"no-store\",keepalive:true}).catch(function(){});}"
    b"else{var x=new XMLHttpRequest();x.open(\"GET\",u,true);x.send();}}catch(e){}}"
    b"p();setInterval(p," + str(VISIT_PING_INTERVAL * 1000).encode("ascii") + b");"
    b"window.addEventListener(\"pagehide\",p);"
    b"document.addEventListener(\"visibilitychange\",function(){"
    b"if(document.visibilityState===\"hidden\")p();});"
    b"})();</script>"
)


def _now():
    return time.time()


def _fmt_time(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_duration(seconds):
    total = int(max(0.0, seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def inject_visit_beacon(data):
    """往 HTML 页面末尾注入心跳脚本（已注入过的不重复注入）。"""
    if b"data-easerv-visit" in data or b"data-pt-visit" in data:
        return data
    idx = data.lower().rfind(b"</body>")
    if idx < 0:
        return data + VISIT_BEACON_SCRIPT
    return data[:idx] + VISIT_BEACON_SCRIPT + data[idx:]


def _is_loopback(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


# ---------- 客户端名称解析（NetBIOS 计算机名 → 反向 DNS） ----------
def _netbios_status_request():
    """构造 NetBIOS 节点状态查询报文（NBNS，UDP 137，通配符名 "*"）。"""
    txid = int.from_bytes(os.urandom(2), "big").to_bytes(2, "big")
    header = txid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    encoded = bytearray([0x20])
    for b in b"*" + b"\x00" * 15:   # 第一层编码：每个字节拆成两个 'A'..'P' 字符
        encoded.append(0x41 + (b >> 4))
        encoded.append(0x41 + (b & 0x0F))
    encoded.append(0x00)
    question = bytes(encoded) + b"\x00\x21\x00\x01"   # NBSTAT / IN
    return header + question


def _skip_dns_name(data, pos):
    """跳过报文里的一个名字（支持压缩指针和第一层编码），返回下一个位置。"""
    total = 0
    while pos < len(data):
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + length
        total += length
        if total > 255 or pos > len(data):
            return None
    return None


def _parse_nbstat_names(rdata):
    """解析 NBSTAT 响应里的名字列表：优先 <00> 计算机名，其次 <20> 文件服务名。"""
    if not rdata:
        return ""
    names = []
    for i in range(rdata[0]):
        off = 1 + i * 18
        if off + 18 > len(rdata):
            break
        raw = rdata[off:off + 15]
        suffix = rdata[off + 15]
        flags = int.from_bytes(rdata[off + 16:off + 18], "big")
        name = raw.split(b"\x00")[0].decode("ascii", "ignore").strip()
        if name:
            names.append((name, suffix, bool(flags & 0x8000)))
    for wanted in (0x00, 0x20):
        for name, suffix, group in names:
            if suffix == wanted and not group:
                return name
    return ""


def _parse_nbstat_response(data):
    """从 NetBIOS 节点状态响应里取对方计算机名，解析失败返回空串。"""
    if not data or len(data) < 12:
        return ""
    qdcount = int.from_bytes(data[4:6], "big")
    ancount = int.from_bytes(data[6:8], "big")
    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(data, pos)
        if pos is None:
            return ""
        pos += 4
    for _ in range(ancount):
        pos = _skip_dns_name(data, pos)
        if pos is None or pos + 10 > len(data):
            return ""
        rtype = int.from_bytes(data[pos:pos + 2], "big")
        rdlen = int.from_bytes(data[pos + 8:pos + 10], "big")
        rdata = data[pos + 10:pos + 10 + rdlen]
        if rtype == 0x0021 and len(rdata) == rdlen:
            name = _parse_nbstat_names(rdata)
            if name:
                return name
        pos = pos + 10 + rdlen
    return ""


def netbios_name_for(ip, timeout=0.8):
    """通过 NetBIOS 节点状态查询（UDP 137）获取对方计算机名，失败返回空串。"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return ""
    try:
        sock.settimeout(timeout)
        sock.sendto(_netbios_status_request(), (ip, 137))
        data, _ = sock.recvfrom(4096)
    except OSError:
        return ""
    finally:
        sock.close()
    return _parse_nbstat_response(data)


def _lookup_client_name(ip):
    """解析客户端名称：本机 IP 用本机主机名，其他先反向 DNS 再 NetBIOS 计算机名。"""
    if _is_loopback(ip):
        return default_host()
    try:
        name = socket.gethostbyaddr(ip)[0]
        if name:
            return name.rstrip(".")
    except OSError:
        pass
    return netbios_name_for(ip)


def _client_name_worker(ip):
    try:
        name = _lookup_client_name(ip)
    except Exception:
        name = ""
    with _client_name_lock:
        _client_names[ip] = name or ""


def client_name_for(ip):
    """取客户端名称：未解析过的 IP 启动后台线程解析，不阻塞网页请求。"""
    with _client_name_lock:
        if ip in _client_names:
            return _client_names[ip]
        _client_names[ip] = ""
    threading.Thread(target=_client_name_worker, args=(ip,),
                     name="pt-client-name", daemon=True).start()
    return ""


# ---------- 会话统计 ----------
def _rotate_access_log():
    try:
        if not os.path.exists(ACCESS_LOG_PATH):
            return
        if os.path.getsize(ACCESS_LOG_PATH) <= ACCESS_LOG_MAX_BYTES:
            return
        old = ACCESS_LOG_PATH + ".old"
        if os.path.exists(old):
            os.remove(old)
        os.replace(ACCESS_LOG_PATH, old)
    except OSError:
        pass


def append_access_record(row):
    """追加一行访问记录到 CSV（UTF-8 带 BOM，Excel 直接打开不乱码）。"""
    with _visit_file_lock:
        _rotate_access_log()
        try:
            is_new = ((not os.path.exists(ACCESS_LOG_PATH))
                      or os.path.getsize(ACCESS_LOG_PATH) == 0)
            with open(ACCESS_LOG_PATH, "a", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                if is_new:
                    f.write("\ufeff")
                    writer.writerow(ACCESS_LOG_HEADER)
                writer.writerow(row)
        except OSError as exc:
            log().warning("写入访问日志失败：%s", exc)


def _finish_visit(sess):
    """结束一次来访：把停留时长等信息写入访问日志。"""
    duration = max(0.0, sess["last"] - sess["enter"])
    with _client_name_lock:
        client = _client_names.get(sess["ip"], "")
    client = client or "未知"
    row = [
        sess["ip"],
        client,
        _fmt_time(sess["enter"]),
        _fmt_time(sess["last"]),
        _fmt_duration(duration),
        f"{duration:.1f}",
        str(sess["requests"]),
        sess.get("user_agent", ""),
    ]
    append_access_record(row)
    log().info("访问记录：IP=%s 客户端=%s 访问时间=%s 停留时长=%s 请求数=%s",
               sess["ip"], client, _fmt_time(sess["enter"]),
               _fmt_duration(duration), sess["requests"])


def visit_touch(ip, user_agent="", ping=False):
    """记录一次访问（页面/资源请求或心跳）。

    ping=True 只刷新最后活跃时间，不计入请求数；
    同一 IP 在 VISIT_IDLE_SECONDS 内有活动视为同一次来访。
    """
    now = _now()
    finished = None
    created = False
    with _visit_lock:
        sess = _visit_sessions.get(ip)
        if sess is not None and now - sess["last"] >= VISIT_IDLE_SECONDS:
            finished = _visit_sessions.pop(ip, None)
            sess = None
        if sess is None:
            sess = {"ip": ip, "user_agent": user_agent or "", "enter": now,
                    "last": now, "requests": 0}
            _visit_sessions[ip] = sess
            created = True
        sess["last"] = now
        if user_agent:
            sess["user_agent"] = user_agent
        if not ping:
            sess["requests"] += 1
    if created:
        client_name_for(ip)
    if finished is not None:
        _finish_visit(finished)
    return sess


def visit_tick():
    """结束超时未活动的会话并写入访问日志，返回结束的会话数。"""
    now = _now()
    done = []
    with _visit_lock:
        for ip, sess in list(_visit_sessions.items()):
            if now - sess["last"] >= VISIT_IDLE_SECONDS:
                done.append(_visit_sessions.pop(ip))
    for sess in done:
        _finish_visit(sess)
    return len(done)


def visit_flush_all():
    """把当前仍在线的会话全部写入日志（停止服务/退出时调用，避免漏记）。"""
    with _visit_lock:
        sessions = list(_visit_sessions.values())
        _visit_sessions.clear()
    for sess in sessions:
        _finish_visit(sess)


def _visit_monitor_loop():
    while not _visit_monitor_stop.wait(VISIT_MONITOR_INTERVAL):
        try:
            visit_tick()
        except Exception:
            log().exception("访问日志定时清理失败")


def start_visit_monitor():
    global _visit_monitor_thread
    if _visit_monitor_thread is not None and _visit_monitor_thread.is_alive():
        return
    _visit_monitor_stop.clear()
    _visit_monitor_thread = threading.Thread(
        target=_visit_monitor_loop, name="pt-visit-monitor", daemon=True)
    _visit_monitor_thread.start()


def stop_visit_monitor():
    global _visit_monitor_thread
    _visit_monitor_stop.set()
    thread = _visit_monitor_thread
    _visit_monitor_thread = None
    if thread is not None and thread.is_alive():
        thread.join(timeout=2)


# ==================== HTTPS 静态服务 ====================
class QuietHandler(SimpleHTTPRequestHandler):
    """静态文件处理：日志写文件、禁用缓存（避免改完网页刷不出来）、访问统计。"""

    protocol_version = "HTTP/1.1"
    server_version = "EaServ/1.0"

    def log_message(self, fmt, *args):
        if getattr(self, "_skip_log", False):
            return
        log().info("%s - %s", self.address_string(), fmt % args)

    def _track_visit(self, ping=False):
        try:
            visit_touch(self.client_address[0], self.headers.get("User-Agent", ""),
                        ping=ping)
        except Exception:
            log().exception("记录访问日志失败")

    def _handle_visit_ping(self):
        """心跳接口：只刷新停留时间，不写请求日志。"""
        self._skip_log = True
        self._track_visit(ping=True)
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _beacon_html_path(self):
        """命中需要注入心跳脚本的 HTML 文件时返回磁盘路径，否则返回 None。"""
        path = self.translate_path(self.path)
        parts = urllib.parse.urlsplit(self.path)
        if os.path.isdir(path):
            if not parts.path.endswith("/"):
                return None   # 目录跳转交给父类做 301
            for index in ("index.html", "index.htm"):
                candidate = os.path.join(path, index)
                if os.path.isfile(candidate):
                    path = candidate
                    break
            else:
                return None
        if path.lower().endswith((".html", ".htm")) and os.path.isfile(path):
            return path
        return None

    def _serve_html_with_beacon(self, html_path):
        try:
            with open(html_path, "rb") as f:
                data = f.read()
        except OSError as exc:
            log().warning("读取网页失败 %s：%s", html_path, exc)
            self.send_error(404, "File not found")
            return
        data = inject_visit_beacon(data)
        self.send_response(200)
        self.send_header("Content-Type", self.guess_type(html_path))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(data)
            except (ConnectionError, OSError):
                pass

    def do_GET(self):
        self._skip_log = False
        if urllib.parse.urlsplit(self.path).path in (VISIT_PING_PATH, LEGACY_VISIT_PING_PATH):
            self._handle_visit_ping()
            return
        self._track_visit()
        html_path = self._beacon_html_path()
        if html_path is not None:
            self._serve_html_with_beacon(html_path)
            return
        super().do_GET()

    def do_HEAD(self):
        self._skip_log = False
        if urllib.parse.urlsplit(self.path).path in (VISIT_PING_PATH, LEGACY_VISIT_PING_PATH):
            self._handle_visit_ping()
            return
        self._track_visit()
        super().do_HEAD()

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, ssl.SSLError):
            self.close_connection = True


class HTTPSServer(ThreadingHTTPServer):
    """多线程 HTTPS 服务：浏览器同时加载多个资源不会卡住。"""

    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionError, OSError)):
            log().debug("连接中断 %s：%s", client_address, exc)
        else:
            log().exception("请求处理异常 %s", client_address)


def create_https_server(listen_ip, port, web_root, cert_path, key_path):
    """创建并绑定 HTTPS 服务（不启动），失败时抛异常。"""
    if not os.path.isdir(web_root):
        raise ValueError(f"网页根目录不存在：{web_root}")
    verify_cert_key(cert_path, key_path)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    except Exception as exc:
        raise ValueError(f"证书加载失败（证书与私钥不匹配？）：{exc}") from exc

    handler = functools.partial(QuietHandler, directory=web_root)
    httpd = HTTPSServer((listen_ip, int(port)), handler)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    return httpd


def stop_server():
    global _httpd, _server_thread
    with _server_lock:
        httpd, thread = _httpd, _server_thread
        _httpd = None
        _server_thread = None
    stop_visit_monitor()
    visit_flush_all()   # 在线访客会话全部写入访问日志，避免漏记
    if httpd is None:
        return
    try:
        httpd.shutdown()
    except Exception:
        pass
    try:
        httpd.server_close()
    except Exception:
        pass
    if thread is not None and thread.is_alive():
        thread.join(timeout=3)
    log().info("HTTPS 服务已停止")


def start_https_server(cfg_data):
    """按配置（重新）启动 HTTPS 服务，返回 (是否成功, 访问地址/错误信息)。"""
    global _httpd, _server_thread
    stop_server()
    try:
        httpd = create_https_server(
            cfg_data.get("easerv_listen_ip") or "0.0.0.0",
            int(cfg_data.get("easerv_port") or 8080),
            abs_path(cfg_data.get("easerv_web_root") or BASE_DIR),
            abs_path(cfg_data.get("easerv_cert_path") or ""),
            abs_path(cfg_data.get("easerv_key_path") or ""),
        )
    except Exception as exc:
        log().error("HTTPS 启动失败：%s", exc)
        return False, str(exc)

    thread = threading.Thread(
        target=httpd.serve_forever,
        kwargs={"poll_interval": 0.2},
        name="easerv-https",
        daemon=True,
    )
    with _server_lock:
        _httpd = httpd
        _server_thread = thread
        thread.start()

    start_visit_monitor()
    url = open_url(cfg_data)
    log().info("HTTPS 服务已启动：%s（根目录：%s）", url, cfg_data.get("easerv_web_root"))
    return True, url


def local_ipv4_list():
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return [ip for ip in ips if not ip.startswith("127.")]


def open_url(cfg_data):
    host = (cfg_data.get("easerv_browser_host") or "").strip()
    port = int(cfg_data.get("easerv_port") or 8080)
    if not host or host in ("0.0.0.0", "::"):
        ips = local_ipv4_list()
        host = ips[0] if ips else "127.0.0.1"
    return f"https://{host}:{port}/index.html"



# ==================== 托盘 ====================
def make_icon(status):
    size = 64
    color = {
        "ok": (24, 160, 88, 255),
        "warn": (232, 168, 32, 255),
        "err": (200, 40, 40, 255),
    }.get(status, (120, 120, 120, 255))
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((3, 3, size - 4, size - 4), fill=color)
    if status == "ok":
        draw.line([(18, 33), (28, 44), (46, 22)], fill=(255, 255, 255, 255),
                  width=6, joint="curve")
    elif status == "warn":
        draw.line([(32, 15), (32, 37)], fill=(255, 255, 255, 255), width=7)
        draw.ellipse((28, 42, 37, 51), fill=(255, 255, 255, 255))
    else:
        draw.line([(21, 21), (43, 43)], fill=(255, 255, 255, 255), width=7)
        draw.line([(43, 21), (21, 43)], fill=(255, 255, 255, 255), width=7)
    return img


def refresh_tray(icon=None):
    """按当前配置（重新）启动服务并同步托盘状态，返回 (ok, message)。"""
    icon = icon or _tray_icon
    cert_ok = (bool(cfg.get("easerv_cert_path"))
               and os.path.isfile(cfg.get("easerv_cert_path") or "")
               and os.path.isfile(cfg.get("easerv_key_path") or ""))
    if cert_ok:
        ok, message = start_https_server(cfg)
    else:
        stop_server()
        ok, message = False, "尚未配置证书，请先生成自签证书或导入已有证书"

    if icon is not None:
        try:
            if ok:
                icon.icon = make_icon("ok")
                icon.title = f"EaServ | {cfg['easerv_browser_host']}:{cfg['easerv_port']} | 运行中"[:120]
            elif not cert_ok:
                icon.icon = make_icon("warn")
                icon.title = "EaServ | 等待证书配置"
            else:
                icon.icon = make_icon("err")
                icon.title = "EaServ | 服务异常"
            icon.update_menu()
        except Exception:
            log().exception("更新托盘图标失败")
    return ok, message


def cb_open_web(icon, item):
    if _httpd is None:
        ok, message = start_https_server(cfg)
        if not ok:
            msg_queue.put(("err", "服务未启动", message))
            return
    url = open_url(cfg)
    log().info("打开浏览器：%s", url)
    webbrowser.open(url)


def cb_select_root(icon, item):
    msg_queue.put(("select_root", "", ""))


def cb_gen_cert(icon, item):
    msg_queue.put(("gen_cert", "", ""))


def cb_select_cert(icon, item):
    msg_queue.put(("select_cert", "", ""))


def cb_import_pfx(icon, item):
    msg_queue.put(("import_pfx", "", ""))


def cb_install_cert(icon, item):
    msg_queue.put(("install_cert", "", ""))


def cb_cert_info(icon, item):
    msg_queue.put(("cert_info", "", ""))


def cb_access_log(icon, item):
    msg_queue.put(("access_log", "", ""))


def cb_restart(icon, item):
    ok, message = refresh_tray(icon)
    if not ok:
        msg_queue.put(("err", "HTTPS 启动失败", message))


def cb_autostart(icon, item):
    msg_queue.put(("autostart", "", ""))


def cb_quit(icon, item):
    log().info("从托盘退出程序")
    stop_server()
    icon.stop()


# ==================== 开机自启 ====================
AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_NAME = "EaServ"
LEGACY_AUTOSTART_NAME = "PTServer"


def autostart_command():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    exe = sys.executable
    pythonw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.isfile(pythonw):
        exe = pythonw
    return f'"{exe}" "{os.path.abspath(__file__)}"'


def is_autostart_enabled():
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY, 0, winreg.KEY_QUERY_VALUE) as key:
            winreg.QueryValueEx(key, AUTOSTART_NAME)
            return True
    except OSError:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY, 0,
                                winreg.KEY_QUERY_VALUE) as key:
                winreg.QueryValueEx(key, LEGACY_AUTOSTART_NAME)
            return True
        except OSError:
            return False


def set_autostart(enable):
    if winreg is None:
        raise RuntimeError("开机自启仅支持 Windows")
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY, 0,
                        winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
        if enable:
            winreg.SetValueEx(key, AUTOSTART_NAME, 0, winreg.REG_SZ, autostart_command())
            try:
                winreg.DeleteValue(key, LEGACY_AUTOSTART_NAME)
            except FileNotFoundError:
                pass
        else:
            for name in (AUTOSTART_NAME, LEGACY_AUTOSTART_NAME):
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass


# ==================== 单实例保护 ====================
# 允许用环境变量改名，便于在同一台机器上做自动化测试而不影响正在运行的实例
MUTEX_NAME = (
    os.environ.get("EASERV_MUTEX")
    or os.environ.get("PT_SERVER_MUTEX")
    or r"Local\EaServTrayMutex"
)
_MUTEX_HANDLE = None


def acquire_single_instance():
    """防重复启动：两个实例会抢同一个端口，第二个必然启动失败。

    用命名互斥体实现，只作用于当前登录会话（Local），不需要管理员权限。
    """
    global _MUTEX_HANDLE
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p)
        kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
        handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
        if not handle:
            return True  # 拿不到互斥体就当没检测到，别拦着用户用
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return False
        _MUTEX_HANDLE = handle
        return True
    except Exception:
        log().exception("单实例检测失败，继续启动")
        return True



# ==================== Tk 弹窗（在独立线程里工作） ====================
def ui_message(kind, title, text):
    parent = _tk_root
    try:
        if kind == "err":
            messagebox.showerror(title, text, parent=parent)
        elif kind == "warn":
            messagebox.showwarning(title, text, parent=parent)
        else:
            messagebox.showinfo(title, text, parent=parent)
    except Exception:
        log().exception("弹窗失败：%s / %s", title, text)


def ui_apply_cert(info, title="证书已就绪"):
    """把证书写进配置、重启服务并反馈结果。"""
    cfg["easerv_cert_path"] = info["cert_path"]
    cfg["easerv_key_path"] = info["key_path"]
    if info.get("host"):
        cfg["easerv_browser_host"] = info["host"]
    elif info.get("cn") and info["cn"] not in ("(无)", ""):
        cfg["easerv_browser_host"] = info["cn"]
    save_config(cfg)
    ok, message = refresh_tray()
    text = (f"证书：{info['cert_path']}\n私钥：{info['key_path']}\n"
            f"SAN：{info.get('san', '(无)')}\n"
            f"有效期至：{info['not_after']:%Y-%m-%d %H:%M UTC}（剩余 {info.get('days_left', 0)} 天）")
    if ok:
        ui_message("info", title, f"已加载证书并启动服务\n\n访问地址：{message}\n\n{text}")
    else:
        ui_message("warn", title, f"证书已保存，但服务启动失败：\n{message}\n\n{text}")
    return ok


def ui_select_root():
    sel = filedialog.askdirectory(
        master=_tk_root, title="选择网页托管目录",
        initialdir=cfg.get("easerv_web_root") or BASE_DIR,
    )
    if not sel:
        return
    cfg["easerv_web_root"] = abs_path(sel)
    save_config(cfg)
    ok, message = refresh_tray()
    if ok:
        ui_message("info", "已切换网页目录", f"根目录：{cfg['easerv_web_root']}\n访问地址：{message}")
    else:
        ui_message("err", "网页目录已保存，但服务启动失败", message)



def ui_gen_cert():
    initial_ips = ",".join(local_ipv4_list()[:1])
    host = simpledialog.askstring(
        "生成自签证书 - 主机名",
        "访问时使用的主机名（例如 cn-l-pf4lftr1 或 localhost）：",
        parent=_tk_root,
        initialvalue=cfg.get("easerv_browser_host") or default_host(),
    )
    if not host:
        return
    ips = simpledialog.askstring(
        "生成自签证书 - 附加 IP（可留空）",
        "需要额外信任的 IP，多个用逗号分隔：",
        parent=_tk_root,
        initialvalue=initial_ips,
    )
    if ips is None:
        return
    days = simpledialog.askinteger(
        "生成自签证书 - 有效期",
        "证书有效天数（推荐 3650）：",
        parent=_tk_root, initialvalue=3650, minvalue=1, maxvalue=36500,
    )
    if not days:
        return
    out_dir = filedialog.askdirectory(
        title="证书保存目录", master=_tk_root,
        initialdir=os.path.dirname(cfg.get("easerv_cert_path") or "") or cfg.get("easerv_web_root") or BASE_DIR,
    )
    if not out_dir:
        return
    out_dir = abs_path(out_dir)
    if (os.path.exists(os.path.join(out_dir, CERT_FILE))
            or os.path.exists(os.path.join(out_dir, KEY_FILE))):
        if not messagebox.askyesno(
            "文件已存在",
            f"{out_dir} 中已有 {CERT_FILE} / {KEY_FILE}，是否覆盖？",
            parent=_tk_root,
        ):
            return

    try:
        info = generate_self_signed_cert(host, ips, days, out_dir, overwrite=True)
    except Exception as exc:
        log().exception("生成证书失败")
        ui_message("err", "证书生成失败", f"{type(exc).__name__}: {exc}")
        return

    info.setdefault("days_left", days)
    ui_apply_cert(info, "证书生成成功")

    if messagebox.askyesno(
        "安装到本机信任区",
        "是否把该证书安装到当前用户的「受信任的根证书颁发机构」？\n\n"
        "安装后本机浏览器（Edge/Chrome）访问时不再提示「不安全」，"
        "无需管理员权限；其他电脑仍需各自安装或改用正式证书。",
        parent=_tk_root,
    ):
        try:
            install_cert_to_trust_store(info["cert_path"])
            ui_message("info", "安装成功",
                       "证书已安装到当前用户的受信任根证书颁发机构。\n"
                       "请关闭并重新打开浏览器后再访问。")
        except Exception as exc:
            log().exception("安装证书到信任区失败")
            ui_message("err", "安装失败", str(exc))



def ui_select_cert():
    cert_file = filedialog.askopenfilename(
        master=_tk_root,
        title="选择证书文件（crt/pem/cer，可包含证书链）",
        filetypes=[("证书文件", "*.crt *.pem *.cer"), ("所有文件", "*.*")],
    )
    if not cert_file:
        return
    key_file = filedialog.askopenfilename(
        master=_tk_root,
        title="选择私钥文件（key/pem）",
        filetypes=[("私钥文件", "*.key *.pem"), ("所有文件", "*.*")],
    )
    if not key_file:
        return

    out_dir = os.path.dirname(cfg.get("easerv_cert_path") or "") or DEFAULT_CERT_DIR
    crt_path = os.path.join(out_dir, CERT_FILE)
    key_path = os.path.join(out_dir, KEY_FILE)
    same_file = (os.path.abspath(cert_file) == os.path.abspath(crt_path)
                 and os.path.abspath(key_file) == os.path.abspath(key_path))
    if not same_file and (os.path.exists(crt_path) or os.path.exists(key_path)):
        if not messagebox.askyesno(
            "文件已存在", f"{out_dir} 中已有 {CERT_FILE} / {KEY_FILE}，是否覆盖？",
            parent=_tk_root,
        ):
            return

    try:
        info = import_cert_and_key(cert_file, key_file, out_dir, overwrite=True)
    except Exception as exc:
        log().exception("导入证书失败")
        ui_message("err", "导入失败", f"{type(exc).__name__}: {exc}")
        return
    ui_apply_cert(info, "证书导入成功")


def ui_import_pfx():
    pfx_file = filedialog.askopenfilename(
        master=_tk_root, title="选择 PFX/P12 证书文件",
        filetypes=[("PFX/P12", "*.pfx *.p12"), ("所有文件", "*.*")],
    )
    if not pfx_file:
        return
    password = simpledialog.askstring(
        "PFX 密码", "请输入 PFX/P12 密码（没有密码直接点确定）：",
        show="*", parent=_tk_root,
    )
    if password is None:
        return
    out_dir = filedialog.askdirectory(
        title="证书保存目录", master=_tk_root,
        initialdir=os.path.dirname(cfg.get("easerv_cert_path") or "") or DEFAULT_CERT_DIR,
    )
    if not out_dir:
        return
    out_dir = abs_path(out_dir)
    if (os.path.exists(os.path.join(out_dir, CERT_FILE))
            or os.path.exists(os.path.join(out_dir, KEY_FILE))):
        if not messagebox.askyesno(
            "文件已存在", f"{out_dir} 中已有 {CERT_FILE} / {KEY_FILE}，是否覆盖？",
            parent=_tk_root,
        ):
            return

    try:
        info = import_pfx(pfx_file, password, out_dir, overwrite=True)
    except Exception as exc:
        log().exception("导入 PFX 失败")
        ui_message("err", "导入 PFX 失败", f"{type(exc).__name__}: {exc}")
        return
    ui_apply_cert(info, "PFX 导入成功")


def ui_install_cert():
    if not cfg.get("easerv_cert_path") or not os.path.isfile(cfg["easerv_cert_path"]):
        ui_message("warn", "没有证书", "请先生成自签证书或导入已有证书。")
        return
    try:
        trusted = is_cert_trusted(cfg["easerv_cert_path"])
    except Exception:
        trusted = False
    if trusted:
        if not messagebox.askyesno(
            "证书已在信任区",
            "该证书已安装到当前用户的受信任根证书颁发机构。\n是否重新安装一遍？",
            parent=_tk_root,
        ):
            return
    elif not messagebox.askyesno(
        "安装证书",
        f"将下面的证书安装到当前用户的受信任根证书颁发机构：\n{cfg['easerv_cert_path']}\n\n继续？",
        parent=_tk_root,
    ):
        return
    try:
        install_cert_to_trust_store(cfg["easerv_cert_path"])
        ui_message("info", "安装成功", "证书已安装。请重新打开浏览器后再访问。")
    except Exception as exc:
        log().exception("安装证书到信任区失败")
        ui_message("err", "安装失败", str(exc))



def ui_cert_info():
    cert_path = cfg.get("easerv_cert_path") or ""
    if not cert_path or not os.path.isfile(cert_path):
        ui_message("warn", "证书信息", "尚未配置证书。\n请先生成自签证书或导入已有证书。")
        return
    info = read_cert_info(cert_path)
    trusted = "是" if is_cert_trusted(cert_path) else "否"
    running = "运行中" if _httpd is not None else "未运行"
    text = (
        f"服务状态：{running}\n"
        f"访问地址：{open_url(cfg)}\n"
        f"网页目录：{cfg.get('easerv_web_root')}\n\n"
        f"证书文件：{info['path']}\n"
        f"颁发者：{info['issuer']}\n"
        f"通用名(CN)：{info['cn']}\n"
        f"SAN：{info['san']}\n"
        f"生效时间：{info['not_before']:%Y-%m-%d %H:%M UTC}\n"
        f"到期时间：{info['not_after']:%Y-%m-%d %H:%M UTC}（剩余 {info['days_left']} 天）\n"
        f"序列号：{info['serial']}\n"
        f"已在本机信任区：{trusted}"
    )
    ui_message("info", "当前证书信息", text)


def ui_access_log():
    """查看访问日志：用系统默认程序（通常是 Excel）打开 access_log.csv。"""
    if not os.path.isfile(ACCESS_LOG_PATH):
        ui_message("info", "访问日志",
                   "暂无访问记录。\n访客访问网页后会自动记录到：\n"
                   f"{ACCESS_LOG_PATH}")
        return
    try:
        os.startfile(ACCESS_LOG_PATH)
    except AttributeError:   # 非 Windows 环境（仅自测用）
        webbrowser.open("file:///" + ACCESS_LOG_PATH.replace("\\", "/"))
    except OSError as exc:
        log().exception("打开访问日志失败")
        ui_message("err", "打开访问日志失败",
                   f"{exc}\n\n日志文件：{ACCESS_LOG_PATH}")


def ui_autostart():
    enable = not bool(cfg.get("easerv_auto_start"))
    try:
        set_autostart(enable)
    except Exception as exc:
        log().exception("设置开机自启失败")
        ui_message("err", "开机自启设置失败", f"{type(exc).__name__}: {exc}")
        return
    cfg["easerv_auto_start"] = enable
    save_config(cfg)
    refresh_tray()
    ui_message("info", "开机自启",
               f"状态：{'已开启' if enable else '已关闭'}\n\n"
               f"注册表命令：{autostart_command()}")


UI_COMMANDS = {
    "select_root": ui_select_root,
    "gen_cert": ui_gen_cert,
    "select_cert": ui_select_cert,
    "import_pfx": ui_import_pfx,
    "install_cert": ui_install_cert,
    "cert_info": ui_cert_info,
    "access_log": ui_access_log,
    "autostart": ui_autostart,
}


def tk_worker():
    """独立线程里跑 Tk 事件循环，所有弹窗/选择框都通过 msg_queue 调度过来。"""
    global _tk_root
    try:
        _tk_root = tk.Tk()
        _tk_root.withdraw()
        _tk_root.title("EaServ")
    except Exception:
        log().exception("Tk 初始化失败，弹窗功能不可用")
        return

    def poll():
        while True:
            try:
                cmd, title, text = msg_queue.get_nowait()
            except queue.Empty:
                break
            try:
                if cmd in ("info", "warn", "err"):
                    ui_message(cmd, title, text)
                else:
                    handler = UI_COMMANDS.get(cmd)
                    if handler is None:
                        log().warning("未知的界面命令：%s", cmd)
                    else:
                        handler()
            except Exception as exc:
                log().exception("界面操作失败：%s", cmd)
                try:
                    ui_message("err", "操作失败", f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass
        try:
            _tk_root.after(100, poll)
        except Exception:
            pass

    _tk_root.after(100, poll)
    _tk_root.mainloop()


def build_menu():
    return Menu(
        MenuItem("打开网页", cb_open_web, default=True),
        Menu.SEPARATOR,
        MenuItem("选择网页托管目录…", cb_select_root),
        MenuItem("生成自签证书…", cb_gen_cert),
        MenuItem("导入已有证书（crt + key）…", cb_select_cert),
        MenuItem("导入 PFX/P12 证书…", cb_import_pfx),
        MenuItem("安装证书到受信任根…", cb_install_cert),
        MenuItem("查看当前证书信息", cb_cert_info),
        MenuItem("查看访问日志", cb_access_log),
        Menu.SEPARATOR,
        MenuItem("重启 HTTPS 服务", cb_restart),
        MenuItem("开机自启", cb_autostart, checked=lambda item: bool(cfg.get("easerv_auto_start"))),
        Menu.SEPARATOR,
        MenuItem("退出", cb_quit),
    )


def check_py_ver():
    ver = sys.version_info
    return (ver.major, ver.minor) >= MIN_PY


def main():
    global cfg, _tray_icon
    frozen = bool(getattr(sys, "frozen", False))
    log().info("==== %s %s 启动（%s，Python %s）====",
               APP_TITLE, APP_VERSION, "exe" if frozen else "源码",
               sys.version.split()[0])
    log().info("程序目录：%s", BASE_DIR)
    if not check_py_ver():
        log().error("Python 版本必须 >= %s.%s", *MIN_PY)
        print("[错误] Python 版本必须 >= 3.10，退出")
        return 1

    if not acquire_single_instance():
        log().warning("已有实例在运行，本次启动忽略")
        try:
            messagebox.showinfo(APP_TITLE,
                                "EaServ 已经在运行了，\n请查看屏幕右下角的托盘图标。")
        except Exception:
            pass
        return 0

    cfg = load_config()
    log().info("配置：web_root=%s, listen=%s:%s, cert=%s, key=%s",
               cfg["easerv_web_root"], cfg["easerv_listen_ip"], cfg["easerv_port"],
               cfg["easerv_cert_path"], cfg["easerv_key_path"])

    threading.Thread(target=tk_worker, name="pt-ui", daemon=True).start()

    icon = Icon("pt-server-tray", make_icon("warn"), f"{APP_TITLE} 启动中…", build_menu())
    _tray_icon = icon

    def setup(icon_):
        icon_.visible = True
        ok, message = refresh_tray(icon_)
        if not ok and not cfg.get("easerv_cert_path"):
            try:
                icon_.notify("尚未配置证书：右键图标 → 生成自签证书", APP_TITLE)
            except Exception:
                pass
        log().info("托盘就绪，服务状态：%s（%s）", "正常" if ok else "未启动", message)

    icon.run(setup=setup)
    stop_server()
    log().info("==== %s 已退出 ====", APP_TITLE)
    return 0


if __name__ == "__main__":
    sys.exit(main())

