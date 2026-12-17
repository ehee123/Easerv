# -*- coding: utf-8 -*-
"""EaServ 自测脚本

用法：
    python selftest_easerv.py            # 基础功能自测（不会改动系统设置）
    python selftest_easerv.py --trust    # 额外测试"安装到受信任根证书"（装完自动删除）

只使用临时目录，不会动 config.json 和你的正式证书。
"""

import csv
import datetime
import http.client
import json
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass

import easerv_tray_server as pts  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402

RESULTS = []


def check(name, func):
    try:
        detail = func()
        RESULTS.append((True, name, detail or ""))
        print(f"[PASS] {name}" + (f"  -> {detail}" if detail else ""))
    except Exception as exc:
        RESULTS.append((False, name, f"{type(exc).__name__}: {exc}"))
        print(f"[FAIL] {name}  -> {type(exc).__name__}: {exc}")
        traceback.print_exc()


def expect(cond, message):
    if not cond:
        raise AssertionError(message)


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def main():
    work = tempfile.mkdtemp(prefix="easerv_selftest_")
    cert_dir = os.path.join(work, "certs")
    web_dir = os.path.join(work, "www")
    copy_dir = os.path.join(work, "imported")
    pfx_dir = os.path.join(work, "pfx")
    os.makedirs(web_dir, exist_ok=True)
    with open(os.path.join(web_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><title>EaServ</title><h1>EaServ Selftest OK</h1>")
    with open(os.path.join(web_dir, "plain.txt"), "w", encoding="utf-8") as f:
        f.write("plain text file")

    # 自测不改动真实的访问日志和客户端名称缓存
    pts.ACCESS_LOG_PATH = os.path.join(work, "access_log.csv")
    pts._client_names["127.0.0.1"] = "selftest-client"

    host = "pt-selftest-host"
    extra_ips = "192.168.1.50,10.0.0.8"
    state = {}

    print("=" * 70)
    print("EaServ 自测开始，临时目录：", work)
    print("Python", sys.version.split()[0], "| cryptography", __import__("cryptography").__version__)
    print("=" * 70)

    # ---------- 1. SAN 构造 ----------
    def t_san():
        san = pts.build_san_list(host, extra_ips)
        text = pts.san_to_text(san)
        expect("DNS:pt-selftest-host" in text, "缺少主机名 SAN")
        expect("IP:192.168.1.50" in text, "缺少附加 IP SAN")
        expect("IP:127.0.0.1" in text, "缺少回环 IP SAN")
        expect(sum(1 for s in san if str(s.value) == "127.0.0.1") == 1, "回环 IP 未去重")
        try:
            pts.build_san_list(host, "192.168.1.999")
        except ValueError:
            pass
        else:
            raise AssertionError("非法 IP 未报错")
        return text

    check("SAN 构造（主机名 + IP + 去重 + 非法 IP 校验）", t_san)

    # ---------- 2. 生成自签证书 ----------
    def t_generate():
        info = pts.generate_self_signed_cert(host, extra_ips, 3650, cert_dir)
        state["crt"] = info["cert_path"]
        state["key"] = info["key_path"]
        for path in (info["cert_path"], info["key_path"]):
            expect(os.path.isfile(path), f"文件未生成：{path}")
        with open(info["cert_path"], "rb") as f:
            head = f.read(64)
        expect(b"BEGIN CERTIFICATE" in head, "证书不是 PEM 格式")
        with open(info["key_path"], "rb") as f:
            head = f.read(64)
        expect(b"PRIVATE KEY" in head, "私钥不是 PEM 格式")
        pts.verify_cert_key(info["cert_path"], info["key_path"])

        with open(info["cert_path"], "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        expect(ku.digital_signature and ku.key_encipherment, "KeyUsage 不正确")
        expect(ku.key_cert_sign is False and ku.crl_sign is False, "KeyUsage 的 CA 位不正确")
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        expect(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in eku, "缺少 serverAuth EKU")
        days = (pts.cert_not_after(cert) - datetime.datetime.now(datetime.timezone.utc)).days
        expect(3648 <= days <= 3650, f"有效期异常：{days} 天")
        return f"SAN={info['san']}，剩余 {days} 天"

    check("生成自签证书（KeyUsage/EKU/有效期）", t_generate)

    # ---------- 3. 真实 HTTPS 访问 ----------
    def t_https():
        port = free_port()
        httpd = pts.create_https_server("127.0.0.1", port, web_dir, state["crt"], state["key"])
        thread = threading.Thread(target=httpd.serve_forever,
                                  kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            ctx = ssl.create_default_context(cafile=state["crt"])
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
            conn.request("GET", "/index.html")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            expect(resp.status == 200, f"HTTP 状态异常：{resp.status}")
            expect("EaServ Selftest OK" in body, "响应内容不正确")
            expect("no-store" in (resp.getheader("Cache-Control") or ""), "缺少 no-store 缓存头")
            conn.close()

            unsafe = http.client.HTTPSConnection(
                "127.0.0.1", port, context=ssl.create_default_context(), timeout=10)
            try:
                unsafe.request("GET", "/index.html")
                unsafe.getresponse().read()
            except ssl.SSLError:
                pass
            else:
                raise AssertionError("未受信任的客户端竟然验证通过了自签证书")
            finally:
                unsafe.close()
            return f"https://127.0.0.1:{port}/index.html 返回 200，TLS 校验正常"
        finally:
            httpd.shutdown()
            httpd.server_close()

    check("HTTPS 实际收发（证书校验 + 缓存头）", t_https)

    # ---------- 3b. 访问日志（IP / 客户端名称 / 停留时长 / 心跳注入） ----------
    def t_access_log():
        pts.visit_flush_all()
        with pts._visit_lock:
            pts._visit_sessions.clear()
        pts._client_names["127.0.0.1"] = "selftest-client"
        if os.path.exists(pts.ACCESS_LOG_PATH):
            os.remove(pts.ACCESS_LOG_PATH)

        port = free_port()
        httpd = pts.create_https_server("127.0.0.1", port, web_dir, state["crt"], state["key"])
        thread = threading.Thread(target=httpd.serve_forever,
                                  kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        base = 1_800_000_000.0
        original_now = pts._now
        pts._now = lambda: base
        try:
            ctx = ssl.create_default_context(cafile=state["crt"])
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
            conn.request("GET", "/index.html", headers={"User-Agent": "PT-Selftest/1.0"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            expect(resp.status == 200, f"HTML 状态异常：{resp.status}")
            expect("data-easerv-visit" in body, "HTML 未注入停留心跳脚本")
            expect("EaServ Selftest OK" in body, "注入后页面内容被破坏")

            conn.request("GET", "/plain.txt")
            resp = conn.getresponse()
            plain = resp.read()
            expect(plain == b"plain text file", "非 HTML 文件内容被改动")

            conn.request("GET", pts.VISIT_PING_PATH + "?t=1")
            resp = conn.getresponse()
            resp.read()
            expect(resp.status == 204, f"心跳接口状态异常：{resp.status}")

            with pts._visit_lock:
                sess = pts._visit_sessions.get("127.0.0.1")
            expect(sess is not None, "请求后未创建访客会话")
            expect(sess["requests"] == 2, f"请求数统计错误：{sess['requests']}")

            pts._now = lambda: base + 20
            conn.request("GET", pts.VISIT_PING_PATH + "?t=2")
            resp = conn.getresponse()
            resp.read()
            conn.close()

            pts._now = lambda: base + 20 + pts.VISIT_IDLE_SECONDS - 1
            expect(pts.visit_tick() == 0, "未超时的会话被提前结束")
            expect(not os.path.exists(pts.ACCESS_LOG_PATH), "未超时不应写访问日志")

            pts._now = lambda: base + 20 + pts.VISIT_IDLE_SECONDS + 1
            expect(pts.visit_tick() == 1, "超时会话未被结束")
        finally:
            pts._now = original_now
            httpd.shutdown()
            httpd.server_close()

        with open(pts.ACCESS_LOG_PATH, "r", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))
        expect(rows[0] == pts.ACCESS_LOG_HEADER, f"CSV 表头不正确：{rows[0]}")
        rec = [r for r in rows[1:] if r[0] == "127.0.0.1"][-1]
        expect(rec[1] == "selftest-client", f"客户端名称错误：{rec[1]}")
        expect(rec[4] == "00:00:20", f"停留时长错误：{rec[4]}")
        expect(rec[5] == "20.0", f"停留秒数错误：{rec[5]}")
        expect(rec[6] == "2", f"请求数错误：{rec[6]}")
        expect(rec[7] == "PT-Selftest/1.0", f"客户端信息错误：{rec[7]}")
        return f"IP={rec[0]}，客户端名称={rec[1]}，停留={rec[4]}"

    check("访问日志（IP / 客户端名称 / 停留时长 / 心跳注入）", t_access_log)

    # ---------- 3c. NetBIOS 名称解析 / 心跳注入幂等 ----------
    def t_netbios():
        rec1 = b"WORKGROUP".ljust(15, b" ") + b"\x1e" + b"\x80\x00"       # 组名 <1E>
        rec2 = b"PT-SELFTEST-PC".ljust(15, b" ") + b"\x00" + b"\x00\x00"   # 计算机名 <00>
        rdata = bytes([2]) + rec1 + rec2
        req = pts._netbios_status_request()
        question = req[12:]
        answer = (req[:2] + b"\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00"
                  + question
                  + b"\xc0\x0c\x00\x21\x00\x01\x00\x00\x00\x00"
                  + len(rdata).to_bytes(2, "big") + rdata)
        name = pts._parse_nbstat_response(answer)
        expect(name == "PT-SELFTEST-PC", f"NetBIOS 计算机名解析错误：{name}")

        html = b"<html><body>hi</body></html>"
        once = pts.inject_visit_beacon(html)
        expect(once.count(b"data-easerv-visit") == 1, "心跳脚本未注入")
        expect(once.endswith(b"</body></html>"), "心跳脚本未插到 </body> 之前")
        expect(pts.inject_visit_beacon(once) == once, "重复注入未去重")
        expect(pts.inject_visit_beacon(b"<html><body>hi").count(b"data-easerv-visit") == 1,
               "缺少 </body> 时未追加心跳脚本")
        return f"解析出 {name}，注入幂等"

    check("NetBIOS 计算机名解析 / 心跳脚本注入", t_netbios)

    # ---------- 4. start/stop_server 生产路径 ----------
    def t_start_stop():
        port = free_port()
        cfg_data = {
            "easerv_listen_ip": "127.0.0.1",
            "easerv_port": port,
            "easerv_web_root": web_dir,
            "easerv_cert_path": state["crt"],
            "easerv_key_path": state["key"],
            "easerv_browser_host": "127.0.0.1",
        }
        ok, message = pts.start_https_server(cfg_data)
        expect(ok, f"启动失败：{message}")
        expect(message == f"https://127.0.0.1:{port}/index.html", f"访问地址异常：{message}")
        ctx = ssl.create_default_context(cafile=state["crt"])
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
        conn.request("GET", "/")
        expect(conn.getresponse().status == 200, "根路径访问失败")
        conn.close()
        pts.stop_server()
        expect(pts._httpd is None, "stop_server 未清理服务对象")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
        except OSError:
            pass
        else:
            raise AssertionError("服务停止后端口仍可连接")
        return "start_https_server / stop_server 正常"

    check("服务启动/停止（端口释放）", t_start_stop)


    # ---------- 5. 导入 crt + key ----------
    def t_import_pair():
        info = pts.import_cert_and_key(state["crt"], state["key"], copy_dir)
        expect(os.path.isfile(os.path.join(copy_dir, "server.crt")), "证书未复制")
        expect(os.path.isfile(os.path.join(copy_dir, "server.key")), "私钥未复制")
        expect(info["cn"] == host, f"CN 读取错误：{info['cn']}")
        expect("192.168.1.50" in info["san"], "SAN 读取错误")
        pts.verify_cert_key(info["cert_path"], info["key_path"])
        return f"CN={info['cn']}，SAN={info['san']}"

    check("导入已有证书（crt + key）", t_import_pair)

    # ---------- 6. 导入 PFX ----------
    def t_import_pfx():
        with open(state["crt"], "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        with open(state["key"], "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
        pfx_path = os.path.join(work, "bundle.pfx")
        blob = pkcs12.serialize_key_and_certificates(
            name=host.encode(),
            key=key,
            cert=cert,
            cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(b"secret123"),
        )
        with open(pfx_path, "wb") as f:
            f.write(blob)

        info = pts.import_pfx(pfx_path, "secret123", pfx_dir)
        pts.verify_cert_key(info["cert_path"], info["key_path"])
        expect(info["cn"] == host, "PFX 证书 CN 不正确")

        try:
            pts.import_pfx(pfx_path, "wrong-password", pfx_dir)
        except ValueError:
            pass
        else:
            raise AssertionError("PFX 密码错误时未报错")
        return f"证书链 {info['chain_len']} 张，密码校验正常"

    check("导入 PFX/P12（含密码错误处理）", t_import_pfx)

    # ---------- 7. 证书信息 / 异常输入 ----------
    def t_info():
        info = pts.read_cert_info(state["crt"])
        expect(info["days_left"] > 0, "证书已过期")
        bogus = os.path.join(work, "bogus.crt")
        with open(bogus, "w", encoding="utf-8") as f:
            f.write("not a certificate")
        for func in (pts.read_cert_info, lambda p: pts.verify_cert_key(p, state["key"])):
            try:
                func(bogus)
            except ValueError:
                pass
            else:
                raise AssertionError("非法证书文件未报错")
        return f"CN={info['cn']}，剩余 {info['days_left']} 天，非法文件已拦截"

    check("证书信息读取 / 非法输入拦截", t_info)

    # ---------- 8. 托盘图标 ----------
    def t_icon():
        for status in ("ok", "warn", "err"):
            img = pts.make_icon(status)
            expect(img.size == (64, 64), f"{status} 图标尺寸错误")
        return "ok/warn/err 三种状态图标正常"

    check("托盘图标生成", t_icon)

    # ---------- 9. 配置读取 ----------
    def t_config():
        config_path = os.path.join(work, "legacy_config.json")
        payload = {
            "web_root": web_dir,
            "listen_ip": "127.0.0.1",
            "browser_host": "localhost",
            "port": "9443",
            "easerv_port": 9444,
            "cert_path": state["crt"],
            "key_path": state["key"],
            "auto_start": True,
        }
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        original = pts.CFG_PATH
        pts.CFG_PATH = config_path
        try:
            loaded = pts.load_config()
        finally:
            pts.CFG_PATH = original
        for key in ("easerv_web_root", "easerv_listen_ip", "easerv_browser_host",
                    "easerv_port", "easerv_cert_path", "easerv_key_path",
                    "easerv_auto_start"):
            expect(key in loaded, f"配置缺少字段 {key}")
        expect(isinstance(loaded["easerv_port"], int), "端口不是整数")
        expect(loaded["easerv_port"] == 9444, "新配置字段未优先于旧字段")
        expect(loaded["easerv_auto_start"] is True, "旧配置 auto_start 字段未迁移")
        with open(config_path, "r", encoding="utf-8") as f:
            migrated = json.load(f)
        expect(not set(pts.LEGACY_CFG_KEYS).intersection(migrated),
               "迁移后仍保留旧配置字段")
        expect(pts.abs_path("certs") == os.path.join(pts.BASE_DIR, "certs"), "相对路径解析错误")
        return "旧配置字段迁移为 EaServ 命名"

    check("config.json 读取与相对路径解析", t_config)

    # ---------- 11. 带 BOM 的 config.json ----------
    def t_config_bom():
        bom_path = os.path.join(work, "bom_config.json")
        payload = {"port": 9443, "listen_ip": "127.0.0.1", "web_root": web_dir}
        with open(bom_path, "wb") as f:
            # 记事本 / PowerShell 5.1 默认会写出带 BOM 的 UTF-8
            f.write(b"\xef\xbb\xbf" + json.dumps(payload).encode("utf-8"))
        original = pts.CFG_PATH
        pts.CFG_PATH = bom_path
        try:
            loaded = pts.load_config()
        finally:
            pts.CFG_PATH = original
        expect(loaded["easerv_port"] == 9443,
               f"BOM 配置端口读取错误：{loaded['easerv_port']}")
        expect(loaded["easerv_web_root"] == pts.abs_path(web_dir),
               "BOM 旧配置 web_root 读取错误")
        with open(bom_path, "r", encoding="utf-8") as f:
            migrated = json.load(f)
        expect("port" not in migrated and "easerv_port" in migrated,
               "旧配置键未迁移为 EaServ 字段")
        return "带 BOM 的 config.json 正常解析"

    check("config.json 带 UTF-8 BOM 时仍可读取", t_config_bom)

    # ---------- 12. 单实例互斥体 ----------
    def t_single_instance():
        if os.name != "nt":
            return "非 Windows，跳过"
        import ctypes

        original = pts.MUTEX_NAME
        pts.MUTEX_NAME = r"Local\EaServSelftestMutex"
        try:
            first = pts.acquire_single_instance()
            second = pts.acquire_single_instance()
        finally:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
            if pts._MUTEX_HANDLE:
                kernel32.CloseHandle(pts._MUTEX_HANDLE)
                pts._MUTEX_HANDLE = None
            pts.MUTEX_NAME = original
        expect(first is True, "首次获取互斥体失败")
        expect(second is False, "重复启动未被拦截")
        return "首次 True、重复 False（防止双开抢端口）"

    check("单实例保护（命名互斥体）", t_single_instance)

    # ---------- 13. exe 路径解析（模拟 frozen） ----------
    def t_frozen_paths():
        fake_exe = os.path.join(work, "EaServ.exe")
        old_executable = sys.executable
        had_frozen = hasattr(sys, "frozen")
        old_frozen = getattr(sys, "frozen", None)
        sys.frozen = True
        sys.executable = fake_exe
        try:
            frozen_dir = pts._application_dir()
        finally:
            sys.executable = old_executable
            if had_frozen:
                sys.frozen = old_frozen
            else:
                del sys.frozen
        expect(os.path.normcase(frozen_dir) == os.path.normcase(os.path.abspath(work)),
               f"打包后数据目录错误：{frozen_dir}")
        expect(os.path.normcase(pts._application_dir()) == os.path.normcase(HERE),
               "源码模式数据目录错误")
        return "frozen → exe 所在目录；源码 → 脚本目录"

    check("数据目录解析（源码 / 打包 exe）", t_frozen_paths)

    # ---------- 14. 打包产物（打包过才检查） ----------
    def t_exe_artifact():
        exe = os.path.join(os.path.dirname(HERE), "dist", "EaServ.exe")
        if not os.path.isfile(exe):
            return "尚未打包（跳过）"
        size = os.path.getsize(exe)
        expect(size > 5 * 1024 * 1024, f"exe 体积异常：{size} 字节")
        with open(exe, "rb") as f:
            expect(f.read(2) == b"MZ", "exe 文件头不正确")
        return f"{os.path.basename(exe)}，{size / 1024 / 1024:.1f} MB"

    check("打包产物 EaServ.exe", t_exe_artifact)


    # ---------- 10. 信任区（可选） ----------
    if "--trust" in sys.argv:
        def t_trust():
            expect(pts.install_cert_to_trust_store(state["crt"]) is True, "安装失败")
            try:
                expect(pts.is_cert_trusted(state["crt"]) is True, "安装后查询不到证书")
            finally:
                pts.remove_cert_from_trust_store(state["crt"])
            expect(pts.is_cert_trusted(state["crt"]) is False, "删除后仍能查询到证书")
            return "certutil 安装 / 查询 / 删除全部正常"
        check("证书安装到受信任根（当前用户）", t_trust)

    print("-" * 70)
    passed = sum(1 for ok, _, _ in RESULTS if ok)
    failed = [name for ok, name, _ in RESULTS if not ok]
    print(f"结果：{passed}/{len(RESULTS)} 通过")
    if failed:
        print("失败项：")
        for name in failed:
            print("  -", name)
    else:
        print("全部通过")

    shutil.rmtree(work, ignore_errors=True)
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())

