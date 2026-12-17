# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置：单文件、无控制台的 EaServ.exe（托盘常驻）。

用法（一般不用手敲，直接双击根目录 build_exe.bat）：
    python -m PyInstaller --noconfirm --clean ^
        --distpath dist --workpath build pt_server\\easerv.spec
"""

import os

SPEC_DIR = os.path.abspath(SPECPATH)          # ...\\EaServ\\pt_server
ICON_PATH = os.path.join(SPEC_DIR, "assets", "easerv.ico")
VERSION_PATH = os.path.join(SPEC_DIR, "assets", "version_info.txt")

# 只排除确定用不到的重型库，避免误删 http.server 依赖的 email/xml 等标准库
EXCLUDES = [
    "numpy", "pandas", "matplotlib", "scipy",
    "PyQt5", "PyQt6", "PySide2", "PySide6",
    "IPython", "notebook", "jupyter", "pytest", "pip", "wheel",
]

hiddenimports = [
    "pystray._win32",        # pystray 运行时按平台动态导入后端，必须显式声明
    "PIL._tkinter_finder",
    "PIL.ImageDraw",
    "PIL.Image",
    "tkinter.filedialog",
    "tkinter.messagebox",
    "tkinter.simpledialog",
]

a = Analysis(
    [os.path.join(SPEC_DIR, "easerv_tray_server.py")],
    pathex=[SPEC_DIR],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="EaServ",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,               # 托盘程序：不弹黑框
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=ICON_PATH if os.path.isfile(ICON_PATH) else None,
    version=VERSION_PATH if os.path.isfile(VERSION_PATH) else None,
)
