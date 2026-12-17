@echo off
chcp 936 >nul 2>&1
setlocal enabledelayedexpansion

set "BASE=%~dp0"
set "APP_DIR=%BASE%pt_server"
set "PY_SCRIPT=%APP_DIR%\easerv_tray_server.py"
set "SELFTEST=%APP_DIR%\selftest_easerv.py"
set "PY_INSTALL_DIR=%BASE%python_installer"

if not exist "%APP_DIR%" mkdir "%APP_DIR%"

:: 优先使用打包好的 exe（仅在 exe 比源码新时使用，避免跑到旧版本）
set "APP_EXE="
if exist "%BASE%dist\EaServ.exe" (
    for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "$e=Get-Item -LiteralPath '%BASE%dist\EaServ.exe'; $p=Get-Item -LiteralPath '%PY_SCRIPT%' -ErrorAction SilentlyContinue; if ($null -eq $p -or $e.LastWriteTime -ge $p.LastWriteTime) { 'NEWER' } else { 'OLDER' }"`) do (
        if /i "%%i"=="NEWER" set "APP_EXE=%BASE%dist\EaServ.exe"
    )
    if not defined APP_EXE echo 【提示】dist\EaServ.exe 比源码旧，本次仍用源码运行（可双击 build_exe.bat 重新打包）
)

if defined APP_EXE (
    echo 使用打包版程序：!APP_EXE!
    start "" "!APP_EXE!"
    echo 已启动，请查看屏幕右下角托盘图标。
    echo 日志：exe 同目录下的 easerv.log
    echo 提示：双击 build_exe.bat 可重新打包 exe。
    timeout /t 3 >nul
    exit /b 0
)

echo =====================================
echo EaServ 托盘服务【稳定版】
echo =====================================

:: 检查py文件是否存在
if not exist "%PY_SCRIPT%" (
    echo 【错误】找不到 easerv_tray_server.py
    echo 请确认 pt_server 文件夹里面放好了 easerv_tray_server.py
    pause
    exit /b 1
)

:: 检测 python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo 未检测到 Python，准备自动安装（包含 Tkinter）...
    if not exist "%PY_INSTALL_DIR%\python.exe" (
        echo 【错误】请把 Python 离线安装包放到 python_installer 文件夹，并重命名为 python.exe
        pause
        exit /b 1
    )
    echo 开始静默安装 Python + TCL/TK...
    "%PY_INSTALL_DIR%\python.exe" /quiet InstallAllUsers=0 PrependPath=1 Include_tcltk=1
    echo [OK] 安装完成！请【关闭本窗口，重新双击bat】加载环境变量
    pause
    exit /b 0
)

:: 校验版本 >=3.10
python -c "import sys;v=sys.version_info;exit(0 if (v.major,v.minor)>=(3,10) else 1)" >nul 2>&1
if %errorlevel% neq 0 (
    echo Python 版本不足，需要 3.10 或更高
    pause
    exit /b 1
)
echo [OK] Python 版本校验通过

:: 安装依赖（cryptography 用于生成/解析证书，不再需要 openssl.exe）
echo 正在检查并安装依赖：pystray pillow cryptography
python -m pip install pystray pillow cryptography -q
if %errorlevel% neq 0 (
    echo 【提示】默认源安装失败，改用清华源重试...
    python -m pip install pystray pillow cryptography -q -i https://pypi.tuna.tsinghua.edu.cn/simple
)

:: 自测模式：start_pt_server.bat selftest
if /i "%~1"=="selftest" (
    if not exist "%SELFTEST%" (
        echo 【错误】找不到 selftest_easerv.py
        pause
        exit /b 1
    )
    echo 正在运行自测（证书生成 / HTTPS 收发 / 导入 / 信任区）...
    python "%SELFTEST%" --trust
    echo.
    pause
    exit /b 0
)

set "PYW=pythonw"
where pythonw >nul 2>&1 || set "PYW=python"

echo 准备启动托盘程序（启动后看屏幕右下角托盘图标）
cd /d "%APP_DIR%"
start "" /min "!PYW!" "%PY_SCRIPT%"
timeout /t 2 >nul
echo.
echo 已启动。若托盘没有图标或网页打不开，请查看日志：
echo   %APP_DIR%\easerv.log
echo.
echo 提示：双击 start_pt_server.bat selftest 可先做一次自检。
pause
