@echo off
chcp 936 >nul 2>&1
setlocal enabledelayedexpansion

set "BASE=%~dp0"
set "APP_DIR=%BASE%Easerv"
set "SPEC_FILE=%APP_DIR%\easerv.spec"
set "DIST_DIR=%BASE%dist"

echo =====================================
echo ��� EaServ Ϊ���ļ� EaServ.exe
echo =====================================

if not exist "%SPEC_FILE%" (
    echo �������Ҳ��� easerv.spec
    pause
    exit /b 1
)

:: ��� Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ������δ��⵽ Python�����Ȱ�װ Python 3.10+ ������ PATH
    pause
    exit /b 1
)

:: �����������ȱ�˾�װ��
python -c "import PyInstaller, pystray, PIL, cryptography" >nul 2>&1
if %errorlevel% neq 0 (
    echo ���ڰ�װ���������pyinstaller pystray pillow cryptography ...
    python -m pip install -q pyinstaller pystray pillow cryptography
)
python -c "import PyInstaller, pystray, PIL, cryptography" >nul 2>&1
if %errorlevel% neq 0 (
    echo ������������װʧ�ܣ����ֶ�ִ�У�
    echo   python -m pip install pyinstaller pystray pillow cryptography -i https://pypi.tuna.tsinghua.edu.cn/simple
    pause
    exit /b 1
)
echo [OK] �������ͨ��

:: ���� exe ͼ��
echo ��������ͼ��...
python "%APP_DIR%\tools\make_icon.py"
if %errorlevel% neq 0 (
    echo �����桿ͼ������ʧ�ܣ���ʹ��Ĭ��ͼ��
)

:: ��� exe �������У�����ʾ�˳��������޷�����
tasklist /fi "imagename eq EaServ.exe" 2>nul | find /i "EaServ.exe" >nul
if %errorlevel% equ 0 (
    echo ������EaServ.exe �������У�����������ͼ���Ҽ� �� �˳�����Ȼ�����´��
    pause
    exit /b 1
)

:: �����ϴβ���м��ļ��� TEMP������ OneDrive/ɱ��ռ�õ�������ʧ�ܣ�
set "WORK_DIR=%TEMP%\ptserver_pyi_build"
if exist "%WORK_DIR%" rmdir /s /q "%WORK_DIR%"
if exist "%DIST_DIR%" rmdir /s /q "%DIST_DIR%"

echo ��ʼ��������ļ����״�Լ 1-3 ���ӣ�...
pushd "%BASE%"
python -m PyInstaller --noconfirm --clean --distpath "%DIST_DIR%" --workpath "%WORK_DIR%" "%SPEC_FILE%"
set "RC=!errorlevel!"
popd

if not "!RC!"=="0" (
    echo �����󡿴��ʧ�ܣ�PyInstaller �˳��� !RC!
    pause
    exit /b 1
)
if not exist "%DIST_DIR%\EaServ.exe" (
    echo ������δ���� %DIST_DIR%\EaServ.exe
    pause
    exit /b 1
)

:: �״�������������ã��о�һ����ϣ�û������ exe �Զ�����
if exist "%APP_DIR%\config.json" (
    copy /y "%APP_DIR%\config.json" "%DIST_DIR%\config.json" >nul
    echo �Ѹ������� config.json �� dist�������Ǿ���·�������������������ã�
)

for %%F in ("%DIST_DIR%\EaServ.exe") do (
    echo.
    echo =====================================
    echo [OK] ������
    echo    �ļ���%%~fF
    echo    ��С��%%~zF �ֽ�
    echo =====================================
)

echo.
echo ʹ��˵����
echo   1. �� dist\EaServ.exe ���Ƶ������ļ��У��ɵ���һ���ļ����У�
echo   2. ˫�����ɣ��Ҽ���Ļ���½�����ͼ���������
echo   3. ͬĿ¼������ config.json �� easerv.log
echo.
pause
