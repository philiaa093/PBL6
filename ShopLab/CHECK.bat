@rem Batch | ShopLab | Windows cmd.exe | Docker Desktop Linux x64
@echo off
setlocal
cd /d "%~dp0" || exit /b 1
docker --context desktop-linux compose -p shoplab-local -f compose.yaml ps --services --status running | findstr /c:"gateway-ecommerce" >nul || goto error
curl.exe -q --noproxy "*" -fsS --max-time 5 http://127.0.0.1:18088/products/1 | findstr /c:"ShopLab" >nul || goto error
echo ShopLab san sang: http://127.0.0.1:18088/
if not "%~1"=="auto" pause
exit /b 0

:error
echo ShopLab chua san sang. Kiem tra Docker Desktop va chay START.bat.
if not "%~1"=="auto" pause
exit /b 1
