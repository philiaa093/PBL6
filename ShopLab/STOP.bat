@rem Batch | ShopLab | Windows cmd.exe | Docker Desktop Linux x64
@echo off
setlocal
cd /d "%~dp0" || exit /b 1
docker --context desktop-linux compose -p shoplab-local -f compose.yaml stop || goto error
echo Da dung ShopLab. Du lieu van duoc giu lai.
pause
exit /b 0

:error
echo Khong dung duoc ShopLab. Kiem tra Docker Desktop.
pause
exit /b 1
