@rem Batch | ShopLab | Windows cmd.exe | Docker Desktop Linux x64
@echo off
setlocal
cd /d "%~dp0" || exit /b 1
docker --context desktop-linux info >nul 2>&1 || goto docker_error
echo Dang nap ShopLab tu goi offline...
docker --context desktop-linux image load -i images.tar || goto error
docker --context desktop-linux compose -p shoplab-local -f compose.yaml up --wait --wait-timeout 60 --pull never || goto error
call CHECK.bat auto || goto error
start "" "http://127.0.0.1:18088/"
exit /b 0

:docker_error
echo Mo Docker Desktop, chon Linux containers, doi Docker san sang roi chay lai.
pause
exit /b 1

:error
echo Khong mo duoc ShopLab. Kiem tra da giai nen day du va cong 18088 con trong.
echo Xem HUONG_DAN.txt hoac gui anh chup cua so nay cho nguoi ho tro.
pause
exit /b 1
