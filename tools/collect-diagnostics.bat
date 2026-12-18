@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul 2>&1
title AvtoSoft DNS Diagnostics R4
set "AS_QUICK=0"
if /I "%~1"=="--quick" set "AS_QUICK=1"
echo AvtoSoft DNS Diagnostics R4
echo No PowerShell required. No network settings or processes will be changed.
echo Wi-Fi passwords are not collected. Reports stay on this computer.
echo.
echo Creating report folder...
set "AS_REPORT_DIR=%~dp0AvtoSoft-report-%RANDOM%-%RANDOM%"
md "%AS_REPORT_DIR%" 2>nul
if errorlevel 1 goto temp_report
goto report_ready
:temp_report
set "AS_REPORT_DIR=%TEMP%\AvtoSoft-report-%RANDOM%-%RANDOM%"
md "%AS_REPORT_DIR%" 2>nul
if errorlevel 1 goto cannot_write
:report_ready
set "AS_REPORT=%AS_REPORT_DIR%\report.txt"
set "AS_TIMELINE=%AS_REPORT_DIR%\adapter-timeline.txt"
echo Report folder: "%AS_REPORT_DIR%"
echo AvtoSoft diagnostic report R4 >"%AS_REPORT%"
echo Started: %DATE% %TIME% >>"%AS_REPORT%"
echo A non-admin run can leave some sections incomplete. >>"%AS_REPORT%"
echo For a full report, right-click the BAT and Run as administrator.
echo.
call :section "Windows version"
ver >>"%AS_REPORT%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName >>"%AS_REPORT%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v DisplayVersion >>"%AS_REPORT%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber >>"%AS_REPORT%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v UBR >>"%AS_REPORT%" 2>&1
call :snapshot "Before reproduction"
call :section "IPv4 routes"
route print -4 >>"%AS_REPORT%" 2>&1
call :section "Wi-Fi drivers and capabilities"
netsh wlan show drivers >>"%AS_REPORT%" 2>&1
netsh wlan show wirelesscapabilities >>"%AS_REPORT%" 2>&1
call :section "Excluded UDP port ranges"
netsh interface ipv4 show excludedportrange protocol=udp >>"%AS_REPORT%" 2>&1
call :section "Firewall profiles"
netsh advfirewall show allprofiles >>"%AS_REPORT%" 2>&1
if "%AS_QUICK%"=="1" goto captured
echo.
echo NOW switch to AvtoSoft and click DNS. Capturing for about 60 seconds.
echo When the error appears, return here and press Q to finish capture early.
echo.
set "AS_CAPTURE_LEFT=60"
:capture
if %AS_CAPTURE_LEFT% LEQ 0 goto captured
echo Capturing... %AS_CAPTURE_LEFT% samples left. Press Q to finish.
echo Sample: %DATE% %TIME% >>"%AS_TIMELINE%"
ipconfig >>"%AS_TIMELINE%" 2>&1
call :dns_owners >>"%AS_TIMELINE%" 2>&1
choice /C CQ /N /T 1 /D C >nul 2>&1
if errorlevel 2 goto captured
set /a AS_CAPTURE_LEFT-=1 >nul
goto capture
:captured
echo.
call :snapshot "After reproduction"
call :section "AvtoSoft recovery journal"
if exist "%ProgramData%\AvtoSoftDNS\session.json" type "%ProgramData%\AvtoSoftDNS\session.json" >>"%AS_REPORT%" 2>&1
call :section "Recent WLAN events"
wevtutil qe Microsoft-Windows-WLAN-AutoConfig/Operational /c:35 /rd:true /f:text >>"%AS_REPORT%" 2>&1
call :section "Recent system warnings and errors"
wevtutil qe System /q:"*[System[(Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= 1800000] and (Provider[@Name='Microsoft-Windows-WLAN-AutoConfig'] or Provider[@Name='Tcpip'] or Provider[@Name='Microsoft-Windows-TCPIP'] or Provider[@Name='Microsoft-Windows-SharedAccess_NAT'] or Provider[@Name='Service Control Manager'])]]" /c:50 /rd:true /f:text >>"%AS_REPORT%" 2>&1
call :section "Application debug log"
if exist "%~dp0dns_relay.log" goto copy_log
echo No dns_relay.log next to the BAT. >>"%AS_REPORT%"
echo If the app is elsewhere, send its dns_relay.log separately.
goto archive
:copy_log
copy /y "%~dp0dns_relay.log" "%AS_REPORT_DIR%\dns_relay.log" >nul 2>&1
if errorlevel 1 echo Could not copy the app log. Send dns_relay.log separately.
:archive
echo Finished: %DATE% %TIME% >>"%AS_REPORT%"
echo.
echo Report collection completed.
if not exist "%SystemRoot%\System32\tar.exe" goto folder_only
echo Creating ZIP...
"%SystemRoot%\System32\tar.exe" -a -cf "%AS_REPORT_DIR%.zip" -C "%AS_REPORT_DIR%" .
if errorlevel 1 goto folder_only
echo.
echo DONE. Send this ZIP to AvtoSoft:
echo "%AS_REPORT_DIR%.zip"
goto done
:folder_only
echo ZIP creation is unavailable. Send the files in this folder:
echo "%AS_REPORT_DIR%"
goto done
:cannot_write
echo ERROR: Cannot create the report folder beside the BAT or in TEMP.
if "%AS_QUICK%"=="0" pause
exit /b 1
:done
if "%AS_QUICK%"=="0" pause
exit /b 0
:section
echo Collecting: %~1
echo. >>"%AS_REPORT%"
echo ===== %~1 / %DATE% %TIME% ===== >>"%AS_REPORT%"
exit /b
:snapshot
call :section "%~1 - adapters and addresses"
ipconfig /all >>"%AS_REPORT%" 2>&1
netsh interface show interface >>"%AS_REPORT%" 2>&1
netsh wlan show interfaces >>"%AS_REPORT%" 2>&1
call :section "%~1 - UDP port 53 owners"
call :dns_owners >>"%AS_REPORT%" 2>&1
call :section "%~1 - all TCP and UDP listeners"
netstat -ano >>"%AS_REPORT%" 2>&1
call :section "%~1 - process and service mapping"
tasklist /svc >>"%AS_REPORT%" 2>&1
call :section "%~1 - hotspot and network service states"
sc queryex SharedAccess >>"%AS_REPORT%" 2>&1
sc queryex icssvc >>"%AS_REPORT%" 2>&1
sc queryex WlanSvc >>"%AS_REPORT%" 2>&1
sc queryex Dnscache >>"%AS_REPORT%" 2>&1
sc queryex MpsSvc >>"%AS_REPORT%" 2>&1
exit /b
:dns_owners
for /f "tokens=2,4" %%A in ('netstat -ano -p udp 2^>nul ^| findstr /C:":53 "') do (
  echo UDP %%A PID=%%B
  tasklist /svc /FI "PID eq %%B"
)
exit /b
