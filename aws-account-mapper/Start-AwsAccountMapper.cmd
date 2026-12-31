@echo off
rem Starts AWS Account Mapper. Read-only: it never changes anything in AWS.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0Start-AwsAccountMapper.ps1"
