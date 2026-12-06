@echo off
cd /d C:\OEM
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\OEM\verify-guest.ps1 > C:\OEM\pqc-test.log 2>&1
