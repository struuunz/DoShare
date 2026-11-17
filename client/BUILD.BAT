@echo off
rem DoShare Client bauen - benoetigt nur Windows (csc.exe ist Teil von .NET Framework 4.x)
cd /d "%~dp0"
%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /optimize+ /out:DoShareClient.exe DoShareClient.cs
if errorlevel 1 pause
