@echo off
rem DoShare bauen (NASM im PATH)
nasm -f bin -o bin\DSNET.COM src\dsnet.asm
if errorlevel 1 goto fehler
nasm -f bin -o bin\DOSHARE.COM src\doshare.asm
if errorlevel 1 goto fehler
echo Fertig.
goto ende
:fehler
echo Build fehlgeschlagen.
:ende
