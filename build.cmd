@echo off
rem Builds build\kong4j.jar with nothing but a JDK (21 or newer). "build.cmd test" also runs the tests.
setlocal
cd /d "%~dp0"
set OUT=%TEMP%\kong4j-build-%RANDOM%
mkdir "%OUT%\classes" 2>nul
if not exist build mkdir build
dir /s /b src\main\java\*.java > "%OUT%\sources.txt"
javac --release 21 -nowarn -cp "lib\*" -d "%OUT%\classes" @"%OUT%\sources.txt" || exit /b 1
xcopy /s /y /q src\main\resources "%OUT%\classes\" >nul
(echo Main-Class: kong4j.Main& echo Class-Path: ../lib/postgresql-42.7.15.jar ../lib/snakeyaml-2.8-SNAPSHOT.jar) > "%OUT%\manifest"
jar --create --file build\kong4j.jar --manifest "%OUT%\manifest" -C "%OUT%\classes" . || exit /b 1
if "%1"=="test" (
  mkdir "%OUT%\test"
  dir /s /b src\test\java\*.java > "%OUT%\tests.txt"
  javac --release 21 -nowarn -cp "%OUT%\classes;lib\*" -d "%OUT%\test" @"%OUT%\tests.txt" || exit /b 1
  java -cp "%OUT%\classes;%OUT%\test;lib\*" kong4j.test.AllTests %2
)
rmdir /s /q "%OUT%"
echo built build\kong4j.jar
