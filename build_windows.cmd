@echo off
setlocal EnableExtensions
pushd "%~dp0" || exit /b 1
where cmake >nul 2>&1 || (echo Install CMake 3.24 or later and Visual Studio C++ Build Tools. & goto fail)
if not defined VCPKG_ROOT if exist "C:\vcpkg\vcpkg.exe" set "VCPKG_ROOT=C:\vcpkg"
if not defined VCPKG_ROOT for /f "delims=" %%I in ('where vcpkg.exe 2^>nul') do if not defined VCPKG_ROOT set "VCPKG_ROOT=%%~dpI"
if not defined VCPKG_ROOT (
  echo vcpkg not found. Set VCPKG_ROOT to the directory containing vcpkg.exe.
  goto fail
)
if not exist "%VCPKG_ROOT%\vcpkg.exe" (echo Invalid VCPKG_ROOT: %VCPKG_ROOT% & goto fail)
if not exist "%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake" (echo vcpkg toolchain missing. Use a complete vcpkg checkout. & goto fail)
echo Installing or verifying x64-windows dependencies...
"%VCPKG_ROOT%\vcpkg.exe" install --classic boost-config boost-asio boost-beast boost-json openssl nghttp2 --triplet x64-windows || goto fail
rem Fresh configuration prevents an old non-vcpkg CMake cache from being reused.
cmake --fresh -S . -B build-win -A x64 "-DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake" -DVCPKG_TARGET_TRIPLET=x64-windows -DVCPKG_MANIFEST_MODE=OFF || goto fail
cmake --build build-win --config Release --target NativeGateway NativeGatewayHost NativeGatewayTLS || goto fail
copy /y "build-win\Release\NativeGatewayHost.exe" "NativeGatewayHost.exe" >nul || goto fail
copy /y "build-win\Release\NativeGatewayTLS.exe" "NativeGatewayTLS.exe" >nul || goto fail
copy /y "build-win\Release\NativeGateway.dll" "NativeGateway.dll" >nul || goto fail
if exist "build-win\Release\*.dll" copy /y "build-win\Release\*.dll" . >nul
if errorlevel 1 goto fail
echo NativeGatewayHost.exe and NativeGatewayTLS.exe built. Route DLL and copied dependency DLLs are included.
popd
exit /b 0
:fail
echo NativeGateway build failed. Check the error above.
popd
exit /b 1
