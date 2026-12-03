@ECHO OFF
@REM Windows shim for the bundler binstub in .bin, which has no .bat wrapper
@REM (bundler cannot generate one). Paths are anchored to %~dp0 -- this script's own
@REM directory -- so it resolves correctly no matter the working directory.
@ruby "%~dp0..\.bin\cinc-auditor" %*
