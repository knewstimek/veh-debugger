"""Verify Marketplace release outcomes with a local publisher fixture."""
import os
from pathlib import Path
import subprocess

import pytest

RELEASE_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "release.ps1"


@pytest.mark.parametrize(("scenario", "expected_calls", "message"), [
    ("expired", ["show", "publish"], "Marketplace publication skipped: the publisher PAT expired"),
    ("denied", ["show", "publish"], "Marketplace publication failed"),
    ("published", ["show", "publish", "show"], "Marketplace v1.3.0 verified"),
    ("current", ["show"], "Marketplace v1.3.0 verified"),
])
def test_marketplace_publish_outcome(tmp_path, scenario, expected_calls, message):
    (tmp_path / "npx.cmd").write_text(
        '@echo off\n'
        'echo %3>>calls.txt\n'
        'if "%3"=="show" goto show\n'
        'if "%3"=="publish" goto publish\n'
        'exit /b 99\n'
        ':show\n'
        'if exist published (echo {"versions":[{"version":"1.3.0"}]}) else (echo {"versions":[{"version":"1.2.5"}]})\n'
        'exit /b 0\n'
        ':publish\n'
        'if "%SCENARIO%"=="expired" goto expired\n'
        'if "%SCENARIO%"=="denied" goto denied\n'
        'type nul >published\n'
        'exit /b 0\n'
        ':expired\n'
        'echo ERROR {"message":"Access Denied: The Personal Access Token used has expired."} 1>&2\n'
        'exit /b 1\n'
        ':denied\n'
        'echo ERROR Access Denied: missing publish permission for %VSCE_PAT% 1>&2\n'
        'exit /b 1\n',
        encoding="ascii",
        newline="\r\n",
    )
    if scenario == "current":
        (tmp_path / "published").touch()
    verifier = tmp_path / "verify.ps1"
    verifier.write_text(
        "param([string]$Source)\n"
        "$ErrorActionPreference = 'Stop'\n"
        "$tokens = $null; $errors = $null\n"
        "$ast = [System.Management.Automation.Language.Parser]::ParseFile($Source, [ref]$tokens, [ref]$errors)\n"
        "if ($errors.Count) { throw 'Release script parse error' }\n"
        "$function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] "
        "-and $node.Name -eq 'Publish-MarketplaceRelease' }, $true)\n"
        "if (-not $function) { throw 'Missing Marketplace publisher' }\n"
        "Invoke-Expression $function.Extent.Text\n"
        "Publish-MarketplaceRelease -VsixPath 'fixture.vsix' -Version '1.3.0'\n",
        encoding="utf-8",
    )
    token = "synthetic-fixture-value"
    env = dict(os.environ, SCENARIO=scenario, VSCE_PAT=token)
    env["PATH"] = str(tmp_path) + os.pathsep + env["PATH"]
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         str(verifier), "-Source", str(RELEASE_SCRIPT)],
        cwd=tmp_path, env=env, capture_output=True, timeout=20,
    )
    output = result.stdout + result.stderr
    assert token.encode() not in output
    assert (result.returncode != 0) == (scenario == "denied"), output[-2000:]
    assert message.encode() in output, output[-2000:]
    assert (tmp_path / "calls.txt").read_text().splitlines() == expected_calls
    if scenario == "expired":
        assert b"Marketplace version: 1.2.5" in output
