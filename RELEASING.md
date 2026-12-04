# Release procedure

Releases are deliberate external actions. Start this procedure only after the
user explicitly authorizes publishing and chooses the version number.

## Local version preparation without publishing

A chosen development version may be built and copied locally while its notes stay
under `Unreleased`. Validate that state without freezing notes or creating assets:

```powershell
powershell -NoProfile -File scripts/prepare-release.ps1 -Version VERSION -ValidateOnly -ChangelogMode Unreleased
```

This mode does not package or publish. Actual packaging/publishing keeps the
strict dated-heading checks below and still requires explicit authorization.

The version-independent [next-release draft](docs/releases/next.md) can be reviewed
without changing versions, freezing `Unreleased`, or creating release assets.
After the version is chosen, adapt it into `docs/releases/vVERSION.md` and follow
the publishing authorization and release steps below.

## 1. Prepare the release

1. Finish all feature, bug-fix, audit, documentation, and test work intended for
   the release. A Marketplace version cannot be replaced after publication.
2. Review the working tree and ensure no credentials, local profiles, logs, test
   outputs, or unrelated files will be committed or packaged.
3. Promote `extension/CHANGELOG.md`'s `Unreleased` entries to
   `## VERSION - YYYY-MM-DD` and create a fresh empty `Unreleased` section.
4. Set the exact same version in:
   - `CMakeLists.txt` (`project(... VERSION ...)`)
   - `extension/package.json`
   - `extension/package-lock.json` (both root package entries)
   - `src/mcp/mcp_server.cpp` (`serverInfo.version`)
5. Synchronize user-facing and technical documentation when behavior, MCP tools,
   protocol structures, packaging, or tool counts changed:
   - `README.md`
   - `README.en.md`
   - `extension/README.md`
   - `OVERVIEW.md`

Do not put a Marketplace PAT, GitHub token, private host, or other credential in
the repository or directly in a recorded command.

The guarded one-command path updates the version metadata, freezes `Unreleased`,
creates a tracked-note draft when absent, builds, runs the release test set, and
validates both archives. It never publishes unless `-Publish` is explicit:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/release.ps1 -Version VERSION
```

## 2. Build and test

Configure build directories when they do not already exist:

```powershell
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake -B build32 -G "Visual Studio 17 2022" -A Win32
```

Build the shipped x64 programs/DLL and x86 DLL:

```powershell
cmake --build build --config Release
cmake --build build32 --config Release --target veh-debugger
```

The release script uses `tools/run_tests.py` to select pytest for function-only
suites and enforce per-file timeouts and process-tree cleanup. Batch/profile
checks run on x64 and x86 alongside trace parity; a direct Python invocation of a
pytest-only file does not execute its tests.

Run the relevant DAP and MCP integration suites, including x64 and x86 coverage
for architecture-sensitive changes. Test harnesses must enforce real timeouts and
`finally` cleanup. Afterward, verify by executable path and full parent chain that
no target, adapter, or MCP server started by the tests remains.

After a successful agent-driven build, also follow `AGENTS.md` and deploy the
verified binaries beside `agent-tool.exe` with the `agent-tool` `copy` operation.

## 3. Package

The checked-in helper validates version synchronization, rebuilds both
architectures, copies the five shipped binaries into `extension/bin`, compiles the
extension, and creates the VSIX and binary ZIP. It does not commit, push, or
publish anything.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/prepare-release.ps1 -Version VERSION -ValidateOnly
powershell -ExecutionPolicy Bypass -File scripts/prepare-release.ps1 -Version VERSION
```

Expected assets:

- `extension/veh-debugger-VERSION.vsix`
- `extension/veh-debugger-VERSION-bin.zip`
  - `veh-debug-adapter.exe`
  - `veh-mcp-server.exe`
  - `veh-remote-runner.exe`
  - `vcruntime_net.dll`
  - `vcruntime_net32.dll`

Inspect both archives before continuing. The VSIX runtime directory must contain
exactly the same five declared files as the binary ZIP. `.vscodeignore` allows
only those runtime names; local rollback copies and undeclared sidecar files must
never be included. The release gate rejects extra runtime entries.

## 4. Commit and publish

1. Review `git diff`, `git diff --check`, and the exact staged file list.
2. Commit the release, push the intended branch, and verify the remote commit.
3. Create GitHub release `vVERSION` with only the reviewed VSIX and binary ZIP.
4. Verify the published GitHub assets before attempting Marketplace publication.
5. Publish the reviewed VSIX to Marketplace using the authenticated `vsce`
   credential store or a protected environment variable. Keep the token out of
   documentation and command text. Verify the public Marketplace version after upload.
   If Marketplace rejects the upload because the publisher PAT has expired,
   keep the verified GitHub release and finish with a warning. Report the GitHub
   version, the Marketplace version observed before the attempt, and the skipped
   Marketplace publication. The release can finish without renewing the PAT or
   retrying the upload. Other Marketplace errors still fail the publish command.

After reviewing and committing the prepared metadata, note, and automation changes,
push the intended branch and use the guarded publish mode. It requires a completely
clean worktree, a tracked canonical note, and `HEAD` equal to its fetched upstream;
it reruns build and tests before creating any external release state:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/release.ps1 -Version VERSION -Publish
```

Fix any failed pre-publication check on the same release candidate before
publishing. Report post-publication verification failures for the affected
channel. Use the version chosen by the user.
