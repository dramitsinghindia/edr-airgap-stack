# Releases and packages

## What a GitHub release contains

Each release (workflow **Packages and release**, `.github/workflows/release.yml`) attaches:

| File | What it is |
|---|---|
| `<Product>-Setup.exe` | Windows endpoint installer |
| `<short>-edr-agent-linux-x86_64.run`, `-linux-aarch64.run`, `-macos.run`, `-freebsd-amd64.run` | Linux, macOS and FreeBSD endpoint installers |
| `edrctl-<version>-py3-none-any.whl`, `edrctl-<version>.tar.gz` | The control-plane tool |
| `SHA256SUMS` | SHA-256 of every file |

The installers are built from the real vendor files. The workflow fetches them through
`staging/sources.yml` (the same definitions as the offline bundle) and checks their signatures, then
tests the result: it extracts the Linux installer and does a dry-run install with it, and runs the Windows
setup silently in what-if mode on a Windows runner.

**They are reference builds:** they use the example branding (`configs/branding.json`) and contain **no
root CA**. An installer takes the CA, the region files and the location group from the location's relay,
so a reference installer works in any deployment. It shows the example product name, though, and its Windows
setup is unsigned unless the repository has the code-signing secrets.

## Production installers

Build them inside the air gap with the offline bundle ([offline-updates.md](offline-updates.md)): the bundle
build runs `tools/build_agent_packages.py` last, with the deployment's own branding (`edrctl plan render
... --configs configs`), its root CA and, if configured, its code-signing certificate
(`EDR_CODESIGN_PFX`, `EDR_CODESIGN_PASSWORD_FILE`). Every relay then serves them at
`http://<relay>:8080/agent/`. Carry release files into the air gap only after checking them against `SHA256SUMS`.

## Cutting a release

1. Set the version in `VERSIONS.yml` (`edrctl:`), `edrctl/pyproject.toml` and `edrctl/src/edrctl/__init__.py`.
   Then run `python3 tools/gen_cli_reference.py`.
2. Add a `## <version> - <date>` section to `CHANGELOG.md`. It becomes the release notes.
3. Push to `main` and wait for CI.
4. Push the tag (`git tag v<version> && git push origin v<version>`). Or run the workflow by hand
   (Actions → *Packages and release* → *Run workflow*, tag `v<version>`, *publish* ticked), which creates
   the tag on the commit it runs from.

The workflow stops if the tag does not match `VERSIONS.yml` or the changelog has no section for it.
Run it without *publish* to build and test packages without releasing; the files are then kept as the
run's artifact for 30 days.

**Code signing the Windows setup:** add the repository secrets `EDR_CODESIGN_PFX_BASE64` (the .pfx file,
base64-encoded) and `EDR_CODESIGN_PASSWORD`.
