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
    (repo / "analyzer" / "src" / "pqcmap_cbom").mkdir(parents=True)
    (repo / "analyzer" / "tests").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "packaging").mkdir()
    (repo / ".github" / "workflows").mkdir(parents=True)

    (repo / "Makefile").write_text(f"VERSION ?= {SYNTH_VERSION}\n", encoding="utf-8")
    (repo / "go.mod").write_text(f"module {CANONICAL_ORG_REPO}\n", encoding="utf-8")
    (repo / "README.md").write_text("# PQCMap\n", encoding="utf-8")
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
            dependencies = ["shared-pkg>=1.0.0"]

            [project.optional-dependencies]
            ast = ["shared-pkg>=1.0.0"]
            dev = ["shared-pkg>=1.0.0"]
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
              test-python:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - name: Install deps
                    run: |
                      .venv/bin/pip install --no-cache-dir --require-hashes \
                        --only-binary=:all: -r packaging/requirements-ci.txt
                      .venv/bin/pip install --no-cache-dir --no-deps \
                        --no-build-isolation -e ./analyzer
              build-and-sbom:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - name: Build dists
                    run: |
                      .venv-build/bin/python -m build --no-isolation \
                        --outdir release-assets analyzer
                  - name: Sign
                    env:
                      IS_PRERELEASE: "false"
                      GPG_KEY: ${{ secrets.RELEASE_GPG_PRIVATE_KEY }}
                      GPG_PASSPHRASE: ${{ secrets.RELEASE_GPG_PASSPHRASE }}
                    run: |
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
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - name: Setup Python
                    id: setup-python
                    uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
                    with:
                      python-version: "3.12"
                  - name: Smoke verify
                    env:
                      PY_BIN: ${{ steps.setup-python.outputs.python-path }}
                    run: |
                      "$PY_BIN" --version
                      ./extracted/pqcmap help >/dev/null
              attest-and-publish:
                runs-on: ubuntu-latest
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
                  - "packaging/**"
                  - "analyzer/src/pqcmap_cbom/**"
            permissions: {}
            jobs:
              test:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - name: Checkout
                    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                    with:
                      persist-credentials: false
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
              test:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - name: Checkout
                    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                    with:
                      persist-credentials: false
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
        reh.write_text(
            reh.read_text(encoding="utf-8").replace('  - "packaging/**"\n', ""),
            encoding="utf-8",
        )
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


