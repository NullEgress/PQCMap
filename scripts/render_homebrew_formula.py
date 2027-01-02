#!/usr/bin/env python3
"""Render a verified Homebrew Formula/pqcmap.rb from release SHA256SUMS."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

SEMVER_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?$")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_TARGETS: tuple[str, ...] = (
    "darwin-arm64",
    "darwin-amd64",
    "linux-arm64",
    "linux-amd64",
)


def parse_checksums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"SHA256SUMS:{line_no}: malformed line {raw!r}")
        digest, fname = parts[0].strip().lower(), parts[1].strip().lstrip("*")
        if not SHA256_HEX_RE.fullmatch(digest):
            raise ValueError(f"SHA256SUMS:{line_no}: invalid SHA-256 digest {digest!r}")
        sums[fname] = digest
    return sums


def render_formula(
    *,
    version: str,
    tag: str,
    checksums: dict[str, str],
    repo: str = "NullEgress/PQCMap",
) -> str:
    if not SEMVER_VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid release version {version!r}")
    if tag != f"v{version}":
        raise ValueError(f"tag {tag!r} must equal 'v{version}'")
    if not REPO_SLUG_RE.fullmatch(repo):
        raise ValueError(f"invalid GitHub repo slug {repo!r}")

    shas: dict[str, str] = {}
    for target in REQUIRED_TARGETS:
        archive = f"pqcmap-{version}-{target}.tar.gz"
        digest = checksums.get(archive, "")
        if not SHA256_HEX_RE.fullmatch(digest):
            raise ValueError(
                f"missing or invalid SHA-256 for required archive {archive!r} in SHA256SUMS"
            )
        shas[target] = digest

    base_url = f"https://github.com/{repo}/releases/download/{tag}"
    return (
        "class Pqcmap < Formula\n"
        '  desc "CNSA 2.0 & NIST post-quantum cryptographic discovery scanner '
        'for TLS, QUIC/HTTP3, SSH, and STARTTLS"\n'
        f'  homepage "https://github.com/{repo}"\n'
        f'  version "{version}"\n'
        '  license "Apache-2.0"\n'
        "\n"
        "  on_macos do\n"
        "    on_arm do\n"
        f'      url "{base_url}/pqcmap-{version}-darwin-arm64.tar.gz"\n'
        f'      sha256 "{shas["darwin-arm64"]}"\n'
        "    end\n"
        "    on_intel do\n"
        f'      url "{base_url}/pqcmap-{version}-darwin-amd64.tar.gz"\n'
        f'      sha256 "{shas["darwin-amd64"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  on_linux do\n"
        "    on_arm do\n"
        f'      url "{base_url}/pqcmap-{version}-linux-arm64.tar.gz"\n'
        f'      sha256 "{shas["linux-arm64"]}"\n'
        "    end\n"
        "    on_intel do\n"
        f'      url "{base_url}/pqcmap-{version}-linux-amd64.tar.gz"\n'
        f'      sha256 "{shas["linux-amd64"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  def install\n"
        '    bin.install "pqcmap"\n'
        "  end\n"
        "\n"
        "  test do\n"
        '    assert_match "pqcmap #{version}", shell_output("#{bin}/pqcmap --version")\n'
        '    assert_match "Usage:", shell_output("#{bin}/pqcmap help")\n'
        "  end\n"
        "end\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render Homebrew Formula/pqcmap.rb from release SHA256SUMS."
    )
    parser.add_argument("--version", default=None, help="Release version (e.g., 0.2.0)")
    parser.add_argument("--tag", default=None, help="Release tag (e.g., v0.2.0)")
    parser.add_argument(
        "--checksums",
        type=pathlib.Path,
        required=True,
        help="Path to SHA256SUMS file containing archive hashes.",
    )
    parser.add_argument(
        "--repo",
        default="NullEgress/PQCMap",
        help="GitHub owner/repo slug (default: NullEgress/PQCMap).",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        required=True,
        help="Destination path for rendered Ruby formula (e.g., Formula/pqcmap.rb).",
    )
    args = parser.parse_args(argv)

    tag = args.tag
    version = args.version
    if tag and not version:
        version = tag.removeprefix("v")
    elif version and not tag:
        tag = f"v{version}"
    if not version or not tag:
        print("error: supply --version and/or --tag", file=sys.stderr)
        return 1

    try:
        checksums = parse_checksums(args.checksums.read_text(encoding="utf-8"))
        rendered = render_formula(version=version, tag=tag, checksums=checksums, repo=args.repo)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"HOMEBREW_FORMULA_RENDERED: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
