#!/usr/bin/env node
/**
 * Build-time single-source-of-truth sync from canonical ../docs/, ../assets/,
 * and ../lab/telemetry/ into Astro Starlight content & static public assets.
 *
 * Ensures zero duplicated Markdown or binary media in git while guaranteeing
 * clean CI checkouts always build deterministically via `npm run build`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(SITE_ROOT, '..');
const BASE = '/PQCMap';
const GH_BLOB = 'https://github.com/NullEgress/PQCMap/blob/main';

const DOC_ROUTE_MAP = new Map([
  ['tutorial.md', `${BASE}/start-here/tutorial/`],
  ['docs/tutorial.md', `${BASE}/start-here/tutorial/`],
  ['glossary.md', `${BASE}/start-here/glossary/`],
  ['docs/glossary.md', `${BASE}/start-here/glossary/`],
  ['cli-reference.md', `${BASE}/core-engine/cli-reference/`],
  ['docs/cli-reference.md', `${BASE}/core-engine/cli-reference/`],
  ['migration-playbook.md', `${BASE}/operations/migration-playbook/`],
  ['docs/migration-playbook.md', `${BASE}/operations/migration-playbook/`],
  ['architecture.md', `${BASE}/operations/architecture-threat-model/`],
  ['docs/architecture.md', `${BASE}/operations/architecture-threat-model/`],
  ['security-threat-model.md', `${BASE}/operations/architecture-threat-model/#security--threat-model`],
  ['docs/security-threat-model.md', `${BASE}/operations/architecture-threat-model/#security--threat-model`],
  ['executive-brief.md', `${BASE}/operations/executive-templates/`],
  ['docs/executive-brief.md', `${BASE}/operations/executive-templates/`],
  ['vendor-procurement-rubric.md', `${BASE}/operations/executive-templates/#vendor-pqc-readiness-rubric`],
  ['docs/vendor-procurement-rubric.md', `${BASE}/operations/executive-templates/#vendor-pqc-readiness-rubric`],
  ['vendor-procurement-rubric.csv', `${BASE}/assets/vendor-procurement-rubric.csv`],
  ['docs/vendor-procurement-rubric.csv', `${BASE}/assets/vendor-procurement-rubric.csv`],
  ['../lab/telemetry/lab_report.md', `${BASE}/operations/air-gapped-lab/`],
  ['lab/telemetry/lab_report.md', `${BASE}/operations/air-gapped-lab/`],
]);

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function copyAsset(srcRel, dstRel) {
  const src = path.join(REPO_ROOT, srcRel);
  const dst = path.join(SITE_ROOT, dstRel);
  if (!fs.existsSync(src)) {
    throw new Error(`Missing required source asset: ${srcRel}`);
  }
  ensureDir(path.dirname(dst));
  fs.copyFileSync(src, dst);
  fs.chmodSync(dst, 0o644);
}

function stripLeadingH1(md) {
  return md.replace(/^\uFEFF?# [^\n]+\n+/, '');
}

function demoteHeadings(md) {
  // Demote H1->H2, H2->H3, H3->H4 outside fenced code blocks when combining two docs
  const lines = md.split('\n');
  let inFence = false;
  return lines
    .map((line) => {
      if (/^```/.test(line.trimStart())) {
        inFence = !inFence;
        return line;
      }
      if (!inFence && /^#{1,4} /.test(line)) {
        return '#' + line;
      }
      return line;
    })
    .join('\n');
}

function rewriteLinks(md, sourceDirRel) {
  // Rewrite Markdown links `[text](target)` cleanly outside fenced code blocks
  const lines = md.split('\n');
  let inFence = false;
  return lines
    .map((line) => {
      if (/^```/.test(line.trimStart())) {
        inFence = !inFence;
        return line;
      }
      if (inFence) return line;
      return line.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (full, label, rawTarget) => {
        if (
          rawTarget.startsWith('http://') ||
          rawTarget.startsWith('https://') ||
          rawTarget.startsWith('mailto:') ||
          rawTarget.startsWith('#') ||
          rawTarget.startsWith(`${BASE}/`)
        ) {
          return full;
        }
        const [pathPart, hashPart] = rawTarget.split('#');
        const hashSuffix = hashPart ? `#${hashPart}` : '';
        if (DOC_ROUTE_MAP.has(pathPart)) {
          const mapped = DOC_ROUTE_MAP.get(pathPart);
          if (hashSuffix && !mapped.includes('#')) {
            return `[${label}](${mapped}${hashSuffix})`;
          }
          return `[${label}](${mapped})`;
        }
        // Normalize relative path from sourceDirRel against repo root
        const resolvedRel = path.posix.normalize(
          path.posix.join(sourceDirRel, pathPart)
        );
        if (DOC_ROUTE_MAP.has(resolvedRel)) {
          const mapped = DOC_ROUTE_MAP.get(resolvedRel);
          if (hashSuffix && !mapped.includes('#')) {
            return `[${label}](${mapped}${hashSuffix})`;
          }
          return `[${label}](${mapped})`;
        }
        // Link repo files (configs, scripts, telemetry JSON) to GitHub main blob
        const cleanRel = resolvedRel.replace(/^\.\//, '');
        if (fs.existsSync(path.join(REPO_ROOT, cleanRel))) {
          return `[${label}](${GH_BLOB}/${cleanRel}${hashSuffix})`;
        }
        return full;
      });
    })
    .join('\n');
}

function writeSyncedDoc(dstRel, frontmatter, body) {
  const dst = path.join(SITE_ROOT, dstRel);
  ensureDir(path.dirname(dst));
  const fmLines = ['---'];
  for (const [k, v] of Object.entries(frontmatter)) {
    if (typeof v === 'string') {
      fmLines.push(`${k}: ${JSON.stringify(v)}`);
    } else if (typeof v === 'object' && v !== null) {
      fmLines.push(`${k}:`);
      for (const [sk, sv] of Object.entries(v)) {
        fmLines.push(`  ${sk}: ${JSON.stringify(sv)}`);
      }
    } else {
      fmLines.push(`${k}: ${v}`);
    }
  }
  fmLines.push('---', '');
  const banner =
    '<!-- AUTO-GENERATED by site/scripts/sync-docs.mjs from canonical repo docs/. Edit the canonical source file instead. -->\n\n';
  fs.writeFileSync(dst, fmLines.join('\n') + banner + body.trimEnd() + '\n', 'utf8');
  fs.chmodSync(dst, 0o644);
}

function readRepoDoc(relPath) {
  const full = path.join(REPO_ROOT, relPath);
  if (!fs.existsSync(full)) {
    throw new Error(`Missing canonical doc: ${relPath}`);
  }
  return fs.readFileSync(full, 'utf8');
}

// 1. Copy static media & downloadable templates (zero committed duplicates in site/)
copyAsset('assets/pqcmap-logo.png', 'src/assets/pqcmap-logo.png');
copyAsset('assets/pqcmap-logo-light.png', 'src/assets/pqcmap-logo-light.png');
copyAsset('assets/pqcmap-logo.png', 'public/assets/pqcmap-logo.png');
copyAsset('assets/pqcmap-logo-light.png', 'public/assets/pqcmap-logo-light.png');
copyAsset('docs/demo/pqcmap-demo.gif', 'public/assets/pqcmap-demo.gif');
copyAsset('docs/demo/lab-dashboard-preview.png', 'public/assets/lab-dashboard-preview.png');
copyAsset('docs/vendor-procurement-rubric.csv', 'public/assets/vendor-procurement-rubric.csv');
copyAsset('lab/telemetry/lab_dashboard.html', 'public/demo/lab-dashboard.html');

// 2. Sync canonical single-file docs
const tutorialBody = rewriteLinks(stripLeadingH1(readRepoDoc('docs/tutorial.md')), 'docs');
writeSyncedDoc(
  'src/content/docs/start-here/tutorial.md',
  {
    title: 'Plain-English Guide & Tutorial',
    description:
      'A jargon-free walkthrough of what post-quantum migration problems PQCMap solves and how to run your first scan step by step.',
  },
  tutorialBody
);

const glossaryBody = rewriteLinks(stripLeadingH1(readRepoDoc('docs/glossary.md')), 'docs');
writeSyncedDoc(
  'src/content/docs/start-here/glossary.md',
  {
    title: 'Glossary & Classification Guide',
    description:
      'Plain-English and machine-enum reference for Middlebox Blockers, Shadow Endpoints, Dormant Artifacts, readiness grades, Mosca HNDL risk tiers, and chain diagnostics.',
  },
  glossaryBody
);

const cliBody = rewriteLinks(stripLeadingH1(readRepoDoc('docs/cli-reference.md')), 'docs');
writeSyncedDoc(
  'src/content/docs/core-engine/cli-reference.md',
  {
    title: 'CLI Reference (pqcmap & pqcmap-cbom)',
    description:
      'Complete reference for every pqcmap scan flag, URI scheme, exit code, and pqcmap-cbom subcommand.',
  },
  cliBody
);

const playbookBody = rewriteLinks(
  stripLeadingH1(readRepoDoc('docs/migration-playbook.md')),
  'docs'
);
writeSyncedDoc(
  'src/content/docs/operations/migration-playbook.md',
  {
    title: 'Migration Playbook',
    description:
      'Operational PQC transition runbook mapped to NSA Priority Actions, reverse-proxy rollout configs, and middlebox troubleshooting.',
  },
  playbookBody
);

// 3. Sync combined Architecture & Threat Model doc (docs/architecture.md + docs/security-threat-model.md)
const archBody = rewriteLinks(stripLeadingH1(readRepoDoc('docs/architecture.md')), 'docs');
const threatBody = rewriteLinks(
  demoteHeadings(stripLeadingH1(readRepoDoc('docs/security-threat-model.md'))),
  'docs'
);
writeSyncedDoc(
  'src/content/docs/operations/architecture-threat-model.md',
  {
    title: 'Architecture & Threat Model',
    description:
      'Wire probing internals, pqcmap.scan.v1 schema, DuckDB correlation, CycloneDX export, wire caps, and defensive security controls.',
  },
  `${archBody}\n\n---\n\n## Security & Threat Model\n\n${threatBody}`
);

// 4. Sync Air-Gapped 14-Endpoint Lab (wrapper + live lab/telemetry/lab_report.md)
const labReportBody = rewriteLinks(
  demoteHeadings(stripLeadingH1(readRepoDoc('lab/telemetry/lab_report.md'))),
  'lab/telemetry'
);
const labIntro = `PQCMap includes a reproducible, hardened non-root Docker Compose benchmark lab that exercises **14 live topologies** side-by-side (\`20\` iterations each = \`280/280\` deterministic samples, \`0\` Pass-1 errors)—without touching production networks:

| Lab Endpoint | Topology Simulated | Expected Grade |
| :--- | :--- | :--- |
| \`tls://pqc-cnsa2-proxy:8443\` | OpenSSL 3.5.10 + \`SecP384r1MLKEM1024\` + \`ML-DSA-87\` + \`AES-256\` | \`CNSA_2_0_READY\` |
| \`quic://quic-pqc-proxy:8443\` | Go 1.27 \`tls.QUICServer\` (ALPN \`h3\`) + \`SecP384r1MLKEM1024\` + \`ML-DSA-87\` | \`HYBRID_NIST_FULL\` |
| \`tls://hybrid-partial-proxy:8443\` | \`X25519MLKEM768\` + classical \`RSA-2048\` cert | \`PARTIAL_KEX_ONLY\` |
| \`smtp://starttls-smtp:587\` | Zero-auth STARTTLS SMTP + \`X25519MLKEM768\` + \`RSA-2048\` | \`PARTIAL_KEX_ONLY\` |
| \`imap://starttls-imap:143\` | Zero-auth STARTTLS IMAP + \`X25519MLKEM768\` + \`RSA-2048\` | \`PARTIAL_KEX_ONLY\` |
| \`postgres://starttls-postgres:5432\` | Zero-auth PostgreSQL \`SSLRequest\` + \`X25519MLKEM768\` + \`RSA-2048\` | \`PARTIAL_KEX_ONLY\` |
| \`ldap://starttls-ldap:389\` | Zero-auth LDAPv3 \`StartTLS\` + \`X25519\` + \`RSA-2048\` | \`NONE\` |
| \`tls://legacy-tls-server:8443\` | Classical TLS 1.2 + \`RSA-2048\` | \`NONE\` |
| \`tls://middlebox-ips-sim:8443\` | Stateful IPS rate-limiter (verified via \`--reverse-order-probe\`) | \`NONE\` (\`stateful_ips_rate_limit\`) |
| \`tls://middlebox-mtu-sim:8443\` | Firewall blackholing \`>1,200 B\` ClientHello packets | \`BLOCKED_MIDDLEBOX\` (\`middlebox_mtu_intolerance\`) |
| \`tls://middlebox-dpi-sim:8443\` | DPI appliance resetting PQC key-share group IDs | \`BLOCKED_MIDDLEBOX\` (\`pqc_codepoint_intolerance\`) |
| \`h3://h3-udp-mb-sim:8443\` | QUIC/HTTP3 UDP middlebox dropping multi-datagram Initials | \`BLOCKED_MIDDLEBOX\` (\`quic_udp_fragmentation_drop\`) |
| \`ssh://openssh-pqc:2222\` | Non-root OpenSSH 10.6p2 (\`mlkem768x25519-sha256\`, ephemeral host key) | \`PARTIAL_KEX_ONLY\` |
| \`ssh://openssh-legacy:2222\` | Non-root classical OpenSSH (\`curve25519-sha256\`, ephemeral host key) | \`NONE\` |

### Reproduce Locally

\`\`\`bash
# Run the complete 14-endpoint air-gapped benchmark, baseline-to-migrated diff, cbomkit-theia + mTLS correlation, and dashboard build (auto-cleans on exit)
./scripts/run-pqcmap-lab.sh telemetry

# Or keep the lab running locally for manual inspection (prints the exact docker compose teardown command on startup)
./scripts/run-pqcmap-lab.sh up --local
\`\`\`

> **Tip:** Browse the reference Nginx, HAProxy, Caddy, OpenSSH, and test ML-DSA-87 PKI scripts directly in [\`lab/configs/\`](${GH_BLOB}/lab/configs/reverse-proxy/nginx-pqc.conf).

---

## Measured Lab Report (\`lab/telemetry/lab_report.md\`)

${labReportBody}`;

writeSyncedDoc(
  'src/content/docs/operations/air-gapped-lab.md',
  {
    title: 'Air-Gapped 14-Endpoint Lab',
    description:
      'Reproducible 14-endpoint Docker Compose PQC lab topologies (TLS, QUIC/HTTP3, STARTTLS, SSH :2222, MTU/DPI/IPS/QUIC-UDP middleboxes), measured latency telemetry, and live cbomkit-theia + mTLS EKU correlation.',
  },
  labIntro
);

// 5. Sync Executive Brief & Vendor Procurement Templates
const execBody = rewriteLinks(stripLeadingH1(readRepoDoc('docs/executive-brief.md')), 'docs');
const rubricBody = rewriteLinks(
  demoteHeadings(stripLeadingH1(readRepoDoc('docs/vendor-procurement-rubric.md'))),
  'docs'
);
writeSyncedDoc(
  'src/content/docs/operations/executive-templates.md',
  {
    title: 'Executive Brief & Vendor Templates',
    description:
      'Leadership planning template and customizable 9-criterion vendor PQC readiness questionnaire aligned to CNSA 2.0, EO 14412, and OMB M-26-15.',
  },
  `${execBody}\n\n---\n\n## Vendor PQC Readiness Rubric\n\nDownload the spreadsheet-ready questionnaire directly: [**vendor-procurement-rubric.csv**](${BASE}/assets/vendor-procurement-rubric.csv).\n\n${rubricBody}`
);

console.log('SYNC_DOCS_OK: synced 7 static assets and 7 canonical Markdown pages into Starlight.');
