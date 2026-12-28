#!/usr/bin/env node
/**
 * Post-build verification gate for site/dist/:
 *   1. Confirms ZERO external font, analytics, or CDN script/stylesheet URLs.
 *   2. Confirms EVERY internal /PQCMap/... href and src resolves to a real built file.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '..', 'dist');
const BASE = '/PQCMap';

const FORBIDDEN_PATTERNS = [
  /fonts\.googleapis\.com/i,
  /fonts\.gstatic\.com/i,
  /cdn\.jsdelivr\.net/i,
  /unpkg\.com/i,
  /cdnjs\.cloudflare\.com/i,
  /googletagmanager\.com/i,
  /google-analytics\.com/i,
  /plausible\.io/i,
  /use\.typekit\.net/i,
  /<script\b[^>]*\bsrc=["']https?:\/\//i,
  /<link\b[^>]*\brel=["']stylesheet["'][^>]*\bhref=["']https?:\/\//i,
  /@import\s+(?:url\()?["']https?:\/\//i,
];

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

if (!fs.existsSync(DIST_DIR)) {
  console.error(`ERROR: ${DIST_DIR} does not exist. Run 'npm run build' first.`);
  process.exit(1);
}

const files = walk(DIST_DIR);
const errors = [];
let htmlCount = 0;
let internalLinkCount = 0;

for (const file of files) {
  const rel = path.relative(DIST_DIR, file);
  const ext = path.extname(file).toLowerCase();
  if (!['.html', '.css', '.js', '.mjs', '.svg'].includes(ext)) {
    continue;
  }
  const text = fs.readFileSync(file, 'utf8');
  for (const pat of FORBIDDEN_PATTERNS) {
    const m = text.match(pat);
    if (m) {
      errors.push(`${rel}: forbidden external font/CDN/analytics reference matched ${m[0]}`);
    }
  }

  if (ext === '.html') {
    htmlCount += 1;
    // Strip code blocks so example snippets aren't treated as live DOM links
    const withoutCode = text.replace(/<pre\b[\s\S]*?<\/pre>/gi, '');
    const attrRe = /\b(?:href|src)=["']([^"']+)["']/gi;
    let m;
    while ((m = attrRe.exec(withoutCode)) !== null) {
      const target = m[1];
      if (
        !target ||
        target.startsWith('#') ||
        target.startsWith('http://') ||
        target.startsWith('https://') ||
        target.startsWith('mailto:') ||
        target.startsWith('data:')
      ) {
        continue;
      }
      const cleanPath = target.split('#')[0].split('?')[0];
      if (!cleanPath) continue;
      internalLinkCount += 1;

      let diskRel;
      if (cleanPath === BASE || cleanPath === `${BASE}/`) {
        diskRel = 'index.html';
      } else if (cleanPath.startsWith(`${BASE}/`)) {
        diskRel = cleanPath.slice(BASE.length + 1);
      } else if (cleanPath.startsWith('/')) {
        errors.push(`${rel}: root-relative URL missing ${BASE} base prefix: ${target}`);
        continue;
      } else {
        diskRel = path.posix.normalize(
          path.posix.join(path.posix.dirname(rel.replaceAll('\\', '/')), cleanPath)
        );
      }

      const candidateFile = path.join(DIST_DIR, diskRel);
      const candidateIndex = path.join(DIST_DIR, diskRel, 'index.html');
      const exists =
        (fs.existsSync(candidateFile) && fs.statSync(candidateFile).isFile()) ||
        (fs.existsSync(candidateIndex) && fs.statSync(candidateIndex).isFile());
      if (!exists) {
        errors.push(`${rel}: broken internal link/asset -> ${target} (checked ${diskRel})`);
      }
    }
  }
}

if (errors.length > 0) {
  for (const err of errors) {
    console.error(`DIST_VERIFY_FAIL: ${err}`);
  }
  process.exit(1);
}

console.log(
  `DIST_VERIFY_PASS: scanned ${files.length} built files (${htmlCount} HTML pages, ${internalLinkCount} internal links/assets); 0 external CDN/font URLs, 0 broken internal links.`
);
