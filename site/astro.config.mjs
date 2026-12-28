import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://nullegress.github.io',
  base: '/PQCMap',
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'PQCMap',
      description:
        'Ground-truth post-quantum cryptographic discovery across TLS, SSH, QUIC/HTTP3, STARTTLS, CycloneDX CBOMs, and source code.',
      favicon: '/favicon.png',
      logo: {
        dark: './src/assets/pqcmap-logo.png',
        light: './src/assets/pqcmap-logo-light.png',
        alt: 'PQCMap',
        replacesTitle: false,
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/NullEgress/PQCMap',
        },
      ],
      customCss: ['./src/styles/custom.css'],
      components: {
        SiteTitle: './src/components/SiteTitle.astro',
        Header: './src/components/Header.astro',
      },
      head: [
        {
          tag: 'script',
          content:
            "try{if(!localStorage.getItem('starlight-theme')){localStorage.setItem('starlight-theme','dark');document.documentElement.dataset.theme='dark';}}catch(e){document.documentElement.dataset.theme='dark';}",
        },
      ],
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
      sidebar: [
        {
          label: 'Start Here',
          items: [
            { label: 'Quickstart (5 Minutes)', slug: 'start-here/quickstart' },
            { label: 'Use-Case Recipes', slug: 'start-here/use-cases' },
            { label: 'Plain-English Tutorial', slug: 'start-here/tutorial' },
            { label: 'Glossary & Classification Guide', slug: 'start-here/glossary' },
            {
              label: 'Installation & Air-Gap Setup',
              slug: 'start-here/installation',
            },
          ],
        },
        {
          label: 'Core Engine',
          items: [
            {
              label: 'CLI Reference (pqcmap / pqcmap-cbom)',
              slug: 'core-engine/cli-reference',
            },
            {
              label: 'Two-Pass Probing & RFC 7685',
              slug: 'core-engine/two-pass-probing',
            },
            {
              label: 'Grading & Mosca HNDL Risk Model',
              slug: 'core-engine/grading-hndl-risk',
            },
            {
              label: 'AST Call-Graph Plugin ([ast])',
              slug: 'core-engine/ast-plugin',
            },
          ],
        },
        {
          label: 'Operations & Governance',
          items: [
            { label: 'Migration Playbook', slug: 'operations/migration-playbook' },
            {
              label: 'Architecture & Threat Model',
              slug: 'operations/architecture-threat-model',
            },
            {
              label: 'Air-Gapped 14-Endpoint Lab',
              slug: 'operations/air-gapped-lab',
            },
            {
              label: 'Executive Brief & Vendor Templates',
              slug: 'operations/executive-templates',
            },
          ],
        },
      ],
    }),
  ],
});
