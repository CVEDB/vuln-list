import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { VitePWA } from 'vite-plugin-pwa';

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    VitePWA({
      registerType: 'autoUpdate',
      includeAssets: ['favicon.svg', 'icon.svg', 'apple-touch-icon.png', 'pwa-192x192.png', 'pwa-512x512.png'],
      manifest: {
        id: '/',
        name: 'CVEDB Security Database',
        short_name: 'CVEDB',
        description: 'Comprehensive vulnerability database, CVE search engine, Linux advisories tracker, and offline security intelligence.',
        theme_color: '#020617',
        background_color: '#020617',
        display: 'standalone',
        start_url: '/',
        scope: '/',
        icons: [
          {
            src: '/pwa-192x192.png',
            sizes: '192x192',
            type: 'image/png',
            purpose: 'any',
          },
          {
            src: '/pwa-512x512.png',
            sizes: '512x512',
            type: 'image/png',
            purpose: 'any',
          },
          {
            src: '/pwa-maskable-512x512.png',
            sizes: '512x512',
            type: 'image/png',
            purpose: 'maskable',
          },
        ],
      },
      workbox: {
        globPatterns: ['**/*.{js,css,html,ico,png,svg,woff,woff2}'],
        runtimeCaching: [
          {
            // Cache vulnerability advisories queries, security directory routes, and instant search responses
            urlPattern: ({ url }) =>
              url.pathname.startsWith('/api/advisories') ||
              url.pathname.startsWith('/api/search') ||
              url.pathname.startsWith('/api/v1/security'),
            handler: 'NetworkFirst',
            options: {
              cacheName: 'vulnerability-data-cache',
              networkTimeoutSeconds: 3,
              expiration: {
                maxEntries: 200,
                maxAgeSeconds: 60 * 60 * 24 * 7, // 7 days
              },
              cacheableResponse: {
                statuses: [0, 200],
              },
            },
          },
          {
            // Cache individual CVE details
            urlPattern: ({ url }) => url.pathname.startsWith('/api/cve/'),
            handler: 'NetworkFirst',
            options: {
              cacheName: 'cve-details-cache',
              networkTimeoutSeconds: 3,
              expiration: {
                maxEntries: 100,
                maxAgeSeconds: 60 * 60 * 24 * 7,
              },
              cacheableResponse: {
                statuses: [0, 200],
              },
            },
          },
          {
            // Cache tags, stats, package lists, and cloud misconfigurations
            urlPattern: ({ url }) =>
              url.pathname.startsWith('/api/stats') ||
              url.pathname.startsWith('/api/tags') ||
              url.pathname.startsWith('/api/packages') ||
              url.pathname.startsWith('/api/misconfigurations') ||
              url.pathname.startsWith('/api/health'),
            handler: 'NetworkFirst',
            options: {
              cacheName: 'security-metadata-cache',
              networkTimeoutSeconds: 3,
              expiration: {
                maxEntries: 60,
                maxAgeSeconds: 60 * 60 * 24 * 7,
              },
              cacheableResponse: {
                statuses: [0, 200],
              },
            },
          },
        ],
      },
      devOptions: {
        enabled: true,
        type: 'module',
      },
    }),
  ],
  server: {
    host: '0.0.0.0',
    port: 3000,
    allowedHosts: 'all',
    hmr: false,
  },
});
