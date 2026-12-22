import type { Metadata } from 'next';
import localFont from 'next/font/local';
import type { ReactNode } from 'react';
import { AppShell } from '@/components/app-shell';
import { AppProviders } from '@/components/providers';
import './globals.css';

// Self-hosted SIL OFL variable fonts — zero build-time network fetches.
const golosText = localFont({
  src: '../fonts/golos-text-latin.woff2',
  weight: '400 700',
  variable: '--font-golos',
  display: 'swap',
});

const devanagari = localFont({
  src: '../fonts/noto-sans-devanagari.woff2',
  weight: '400 700',
  variable: '--font-devanagari',
  display: 'swap',
});

const azeretMono = localFont({
  src: '../fonts/azeret-mono-latin.woff2',
  weight: '400 500',
  variable: '--font-azeret-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'VAJRA — Sovereign Ledger & Redaction Desk',
  description:
    'DPDP-aligned AI privacy, deterministic policy enforcement, cryptographic ledger, and erasure governance console.',
};

export default function RootLayout({ children }: { readonly children: ReactNode }) {
  return (
    <html
      lang="en"
      className={`${golosText.variable} ${devanagari.variable} ${azeretMono.variable}`}
      suppressHydrationWarning
    >
      <body>
        <AppProviders>
          <AppShell>{children}</AppShell>
        </AppProviders>
      </body>
    </html>
  );
}
