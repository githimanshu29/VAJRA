import type { Metadata } from 'next';
import { Azeret_Mono, Golos_Text, Noto_Sans_Devanagari } from 'next/font/google';
import type { ReactNode } from 'react';
import { AppShell } from '@/components/app-shell';
import { AppProviders } from '@/components/providers';
import './globals.css';

const golosText = Golos_Text({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-golos',
  display: 'swap',
});

const devanagari = Noto_Sans_Devanagari({
  subsets: ['devanagari'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-devanagari',
  display: 'swap',
});

const azeretMono = Azeret_Mono({
  subsets: ['latin'],
  weight: ['400', '500'],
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
