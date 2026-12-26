import type { Metadata } from 'next';
import localFont from 'next/font/local';
import type { ReactNode } from 'react';
import { AppProviders } from '@/components/providers';
import './globals.css';

const body = localFont({
  src: '../fonts/manrope.woff2',
  weight: '400 800',
  variable: '--body',
  display: 'swap',
});
const display = localFont({
  src: '../fonts/newsreader.woff2',
  weight: '300 700',
  variable: '--display',
  display: 'swap',
});
const indic = localFont({
  src: '../fonts/anek-devanagari-standard-normal.woff2',
  weight: '400 700',
  variable: '--indic',
  display: 'swap',
});
export const metadata: Metadata = {
  title: 'VAJRA — AI privacy gateway',
  description:
    'Try a message in your browser and see which details VAJRA would mask, flag for review or block before an AI request.',
};
export default function RootLayout({ children }: { readonly children: ReactNode }) {
  return (
    <html lang="en" className={[body.variable, display.variable, indic.variable].join(' ')}>
      <body>
        <AppProviders>{children}</AppProviders>
      </body>
    </html>
  );
}
