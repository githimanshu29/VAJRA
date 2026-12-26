import type { ReactNode } from 'react';
import { ConsoleShell } from '@/components/console-shell';

export default function ConsoleLayout({ children }: { readonly children: ReactNode }) {
  return <ConsoleShell>{children}</ConsoleShell>;
}
