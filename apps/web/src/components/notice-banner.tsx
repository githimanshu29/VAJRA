import { AlertTriangle, Info, ShieldAlert } from 'lucide-react';
import type { ReactNode } from 'react';

type NoticeTone = 'info' | 'ochre' | 'oxblood';

const NOTICE_STYLE: Record<NoticeTone, string> = {
  info: 'border-l-cobalt bg-cobalt-soft/60 text-ink border-rule',
  ochre: 'border-l-ochre bg-ochre-soft/75 text-ink border-rule',
  oxblood: 'border-l-oxblood bg-oxblood-soft/75 text-ink border-rule',
};

export function NoticeBanner({
  tone = 'info',
  title,
  children,
  className = '',
}: {
  readonly tone?: NoticeTone;
  readonly title: string;
  readonly children: ReactNode;
  readonly className?: string;
}) {
  const Icon = tone === 'oxblood' ? ShieldAlert : tone === 'ochre' ? AlertTriangle : Info;
  const iconColor =
    tone === 'oxblood' ? 'text-oxblood' : tone === 'ochre' ? 'text-ochre' : 'text-cobalt';

  return (
    <div
      className={`flex items-start gap-3 border border-l-[3px] px-4 py-3 text-sm ${NOTICE_STYLE[tone]} ${className}`}
      role={tone === 'oxblood' ? 'alert' : 'note'}
    >
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} strokeWidth={1.5} />
      <div className="min-w-0">
        <p className="font-semibold text-ink">{title}</p>
        <div className="mt-0.5 text-ink-secondary">{children}</div>
      </div>
    </div>
  );
}
