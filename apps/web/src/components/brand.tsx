import Link from 'next/link';
export function Brand() {
  return (
    <Link href="/story" aria-label="VAJRA home" className="brand">
      <svg viewBox="0 0 48 44" width="36" height="34" aria-hidden="true" fill="currentColor">
        <path d="M0 3h11l16 32-4 8h-3zm16 0h10l8 15-5 11zm15 0h17L37 14z" />
      </svg>
      VAJRA
    </Link>
  );
}
