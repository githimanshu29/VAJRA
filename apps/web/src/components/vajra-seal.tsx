interface VajraSealProps {
  readonly className?: string;
}

/**
 * Minimal symmetrical geometric Vajra seal mark (single-weight 1.5px stroke).
 */
export function VajraSeal({ className = 'h-5 w-5' }: VajraSealProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="square"
      strokeLinejoin="miter"
      aria-hidden="true"
      className={className}
    >
      <path d="M12 2.5 16.5 8 12 12 7.5 8 12 2.5Z" />
      <path d="M12 21.5 16.5 16 12 12 7.5 16 12 21.5Z" />
      <path d="M3 12h4.5M16.5 12H21" />
      <circle cx="12" cy="12" r="1.25" fill="currentColor" stroke="none" />
    </svg>
  );
}
