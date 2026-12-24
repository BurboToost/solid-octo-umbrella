export function UmbrellaMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      focusable="false"
      className={className}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M2.75 12C2.75 6.9 6.9 2.75 12 2.75S21.25 6.9 21.25 12c-1.54-.95-3.08-.95-4.63 0-1.54-.95-3.08-.95-4.62 0-1.54-.95-3.08-.95-4.62 0-1.55-.95-3.09-.95-4.63 0Z" />
      <path d="M12 12v7a2.6 2.6 0 0 1-5.2 0" />
    </svg>
  );
}
