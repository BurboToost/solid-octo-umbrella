export function CoverageMotif({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 320 264"
      aria-hidden="true"
      focusable="false"
      className={className}
    >
      <g className="stroke-line-strong" strokeWidth="2.5" strokeLinecap="round" opacity="0.75">
        <path d="M52 44 42 64" />
        <path d="M88 24 78 44" />
        <path d="M128 46 119 64" />
        <path d="M214 40 205 59" />
        <path d="M252 22 243 42" />
        <path d="M282 52 273 70" />
      </g>

      <ellipse cx="160" cy="250" rx="92" ry="6" className="fill-line" />

      <path
        d="M160 35V25"
        className="stroke-accent"
        strokeWidth="3"
        strokeLinecap="round"
        fill="none"
      />
      <path
        d="M160 137V214c0 12.7-10.3 23-23 23s-23-10.3-23-23"
        className="stroke-accent"
        strokeWidth="4"
        strokeLinecap="round"
        fill="none"
      />

      <path
        d="M28 136C28 77.6 87.6 35 160 35s132 42.6 132 101c-22-12-44-12-66 0-22-12-44-12-66 0-22-12-44-12-66 0-22-12-44-12-66 0Z"
        className="fill-accent"
      />

      <g className="stroke-accent-contrast" strokeWidth="2" strokeLinecap="round" fill="none" opacity="0.45">
        <path d="M160 37C126 56 104 92 94 132" />
        <path d="M160 37c34 19 56 55 66 95" />
        <path d="M160 37v98" />
      </g>
    </svg>
  );
}
