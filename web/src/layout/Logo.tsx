// Same artwork as assets/icon.svg: the shield with the attack graph.
export function LogoMark({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={Math.round((size * 140) / 120)} viewBox="0 0 120 140" aria-hidden="true" className="pim-logo__mark">
      <path
        d="M60 6 C31 6 9 28 9 56 C9 93 60 134 60 134 C60 134 111 93 111 56 C111 28 89 6 60 6 Z"
        fill="#0F172A"
        stroke="#2563EB"
        strokeWidth="5"
        strokeLinejoin="round"
      />
      <g stroke="#94A3B8" strokeOpacity="0.55" strokeWidth="3" strokeLinecap="round">
        <line x1="38" y1="38" x2="82" y2="36" />
        <line x1="82" y1="36" x2="60" y2="58" />
        <line x1="60" y1="58" x2="36" y2="76" />
        <line x1="36" y1="76" x2="84" y2="76" />
        <line x1="38" y1="38" x2="36" y2="76" />
      </g>
      <g stroke="#60A5FA" strokeWidth="4.5" strokeLinecap="round">
        <line x1="38" y1="38" x2="60" y2="58" />
        <line x1="60" y1="58" x2="84" y2="76" />
      </g>
      <g fill="#94A3B8">
        <circle cx="82" cy="36" r="5.5" />
        <circle cx="36" cy="76" r="5.5" />
      </g>
      <circle cx="38" cy="38" r="7" fill="#0F172A" stroke="#60A5FA" strokeWidth="3.5" />
      <circle cx="60" cy="58" r="6" fill="#60A5FA" />
      <circle cx="84" cy="76" r="9" fill="#60A5FA" />
      <circle cx="84" cy="76" r="3.5" fill="#0F172A" />
    </svg>
  );
}

/** "PiM" with the i in the logo blue. */
export function Wordmark() {
  return (
    <span className="pim-wordmark">
      P<span className="pim-wordmark__i">i</span>M
    </span>
  );
}
