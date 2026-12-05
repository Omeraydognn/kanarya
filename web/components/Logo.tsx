// KANARYA mark: a geometric canary in profile on a dark tile. Built from a few clean primitives so it stays
// crisp from 20 px (favicon) to hero size.
export function Logo({ size = 36, title = 'KANARYA' }: { size?: number; title?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" role="img" aria-label={title} className="logo">
      <rect x="0" y="0" width="40" height="40" rx="11" fill="var(--logo-tile)" />
      {/* tail */}
      <path d="M8.5 23.5 3.5 29.5h8.2z" fill="var(--canary-deep)" />
      {/* body + head share one silhouette */}
      <path
        d="M9.2 24.4c0-6.6 5-11.2 11.4-11.2 1.3 0 2.5.2 3.6.6.9-3.3 3.8-5.6 7.2-5.6 4.2 0 7.4 3.4 7.4 7.6 0 1.9-.7 3.6-1.8 5-1.3 6.6-7.2 11.4-14.4 11.4H17c-4.4 0-7.8-3.4-7.8-7.8Z"
        fill="var(--canary)"
        transform="translate(-2.2 -.4) scale(.97)"
      />
      {/* wing */}
      <path d="M13.2 23.6c3.4-3.6 8.6-4.6 13-2.6-3.2 1.2-5.6 3.8-6.6 7.2-2.9-.6-5-2.2-6.4-4.6Z" fill="var(--canary-deep)" />
      {/* beak */}
      <path d="m36.2 13.6 3.3 1.6-3.6 1.4z" fill="var(--beak)" />
      {/* eye */}
      <circle cx="31.3" cy="13.2" r="1.35" fill="var(--logo-tile)" />
      {/* legs */}
      <path d="M17.8 32v3.2M22.2 32v3.2" stroke="var(--canary-deep)" strokeWidth="1.6" strokeLinecap="round" />
    </svg>
  );
}
