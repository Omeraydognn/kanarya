'use client';
import Link from 'next/link';
import { usePathname } from 'next/navigation';

const LINKS = [
  { href: '/', label: 'Genel bakış' },
  { href: '/surface', label: 'Saldırı yüzeyi' },
  { href: '/demo', label: 'Canlı demo' },
];

export function Nav() {
  const path = usePathname();
  return (
    <nav className="nav" aria-label="Ana menü">
      {LINKS.map((l) => (
        <Link key={l.href} href={l.href} aria-current={path === l.href ? 'page' : undefined}>
          {l.label}
        </Link>
      ))}
    </nav>
  );
}
