import './globals.css';
import type { Metadata } from 'next';
import Link from 'next/link';
import { NETWORK, chain } from '@/lib/chain';
import { Logo } from '@/components/Logo';
import { Nav } from '@/components/Nav';

export const metadata: Metadata = {
  title: 'KANARYA — Monad için kriptografik kırılma alarmı',
  description: 'Kırılma kanıtını zincir üstünde ödüllendiren kanaryalar, gizli tuzaklar ve tek bir alarm merkezi.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="tr">
      <body>
        <div className="wrap">
          <header className="top">
            <Link href="/" className="brand" aria-label="KANARYA ana sayfa">
              <Logo size={34} />
              <span>
                KANARYA
                <small>kriptografik kırılma alarmı</small>
              </span>
            </Link>
            <Nav />
            <span className="net" title={`RPC ağı: ${NETWORK}`}>
              <span className="dot" aria-hidden="true" />
              {NETWORK === 'testnet' ? 'Monad testnet' : 'Yerel zincir (anvil)'} · {chain.id}
            </span>
          </header>
          <main>{children}</main>
          <footer>
            <span>“Kırıldı mı?” sorusunun cevabı artık bir tweet değil, Monad’daki bir kontrat.</span>
            <span>Tüm değerler zincirden canlı okunur. Demo cüzdanları bilerek 40-bit anahtarlıdır.</span>
          </footer>
        </div>
      </body>
    </html>
  );
}
