import type { Metadata } from 'next';
import './globals.css';
export const metadata: Metadata = { title: 'AVYAV SETHU | Operations Console', description: 'Synthetic organ donation trust and custody demonstration' };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) { return <html lang="en"><body>{children}</body></html>; }
