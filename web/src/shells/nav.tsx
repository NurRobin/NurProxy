import type { ReactNode } from 'react';
import { LayoutDashboard, Network, Server, Globe, ShieldCheck, FileCode, History, Settings } from 'lucide-react';

export interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
}

const cls = 'h-5 w-5';

// `label` is an i18n key (see locales nav.*); shells render it via t().
export const NAV: NavItem[] = [
  { to: '/', label: 'nav.overview', icon: <LayoutDashboard className={cls} /> },
  { to: '/agents', label: 'nav.agents', icon: <Network className={cls} /> },
  { to: '/servers', label: 'nav.servers', icon: <Server className={cls} /> },
  { to: '/domains', label: 'nav.domains', icon: <Globe className={cls} /> },
  { to: '/certificates', label: 'nav.certificates', icon: <ShieldCheck className={cls} /> },
  { to: '/config', label: 'nav.config', icon: <FileCode className={cls} /> },
  { to: '/activity', label: 'nav.activity', icon: <History className={cls} /> },
  { to: '/settings', label: 'nav.settings', icon: <Settings className={cls} /> },
];
