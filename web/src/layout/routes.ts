import type { MessageKey } from '../i18n/catalogs';

export interface NavItem {
  path: string;
  label: MessageKey;
}

export const analysisNav: NavItem[] = [
  { path: '/', label: 'nav.dashboard' },
  { path: '/findings', label: 'nav.findings' },
  { path: '/paths', label: 'nav.paths' },
  { path: '/reports', label: 'nav.reports' },
];

export const operationNav: NavItem[] = [
  { path: '/scans/new', label: 'nav.newScan' },
  { path: '/activity', label: 'nav.activity' },
  { path: '/settings', label: 'nav.settings' },
];
