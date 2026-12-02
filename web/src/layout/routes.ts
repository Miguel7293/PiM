import type { MessageKey } from '../i18n/catalogs';
import type { IconName } from './icons';

export interface NavItem {
  path: string;
  label: MessageKey;
  icon: IconName;
}

export const analysisNav: NavItem[] = [
  { path: '/', label: 'nav.dashboard', icon: 'dashboard' },
  { path: '/findings', label: 'nav.findings', icon: 'findings' },
  { path: '/paths', label: 'nav.paths', icon: 'paths' },
  { path: '/reports', label: 'nav.reports', icon: 'reports' },
];

export const operationNav: NavItem[] = [
  { path: '/scans/new', label: 'nav.newScan', icon: 'newScan' },
  { path: '/activity', label: 'nav.activity', icon: 'activity' },
  { path: '/settings', label: 'nav.settings', icon: 'settings' },
];
