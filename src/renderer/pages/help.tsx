// "What is monitored" (item 58 employee view and item 76 notice): plain-language list of what CorteXtrace reads on this device.
import type { PageProps } from '../App.tsx';
import { Card, t, type StringKey } from '../ui.tsx';

const ITEMS: [StringKey, StringKey][] = [
  ['help.item.process', 'help.item.process_d'], ['help.item.network', 'help.item.network_d'], ['help.item.files', 'help.item.files_d'], ['help.item.hooks', 'help.item.hooks_d'],
];
export function HelpPage(_: PageProps) {
  return (
    <div className="grid" style={{ gap: 14, maxWidth: 760 }}>
      <Card title={t('help.title')}>
        <ul style={{ margin: 0, paddingLeft: 18 }}>{ITEMS.map(([h, d]) => <li key={h} style={{ margin: '8px 0' }}><strong>{t(h)}.</strong> <span className="dim">{t(d)}</span></li>)}</ul>
        <p className="dim">{t('help.local')}</p>
      </Card>
      <Card title={t('help.need')}><p className="dim" style={{ margin: 0 }}>{t('help.need_body')}</p></Card>
    </div>
  );
}
