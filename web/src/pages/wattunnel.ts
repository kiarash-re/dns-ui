import { start } from '../common';
import { runPage } from '../wattunnel/controller';

export * from '../wattunnel/types';
export * from '../wattunnel/constants';
export * from '../wattunnel/sparklines';
export * from '../wattunnel/carriers';
export * from '../wattunnel/benchmark';
export * from '../wattunnel/format';
export * from '../wattunnel/payload';

if (typeof window !== 'undefined' && typeof document !== 'undefined' && document.getElementById('wt-tabs')) {
  start(async () => {
    runPage({
      history: id => `wattunnel/tunnels/${id}/history`,
      carrierToggle: id => `wattunnel/tunnels/${id}/carrier-toggle`,
      benchmark: 'wattunnel/benchmark',
    });
  });
}
