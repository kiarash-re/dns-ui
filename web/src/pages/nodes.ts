import { start } from '../common';
import { mountNodeCards } from '../nodes/cards';
import { mountEditor } from '../nodes/modals';
import { mountMonitoring } from '../nodes/monitoring';
import { createDiagnostics } from '../nodes/diagnostics';
import { mountGRE } from '../nodes/gre';
import { createWatTunnel } from '../nodes/wattunnel';
import { bindActions } from '../nodes/actions';

export { mountRollingUpdate, renderRollingUpdate } from '../nodes/rolling_update';

start(async () => {
  const cards = await mountNodeCards();
  const editor = mountEditor(cards, node => wt.openWTModal(node), (node, mode) => gre.openGREModal(node, mode));
  const monitoring = mountMonitoring(cards);
  const diagnostics = createDiagnostics();
  const gre = mountGRE(cards);
  const wt = createWatTunnel(cards, editor);
  bindActions(cards, editor, monitoring, diagnostics, gre, wt);
});
