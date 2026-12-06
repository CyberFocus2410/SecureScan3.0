import { strict as assert } from 'node:assert';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import { HistoricalEvidenceNotice } from '../src/components/HistoricalEvidenceNotice';
import { ScannerRunStatus } from '../src/components/ScannerRunStatus';
import { HomePage } from '../src/pages/Home/HomePage';

const client = new QueryClient();
const unavailableMessage = 'Assessment execution is unavailable because the verified execution environment is not ready.';
client.setQueryData(['assessment-health'], {
  control_plane: 'READY',
  assessment_execution: {
    status: 'UNAVAILABLE',
    capabilities: { static: 'UNAVAILABLE' },
    message: unavailableMessage,
  },
});
const render = (child: React.ReactNode) => renderToStaticMarkup(
  <QueryClientProvider client={client}><StaticRouter location="/">{child}</StaticRouter></QueryClientProvider>,
);

const home = render(<HomePage />);
assert.ok(home.includes(unavailableMessage));
assert.match(home, /aria-describedby="assessment-unavailable"[^>]*disabled=""/);
assert.match(render(<HistoricalEvidenceNotice evidenceStatus="REASSESSMENT_REQUIRED" />), /Historical evidence/);
assert.equal(render(<HistoricalEvidenceNotice evidenceStatus="CURRENT_PIPELINE" />), '');
console.log('React rendering verified assessment unavailability and historical evidence notices.');

const oldRun = {
  id: 'run', audit_id: 'audit', scanner: 'osv-scanner', version: '1.9.2',
  status: 'COMPLETED', duration_ms: 1, findings_count: 0,
  evidence_status: 'REASSESSMENT_REQUIRED',
  evidence_classification: {
    recorded_status: 'COMPLETED', historical: true, execution_supported: false,
    engine: 'osv-scanner', version: '1.9.2', eligible_for_current_assurance: false,
  },
};
const historicalRun = render(<ScannerRunStatus run={oldRun} />);
assert.match(historicalRun, /Historical evidence.*recorded COMPLETED/);
assert.doesNotMatch(historicalRun, /Verified execution|text-emerald/);
const currentRun = render(<ScannerRunStatus run={{
  ...oldRun, evidence_status: 'CURRENT_PIPELINE',
  evidence_classification: { ...oldRun.evidence_classification, historical: false,
    execution_supported: true, eligible_for_current_assurance: true },
}} />);
assert.match(currentRun, /Verified execution/);
console.log('React rendering distinguished historical completion from verified execution.');
