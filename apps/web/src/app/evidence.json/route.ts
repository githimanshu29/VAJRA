import live from '../../../../../docs/benchmark-reports/launch-2026-12-26/live.json';
import before from '../../../../../docs/benchmark-reports/launch-2026-12-26/gateway-before.json';
import after from '../../../../../docs/benchmark-reports/launch-2026-12-26/gateway-after.json';
import local from '../../../../../docs/benchmark-reports/launch-2026-12-26/deterministic.json';
import replay from '../../../../../docs/benchmark-reports/launch-2026-12-26/replay.json';

import calibration from '../../../../../docs/benchmark-reports/launch-2026-12-26/risk-calibration.json';
import localAfter from '../../../../../docs/benchmark-reports/launch-2026-12-26/local-after.json';
import replayAfter from '../../../../../docs/benchmark-reports/launch-2026-12-26/replay-after.json';
export const dynamic = 'force-static';
// Fixed synthetic reports only. No request, tenant, credential or runtime data.
export function GET() {
  return Response.json({
    scope:
      'Synthetic development and regression cases. The gateway uses a recording mock. Production routing is simulated. Local and replay token counts are fixtures. Only the live comparison contacted a model vendor.',
    gateway: { before, after },
    live,
    local,
    replay,
    afterLocalRiskCheck: { calibration, local: localAfter, replay: replayAfter },
  });
}
