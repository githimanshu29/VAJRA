import { ledgerEventsQuerySchema } from '@vajra/shared-types';
import {
  bffError,
  handleBffUnknownError,
  jsonNoStore,
  requireSentinelClient,
} from '@/lib/sentinel';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const setup = requireSentinelClient();
  if (!setup.ok) return setup.response;

  const url = new URL(req.url);
  const parsed = ledgerEventsQuerySchema.safeParse({
    limit: url.searchParams.get('limit') ?? undefined,
    afterSeq: url.searchParams.get('afterSeq') ?? undefined,
  });
  if (!parsed.success) {
    return bffError(400, 'invalid_query', 'Invalid ledger pagination parameters.');
  }

  try {
    const data = await setup.client.listLedgerEvents(parsed.data);
    return jsonNoStore(data, 200);
  } catch (err) {
    return handleBffUnknownError(err);
  }
}
