import { StoryExperience } from '@/components/story/story-experience';
import { gatewaySummary, loadBenchmarkSnapshot } from '@/lib/benchmarks-data';

export const dynamic = 'force-dynamic';

export default async function StoryPage() {
  const snapshot = await loadBenchmarkSnapshot();

  return (
    <StoryExperience
      cortexArms={snapshot.cortexPacedLive}
      gatewaySummary={gatewaySummary}
      cortexDatasetVersion={
        snapshot.cortexRunMeta.executedAt.slice(0, 10) + ' · ' + snapshot.cortexRunMeta.adapter
      }
    />
  );
}
