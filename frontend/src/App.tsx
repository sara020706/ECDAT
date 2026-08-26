import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { AppLayout } from '@/layouts/AppLayout';
import { KnowledgeExplorer } from '@/pages/KnowledgeExplorer';
import { Overview } from '@/pages/Overview';
import { PendingStage } from '@/pages/PendingStage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route element={<AppLayout />}>
            <Route index element={<Overview />} />
            <Route path="knowledge" element={<KnowledgeExplorer />} />
            <Route
              path="inventory"
              element={
                <PendingStage
                  title="Cryptographic Inventory"
                  description="Every cryptographic asset discovered across source code, dependencies and firmware."
                  stage="Stage 2 (source scanner)"
                  planned={[
                    'Algorithm, type, usage, source and location per finding',
                    'Filters: algorithm, risk, quantum classification, source, language, usage',
                    'Detection confidence and the rule that produced each finding',
                    'Key size rendered as "unknown" when it could not be determined',
                  ]}
                />
              }
            />
            <Route
              path="cbom"
              element={
                <PendingStage
                  title="CBOM Explorer"
                  description="The Cryptographic Bill of Materials: evidence paired with its current assessment."
                  stage="Stage 4 (CBOM engine)"
                  planned={[
                    'Sortable, filterable, searchable entry table',
                    'Evidence and assessment shown separately, with both version stamps',
                    'Migration recommendation per entry',
                    'JSON export, plus CycloneDX 1.6 export adapter',
                    'Re-evaluate against the current knowledge base without rescanning',
                  ]}
                />
              }
            />
            <Route
              path="quantum-risk"
              element={
                <PendingStage
                  title="Quantum Risk"
                  description="Post-quantum readiness, risk distribution and migration priority."
                  stage="Stage 5 (risk and migration engine)"
                  planned={[
                    'PQC readiness score with its full derivation',
                    'Risk distribution and risk by asset',
                    'Migration priority ordering',
                    'Data-lifetime and business-criticality impact',
                    'Every score expandable to its factor breakdown',
                  ]}
                />
              }
            />
            <Route
              path="topology"
              element={
                <PendingStage
                  title="Network Topology"
                  description="Device-to-device links with the cryptography protecting each one."
                  stage="Stage 6 (frontend)"
                  simulatedNotice="SIMULATED NETWORK — DEMONSTRATION DATA. ECDAT performs no real network discovery in Phase 1."
                  planned={[
                    'Device graph rendered with React Flow',
                    'Per-link protocol, cryptographic mechanism, risk and quantum classification',
                    'Drill-down from a link to its underlying evidence',
                  ]}
                />
              }
            />
          </Route>
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
