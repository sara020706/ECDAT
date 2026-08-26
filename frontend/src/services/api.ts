/** Axios client for the ECDAT API. */
import axios from 'axios';
import type {
  AlgorithmSummary,
  CapabilitiesResponse,
  HealthResponse,
  KnowledgeVersionResponse,
} from '@/types/ecdat';

const baseURL = import.meta.env.VITE_API_BASE_URL ?? '/api/v1';

export const client = axios.create({ baseURL, timeout: 15_000 });

export const api = {
  health: () => client.get<HealthResponse>('/health').then((r) => r.data),

  capabilities: () =>
    client.get<CapabilitiesResponse>('/capabilities').then((r) => r.data),

  knowledgeVersion: () =>
    client.get<KnowledgeVersionResponse>('/knowledge/version').then((r) => r.data),

  algorithms: (params?: { family?: string; quantum_classification?: string }) =>
    client
      .get<{ knowledge_base_version: string; count: number; algorithms: AlgorithmSummary[] }>(
        '/knowledge/algorithms',
        { params },
      )
      .then((r) => r.data),

  riskModel: () =>
    client.get<{ knowledge_base_version: string; risk_model: unknown }>(
      '/knowledge/risk-model',
    ).then((r) => r.data),

  pqcMappings: (params?: { from_algorithm?: string; role?: string }) =>
    client.get('/knowledge/pqc-mappings', { params }).then((r) => r.data),
};
