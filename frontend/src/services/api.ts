
import axios, { AxiosInstance } from "axios";

const API_BASE_URL = import.meta.env.VITE_API_BASE || "http://localhost:8000";

const api: AxiosInstance = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("access_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem("access_token");
      localStorage.removeItem("refresh_token");
      window.location.href = "/login";
    }
    return Promise.reject(error);
  }
);

export { api, API_BASE_URL };

// Health API
export const healthApi = {
  getHealth: () => api.get("/api/v1/health"),
  getHealthDb: () => api.get("/api/v1/health/db"),
  getHealthRedis: () => api.get("/api/v1/health/redis"),
};

// Auth API
export const authApi = {
  login: (email: string, password: string) =>
    api.post("/api/v1/auth/login", { email, password }),
  refresh: (refreshToken: string) =>
    api.post("/api/v1/auth/refresh", { refresh_token: refreshToken }),
  logout: () => api.post("/api/v1/auth/logout"),
  me: () => api.get("/api/v1/auth/me"),
};

// Roles API
export const rolesApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/roles", { params }),
  create: (data: any) => api.post("/api/v1/roles", data),
  get: (id: string) => api.get(`/api/v1/roles/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/roles/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/roles/${id}`),
};

// Users API
export const usersApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/users", { params }),
  create: (data: any) => api.post("/api/v1/users", data),
  get: (id: string) => api.get(`/api/v1/users/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/users/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/users/${id}`),
};

// Assets API
export const assetsApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/assets", { params }),
  create: (data: any) => api.post("/api/v1/assets", data),
  get: (id: string) => api.get(`/api/v1/assets/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/assets/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/assets/${id}`),
};

// Events API
export const eventsApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/events", { params }),
  create: (data: any) => api.post("/api/v1/events", data),
  get: (id: string) => api.get(`/api/v1/events/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/events/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/events/${id}`),
};

// Alerts API
export const alertsApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/alerts", { params }),
  create: (data: any) => api.post("/api/v1/alerts", data),
  get: (id: string) => api.get(`/api/v1/alerts/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/alerts/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/alerts/${id}`),
};

// Incidents API
export const incidentsApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/incidents", { params }),
  create: (data: any) => api.post("/api/v1/incidents", data),
  get: (id: string) => api.get(`/api/v1/incidents/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/incidents/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/incidents/${id}`),
};

// Detection rules API
export const detectionRulesApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/detection-rules", { params }),
  create: (data: any) => api.post("/api/v1/detection-rules", data),
  get: (id: string) => api.get(`/api/v1/detection-rules/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/detection-rules/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/detection-rules/${id}`),
};

// Indicators API
export const indicatorsApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/indicators", { params }),
  create: (data: any) => api.post("/api/v1/indicators", data),
  get: (id: string) => api.get(`/api/v1/indicators/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/indicators/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/indicators/${id}`),
};

// MITRE ATT&CK API
export const mitreApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/mitre", { params }),
  create: (data: any) => api.post("/api/v1/mitre", data),
  get: (id: string) => api.get(`/api/v1/mitre/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/mitre/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/mitre/${id}`),
};

// SLA API
export const slaApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/sla", { params }),
  create: (data: any) => api.post("/api/v1/sla", data),
  get: (id: string) => api.get(`/api/v1/sla/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/sla/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/sla/${id}`),
};

// SOAR playbooks API
export const soarApi = {
  list: (params?: Record<string, any>) =>
    api.get("/api/v1/soar/playbooks", { params }),
  create: (data: any) => api.post("/api/v1/soar/playbooks", data),
  get: (id: string) => api.get(`/api/v1/soar/playbooks/${id}`),
  update: (id: string, data: any) => api.patch(`/api/v1/soar/playbooks/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/soar/playbooks/${id}`),
  execute: (id: string, data?: any) =>
    api.post(`/api/v1/soar/playbooks/${id}/execute`, data),
};

// AI Copilot API
export const aiCopilotApi = {
  query: (data: { capability: string; input_data: any; context?: any }) =>
    api.post("/api/v1/ai/copilot/query", data),
  alertSummarization: (data: { alert_data: any }) =>
    api.post("/api/v1/ai/copilot/alert-summarization", data),
  logInterpretation: (data: { log_data: any }) =>
    api.post("/api/v1/ai/copilot/log-interpretation", data),
  incidentTimeline: (data: { incident_data: any }) =>
    api.post("/api/v1/ai/copilot/incident-timeline", data),
  severityRecommendation: (data: { evidence_data: any }) =>
    api.post("/api/v1/ai/copilot/severity-recommendation", data),
  mitreMapping: (data: { event_data: any }) =>
    api.post("/api/v1/ai/copilot/mitre-mapping", data),
  kqlGeneration: (data: { query_request: any }) =>
    api.post("/api/v1/ai/copilot/kql-generation", data),
  investigationChecklist: (data: { incident_data: any }) =>
    api.post("/api/v1/ai/copilot/investigation-checklist", data),
  falsePositiveAnalysis: (data: { alert_data: any }) =>
    api.post("/api/v1/ai/copilot/false-positive-analysis", data),
  remediationRecommendation: (data: { incident_data: any }) =>
    api.post("/api/v1/ai/copilot/remediation-recommendation", data),
  incidentReport: (data: { incident_data: any }) =>
    api.post("/api/v1/ai/copilot/incident-report", data),
  threatHunting: (data: { query_data: any }) =>
    api.post("/api/v1/ai/copilot/threat-hunting", data),
  status: () => api.get("/api/v1/ai/copilot/status"),
};

// Connectors API
export const connectorsApi = {
  list: () => api.get("/api/v1/connectors"),
  get: (name: string) => api.get(`/api/v1/connectors/${name}`),
  connect: (name: string) =>
    api.post(`/api/v1/connectors/${name}/connect`),
  disconnect: (name: string) =>
    api.post(`/api/v1/connectors/${name}/disconnect`),
  fetch: (name: string, params?: Record<string, any>) =>
    api.post(`/api/v1/connectors/${name}/fetch`, params),
  alerts: (name: string, params?: Record<string, any>) =>
    api.get(`/api/v1/connectors/${name}/alerts`, { params }),
};

// Simulation API
export const simulationApi = {
  getConfig: (seed?: number) =>
    api.get("/api/v1/simulation/config", { params: { seed } }),
  setConfig: (config: any) => api.post("/api/v1/simulation/config", config),
  generate: (config: any) => api.post("/api/v1/simulation/generate", config),
  replay: (seed: number) =>
    api.get(`/api/v1/simulation/replay?seed=${seed}`),
  scenarios: () => api.get("/api/v1/simulation/scenarios"),
  health: () => api.get("/api/v1/simulation/health"),
};

// Ingestion API
export const ingestionApi = {
  ingestEvent: (event: any) => api.post("/api/v1/ingestion/events", event),
  ingestBatch: (events: any[]) =>
    api.post("/api/v1/ingestion/events/batch", { events }),
  metrics: () => api.get("/api/v1/ingestion/metrics"),
  health: () => api.get("/api/v1/ingestion/health"),
};

// Connector health types
export type Alert = SecurityAlert;
export interface SecurityAlert {
  id: string;
  alert_id: string;
  rule_id: string;
  severity: string;
  risk_score: number | null;
  status: string;
  title: string;
  description: string | null;
  mitre_technique_id: string | null;
  first_seen: string;
  last_seen: string;
  incident_id: string | null;
  simulated: boolean;
}

export interface SecurityAlert {
  id: string;
  alert_id: string;
  severity: string;
  rule_id: string;
  risk_score: number | null;
  status: string;
  title: string;
  description: string | null;
  mitre_technique_id: string | null;
  first_seen: string;
  last_seen: string;
  incident_id: string | null;
  simulated: boolean;
}

export interface SecurityEvent {
  id: string;
  event_id: string;
  event_time: string;
  ingest_time: string;
  source: string;
  source_connector: string | null;
  category: string | null;
  severity: string | null;
  severity_score: number | null;
  data: Record<string, any> | null;
  asset_id: string | null;
  raw_reference: string | null;
  simulated: boolean;
}
export interface SecurityAlert {
  id: string;
  alert_id: string;
  rule_id: string;
  severity: string;
  risk_score: number | null;
  status: string;
  title: string;
  description: string | null;
  mitre_technique_id: string | null;
  first_seen: string;
  last_seen: string;
  incident_id: string | null;
  simulated: boolean;
}

export interface SecurityAlert {
  id: string;
  alert_id: string;
  severity: string;
  rule_id: string;
  risk_score: number | null;
  status: string;
  title: string;
  description: string | null;
  mitre_technique_id: string | null;
  first_seen: string;
  last_seen: string;
  incident_id: string | null;
  simulated: boolean;
}

export interface SecurityEvent {
  id: string;
  event_id: string;
  event_time: string;
  ingest_time: string;
  source: string;
  source_connector: string | null;
  category: string | null;
  severity: string | null;
  severity_score: number | null;
  data: Record<string, any> | null;
  asset_id: string | null;
  raw_reference: string | null;
  simulated: boolean;
}

// Alert types
export interface SecurityAlert {
  id: string;
  alert_id: string;
  rule_id: string;
  severity: string;
  risk_score: number | null;
  status: string;
  title: string;
  description: string | null;
  mitre_technique_id: string | null;
  first_seen: string;
  last_seen: string;
  incident_id: string | null;
  simulated: boolean;
}

// Incident types
export interface Incident {
  id: string;
  incident_number: string;
  title: string;
  status: string;
  severity: string;
  assigned_to: string | null;
  description: string | null;
  root_cause: string | null;
  mitre_technique_id: string | null;
  closed_at: string | null;
  simulated: boolean;
  created_at: string;
  updated_at: string;
}

// Dashboard stats types
export interface DashboardStats {
  total_alerts: number;
  active_incidents: number;
  critical_threats: number;
  monitored_endpoints: number;
  connector_health: {
    total: number;
    healthy: number;
    simulated: number;
    disconnected: number;
  };
  alert_trends: Array<{
    timestamp: string;
    count: number;
  }>;
  incident_severity_distribution: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  threat_categories: Array<{
    category: string;
    count: number;
  }>;
  sla_compliance: number;
  mttd: number;
  mttr: number;
  false_positive_rate: number;
  recent_investigation_activity: Array<{
    id: string;
    incident_number: string;
    title: string;
    status: string;
    severity: string;
    updated_at: string;
  }>;
}