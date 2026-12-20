const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ||
  "http://127.0.0.1:8000";

const TOKEN_KEY = "soc_access_token";
const USER_KEY = "soc_user";

// ============================================================
// AUTH STORAGE
// ============================================================

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function saveToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function removeToken() {
  localStorage.removeItem(TOKEN_KEY);
}

export function saveUser(user) {
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function getSavedUser() {
  const user = localStorage.getItem(USER_KEY);

  if (!user) {
    return null;
  }

  try {
    return JSON.parse(user);
  } catch {
    return null;
  }
}

export function removeSavedUser() {
  localStorage.removeItem(USER_KEY);
}

export function isAuthenticated() {
  return Boolean(getToken());
}

export function logout() {
  removeToken();
  removeSavedUser();
}

// ============================================================
// GENERIC API REQUEST
// ============================================================

async function request(endpoint, options = {}) {
  const token = getToken();

  const headers = {
    Accept: "application/json",
    ...(options.headers || {}),
  };

  if (
    options.body &&
    !(options.body instanceof FormData)
  ) {
    headers["Content-Type"] = "application/json";
  }

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let response;

  try {
    response = await fetch(
      `${API_BASE_URL}${endpoint}`,
      {
        ...options,
        headers,
      }
    );
  } catch {
    throw new Error(
      "Unable to connect to Security Log Analyzer API."
    );
  }

  const contentType =
    response.headers.get("content-type") || "";

  let data;

  if (contentType.includes("application/json")) {
    data = await response.json();
  } else {
    data = await response.text();
  }

  // ----------------------------------------------------------
  // Unauthorized
  // ----------------------------------------------------------

  if (response.status === 401) {
    removeToken();
    removeSavedUser();

    throw new Error(
      "Your session has expired. Please login again."
    );
  }

  // ----------------------------------------------------------
  // Other API errors
  // ----------------------------------------------------------

  if (!response.ok) {
    let message =
      `API request failed: ${response.status}`;

    if (data && typeof data === "object") {
      message =
        data.detail ||
        data.message ||
        message;
    }

    throw new Error(message);
  }

  return data;
}

// ============================================================
// AUTHENTICATION
// ============================================================

export async function login(
  username,
  password
) {
  const response = await request(
    "/api/auth/login",
    {
      method: "POST",
      body: JSON.stringify({
        username,
        password,
      }),
    }
  );

  if (!response.access_token) {
    throw new Error(
      "Login succeeded but no access token was returned."
    );
  }

  saveToken(response.access_token);

  if (response.user) {
    saveUser(response.user);
  }

  return response;
}

export async function getCurrentUser() {
  const response =
    await request("/api/auth/me");

  return response.user || response;
}

// ============================================================
// HEALTH
// ============================================================

export async function getHealth() {
  return request("/api/health");
}

// ============================================================
// DASHBOARD SUMMARY
// ============================================================

export async function getSummary() {
  return request("/api/summary");
}

// ============================================================
// ALERTS
// ============================================================

export async function getAlerts() {
  const response =
    await request("/api/alerts");

  return response.alerts || response;
}

export async function getEnrichedAlerts() {
  const response =
    await request("/api/alerts/enriched");

  return response.alerts || response;
}

// ============================================================
// INCIDENTS
// ============================================================

export async function getIncidents() {
  const response =
    await request("/api/incidents");

  return response.incidents || response;
}

export async function getIncident(
  incidentId
) {
  return request(
    `/api/incidents/${encodeURIComponent(
      incidentId
    )}`
  );
}

export async function updateIncidentStatus(
  incidentId,
  status
) {
  return request(
    `/api/incidents/${encodeURIComponent(
      incidentId
    )}/status`,
    {
      method: "POST",
      body: JSON.stringify({
        status,
      }),
    }
  );
}

export async function addIncidentNote(
  incidentId,
  note
) {
  return request(
    `/api/incidents/${encodeURIComponent(
      incidentId
    )}/notes`,
    {
      method: "POST",
      body: JSON.stringify({
        note,
      }),
    }
  );
}

// ============================================================
// ANALYTICS
// ============================================================

export async function getAnalytics() {
  return request("/api/analytics");
}

// ============================================================
// THREAT INTELLIGENCE
// ============================================================

export async function lookupThreatIntelligence(
  ip,
  forceRefresh = false
) {
  return request(
    "/api/threat-intelligence/lookup",
    {
      method: "POST",
      body: JSON.stringify({
        ioc: ip,
        ioc_type: "IP",
        force_refresh: forceRefresh,
      }),
    }
  );
}

export async function getThreatIntelligence(
  ip,
  forceRefresh = false
) {
  const params = new URLSearchParams();

  if (forceRefresh) {
    params.set(
      "force_refresh",
      "true"
    );
  }

  const query = params.toString();

  return request(
    `/api/threat-intelligence/${encodeURIComponent(
      ip
    )}${query ? `?${query}` : ""}`
  );
}

export async function getThreatIntelligenceForIPs(
  ips,
  forceRefresh = false
) {
  if (!Array.isArray(ips)) {
    throw new Error(
      "ips must be an array."
    );
  }

  const params = new URLSearchParams();

  params.set(
    "ips",
    ips.join(",")
  );

  if (forceRefresh) {
    params.set(
      "force_refresh",
      "true"
    );
  }

  return request(
    `/api/threat-intelligence?${params.toString()}`
  );
}

// ============================================================
// ANALYSIS
// ============================================================

export async function analyzeExistingLogs() {
  return request(
    "/api/analyze/run",
    {
      method: "POST",
    }
  );
}

export async function uploadLogs({
  authFile = null,
  accessFile = null,
} = {}) {
  const formData = new FormData();

  if (authFile) {
    formData.append(
      "auth_file",
      authFile
    );
  }

  if (accessFile) {
    formData.append(
      "access_file",
      accessFile
    );
  }

  return request(
    "/api/analyze/upload",
    {
      method: "POST",
      body: formData,
    }
  );
}

// ============================================================
// ANALYSIS RUN HISTORY
// ============================================================

export async function getAnalysisRuns() {
  const response =
    await request("/api/analysis/runs");

  return response.runs || response;
}

export async function getLatestAnalysisRun() {
  return request(
    "/api/analysis/runs/latest"
  );
}

export async function getAnalysisRun(
  runId
) {
  return request(
    `/api/analysis/runs/${encodeURIComponent(
      runId
    )}`
  );
}

// ============================================================
// ANALYSIS RUN HELPERS
// ============================================================

export async function getAnalysisRunAlerts(
  runId
) {
  const run =
    await getAnalysisRun(runId);

  return (
    run.alerts ||
    run.alert_list ||
    []
  );
}

export async function getAnalysisRunIncidents(
  runId
) {
  const run =
    await getAnalysisRun(runId);

  return (
    run.incidents ||
    run.incident_list ||
    []
  );
}

export async function getAnalysisRunEvents(
  runId
) {
  const run =
    await getAnalysisRun(runId);

  return (
    run.events ||
    run.security_events ||
    []
  );
}

// ============================================================
// DATABASE / SYSTEM
// ============================================================

export async function getDatabaseStatus() {
  return request(
    "/api/database/status"
  );
}

export async function getSystemInfo() {
  return request(
    "/api/system/info"
  );
}

// ============================================================
// DEFAULT API OBJECT
// ============================================================

const api = {
  // Auth
  getToken,
  saveToken,
  removeToken,
  saveUser,
  getSavedUser,
  removeSavedUser,
  isAuthenticated,
  logout,
  login,
  getCurrentUser,

  // Health
  getHealth,

  // Dashboard
  getSummary,

  // Alerts
  getAlerts,
  getEnrichedAlerts,

  // Incidents
  getIncidents,
  getIncident,
  updateIncidentStatus,
  addIncidentNote,

  // Analytics
  getAnalytics,

  // Threat Intelligence
  lookupThreatIntelligence,
  getThreatIntelligence,
  getThreatIntelligenceForIPs,

  // Analysis
  analyzeExistingLogs,
  uploadLogs,

  // Analysis Run History
  getAnalysisRuns,
  getLatestAnalysisRun,
  getAnalysisRun,
  getAnalysisRunAlerts,
  getAnalysisRunIncidents,
  getAnalysisRunEvents,

  // System
  getDatabaseStatus,
  getSystemInfo,
};

export default api;