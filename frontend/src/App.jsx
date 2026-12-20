import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bell,
  ChevronRight,
  CircleDot,
  Clock3,
  Database,
  FileSearch,
  FileText,
  Globe,
  LogIn,
  LogOut,
  Menu,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Target,
  User,
  X,
  Zap,
} from "lucide-react";

import "./App.css";
import "./Phase11RunStyles.css";

import {
  addIncidentNote,
  analyzeExistingLogs,
  getAnalytics,
  getAnalysisRun,
  getAnalysisRuns,
  getLatestAnalysisRun,
  getCurrentUser,
  getEnrichedAlerts,
  getIncident,
  getIncidents,
  getSavedUser,
  getSummary,
  getThreatIntelligence,
  getToken,
  isAuthenticated,
  login,
  logout,
  updateIncidentStatus,
  uploadLogs,
} from "./services/api";

/* =========================================================
   CONSTANTS
   ========================================================= */

const REFRESH_INTERVAL = 10000;

const severityOrder = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const statusOptions = [
  "NEW",
  "INVESTIGATING",
  "RESOLVED",
];

/* =========================================================
   HELPERS
   ========================================================= */

function formatNumber(value) {
  if (value === null || value === undefined) {
    return "0";
  }

  return Number(value).toLocaleString();
}

function formatDate(value) {
  if (!value) {
    return "—";
  }

  if (value instanceof Date) {
    return Number.isNaN(value.getTime())
      ? "—"
      : value.toLocaleString();
  }

  if (typeof value === "number") {
    const numericDate = new Date(
      value < 100000000000 ? value * 1000 : value
    );
    return Number.isNaN(numericDate.getTime())
      ? String(value)
      : numericDate.toLocaleString();
  }

  const text = String(value).trim();
  if (!text) {
    return "—";
  }

  // Linux syslog format: "Sep 19 10:00:01" has no year.
  const syslogMatch = text.match(
    /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$/i
  );

  if (syslogMatch) {
    const year = new Date().getFullYear();
    const syslogDate = new Date(
      `${syslogMatch[1]} ${syslogMatch[2]} ${year} ${syslogMatch[3]}`
    );

    if (!Number.isNaN(syslogDate.getTime())) {
      return syslogDate.toLocaleString();
    }
  }

  // ISO-like values and Apache timestamps.
  const parsed = new Date(text);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toLocaleString();
  }

  // Backend/legacy timestamps may be stored as a plain SQL-like string.
  const normalized = text.replace(" ", "T");
  const fallback = new Date(normalized);
  if (!Number.isNaN(fallback.getTime())) {
    return fallback.toLocaleString();
  }

  return text;
}

function getSeverityClass(severity) {
  return `severity-${String(
    severity || "LOW"
  ).toLowerCase()}`;
}

function getStatusClass(status) {
  return `status-${String(
    status || "NEW"
  ).toLowerCase()}`;
}

function normalizeArray(value) {
  if (Array.isArray(value)) {
    return value;
  }

  return [];
}

function normalizeAnalysisRunDetail(detail, fallback = {}) {
  const payload =
    detail && typeof detail === "object"
      ? detail
      : {};

  const run =
    payload.run && typeof payload.run === "object"
      ? payload.run
      : payload;

  return {
    ...fallback,
    ...run,
    events: normalizeArray(
      payload.events ?? run.events
    ),
    alerts: normalizeArray(
      payload.alerts ?? run.alerts
    ),
    incidents: normalizeArray(
      payload.incidents ?? run.incidents
    ),
  };
}

function getAnalysisRunId(run) {
  return (
    run?.run_id ||
    run?.runId ||
    run?.id ||
    ""
  );
}

function buildRunAnalytics(alerts) {
  const severityCounts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  const attackCounts = {};

  normalizeArray(alerts).forEach((alert) => {
    const severity = String(
      alert?.severity || "LOW"
    ).toUpperCase();

    if (severityCounts[severity] !== undefined) {
      severityCounts[severity] += 1;
    }

    const attack =
      alert?.attack_type ||
      "UNKNOWN";

    attackCounts[attack] =
      (attackCounts[attack] || 0) + 1;
  });

  return {
    severity_distribution: Object.entries(
      severityCounts
    ).map(([severity, count]) => ({
      severity,
      count,
    })),
    attack_types: Object.entries(
      attackCounts
    )
      .map(([name, count]) => ({
        name,
        count,
      }))
      .sort((a, b) => b.count - a.count),
  };
}

/* =========================================================
   BADGES
   ========================================================= */

function SeverityBadge({ severity }) {
  return (
    <span
      className={`severity-badge ${getSeverityClass(
        severity
      )}`}
    >
      {severity || "LOW"}
    </span>
  );
}

function StatusBadge({ status }) {
  return (
    <span
      className={`status-badge ${getStatusClass(status)}`}
    >
      {status || "NEW"}
    </span>
  );
}

/* =========================================================
   STAT CARD
   ========================================================= */

function StatCard({
  icon: Icon,
  label,
  value,
  description,
  iconClass = "",
}) {
  return (
    <div className="stat-card">
      <div className="stat-top">
        <span className="stat-label">
          {label}
        </span>

        <div
          className={`stat-icon ${iconClass}`}
        >
          <Icon size={17} />
        </div>
      </div>

      <div className="stat-value">
        {formatNumber(value)}
      </div>

      {description && (
        <div className="stat-description">
          {description}
        </div>
      )}
    </div>
  );
}

/* =========================================================
   SECTION HEADER
   ========================================================= */

function SectionHeader({
  icon: Icon,
  title,
  description,
  action,
}) {
  return (
    <div className="section-header">
      <div className="section-header-left">
        <div className="section-header-icon">
          <Icon size={16} />
        </div>

        <div>
          <h3>{title}</h3>

          {description && (
            <p>{description}</p>
          )}
        </div>
      </div>

      {action}
    </div>
  );
}

/* =========================================================
   LOGIN
   ========================================================= */

function LoginScreen({ onLogin }) {
  const [username, setUsername] =
    useState("admin");

  const [password, setPassword] =
    useState("Admin@123");

  const [loading, setLoading] =
    useState(false);

  const [error, setError] =
    useState("");

  async function handleSubmit(event) {
    event.preventDefault();

    setError("");

    if (!username || !password) {
      setError(
        "Username and password are required."
      );

      return;
    }

    try {
      setLoading(true);

      const result = await login(
        username,
        password
      );

      if (!result) {
        throw new Error(
          "Login failed."
        );
      }

      onLogin(result);
    } catch (err) {
      setError(
        err?.message ||
          "Unable to login."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-logo">
          <Shield size={28} />
        </div>

        <h1>
          SOC Analyzer
        </h1>

        <p>
          Security Operations Center
          Dashboard
        </p>

        {error && (
          <div className="login-error">
            {error}
          </div>
        )}

        <form
          className="login-form"
          onSubmit={handleSubmit}
        >
          <label>
            Username

            <input
              type="text"
              value={username}
              onChange={(event) =>
                setUsername(
                  event.target.value
                )
              }
              placeholder="Enter username"
              autoComplete="username"
            />
          </label>

          <label>
            Password

            <input
              type="password"
              value={password}
              onChange={(event) =>
                setPassword(
                  event.target.value
                )
              }
              placeholder="Enter password"
              autoComplete="current-password"
            />
          </label>

          <button
            className="login-button"
            type="submit"
            disabled={loading}
          >
            <LogIn size={17} />

            {loading
              ? "Authenticating..."
              : "Sign in to SOC"}
          </button>
        </form>

        <div className="login-demo">
          <span>Demo credentials</span>
          <strong>
            admin / Admin@123
          </strong>
        </div>
      </div>
    </div>
  );
}

/* =========================================================
   SIDEBAR
   ========================================================= */

function Sidebar({
  activeSection,
  setActiveSection,
  user,
  mobileOpen,
  setMobileOpen,
  onLogout,
}) {
  const navigation = [
    {
      id: "overview",
      label: "Overview",
      icon: Activity,
    },
    {
      id: "ingestion",
      label: "Log Ingestion",
      icon: Database,
    },
    {
      id: "analytics",
      label: "SOC Analytics",
      icon: BarChart3,
    },
    {
      id: "analysis-runs",
      label: "Analysis Runs",
      icon: Clock3,
    },
    {
      id: "run-comparison",
      label: "Run Comparison",
      icon: BarChart3,
    },
    {
      id: "incidents",
      label: "Incidents",
      icon: ShieldAlert,
    },
    {
      id: "incident-investigation",
      label: "Incident Investigation",
      icon: FileSearch,
    },
    {
      id: "alerts",
      label: "Alerts",
      icon: Bell,
    },
    {
      id: "reports",
      label: "SOC Reports",
      icon: FileText,
    },
    {
      id: "threat-intelligence",
      label: "Threat Intelligence",
      icon: Globe,
    },
    {
      id: "mitre",
      label: "MITRE ATT&CK",
      icon: Target,
    },
  ];

  function navigate(id) {
    setActiveSection(id);
    setMobileOpen(false);

    setTimeout(() => {
      document
        .getElementById(id)
        ?.scrollIntoView({
          behavior: "smooth",
          block: "start",
        });
    }, 50);
  }

  return (
    <>
      {mobileOpen && (
        <div
          className="sidebar-overlay"
          onClick={() =>
            setMobileOpen(false)
          }
        />
      )}

      <aside
        className={`soc-sidebar ${
          mobileOpen
            ? "mobile-open"
            : ""
        }`}
      >
        <div className="sidebar-brand">
          <div className="sidebar-brand-icon">
            <Shield size={20} />
          </div>

          <div className="sidebar-brand-text">
            <strong>SOC ANALYZER</strong>
            <span>
              Security Operations
            </span>
          </div>
        </div>

        <div className="sidebar-section">
          Monitoring
        </div>

        <nav className="sidebar-nav">
          {navigation.map(
            ({
              id,
              label,
              icon: Icon,
            }) => (
              <button
                key={id}
                className={`sidebar-link ${
                  activeSection === id
                    ? "active"
                    : ""
                }`}
                onClick={() =>
                  navigate(id)
                }
              >
                <Icon size={16} />
                <span>{label}</span>
              </button>
            )
          )}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-user">
            <div className="avatar">
              <User size={16} />
            </div>

            <div className="sidebar-user-info">
              <strong>
                {user?.full_name ||
                  user?.username ||
                  "SOC User"}
              </strong>

              <span>
                {user?.role ||
                  "SOC_ANALYST"}
              </span>
            </div>

            <button
              className="sidebar-logout"
              onClick={onLogout}
              title="Logout"
            >
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}

/* =========================================================
   TOPBAR
   ========================================================= */

function Topbar({
  apiOnline,
  user,
  onRefresh,
  refreshing,
  setMobileOpen,
}) {
  return (
    <header className="topbar">
      <div className="topbar-left">
        <button
          className="mobile-menu-button"
          onClick={() =>
            setMobileOpen(true)
          }
        >
          <Menu size={18} />
        </button>

        <div>
          <div className="topbar-title">
            Security Operations Center
          </div>

          <div className="topbar-subtitle">
            Automated Security Log Analyzer
          </div>
        </div>
      </div>

      <div className="topbar-right">
        <div className="api-status">
          <span className="status-dot" />

          {apiOnline
            ? "API ONLINE"
            : "API OFFLINE"}
        </div>

        <button
          className="btn"
          onClick={onRefresh}
          disabled={refreshing}
        >
          <RefreshCw
            size={14}
            className={
              refreshing
                ? "spin"
                : ""
            }
          />

          Refresh
        </button>

        <div className="topbar-user">
          <User size={14} />

          <span>
            {user?.username ||
              "admin"}
          </span>
        </div>
      </div>
    </header>
  );
}

/* =========================================================
   HERO
   ========================================================= */

function HeroPanel({
  summary,
  lastAnalysis,
}) {
  return (
    <div className="hero-panel">
      <div className="hero-label">
        <CircleDot size={13} />
        LIVE SECURITY TELEMETRY
      </div>

      <h2>
        Threat Monitoring
      </h2>

      <p>
        Monitor authentication activity,
        web threats, correlated incidents
        and threat intelligence from a
        unified SOC console.
      </p>

      <div className="hero-meta">
        <div>
          <span>Last Analysis</span>

          <strong>
            {formatDate(
              lastAnalysis ||
                summary?.last_analysis
            )}
          </strong>
        </div>

        <div>
          <span>Data Source</span>

          <strong>
            {summary?.data_source ||
              "Default logs"}
          </strong>
        </div>

        <div>
          <span>Events Analyzed</span>

          <strong>
            {formatNumber(
              summary?.events_analyzed
            )}
          </strong>
        </div>
      </div>
    </div>
  );
}

/* =========================================================
   OVERVIEW
   ========================================================= */

function OverviewSection({
  summary,
  incidents,
  alerts,
}) {
  const critical = alerts.filter(
    (item) =>
      item?.severity ===
      "CRITICAL"
  ).length;

  const high = alerts.filter(
    (item) =>
      item?.severity ===
      "HIGH"
  ).length;

  const medium = alerts.filter(
    (item) =>
      item?.severity ===
      "MEDIUM"
  ).length;

  const low = alerts.filter(
    (item) =>
      item?.severity ===
      "LOW"
  ).length;

  return (
    <section
      id="overview"
      className="dashboard-section"
    >
      <SectionHeader
        icon={Activity}
        title="Security Overview"
        description="Current SOC telemetry and threat posture"
      />

      <div className="stats-grid">
        <StatCard
          icon={Database}
          label="Events"
          value={
            summary?.events_analyzed ??
            summary?.total_events ??
            0
          }
          description="Parsed security events"
        />

        <StatCard
          icon={AlertTriangle}
          label="Security Alerts"
          value={
            summary?.total_alerts ??
            alerts.length
          }
          description="Detected threat signals"
          iconClass="stat-danger"
        />

        <StatCard
          icon={ShieldAlert}
          label="Incidents"
          value={
            summary?.total_incidents ??
            incidents.length
          }
          description="Correlated security incidents"
        />

        <StatCard
          icon={Zap}
          label="Critical Alerts"
          value={critical}
          description="Requires investigation"
        />
      </div>

      <div className="severity-strip">
        <div className="severity-card">
          <div className="severity-card-top">
            <span>CRITICAL</span>
            <ShieldAlert
              size={14}
            />
          </div>

          <strong>
            {critical}
          </strong>
        </div>

        <div className="severity-card">
          <div className="severity-card-top">
            <span>HIGH</span>
            <AlertTriangle
              size={14}
            />
          </div>

          <strong>
            {high}
          </strong>
        </div>

        <div className="severity-card">
          <div className="severity-card-top">
            <span>MEDIUM</span>
            <CircleDot size={14} />
          </div>

          <strong>
            {medium}
          </strong>
        </div>

        <div className="severity-card">
          <div className="severity-card-top">
            <span>LOW</span>
            <ShieldCheck
              size={14}
            />
          </div>

          <strong>
            {low}
          </strong>
        </div>
      </div>
    </section>
  );
}

/* =========================================================
   LOG INGESTION
   ========================================================= */

function LogIngestionPanel({
  onRefresh,
}) {
  const [authFile, setAuthFile] =
    useState(null);

  const [accessFile, setAccessFile] =
    useState(null);

  const [loading, setLoading] =
    useState(false);

  const [message, setMessage] =
    useState("");

  async function runDefaultAnalysis() {
    try {
      setLoading(true);
      setMessage("");

      await analyzeExistingLogs();

      setMessage(
        "Default log analysis completed successfully."
      );

      await onRefresh();
    } catch (error) {
      setMessage(
        error?.message ||
          "Analysis failed."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleUpload() {
    if (!authFile && !accessFile) {
      setMessage(
        "Select at least one log file."
      );

      return;
    }

    try {
      setLoading(true);
      setMessage("");

      await uploadLogs({
        authFile,
        accessFile,
      });

      setMessage(
        "Log files uploaded and analyzed successfully."
      );

      await onRefresh();
    } catch (error) {
      setMessage(
        error?.message ||
          "Upload failed."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <section
      id="ingestion"
      className="dashboard-section"
    >
      <SectionHeader
        icon={Database}
        title="Log Ingestion Center"
        description="Analyze existing logs or upload new security telemetry"
      />

      <div className="ingestion-grid">
        <div className="upload-zone">
          <div className="upload-icon">
            <FileSearch size={23} />
          </div>

          <h3>
            Upload Security Logs
          </h3>

          <p>
            Upload SSH authentication
            logs and Apache access logs
            for automated detection and
            correlation.
          </p>

          <div className="file-input-group">
            <label>
              SSH Authentication Log
            </label>

            <input
              className="file-input"
              type="file"
              onChange={(event) =>
                setAuthFile(
                  event.target.files?.[0] ||
                    null
                )
              }
            />
          </div>

          <div className="file-input-group">
            <label>
              Apache Access Log
            </label>

            <input
              className="file-input"
              type="file"
              onChange={(event) =>
                setAccessFile(
                  event.target.files?.[0] ||
                    null
                )
              }
            />
          </div>

          <button
            className="btn btn-primary"
            onClick={handleUpload}
            disabled={loading}
          >
            <Database size={14} />

            {loading
              ? "Processing..."
              : "Upload & Analyze"}
          </button>

          {message && (
            <div className="ingestion-message">
              {message}
            </div>
          )}
        </div>

        <div className="card ingestion-card">
          <div className="card-header">
            <div>
              <h3>
                Default Log Analysis
              </h3>

              <span>
                Use configured logs from the project
              </span>
            </div>

            <Activity
              size={17}
            />
          </div>

          <div className="card-body">
            <p className="muted-text">
              Run the complete detection
              pipeline against the current
              SSH and Apache log files.
            </p>

            <div className="pipeline-list">
              <div>
                <Shield size={15} />
                SSH authentication
                parsing
              </div>

              <div>
                <Globe size={15} />
                HTTP request analysis
              </div>

              <div>
                <AlertTriangle
                  size={15}
                />
                Threat detection
              </div>

              <div>
                <Target size={15} />
                Incident correlation
              </div>
            </div>

            <button
              className="btn btn-primary full-width"
              onClick={
                runDefaultAnalysis
              }
              disabled={loading}
            >
              <Zap size={14} />

              {loading
                ? "Running..."
                : "Run Security Analysis"}
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}

/* =========================================================
   ANALYSIS RUN HISTORY
   ========================================================= */

function AnalysisRunHistorySection({
  runs,
  selectedRun,
  selectedRunId,
  loading,
  error,
  onSelectRun,
  onRefresh,
  onClearRun,
}) {
  const normalizedRuns = normalizeArray(runs);

  function getStatus(run) {
    return run?.status || run?.state || "UNKNOWN";
  }

  function getEventsCount(run) {
    return (
      run?.events_count ??
      run?.event_count ??
      normalizeArray(run?.events).length ??
      0
    );
  }

  function getAlertsCount(run) {
    return (
      run?.alerts_count ??
      run?.alert_count ??
      normalizeArray(run?.alerts).length ??
      0
    );
  }

  function getIncidentsCount(run) {
    return (
      run?.incidents_count ??
      run?.incident_count ??
      normalizeArray(run?.incidents).length ??
      0
    );
  }

  const selected = selectedRun || {};
  const selectedAlerts = normalizeArray(selected?.alerts);
  const selectedIncidents = normalizeArray(selected?.incidents);
  const selectedEvents = normalizeArray(selected?.events);

  return (
    <section id="analysis-runs" className="dashboard-section">
      <SectionHeader
        icon={Clock3}
        title="Analysis Run History"
        description="Track and investigate individual security-analysis executions"
        action={
          <div className="page-actions">
            {selectedRunId && (
              <button className="btn" onClick={onClearRun}>
                <X size={14} />
                All Runs
              </button>
            )}
            <button className="btn" onClick={onRefresh} disabled={loading}>
              <RefreshCw size={14} className={loading ? "spin" : ""} />
              Refresh Runs
            </button>
          </div>
        }
      />

      {error && <div className="error-state dashboard-error">{error}</div>}

      <div className="analysis-runs-layout">
        <div className="card analysis-runs-card">
          <div className="card-header">
            <div>
              <h3>Previous Analysis Runs</h3>
              <span>
                {normalizedRuns.length} recorded run{normalizedRuns.length === 1 ? "" : "s"}
              </span>
            </div>
            <Database size={17} />
          </div>

          <div
            className="analysis-run-list"
            style={{
              display: "flex",
              flexDirection: "column",
              width: "100%",
            }}
          >
            {loading && normalizedRuns.length === 0 ? (
              <div className="empty-state">
                <RefreshCw size={25} className="spin" />
                <div>Loading analysis runs...</div>
              </div>
            ) : normalizedRuns.length === 0 ? (
              <div className="empty-state">
                <Database size={28} />
                <div>No analysis runs found.</div>
              </div>
            ) : (
              normalizedRuns.map((run, index) => {
                const runId = getAnalysisRunId(run);
                const isSelected =
                  String(runId) === String(selectedRunId);

                return (
                  <button
                    type="button"
                    className={`analysis-run-row ${isSelected ? "selected" : ""}`}
                    key={String(runId || index)}
                    onClick={() => onSelectRun(runId)}
                    style={{
                      width: "100%",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: "18px",
                      textAlign: "left",
                      cursor: "pointer",
                      background: isSelected
                        ? "rgba(59, 130, 246, 0.10)"
                        : "transparent",
                      color: "inherit",
                      border: "0",
                      borderBottom: "1px solid rgba(148, 163, 184, 0.12)",
                      padding: "16px 18px",
                    }}
                  >
                    <div
                      className="analysis-run-row-main"
                      style={{
                        flex: "1 1 260px",
                        minWidth: 0,
                      }}
                    >
                      <strong>{runId || "Unknown Run"}</strong>
                      <span>
                        {formatDate(
                          run?.started_at ||
                            run?.startedAt ||
                            run?.created_at
                        )}
                      </span>
                    </div>

                    <div
                      className="analysis-run-row-stats"
                      style={{
                        display: "flex",
                        flexWrap: "wrap",
                        gap: "12px",
                        flex: "0 1 auto",
                      }}
                    >
                      <span>
                        <b>{formatNumber(getEventsCount(run))}</b> Events
                      </span>
                      <span>
                        <b>{formatNumber(getAlertsCount(run))}</b> Alerts
                      </span>
                      <span>
                        <b>{formatNumber(getIncidentsCount(run))}</b> Incidents
                      </span>
                    </div>

                    <StatusBadge status={getStatus(run)} />
                  </button>
                );
              })
            )}
          </div>
        </div>

        <div className="card analysis-run-detail-card">
          <div className="card-header">
            <div>
              <h3>{getAnalysisRunId(selected) || "Run Details"}</h3>
              <span>Selected analysis execution</span>
            </div>
            <Activity size={17} />
          </div>

          {!selectedRun ? (
            <div className="empty-state">
              <Clock3 size={30} />
              <div>Select an analysis run to inspect its details.</div>
            </div>
          ) : (
            <div className="card-body">
              <div className="analysis-run-status-line">
                <div>
                  <span>Status</span>
                  <StatusBadge status={getStatus(selected)} />
                </div>
                <div>
                  <span>Triggered By</span>
                  <strong>
                    {selected?.triggered_by ||
                      selected?.triggeredBy ||
                      "System"}
                  </strong>
                </div>
              </div>

              <div className="analysis-run-stats-grid">
                <div className="meta-box">
                  <span>Events</span>
                  <strong>
                    {formatNumber(
                      getEventsCount(selected) || selectedEvents.length
                    )}
                  </strong>
                </div>
                <div className="meta-box">
                  <span>Alerts</span>
                  <strong>
                    {formatNumber(
                      getAlertsCount(selected) || selectedAlerts.length
                    )}
                  </strong>
                </div>
                <div className="meta-box">
                  <span>Incidents</span>
                  <strong>
                    {formatNumber(
                      getIncidentsCount(selected) || selectedIncidents.length
                    )}
                  </strong>
                </div>
              </div>

              <div className="analysis-run-time-grid">
                <div className="meta-box">
                  <span>Started</span>
                  <strong>
                    {formatDate(
                      selected?.started_at || selected?.startedAt
                    )}
                  </strong>
                </div>
                <div className="meta-box">
                  <span>Completed</span>
                  <strong>
                    {formatDate(
                      selected?.completed_at || selected?.completedAt
                    )}
                  </strong>
                </div>
              </div>

              {selected?.error_message && (
                <div className="error-state">{selected.error_message}</div>
              )}

              <div className="analysis-run-telemetry-grid">
                <div className="card analysis-run-telemetry-card">
                  <div className="card-header">
                    <div>
                      <h3>Run Alerts</h3>
                      <span>{formatNumber(selectedAlerts.length)} alert records</span>
                    </div>
                    <AlertTriangle size={17} />
                  </div>
                  <div className="table-wrap">
                    {selectedAlerts.length === 0 ? (
                      <div className="empty-state">No alerts recorded for this run.</div>
                    ) : (
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Attack</th>
                            <th>Source IP</th>
                            <th>Severity</th>
                            <th>Risk</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedAlerts.slice(0, 20).map((alert, index) => (
                            <tr
                              key={String(
                                alert?.id ??
                                  `${alert?.source_ip}-${alert?.attack_type}-${index}`
                              )}
                            >
                              <td>{alert?.attack_type || "UNKNOWN"}</td>
                              <td>{alert?.source_ip || "—"}</td>
                              <td>
                                <StatusBadge status={alert?.severity || "UNKNOWN"} />
                              </td>
                              <td>{formatNumber(alert?.risk_score)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </div>

                <div className="card analysis-run-telemetry-card">
                  <div className="card-header">
                    <div>
                      <h3>Run Incidents</h3>
                      <span>{formatNumber(selectedIncidents.length)} incident records</span>
                    </div>
                    <ShieldAlert size={17} />
                  </div>
                  <div className="table-wrap">
                    {selectedIncidents.length === 0 ? (
                      <div className="empty-state">No incidents recorded for this run.</div>
                    ) : (
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Incident</th>
                            <th>Source IP</th>
                            <th>Severity</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedIncidents.slice(0, 20).map((incident, index) => (
                            <tr
                              key={String(
                                incident?.incident_id ??
                                  incident?.id ??
                                  index
                              )}
                            >
                              <td>{incident?.incident_id || incident?.id || "—"}</td>
                              <td>{incident?.source_ip || "—"}</td>
                              <td>
                                <StatusBadge status={incident?.severity || "UNKNOWN"} />
                              </td>
                              <td>{incident?.status || "NEW"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </div>

                <div className="card analysis-run-telemetry-card analysis-run-events-card">
                  <div className="card-header">
                    <div>
                      <h3>Run Security Events</h3>
                      <span>{formatNumber(selectedEvents.length)} event records</span>
                    </div>
                    <Activity size={17} />
                  </div>
                  <div className="table-wrap">
                    {selectedEvents.length === 0 ? (
                      <div className="empty-state">No security events recorded for this run.</div>
                    ) : (
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Time</th>
                            <th>Event</th>
                            <th>Source IP</th>
                            <th>User</th>
                            <th>Path</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedEvents.slice(0, 50).map((event, index) => (
                            <tr key={String(event?.id ?? index)}>
                              <td>{formatDate(event?.timestamp || event?.created_at)}</td>
                              <td>{event?.event_type || "UNKNOWN"}</td>
                              <td>{event?.source_ip || "—"}</td>
                              <td>{event?.username || "—"}</td>
                              <td>{event?.path || "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </div>
              </div>

              <div className="analysis-run-detail-note">
                <ShieldCheck size={15} />
                <span>
                  Selecting this run filters the Overview, Analytics, Incidents and Alerts sections to this execution. Threat Intelligence and MITRE ATT&CK remain global.
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

/* =========================================================
   DASHBOARD
   ========================================================= */

function AnalyticsSection({
  analytics,
}) {
  /*
   * The backend returns analytics as an object:
   *
   * {
   *   alerts: {...},
   *   incidents: {...},
   *   soc_metrics: {...}
   * }
   *
   * Older dashboard responses may return arrays or object maps.
   * Normalize every supported shape before using Array methods.
   */

  function normalizeAnalyticsCollection(value) {
    if (Array.isArray(value)) {
      return value;
    }

    if (
      value &&
      typeof value === "object"
    ) {
      return Object.entries(value).map(
        ([name, count]) => {
          if (
            count &&
            typeof count === "object"
          ) {
            return {
              name,
              ...count,
            };
          }

          return {
            name,
            count:
              Number(count) || 0,
          };
        }
      );
    }

    return [];
  }

  const severitySource =
    analytics?.severity_distribution ??
    analytics?.severity ??
    analytics?.alerts?.severity_distribution ??
    analytics?.alerts?.severity ??
    [];

  const attackSource =
    analytics?.attack_types ??
    analytics?.top_attack_types ??
    analytics?.alerts?.attack_types ??
    analytics?.alerts?.top_attack_types ??
    [];

  const data =
    normalizeAnalyticsCollection(
      severitySource
    );

  const attackTypes =
    normalizeAnalyticsCollection(
      attackSource
    );

  function getCountForSeverity(
    severity
  ) {
    const item = data.find(
      (x) =>
        String(
          x?.severity ??
            x?.name ??
            ""
        ).toUpperCase() === severity
    );

    return Number(
      item?.count ?? 0
    );
  }

  return (
    <section
      id="analytics"
      className="dashboard-section"
    >
      <SectionHeader
        icon={BarChart3}
        title="SOC Analytics"
        description="Security event and detection analytics"
      />

      <div className="analytics-grid">
        <div className="chart-card">
          <div className="chart-card-header">
            <div>
              <h3>
                Detection Overview
              </h3>

              <span>
                Current security telemetry
              </span>
            </div>

            <BarChart3 size={17} />
          </div>

          <div className="analytics-bars">
            {[
              {
                label: "Critical",
                value:
                  getCountForSeverity(
                    "CRITICAL"
                  ),
                className:
                  "bar-critical",
              },
              {
                label: "High",
                value:
                  getCountForSeverity(
                    "HIGH"
                  ),
                className:
                  "bar-high",
              },
              {
                label: "Medium",
                value:
                  getCountForSeverity(
                    "MEDIUM"
                  ),
                className:
                  "bar-medium",
              },
              {
                label: "Low",
                value:
                  getCountForSeverity(
                    "LOW"
                  ),
                className:
                  "bar-low",
              },
            ].map((item) => (
              <div
                className="analytics-bar-row"
                key={item.label}
              >
                <div className="analytics-bar-label">
                  <span>
                    {item.label}
                  </span>

                  <strong>
                    {item.value}
                  </strong>
                </div>

                <div className="analytics-bar-track">
                  <div
                    className={`analytics-bar-fill ${item.className}`}
                    style={{
                      width: `${Math.min(
                        100,
                        item.value * 12
                      )}%`,
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="chart-card">
          <div className="chart-card-header">
            <div>
              <h3>
                Top Attack Types
              </h3>

              <span>
                Detection distribution
              </span>
            </div>

            <ShieldAlert size={17} />
          </div>

          <div className="attack-list">
            {attackTypes
              .slice(0, 8)
              .map((item, index) => (
                <div
                  className="attack-item"
                  key={
                    item?.attack_type ||
                    item?.name ||
                    index
                  }
                >
                  <div>
                    <strong>
                      {item?.attack_type ||
                        item?.name ||
                        "Unknown"}
                    </strong>

                    <span>
                      Detection
                    </span>
                  </div>

                  <b>
                    {Number(
                      item?.count ?? 0
                    )}
                  </b>
                </div>
              ))}

            {attackTypes.length === 0 && (
              <div className="empty-state small">
                No analytics data available.
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}

/* =========================================================
   INCIDENTS
   ========================================================= */

function IncidentsSection({
  incidents,
  onOpenIncident,
}) {
  const sortedIncidents = [
    ...incidents,
  ].sort(
    (a, b) =>
      (severityOrder[
        b.severity
      ] || 0) -
      (severityOrder[
        a.severity
      ] || 0)
  );

  return (
    <section
      id="incidents"
      className="dashboard-section"
    >
      <SectionHeader
        icon={ShieldAlert}
        title="Correlated Security Incidents"
        description="Alerts grouped by source and attack activity"
      />

      {sortedIncidents.length ===
      0 ? (
        <div className="card">
          <div className="empty-state">
            <ShieldCheck
              size={30}
            />

            <div>
              No incidents detected.
            </div>
          </div>
        </div>
      ) : (
        <div className="incident-grid">
          {sortedIncidents.map(
            (incident) => {
              const detections =
                incident.detections ||
                incident.attack_types ||
                [];

              return (
                <div
                  className="incident-card"
                  key={
                    incident.incident_id ||
                    incident.id
                  }
                  onClick={() =>
                    onOpenIncident(
                      incident
                    )
                  }
                >
                  <div className="incident-card-top">
                    <div>
                      <div className="incident-id">
                        {incident.incident_id ||
                          incident.id}
                      </div>

                      <div className="incident-title">
                        Security incident
                      </div>
                    </div>

                    <SeverityBadge
                      severity={
                        incident.severity
                      }
                    />
                  </div>

                  <div className="incident-meta">
                    <div className="meta-box">
                      <span>
                        Source IP
                      </span>

                      <strong className="ip-address">
                        {incident.source_ip ||
                          "—"}
                      </strong>
                    </div>

                    <div className="meta-box">
                      <span>
                        Risk Score
                      </span>

                      <strong>
                        {incident.risk_score ??
                          0}
                      </strong>
                    </div>

                    <div className="meta-box">
                      <span>
                        Alerts
                      </span>

                      <strong>
                        {incident.related_alerts ??
                          incident.alert_count ??
                          0}
                      </strong>
                    </div>
                  </div>

                  <div className="incident-detections">
                    {normalizeArray(
                      detections
                    ).map(
                      (
                        detection
                      ) => (
                        <span
                          className="detection-tag"
                          key={
                            detection
                          }
                        >
                          {
                            detection
                          }
                        </span>
                      )
                    )}
                  </div>

                  <div className="incident-footer">
                    <StatusBadge
                      status={
                        incident.status
                      }
                    />

                    <span>
                      Investigate
                      <ChevronRight
                        size={13}
                      />
                    </span>
                  </div>
                </div>
              );
            }
          )}
        </div>
      )}
    </section>
  );
}

/* =========================================================
   ALERTS
   ========================================================= */

function AlertsSection({
  alerts,
}) {
  const sortedAlerts = [
    ...alerts,
  ].sort(
    (a, b) =>
      (severityOrder[
        b.severity
      ] || 0) -
      (severityOrder[
        a.severity
      ] || 0)
  );

  return (
    <section
      id="alerts"
      className="dashboard-section"
    >
      <SectionHeader
        icon={Bell}
        title="Security Alerts"
        description="Individual detections generated by the threat engine"
      />

      <div className="card">
        {sortedAlerts.length ===
        0 ? (
          <div className="empty-state">
            <ShieldCheck
              size={30}
            />

            <div>
              No security alerts.
            </div>
          </div>
        ) : (
          <div className="alert-list">
            {sortedAlerts
              .slice(0, 50)
              .map(
                (
                  alert,
                  index
                ) => (
                  <div
                    className="alert-row"
                    key={
                      alert.id ||
                      `${alert.source_ip}-${alert.attack_type}-${index}`
                    }
                  >
                    <SeverityBadge
                      severity={
                        alert.severity
                      }
                    />

                    <div className="alert-main">
                      <strong>
                        {alert.attack_type ||
                          "Security Detection"}
                      </strong>

                      <span>
                        Source:{" "}
                        {
                          alert.source_ip
                        }

                        {alert.target
                          ? ` • Target: ${alert.target}`
                          : ""}
                      </span>
                    </div>

                    <div className="alert-risk">
                      Risk{" "}
                      <strong>
                        {alert.risk_score ??
                          0}
                      </strong>
                    </div>
                  </div>
                )
              )}
          </div>
        )}
      </div>
    </section>
  );
}

/* =========================================================
   THREAT INTELLIGENCE
   ========================================================= */

function ThreatIntelligenceSection() {
  const [ip, setIp] =
    useState("");

  const [result, setResult] =
    useState(null);

  const [loading, setLoading] =
    useState(false);

  const [error, setError] =
    useState("");

  async function searchIP() {
    if (!ip.trim()) {
      setError(
        "Enter an IP address."
      );

      return;
    }

    try {
      setLoading(true);
      setError("");

      const data =
        await getThreatIntelligence(
          ip.trim()
        );

      setResult(data);
    } catch (err) {
      setError(
        err?.message ||
          "Threat intelligence lookup failed."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <section
      id="threat-intelligence"
      className="dashboard-section"
    >
      <SectionHeader
        icon={Globe}
        title="Threat Intelligence"
        description="Investigate suspicious source IP addresses"
      />

      <div className="threat-intel-layout">
        <div className="card">
          <div className="card-header">
            <h3>
              IP Investigation
            </h3>

            <Globe size={17} />
          </div>

          <div className="card-body">
            <div className="threat-search">
              <input
                value={ip}
                onChange={(event) =>
                  setIp(
                    event.target.value
                  )
                }
                onKeyDown={(event) => {
                  if (
                    event.key ===
                    "Enter"
                  ) {
                    searchIP();
                  }
                }}
                placeholder="185.220.101.45"
              />

              <button
                className="btn btn-primary"
                onClick={searchIP}
                disabled={loading}
              >
                <Search size={14} />

                {loading
                  ? "Searching"
                  : "Investigate"}
              </button>
            </div>

            {error && (
              <div className="error-state">
                {error}
              </div>
            )}

            <div className="intel-tip">
              Enter a source IP from a
              security alert to inspect
              available threat-intelligence
              metadata.
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3>
              Intelligence Result
            </h3>
          </div>

          <div className="card-body">
            {!result ? (
              <div className="empty-state">
                <Search size={28} />

                <div>
                  No IP investigated yet.
                </div>
              </div>
            ) : (
              <div className="intel-result">
                <div className="intel-ip">
                  <span>
                    Investigated IP
                  </span>

                  <strong>
                    {result.ip ||
                      result.source_ip ||
                      ip}
                  </strong>
                </div>

                <div className="intel-grid">
                  <div className="meta-box">
                    <span>
                      Reputation
                    </span>

                    <strong>
                      {result.reputation ||
                        "Unknown"}
                    </strong>
                  </div>

                  <div className="meta-box">
                    <span>
                      Country
                    </span>

                    <strong>
                      {result.country ||
                        "Unknown"}
                    </strong>
                  </div>

                  <div className="meta-box">
                    <span>
                      Risk
                    </span>

                    <strong>
                      {result.risk_score ??
                        "N/A"}
                    </strong>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}

/* =========================================================
   MITRE
   ========================================================= */

function MitreSection({
  alerts,
}) {
  const mapping = {
    SSH_BRUTE_FORCE: {
      id: "T1110",
      name: "Brute Force",
      description:
        "Repeated authentication attempts against an account or service.",
    },

    PASSWORD_SPRAYING: {
      id: "T1110.003",
      name: "Password Spraying",
      description:
        "Attempts a small set of passwords against multiple accounts.",
    },

    SENSITIVE_ENDPOINT_ACCESS: {
      id: "T1083",
      name: "File and Directory Discovery",
      description:
        "Activity targeting administrative or sensitive web paths.",
    },

    HTTP_404_ENUMERATION: {
      id: "T1595",
      name: "Active Scanning",
      description:
        "Repeated requests that may indicate resource enumeration.",
    },

    SUSPICIOUS_WEB_REQUEST: {
      id: "T1190",
      name: "Exploit Public-Facing Application",
      description:
        "Suspicious requests targeting a public-facing web application.",
    },
  };

  const techniques = [];

  alerts.forEach(
    (alert) => {
      const item =
        mapping[
          alert.attack_type
        ];

      if (
        item &&
        !techniques.some(
          (x) =>
            x.id === item.id
        )
      ) {
        techniques.push(
          item
        );
      }
    }
  );

  return (
    <section
      id="mitre"
      className="dashboard-section"
    >
      <SectionHeader
        icon={Target}
        title="MITRE ATT&CK Mapping"
        description="Detection techniques mapped to ATT&CK identifiers"
      />

      {techniques.length ===
      0 ? (
        <div className="card">
          <div className="empty-state">
            No mapped techniques available.
          </div>
        </div>
      ) : (
        <div className="mitre-grid">
          {techniques.map(
            (technique) => (
              <div
                className="mitre-card"
                key={
                  technique.id
                }
              >
                <div className="mitre-id">
                  {technique.id}
                </div>

                <h4>
                  {technique.name}
                </h4>

                <p>
                  {
                    technique.description
                  }
                </p>
              </div>
            )
          )}
        </div>
      )}
    </section>
  );
}

/* =========================================================
   INCIDENT INVESTIGATION WORKSPACE
   ========================================================= */

function IncidentInvestigationSection({ incidents, onOpenIncident }) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [severityFilter, setSeverityFilter] = useState("ALL");

  const rows = [...normalizeArray(incidents)]
    .filter((incident) => {
      const status = String(incident.status || "NEW").toUpperCase();
      const severity = String(incident.severity || "LOW").toUpperCase();
      const id = String(incident.incident_id || incident.id || "");
      const sourceIp = String(incident.source_ip || "");
      const matchesQuery = `${id} ${sourceIp} ${(incident.attack_types || incident.detections || []).join(" ")}`
        .toLowerCase().includes(query.trim().toLowerCase());
      return matchesQuery &&
        (statusFilter === "ALL" || status === statusFilter) &&
        (severityFilter === "ALL" || severity === severityFilter);
    })
    .sort((a, b) => (severityOrder[String(b.severity || "LOW").toUpperCase()] || 0) -
      (severityOrder[String(a.severity || "LOW").toUpperCase()] || 0));

  const countStatus = (value) => normalizeArray(incidents).filter((item) =>
    String(item.status || "NEW").toUpperCase() === value).length;
  const criticalCount = normalizeArray(incidents).filter((item) =>
    ["CRITICAL", "HIGH"].includes(String(item.severity || "LOW").toUpperCase())).length;

  return (
    <section id="incident-investigation" className="dashboard-section">
      <SectionHeader
        icon={FileSearch}
        title="Incident Investigation Workspace"
        description="Triage incidents, review evidence, and open the full investigation record with notes and lifecycle controls."
      />

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 14, marginBottom: 18 }}>
        <div className="stat-card"><div className="stat-top"><span className="stat-label">Total Incidents</span><div className="stat-icon"><ShieldAlert size={17} /></div></div><div className="stat-value">{formatNumber(normalizeArray(incidents).length)}</div><div className="stat-description">All detected incident records</div></div>
        <div className="stat-card"><div className="stat-top"><span className="stat-label">New</span><div className="stat-icon"><Bell size={17} /></div></div><div className="stat-value">{formatNumber(countStatus("NEW"))}</div><div className="stat-description">Awaiting triage</div></div>
        <div className="stat-card"><div className="stat-top"><span className="stat-label">Investigating</span><div className="stat-icon"><Search size={17} /></div></div><div className="stat-value">{formatNumber(countStatus("INVESTIGATING"))}</div><div className="stat-description">Active analyst work</div></div>
        <div className="stat-card"><div className="stat-top"><span className="stat-label">High Priority</span><div className="stat-icon"><AlertTriangle size={17} /></div></div><div className="stat-value">{formatNumber(criticalCount)}</div><div className="stat-description">Critical or high severity</div></div>
      </div>

      <div className="card" style={{ padding: 18 }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
          <div>
            <h3 style={{ margin: "0 0 5px" }}>Investigation Queue</h3>
            <p style={{ margin: 0, opacity: 0.72, fontSize: 13 }}>Select an incident to inspect details, update status, and add analyst notes.</p>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <input aria-label="Search incidents" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search ID, source IP, technique..." style={{ minWidth: 230, padding: "10px 12px", borderRadius: 8, border: "1px solid var(--border, #d1d5db)", background: "var(--surface, #fff)", color: "inherit" }} />
            <select aria-label="Filter by status" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} style={{ padding: "10px 12px", borderRadius: 8, border: "1px solid var(--border, #d1d5db)", background: "var(--surface, #fff)", color: "inherit" }}>
              <option value="ALL">All statuses</option><option value="NEW">New</option><option value="INVESTIGATING">Investigating</option><option value="RESOLVED">Resolved</option>
            </select>
            <select aria-label="Filter by severity" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)} style={{ padding: "10px 12px", borderRadius: 8, border: "1px solid var(--border, #d1d5db)", background: "var(--surface, #fff)", color: "inherit" }}>
              <option value="ALL">All severities</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option>
            </select>
          </div>
        </div>

        {rows.length === 0 ? (
          <div className="empty-state"><FileSearch size={28} /><div>{incidents.length ? "No incidents match the selected filters." : "No incidents are available to investigate yet."}</div></div>
        ) : (
          <div className="table-wrap">
            <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 680 }}>
              <thead><tr>{["Incident", "Source IP", "Severity", "Risk", "Alerts", "Status", "Action"].map((label) => <th key={label} style={{ textAlign: "left", padding: "12px 10px", fontSize: 11, letterSpacing: ".06em", textTransform: "uppercase", opacity: .7, borderBottom: "1px solid var(--border, #e5e7eb)" }}>{label}</th>)}</tr></thead>
              <tbody>{rows.map((incident) => {
                const id = incident.incident_id || incident.id;
                const detections = normalizeArray(incident.detections || incident.attack_types);
                return <tr key={id}>
                  <td style={{ padding: "13px 10px", borderBottom: "1px solid var(--border, #e5e7eb)" }}><strong>{id || "—"}</strong><div style={{ fontSize: 12, opacity: .68, marginTop: 4 }}>{detections.slice(0, 2).join(" · ") || "Security incident"}</div></td>
                  <td className="ip-address" style={{ padding: "13px 10px", borderBottom: "1px solid var(--border, #e5e7eb)" }}>{incident.source_ip || "—"}</td>
                  <td style={{ padding: "13px 10px", borderBottom: "1px solid var(--border, #e5e7eb)" }}><SeverityBadge severity={incident.severity} /></td>
                  <td style={{ padding: "13px 10px", borderBottom: "1px solid var(--border, #e5e7eb)" }}>{incident.risk_score ?? 0}</td>
                  <td style={{ padding: "13px 10px", borderBottom: "1px solid var(--border, #e5e7eb)" }}>{incident.related_alerts ?? incident.alert_count ?? 0}</td>
                  <td style={{ padding: "13px 10px", borderBottom: "1px solid var(--border, #e5e7eb)" }}><StatusBadge status={incident.status} /></td>
                  <td style={{ padding: "13px 10px", borderBottom: "1px solid var(--border, #e5e7eb)" }}><button className="btn btn-primary" onClick={() => onOpenIncident(incident)} style={{ whiteSpace: "nowrap" }}><FileSearch size={14} /> Investigate</button></td>
                </tr>;
              })}</tbody>
            </table>
          </div>
        )}
        <div style={{ marginTop: 12, fontSize: 12, opacity: .65 }}>Showing {rows.length} of {normalizeArray(incidents).length} incidents. Investigation notes and lifecycle updates are saved through the incident details panel.</div>
      </div>
    </section>
  );
}

/* =========================================================
   INCIDENT MODAL
   ========================================================= */

function IncidentModal({ incident, onClose, onRefresh }) {
  const [details, setDetails] = useState(incident || {});
  const [status, setStatus] = useState(incident?.status || "NEW");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState("");

  // Prefer the database primary key for API routes, while preserving the
  // display identifier (for example, INC-0074) for the UI.
  const getApiIncidentId = (item) =>
    item?.id ?? item?.incident_db_id ?? item?.database_id ?? item?.incident_id;

  const unwrapIncidentResponse = (response, fallback = {}) => {
    if (!response || typeof response !== "object") return fallback;
    const record = response.incident || response.data?.incident || response.data || response;
    return {
      ...fallback,
      ...(record && typeof record === "object" ? record : {}),
      // Some APIs return notes beside `incident`, others inside it.
      notes: Array.isArray(response.notes)
        ? response.notes
        : Array.isArray(record?.notes)
          ? record.notes
          : Array.isArray(fallback?.notes)
            ? fallback.notes
            : [],
    };
  };

  useEffect(() => {
    setDetails(incident || {});
    setStatus(incident?.status || "NEW");
    setMessage("");
    setNote("");
  }, [incident]);

  useEffect(() => {
    let cancelled = false;
    async function loadDetails() {
      const id = getApiIncidentId(incident);
      if (id === undefined || id === null || id === "") {
        setMessage("Incident ID is missing from the selected incident record.");
        return;
      }
      try {
        const response = await getIncident(id);
        if (!cancelled && response) {
          const normalized = unwrapIncidentResponse(response, incident || {});
          setDetails(normalized);
          if (normalized.status) setStatus(normalized.status);
        }
      } catch (error) {
        if (!cancelled) {
          // Keep the list record visible if the detail endpoint fails.
          setMessage(error?.message || "Could not load full incident details.");
        }
      }
    }
    if (incident) loadDetails();
    return () => { cancelled = true; };
  }, [incident]);

  async function handleStatusUpdate() {
    const id = getApiIncidentId(details) ?? getApiIncidentId(incident);
    if (id === undefined || id === null || id === "") {
      setMessage("Cannot update status: incident ID is missing.");
      return;
    }
    try {
      setLoading(true);
      setMessage("");
      await updateIncidentStatus(id, status);
      setMessage("Incident status updated.");
      const response = await getIncident(id);
      if (response) setDetails(unwrapIncidentResponse(response, details));
      await onRefresh?.();
    } catch (error) {
      setMessage(error?.message || "Status update failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleAddNote() {
    const trimmedNote = note.trim();
    if (!trimmedNote) return;
    const id = getApiIncidentId(details) ?? getApiIncidentId(incident);
    if (id === undefined || id === null || id === "") {
      setMessage("Cannot save note: incident ID is missing.");
      return;
    }
    try {
      setLoading(true);
      setMessage("");
      await addIncidentNote(id, trimmedNote);
      setNote("");
      const response = await getIncident(id);
      if (response) setDetails(unwrapIncidentResponse(response, details));
      setMessage("Investigation note saved.");
      await onRefresh?.();
    } catch (error) {
      setMessage(error?.message || "Unable to save investigation note.");
    } finally {
      setLoading(false);
    }
  }

  if (!incident) return null;

  const detections = normalizeArray(
    details?.detections ?? details?.attack_types ?? incident?.detections ?? incident?.attack_types
  );
  const notes = normalizeArray(details?.notes ?? details?.incident_notes);

  return (
    <div
      className="modal-overlay"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose?.();
      }}
    >
      <div className="modal">
        <div className="modal-header">
          <div>
            <div className="incident-id">
              {details?.incident_id || incident?.incident_id || details?.id || incident?.id || "Incident"}
            </div>
            <h2>Incident Investigation</h2>
          </div>
          <button className="modal-close" onClick={onClose} aria-label="Close incident investigation">
            <X size={17} />
          </button>
        </div>

        <div className="modal-body">
          <div className="modal-grid">
            <div className="modal-section">
              <h3>Incident Details</h3>
              <div className="modal-detail-list">
                <div><span>Source IP</span><strong className="ip-address">{details?.source_ip || incident?.source_ip || "—"}</strong></div>
                <div><span>Severity</span><SeverityBadge severity={details?.severity || incident?.severity} /></div>
                <div><span>Risk Score</span><strong>{details?.risk_score ?? incident?.risk_score ?? 0}</strong></div>
                <div><span>Related Alerts</span><strong>{details?.related_alerts ?? details?.alert_count ?? incident?.related_alerts ?? incident?.alert_count ?? 0}</strong></div>
                <div><span>Base Risk Score</span><strong>{details?.base_risk_score ?? incident?.base_risk_score ?? details?.risk_score ?? incident?.risk_score ?? 0}</strong></div>
                <div><span>Correlation Bonus</span><strong>{(details?.correlation_bonus ?? incident?.correlation_bonus) == null ? "N/A" : `+${details?.correlation_bonus ?? incident?.correlation_bonus}`}</strong></div>
                <div><span>Threat Intelligence Adjustment</span><strong>{(details?.risk_adjustment ?? incident?.risk_adjustment) == null ? "N/A" : `${(details?.risk_adjustment ?? incident?.risk_adjustment) > 0 ? "+" : ""}${details?.risk_adjustment ?? incident?.risk_adjustment}`}</strong></div>
                <div><span>Threat Intelligence Reputation</span><strong>{details?.threat_intelligence_reputation ?? incident?.threat_intelligence_reputation ?? "UNKNOWN"}</strong></div>
                <div className="risk-enrichment-reason"><span>Risk Enrichment Reason</span><strong>{details?.risk_enrichment_reason ?? incident?.risk_enrichment_reason ?? "Threat intelligence details unavailable."}</strong></div>
              </div>
              <div style={{ marginTop: 14, padding: 12, border: "1px solid var(--border, #e5e7eb)", borderRadius: 10 }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 12, alignItems: "center", marginBottom: 8 }}>
                  <strong style={{ fontSize: 13 }}>Final Incident Risk</strong>
                  <strong>{details?.risk_score ?? incident?.risk_score ?? 0}/100</strong>
                </div>
                <div role="progressbar" aria-label="Final incident risk score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.max(0, Math.min(100, Number(details?.risk_score ?? incident?.risk_score ?? 0)))} style={{ height: 8, borderRadius: 99, background: "var(--border, #e5e7eb)", overflow: "hidden" }}>
                  <div style={{ height: "100%", width: `${Math.max(0, Math.min(100, Number(details?.risk_score ?? incident?.risk_score ?? 0)))}%`, background: (Number(details?.risk_score ?? incident?.risk_score ?? 0) >= 80) ? "#dc2626" : (Number(details?.risk_score ?? incident?.risk_score ?? 0) >= 60) ? "#ea580c" : (Number(details?.risk_score ?? incident?.risk_score ?? 0) >= 30) ? "#ca8a04" : "#16a34a", transition: "width 180ms ease" }} />
                </div>
                <p style={{ margin: "8px 0 0", fontSize: 12, opacity: 0.72 }}>Final score and severity are provided by the backend API. The bar is a visual representation of that score.</p>
              </div>
            </div>

            <div className="modal-section">
              <h3>Incident Lifecycle</h3>
              <select className="status-select" value={status} onChange={(event) => setStatus(event.target.value)}>
                {statusOptions.map((option) => <option key={option} value={option}>{option}</option>)}
              </select>
              <button className="btn btn-primary full-width" onClick={handleStatusUpdate} disabled={loading}>
                {loading ? "Saving..." : "Update Status"}
              </button>
            </div>
          </div>

          <div className="modal-section modal-wide">
            <h3>Detection Techniques</h3>
            <div className="incident-detections">
              {detections.map((detection, index) => (
                <span className="detection-tag" key={`${detection}-${index}`}>{typeof detection === "string" ? detection : detection?.attack_type || detection?.name || String(detection)}</span>
              ))}
              {detections.length === 0 && <span className="muted-text">No detection techniques listed.</span>}
            </div>
          </div>

          <div className="modal-section modal-wide">
            <h3>Analyst Investigation Note</h3>
            <textarea
              value={note}
              onChange={(event) => setNote(event.target.value)}
              placeholder="Document investigation findings, evidence, actions taken, or next steps..."
              disabled={loading}
            />
            <div className="modal-footer">
              <button className="btn btn-primary" onClick={handleAddNote} disabled={loading || !note.trim()}>
                {loading ? "Saving..." : "Add Investigation Note"}
              </button>
            </div>
          </div>

          {notes.length > 0 && (
            <div className="modal-section modal-wide">
              <h3>Investigation Timeline</h3>
              <div className="timeline">
                {notes.map((item, index) => (
                  <div className="timeline-item" key={item?.id ?? index}>
                    <Clock3 size={14} />
                    <div>
                      <strong>{item?.author_username || item?.author || "SOC Analyst"}</strong>
                      <p>{item?.note || item?.content || item?.text || ""}</p>
                      <span>{formatDate(item?.created_at || item?.timestamp)}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {message && <div className="ingestion-message" role="status">{message}</div>}
        </div>
      </div>
    </div>
  );
}

function RunComparisonSection({
  runs,
  runAId,
  runBId,
  runA,
  runB,
  loading,
  error,
  onChangeA,
  onChangeB,
  onCompare,
}) {
  const normalizedRuns = normalizeArray(runs);

  function getRunLabel(run) {
    const id = getAnalysisRunId(run) || "Unknown Run";
    const started = run?.started_at || run?.created_at;
    return started ? `${id} • ${formatDate(started)}` : id;
  }

  function metrics(run) {
    const events = normalizeArray(run?.events);
    const alerts = normalizeArray(run?.alerts);
    const incidents = normalizeArray(run?.incidents);
    const severity = buildRunAnalytics(alerts).severity_distribution;

    return {
      events: run?.events_count ?? events.length,
      alerts: run?.alerts_count ?? alerts.length,
      incidents: run?.incidents_count ?? incidents.length,
      critical: severity.find((item) => item.severity === "CRITICAL")?.count || 0,
      high: severity.find((item) => item.severity === "HIGH")?.count || 0,
      medium: severity.find((item) => item.severity === "MEDIUM")?.count || 0,
      low: severity.find((item) => item.severity === "LOW")?.count || 0,
    };
  }

  function delta(a, b) {
    const value = Number(a || 0) - Number(b || 0);
    return value > 0 ? `+${value}` : String(value);
  }

  const a = metrics(runA);
  const b = metrics(runB);
  const comparisonRows = [
    ["Events", a.events, b.events],
    ["Alerts", a.alerts, b.alerts],
    ["Incidents", a.incidents, b.incidents],
    ["Critical Alerts", a.critical, b.critical],
    ["High Alerts", a.high, b.high],
    ["Medium Alerts", a.medium, b.medium],
    ["Low Alerts", a.low, b.low],
  ];

  return (
    <section id="run-comparison" className="dashboard-section">
      <SectionHeader
        icon={BarChart3}
        title="Analysis Run Comparison"
        description="Compare two analysis executions using their stored telemetry."
      />

      <div className="card">
        <div className="card-body">
          <div style={{
            display: "grid",
            gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr) auto",
            gap: "12px",
            alignItems: "end",
          }}>
            <label style={{ display: "grid", gap: "6px" }}>
              <span style={{ fontSize: "11px", opacity: 0.65, textTransform: "uppercase" }}>Run A</span>
              <select className="input" value={runAId} onChange={(event) => onChangeA(event.target.value)}>
                <option value="">Select first run</option>
                {normalizedRuns.map((run, index) => {
                  const id = getAnalysisRunId(run);
                  return <option key={`${id || "run"}-${index}`} value={id}>{getRunLabel(run)}</option>;
                })}
              </select>
            </label>

            <label style={{ display: "grid", gap: "6px" }}>
              <span style={{ fontSize: "11px", opacity: 0.65, textTransform: "uppercase" }}>Run B</span>
              <select className="input" value={runBId} onChange={(event) => onChangeB(event.target.value)}>
                <option value="">Select second run</option>
                {normalizedRuns.map((run, index) => {
                  const id = getAnalysisRunId(run);
                  return <option key={`${id || "run"}-${index}`} value={id}>{getRunLabel(run)}</option>;
                })}
              </select>
            </label>

            <button
              className="btn btn-primary"
              onClick={onCompare}
              disabled={!runAId || !runBId || runAId === runBId || loading}
            >
              <BarChart3 size={14} />
              {loading ? "Comparing..." : "Compare Runs"}
            </button>
          </div>

          {error && <div className="error-state" style={{ marginTop: "14px" }}>{error}</div>}

          {runA && runB ? (
            <div style={{ marginTop: "18px" }}>
              <div style={{
                display: "grid",
                gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr)",
                gap: "12px",
                marginBottom: "14px",
              }}>
                <div className="card" style={{ margin: 0 }}>
                  <div className="card-body">
                    <div style={{ fontSize: "11px", opacity: 0.65, textTransform: "uppercase" }}>Run A</div>
                    <strong style={{ fontSize: "18px" }}>{getAnalysisRunId(runA)}</strong>
                    <div style={{ marginTop: "6px", opacity: 0.7, fontSize: "12px" }}>
                      {formatDate(runA?.started_at)} → {formatDate(runA?.completed_at)}
                    </div>
                  </div>
                </div>
                <div className="card" style={{ margin: 0 }}>
                  <div className="card-body">
                    <div style={{ fontSize: "11px", opacity: 0.65, textTransform: "uppercase" }}>Run B</div>
                    <strong style={{ fontSize: "18px" }}>{getAnalysisRunId(runB)}</strong>
                    <div style={{ marginTop: "6px", opacity: 0.7, fontSize: "12px" }}>
                      {formatDate(runB?.started_at)} → {formatDate(runB?.completed_at)}
                    </div>
                  </div>
                </div>
              </div>

              <div className="table-wrapper">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Metric</th>
                      <th>{getAnalysisRunId(runA)}</th>
                      <th>{getAnalysisRunId(runB)}</th>
                      <th>Δ A − B</th>
                    </tr>
                  </thead>
                  <tbody>
                    {comparisonRows.map(([label, valueA, valueB]) => (
                      <tr key={label}>
                        <td>{label}</td>
                        <td>{formatNumber(valueA)}</td>
                        <td>{formatNumber(valueB)}</td>
                        <td>{delta(valueA, valueB)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <div className="empty-state" style={{ marginTop: "18px" }}>
              Select two different analysis runs and click <strong>Compare Runs</strong>.
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

function downloadTextFile(filename, content, mimeType = "text/plain") {
  const blob = new Blob([content], { type: `${mimeType};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function csvEscape(value) {
  const text = value === null || value === undefined ? "" : String(value);
  return `"${text.replace(/"/g, '""')}"`;
}

function rowsToCsv(headers, rows) {
  return [
    headers.map(csvEscape).join(","),
    ...rows.map((row) => row.map(csvEscape).join(",")),
  ].join("\n");
}

function SocReportsSection({
  summary,
  alerts,
  incidents,
  events,
  selectedRun,
  selectedRunId,
}) {
  const runLabel = selectedRunId || "ALL-RUNS";
  const reportDate = new Date().toLocaleString();
  const eventCount = selectedRunId ? events.length : Number(summary?.events_analyzed ?? summary?.total_events ?? 0);

  const severityCounts = alerts.reduce((acc, alert) => {
    const severity = String(alert?.severity || "UNKNOWN").toUpperCase();
    acc[severity] = (acc[severity] || 0) + 1;
    return acc;
  }, {});

  const topIps = Object.entries(
    alerts.reduce((acc, alert) => {
      const ip = alert?.source_ip || "Unknown";
      acc[ip] = (acc[ip] || 0) + 1;
      return acc;
    }, {})
  )
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  function exportAlerts() {
    const csv = rowsToCsv(
      ["ID", "Attack Type", "Source IP", "Severity", "Risk Score", "Status", "Target"],
      alerts.map((item) => [
        item?.id,
        item?.attack_type,
        item?.source_ip,
        item?.severity,
        item?.risk_score,
        item?.status,
        item?.target,
      ])
    );
    downloadTextFile(`${runLabel}_alerts.csv`, csv, "text/csv");
  }

  function exportIncidents() {
    const csv = rowsToCsv(
      ["Incident ID", "Source IP", "Severity", "Status", "Risk Score", "Related Alerts", "Detections"],
      incidents.map((item) => [
        item?.incident_id,
        item?.source_ip,
        item?.severity,
        item?.status,
        item?.risk_score,
        item?.related_alerts,
        item?.detections,
      ])
    );
    downloadTextFile(`${runLabel}_incidents.csv`, csv, "text/csv");
  }

  function exportEvents() {
    const csv = rowsToCsv(
      ["Timestamp", "Event Type", "Source IP", "Username", "Method", "Path", "Status Code"],
      events.map((item) => [
        item?.timestamp,
        item?.event_type,
        item?.source_ip,
        item?.username,
        item?.method,
        item?.path,
        item?.status_code,
      ])
    );
    downloadTextFile(`${runLabel}_events.csv`, csv, "text/csv");
  }

  function exportJson() {
    const payload = {
      report: "Automated Security Log Analyzer SOC Report",
      generated_at: new Date().toISOString(),
      scope: selectedRunId ? `Analysis Run ${selectedRunId}` : "All Runs",
      summary,
      severity_counts: severityCounts,
      alerts,
      incidents,
      events,
    };
    downloadTextFile(
      `${runLabel}_soc_report.json`,
      JSON.stringify(payload, null, 2),
      "application/json"
    );
  }

  return (
    <section id="reports" className="section-block soc-reports-section">
      <div className="section-heading">
        <div>
          <div className="section-kicker">REPORTING</div>
          <h2>SOC Reports</h2>
          <p>
            Generate an exportable security report from the currently selected
            analysis scope.
          </p>
        </div>
        <FileText size={22} />
      </div>

      <div className="card">
        <div className="card-body">
          <div className="report-scope-banner">
            <div>
              <strong>{selectedRunId ? `Analysis Run ${selectedRunId}` : "All Runs"}</strong>
              <span>Generated {reportDate}</span>
            </div>
            {selectedRun && <StatusBadge status={selectedRun?.status || "COMPLETED"} />}
          </div>

          <div className="report-stat-grid">
            <div className="report-stat"><span>Events</span><strong>{formatNumber(eventCount)}</strong></div>
            <div className="report-stat"><span>Alerts</span><strong>{formatNumber(alerts.length)}</strong></div>
            <div className="report-stat"><span>Incidents</span><strong>{formatNumber(incidents.length)}</strong></div>
            <div className="report-stat"><span>Critical</span><strong>{formatNumber(severityCounts.CRITICAL || 0)}</strong></div>
            <div className="report-stat"><span>High</span><strong>{formatNumber(severityCounts.HIGH || 0)}</strong></div>
          </div>

          <div className="report-content-grid">
            <div className="report-panel">
              <h3>Severity Distribution</h3>
              {Object.entries(severityCounts).length === 0 ? (
                <div className="empty-state">No alerts in this scope.</div>
              ) : (
                Object.entries(severityCounts)
                  .sort((a, b) => (severityOrder[b[0]] || 0) - (severityOrder[a[0]] || 0))
                  .map(([severity, count]) => (
                    <div className="report-bar-row" key={severity}>
                      <span>{severity}</span>
                      <div className="report-bar-track">
                        <div
                          className="report-bar-fill"
                          style={{ width: `${Math.min(100, (count / Math.max(alerts.length, 1)) * 100)}%` }}
                        />
                      </div>
                      <strong>{count}</strong>
                    </div>
                  ))
              )}
            </div>

            <div className="report-panel">
              <h3>Top Alert Sources</h3>
              {topIps.length === 0 ? (
                <div className="empty-state">No source IP data.</div>
              ) : (
                topIps.map(([ip, count]) => (
                  <div className="report-ip-row" key={ip}>
                    <span>{ip}</span><strong>{count}</strong>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="report-actions">
            <button className="btn" onClick={exportJson}><FileText size={14} /> JSON Report</button>
            <button className="btn" onClick={exportAlerts}><FileText size={14} /> Alerts CSV</button>
            <button className="btn" onClick={exportIncidents}><FileText size={14} /> Incidents CSV</button>
            <button className="btn" onClick={exportEvents}><FileText size={14} /> Events CSV</button>
            <button className="btn btn-primary" onClick={() => window.print()}><FileText size={14} /> Print / Save PDF</button>
          </div>
        </div>
      </div>
    </section>
  );
}

function Dashboard({
  user,
  onLogout,
}) {
  const [summary, setSummary] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [analytics, setAnalytics] = useState(null);

  const [analysisRuns, setAnalysisRuns] = useState([]);
  const [selectedRun, setSelectedRun] = useState(null);
  const [selectedRunId, setSelectedRunId] = useState("");
  const [analysisRunsLoading, setAnalysisRunsLoading] = useState(false);
  const [analysisRunsError, setAnalysisRunsError] = useState("");

  const [compareRunAId, setCompareRunAId] = useState("");
  const [compareRunBId, setCompareRunBId] = useState("");
  const [compareRunA, setCompareRunA] = useState(null);
  const [compareRunB, setCompareRunB] = useState(null);
  const [comparisonLoading, setComparisonLoading] = useState(false);
  const [comparisonError, setComparisonError] = useState("");

  const [activeSection, setActiveSection] = useState("overview");
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [apiOnline, setApiOnline] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  async function loadAnalysisRuns(selectLatest = false) {
    try {
      setAnalysisRunsLoading(true);
      setAnalysisRunsError("");

      const response = await getAnalysisRuns();
      const runs = normalizeArray(response?.runs ?? response);
      setAnalysisRuns(runs);

      if (runs.length === 0) {
        setSelectedRun(null);
        setSelectedRunId("");
        return;
      }

      const currentId = String(selectedRunId || "");
      let target = null;

      if (selectLatest) {
        target = runs[0];
      } else if (currentId) {
        target =
          runs.find(
            (run) =>
              String(getAnalysisRunId(run)) === currentId
          ) || null;
      }

      // Step 5 default: All Runs. Do not silently activate a run on first load.
      if (!target) {
        if (!currentId) {
          setSelectedRun(null);
          return;
        }
        target = runs[0];
      }

      const runId = getAnalysisRunId(target);
      const detail = await getAnalysisRun(runId);
      const normalized = normalizeAnalysisRunDetail(
        detail,
        target
      );

      setSelectedRunId(String(runId || ""));
      setSelectedRun(normalized);
    } catch (err) {
      setAnalysisRunsError(
        err?.message ||
          "Unable to load analysis run history."
      );
    } finally {
      setAnalysisRunsLoading(false);
    }
  }

  async function handleSelectAnalysisRun(runId) {
    if (!runId) return;

    try {
      setSelectedRunId(String(runId));
      setAnalysisRunsLoading(true);
      setAnalysisRunsError("");

      const fallback =
        analysisRuns.find(
          (run) =>
            String(getAnalysisRunId(run)) ===
            String(runId)
        ) || {};

      const detail = await getAnalysisRun(runId);
      const normalized = normalizeAnalysisRunDetail(
        detail,
        fallback
      );

      setSelectedRun(normalized);
    } catch (err) {
      setAnalysisRunsError(
        err?.message ||
          "Unable to load selected analysis run."
      );
    } finally {
      setAnalysisRunsLoading(false);
    }
  }

  async function handleCompareRuns() {
    if (!compareRunAId || !compareRunBId) {
      setComparisonError("Select two analysis runs first.");
      return;
    }

    if (String(compareRunAId) === String(compareRunBId)) {
      setComparisonError("Select two different analysis runs.");
      return;
    }

    try {
      setComparisonLoading(true);
      setComparisonError("");

      const [detailA, detailB] = await Promise.all([
        getAnalysisRun(compareRunAId),
        getAnalysisRun(compareRunBId),
      ]);

      const fallbackA = analysisRuns.find(
        (run) => String(getAnalysisRunId(run)) === String(compareRunAId)
      ) || {};
      const fallbackB = analysisRuns.find(
        (run) => String(getAnalysisRunId(run)) === String(compareRunBId)
      ) || {};

      setCompareRunA(normalizeAnalysisRunDetail(detailA, fallbackA));
      setCompareRunB(normalizeAnalysisRunDetail(detailB, fallbackB));
    } catch (err) {
      setComparisonError(
        err?.message || "Unable to compare the selected analysis runs."
      );
      setCompareRunA(null);
      setCompareRunB(null);
    } finally {
      setComparisonLoading(false);
    }
  }

  function clearRunFilter() {
    setSelectedRunId("");
    setSelectedRun(null);
    setAnalysisRunsError("");
  }

  async function loadDashboard(showSpinner = false) {
    try {
      if (showSpinner) {
        setRefreshing(true);
      }

      setError("");

      const [
        summaryData,
        alertsData,
        incidentsData,
        analyticsData,
      ] = await Promise.all([
        getSummary(),
        getEnrichedAlerts().catch(() => getAlertsFallback()),
        getIncidents(),
        getAnalytics().catch(() => null),
      ]);

      setSummary(summaryData);
      setAlerts(
        normalizeArray(
          alertsData?.alerts ?? alertsData
        )
      );
      setIncidents(
        normalizeArray(
          incidentsData?.incidents ?? incidentsData
        )
      );
      setAnalytics(analyticsData);
      setApiOnline(true);
    } catch (err) {
      setApiOnline(false);
      setError(
        err?.message ||
          "Unable to load dashboard."
      );
    } finally {
      setRefreshing(false);
    }
  }

  async function getAlertsFallback() {
    const response = await import("./services/api");
    return response.getAlerts();
  }

  useEffect(() => {
    loadDashboard();
    loadAnalysisRuns(false);

    const interval = setInterval(() => {
      loadDashboard();
    }, REFRESH_INTERVAL);

    return () => clearInterval(interval);
  }, []);

  const isRunFiltered = Boolean(
    selectedRunId && selectedRun
  );

  const runEvents = normalizeArray(
    selectedRun?.events
  );
  const runAlerts = normalizeArray(
    selectedRun?.alerts
  );
  const runIncidents = normalizeArray(
    selectedRun?.incidents
  );

  const displayedAlerts = isRunFiltered
    ? runAlerts
    : alerts;

  const displayedIncidents = isRunFiltered
    ? runIncidents
    : incidents;

  const displayedSummary = isRunFiltered
    ? {
        ...(summary || {}),
        events_analyzed:
          selectedRun?.events_count ??
          runEvents.length,
        total_events:
          selectedRun?.events_count ??
          runEvents.length,
        total_alerts:
          selectedRun?.alerts_count ??
          runAlerts.length,
        total_incidents:
          selectedRun?.incidents_count ??
          runIncidents.length,
        last_analysis:
          selectedRun?.completed_at ||
          selectedRun?.started_at,
        data_source: `Analysis Run ${getAnalysisRunId(
          selectedRun
        )}`,
      }
    : summary;

  const displayedAnalytics = isRunFiltered
    ? buildRunAnalytics(runAlerts)
    : analytics;

  const lastAnalysis =
    displayedSummary?.last_analysis ||
    displayedSummary?.last_run ||
    displayedSummary?.updated_at;

  return (
    <div className="soc-app">
      <Sidebar
        activeSection={activeSection}
        setActiveSection={setActiveSection}
        user={user}
        mobileOpen={mobileOpen}
        setMobileOpen={setMobileOpen}
        onLogout={onLogout}
      />

      <main className="soc-main">
        <Topbar
          apiOnline={apiOnline}
          user={user}
          onRefresh={async () => {
            await loadDashboard(true);
            await loadAnalysisRuns(false);
          }}
          refreshing={refreshing}
          setMobileOpen={setMobileOpen}
        />

        <div className="dashboard-content">
          <div className="page-header">
            <div>
              <div className="page-eyebrow">
                SECURITY OPERATIONS CENTER
              </div>

              <h1>Threat Monitoring</h1>

              <p>
                Unified security monitoring for authentication activity,
                web attacks, incidents and threat intelligence.
              </p>
            </div>

            <div className="page-actions">
              <button
                className="btn"
                onClick={async () => {
                  await loadDashboard(true);
                  await loadAnalysisRuns(false);
                }}
              >
                <RefreshCw size={14} />
                Refresh Data
              </button>
            </div>
          </div>

          {isRunFiltered && (
            <div
              className="card"
              style={{
                marginBottom: "18px",
                border: "1px solid rgba(59, 130, 246, 0.35)",
                background: "rgba(59, 130, 246, 0.08)",
              }}
            >
              <div
                className="card-body"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "16px",
                  flexWrap: "wrap",
                }}
              >
                <div>
                  <div
                    style={{
                      fontSize: "11px",
                      textTransform: "uppercase",
                      letterSpacing: "0.08em",
                      opacity: 0.65,
                      marginBottom: "5px",
                    }}
                  >
                    Dashboard Filter
                  </div>
                  <strong>
                    Viewing {getAnalysisRunId(selectedRun)}
                  </strong>
                  <div
                    style={{
                      fontSize: "12px",
                      opacity: 0.7,
                      marginTop: "4px",
                    }}
                  >
                    Overview, Analytics, Incidents and Alerts are scoped to this execution.
                  </div>
                </div>

                <button
                  className="btn"
                  onClick={clearRunFilter}
                >
                  <X size={14} />
                  All Runs
                </button>
              </div>
            </div>
          )}

          <HeroPanel
            summary={displayedSummary}
            lastAnalysis={lastAnalysis}
          />

          {error && (
            <div className="error-state dashboard-error">
              {error}
            </div>
          )}

          <OverviewSection
            summary={displayedSummary}
            incidents={displayedIncidents}
            alerts={displayedAlerts}
          />

          <LogIngestionPanel
            onRefresh={async () => {
              await loadDashboard(true);
              await loadAnalysisRuns(true);
            }}
          />

          <AnalysisRunHistorySection
            runs={analysisRuns}
            selectedRun={selectedRun}
            selectedRunId={selectedRunId}
            loading={analysisRunsLoading}
            error={analysisRunsError}
            onSelectRun={handleSelectAnalysisRun}
            onRefresh={() => loadAnalysisRuns(false)}
            onClearRun={clearRunFilter}
          />

          <RunComparisonSection
            runs={analysisRuns}
            runAId={compareRunAId}
            runBId={compareRunBId}
            runA={compareRunA}
            runB={compareRunB}
            loading={comparisonLoading}
            error={comparisonError}
            onChangeA={(value) => {
              setCompareRunAId(value);
              setCompareRunA(null);
              setComparisonError("");
            }}
            onChangeB={(value) => {
              setCompareRunBId(value);
              setCompareRunB(null);
              setComparisonError("");
            }}
            onCompare={handleCompareRuns}
          />

          <AnalyticsSection
            analytics={displayedAnalytics}
          />

          <IncidentsSection
            incidents={displayedIncidents}
            onOpenIncident={setSelectedIncident}
          />

          <IncidentInvestigationSection
            incidents={displayedIncidents}
            onOpenIncident={setSelectedIncident}
          />

          <AlertsSection
            alerts={displayedAlerts}
          />

          <ThreatIntelligenceSection />

          <MitreSection
            alerts={alerts}
          />

          <SocReportsSection
            summary={displayedSummary}
            alerts={displayedAlerts}
            incidents={displayedIncidents}
            events={runEvents}
            selectedRun={selectedRun}
            selectedRunId={isRunFiltered ? selectedRunId : ""}
          />

          <footer className="dashboard-footer">
            <Shield size={14} />
            <span>
              Automated Security Log Analyzer • SOC Dashboard
            </span>
          </footer>
        </div>
      </main>

      {selectedIncident && (
        <IncidentModal
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onRefresh={async () => {
            await loadDashboard(true);
            await loadAnalysisRuns(false);
          }}
        />
      )}
    </div>
  );
}

/* =========================================================
   APP
   ========================================================= */


export default function App() {
  const [authenticated, setAuthenticated] =
    useState(
      isAuthenticated()
    );

  const [user, setUser] =
    useState(
      getSavedUser()
    );

  const [checking, setChecking] =
    useState(true);

  useEffect(() => {
    async function validateSession() {
      if (!getToken()) {
        setAuthenticated(false);
        setChecking(false);
        return;
      }

      try {
        const currentUser =
          await getCurrentUser();

        if (currentUser) {
          setUser(
            currentUser
          );

          setAuthenticated(
            true
          );
        } else {
          setAuthenticated(
            false
          );
        }
      } catch {
        setAuthenticated(
          false
        );
      } finally {
        setChecking(false);
      }
    }

    validateSession();
  }, []);

  function handleLogin(result) {
    const loggedUser =
      result?.user ||
      result;

    setUser(
      loggedUser
    );

    setAuthenticated(
      true
    );
  }

  function handleLogout() {
    logout();

    setUser(null);

    setAuthenticated(
      false
    );
  }

  if (checking) {
    return (
      <div className="loading-screen">
        <div className="loading-logo">
          <Shield size={26} />
        </div>

        <div>
          Loading SOC Dashboard...
        </div>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <LoginScreen
        onLogin={handleLogin}
      />
    );
  }

  return (
    <>
      <Dashboard
        user={user}
        onLogout={
          handleLogout
        }
      />
    </>
  );
}