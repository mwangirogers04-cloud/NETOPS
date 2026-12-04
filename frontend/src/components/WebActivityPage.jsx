import React, { useEffect, useState, useRef, useMemo } from "react";
import {
  Globe,
  Settings,
  Trash2,
  Radar,
  RefreshCw,
  Clock,
  Shield,
  Laptop,
  AlertTriangle,
  CheckCircle2,
  X,
  Film,
  Gamepad2,
  Smartphone,
  ShieldAlert,
  Briefcase,
  Search,
  Ban,
  Check,
  Copy,
  ChevronDown,
  ChevronUp,
  Network,
  Plus,
  Unlock,
} from "lucide-react";

const parseDomainList = (raw) => {
  if (!raw) return [];
  return raw
    .split(/[\s,;]+/)
    .map((d) =>
      d
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, "")
        .split("/")[0]
        .split(":")[0]
        .replace(/^\.+|\.+$/g, "")
    )
    .filter((d) => d && d.includes("."));
};

const domainMatchesList = (domain, list) => {
  if (!domain || !list.length) return false;
  const d = domain.toLowerCase();
  return list.some((entry) => d === entry || d.endsWith(`.${entry}`));
};

export default function WebActivityPage({
  API_URL,
  currentUser,
  getAuthHeaders,
}) {
  const [logs, setLogs] = useState([]);
  const [activeSessions, setActiveSessions] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [policy, setPolicy] = useState(null);
  const [dnsStatus, setDnsStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [violationsOnly, setViolationsOnly] = useState(false);
  const [timeRange, setTimeRange] = useState("1h"); // 'live' (<5m), '15m', '1h', '24h', 'all'
  const [searchQuery, setSearchQuery] = useState("");
  const [showPolicyModal, setShowPolicyModal] = useState(false);
  const [showSetupGuide, setShowSetupGuide] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policyNotice, setPolicyNotice] = useState("");
  const [actionBanner, setActionBanner] = useState(null);
  const [quickBlockInput, setQuickBlockInput] = useState("");
  const [blockingDomain, setBlockingDomain] = useState("");
  const [copiedDns, setCopiedDns] = useState(false);
  const [autoRefreshSecs] = useState(10);
  const [lastRefreshedAt, setLastRefreshedAt] = useState(new Date());
  const [clearingHistory, setClearingHistory] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [viewMode, setViewMode] = useState("grouped"); // 'grouped' | 'flat'
  const [tableMode, setTableMode] = useState("stream"); // 'stream' | 'grouped'
  const [hideNoise, setHideNoise] = useState(true);
  const [activeMinutes, setActiveMinutes] = useState(15);

  const pollInFlightRef = useRef(false);
  const isAdmin =
    currentUser?.role === "admin" || currentUser?.role === "super_admin";

  const customBlockedList = useMemo(
    () => parseDomainList(policy?.custom_blocked_domains),
    [policy?.custom_blocked_domains]
  );

  const showBanner = (text, tone = "success") => {
    setActionBanner({ text, tone });
    setTimeout(() => {
      setActionBanner((prev) => (prev?.text === text ? null : prev));
    }, 4000);
  };

  // Fetch live DNS resolver & passive sniffer status
  const fetchDnsStatus = async () => {
    try {
      const res = await fetch(`${API_URL}/web-activity/dns-status`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setDnsStatus(data);
      }
    } catch (err) {
      console.error("Error fetching DNS monitoring status:", err);
    }
  };

  // Fetch active sessions (devices communicating in the last N minutes)
  const fetchActiveSessions = async (mins = activeMinutes) => {
    try {
      const m = mins || activeMinutes || 15;
      const res = await fetch(
        `${API_URL}/web-activity/active-sessions?minutes=${m}`,
        { headers: getAuthHeaders() }
      );
      if (res.ok) {
        const data = await res.json();
        setActiveSessions(data);
      }
    } catch (err) {
      console.error("Error fetching active web sessions:", err);
    }
  };

  // Fetch activity logs with time filter
  const fetchLogs = async () => {
    try {
      let url = `${API_URL}/web-activity/logs?limit=200`;
      if (timeRange === "live") {
        url += "&minutes=5";
      } else if (timeRange === "15m") {
        url += "&minutes=15";
      } else if (timeRange === "1h") {
        url += "&minutes=60";
      } else if (timeRange === "24h") {
        url += "&minutes=1440";
      }

      if (categoryFilter !== "all") {
        url += `&category=${encodeURIComponent(categoryFilter)}`;
      }
      if (violationsOnly) {
        url += "&violations_only=true";
      }
      const res = await fetch(url, { headers: getAuthHeaders() });
      if (res.ok) {
        const data = await res.json();
        setLogs(data);
      }
    } catch (err) {
      console.error("Error fetching web activity logs:", err);
    }
  };

  // Fetch summary analytics
  const fetchAnalytics = async () => {
    try {
      const res = await fetch(`${API_URL}/web-activity/analytics?hours=24`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setAnalytics(data);
      }
    } catch (err) {
      console.error("Error fetching web analytics:", err);
    }
  };

  // Fetch policy
  const fetchPolicy = async () => {
    try {
      const res = await fetch(`${API_URL}/web-activity/policy`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setPolicy(data);
      }
    } catch (err) {
      console.error("Error fetching web policy:", err);
    }
  };

  const loadAll = async () => {
    setRefreshing(true);
    try {
      await Promise.all([
        fetchActiveSessions(),
        fetchLogs(),
        fetchAnalytics(),
        fetchPolicy(),
        fetchDnsStatus(),
      ]);
      setLastRefreshedAt(new Date());
    } catch (err) {
      console.error("Error loading web activity data:", err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, [categoryFilter, violationsOnly, timeRange]);

  // Smart auto-refresh: skips when tab is hidden or previous request still in flight
  useEffect(() => {
    if (autoRefreshSecs <= 0) return;
    const interval = setInterval(async () => {
      if (document.hidden || pollInFlightRef.current) return;
      pollInFlightRef.current = true;
      try {
        await Promise.all([
          fetchActiveSessions(activeMinutes),
          fetchLogs(),
          fetchAnalytics(),
          fetchDnsStatus(),
        ]);
        setLastRefreshedAt(new Date());
      } finally {
        pollInFlightRef.current = false;
      }
    }, autoRefreshSecs * 1000);
    return () => clearInterval(interval);
  }, [autoRefreshSecs, categoryFilter, violationsOnly, timeRange, activeMinutes]);

  // Scan all connected endpoints for browsing and DNS activity
  const handleScanWebActivity = async () => {
    setScanning(true);
    try {
      const res = await fetch(`${API_URL}/web-activity/trigger-scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
      });
      await Promise.all([
        fetchActiveSessions(activeMinutes),
        fetchLogs(),
        fetchAnalytics(),
        fetchDnsStatus(),
      ]);
      setLastRefreshedAt(new Date());
      if (res.ok) {
        const data = await res.json();
        showBanner(data.message || "Network browsing scan completed.", "success");
      }
    } catch (err) {
      console.error("Error triggering web activity scan:", err);
      showBanner("Scan failed. Check backend connectivity.", "error");
    } finally {
      setScanning(false);
    }
  };

  // Quick 1-click block or unblock a domain
  const handleToggleBlockDomain = async (domain, currentlyBlocked) => {
    const clean = (domain || "").trim().toLowerCase();
    if (!clean) return;
    if (!isAdmin) {
      showBanner("Administrator privileges are required to block domains.", "error");
      return;
    }
    setBlockingDomain(clean);
    try {
      const endpoint = currentlyBlocked
        ? `${API_URL}/web-activity/unblock-domain`
        : `${API_URL}/web-activity/block-domain`;
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify({ domain: clean }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setPolicy((prev) =>
          prev
            ? {
                ...prev,
                custom_blocked_domains: data.custom_blocked_domains ?? prev.custom_blocked_domains,
                custom_allowed_domains: data.custom_allowed_domains ?? prev.custom_allowed_domains,
              }
            : prev
        );
        setQuickBlockInput("");
        showBanner(
          data.message ||
            (currentlyBlocked
              ? `Unblocked ${clean}.`
              : `Blocked ${clean} across NETOPS DNS policy.`),
          "success"
        );
        fetchDnsStatus();
      } else {
        showBanner(data.detail || "Failed to update domain block rule.", "error");
      }
    } catch (err) {
      showBanner(`Error updating blocklist: ${err.message}`, "error");
    } finally {
      setBlockingDomain("");
    }
  };

  // Save Policy
  const handleSavePolicy = async () => {
    if (!policy) return;
    setSavingPolicy(true);
    setPolicyNotice("");
    try {
      const res = await fetch(`${API_URL}/web-activity/policy`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify({
          block_streaming_work_hours: policy.block_streaming_work_hours,
          block_gaming_work_hours: policy.block_gaming_work_hours,
          block_social_media_work_hours: policy.block_social_media_work_hours,
          block_adult_always: policy.block_adult_always,
          enforce_schedule: policy.enforce_schedule,
          custom_blocked_domains: policy.custom_blocked_domains || "",
          custom_allowed_domains: policy.custom_allowed_domains || "",
          sniffer_enabled: policy.sniffer_enabled,
        }),
      });
      if (res.ok) {
        const updated = await res.json();
        setPolicy(updated);
        fetchDnsStatus();
        setPolicyNotice("Institution Web Filtering Policy updated and enforced immediately!");
        setTimeout(() => setPolicyNotice(""), 3500);
      } else {
        const errData = await res.json().catch(() => ({}));
        setPolicyNotice(errData.detail || "Failed to save policy (admin required).");
      }
    } catch (err) {
      setPolicyNotice(`Error: ${err.message}`);
    } finally {
      setSavingPolicy(false);
    }
  };

  // Clear history
  const handleClearHistory = async () => {
    if (
      !window.confirm(
        "Clear all historical web activity logs? Live active connections will continue being monitored in real time."
      )
    ) {
      return;
    }
    setClearingHistory(true);
    try {
      const res = await fetch(`${API_URL}/web-activity/logs`, {
        method: "DELETE",
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        await loadAll();
        showBanner("Historical web activity logs cleared.", "success");
      } else {
        showBanner("Failed to clear logs. Ensure you have administrator permissions.", "error");
      }
    } catch (err) {
      showBanner(`Error clearing history: ${err.message}`, "error");
    } finally {
      setClearingHistory(false);
    }
  };

  const handleCopyDnsIp = async (ip) => {
    if (!ip) return;
    try {
      await navigator.clipboard.writeText(ip);
      setCopiedDns(true);
      setTimeout(() => setCopiedDns(false), 2000);
    } catch {
      showBanner(`DNS Server IP: ${ip}`, "success");
    }
  };

  const formatTimestamp = (ts) => {
    if (!ts) return "—";
    const dt = new Date(ts.endsWith("Z") ? ts : `${ts}Z`);
    if (Number.isNaN(dt.getTime())) return ts;
    return dt.toLocaleString([], {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  };

  // Domains representing background OS pings and internal API telemetry
  const isSystemNoise = (domain) => {
    if (!domain) return false;
    const d = domain.toLowerCase();
    const noiseList = [
      "msftncsi.com",
      "msftconnecttest.com",
      "api.netops.co.ke",
      "connectivitycheck.gstatic.com",
      "detectportal.firefox.com",
      "dns.msftncsi.com",
      "ipv6.msftncsi.com",
      "ipv6.msftconnecttest.com",
      "ctldl.windowsupdate.com",
      "windowsupdate.com",
      "dns.google",
      "cloudflare-dns.com",
      "one.one.one.one",
      "safebrowsing.googleapis.com",
      "ohttp-relay-safebrowsing-chrome.google.fastly-edge.com",
      "mozilla-ohttp.fastly-edge.com",
      "ads.mozilla.org",
      "firefox.settings.services.mozilla.com",
      "push.services.mozilla.com",
      "nexusrules.officeapps.live.com",
      "daily-cloudcode-pa.googleapis.com",
      "aicode.googleapis.com",
      "notifications-pa.googleapis.com",
      "beacons.gcp.gvt2.com",
      "array514.prod.do.dsp.mp.microsoft.com",
      "clarity.ms",
      "rubiconproject.com",
      "tribalfusion.com",
      "blismedia.com",
      "yellowblue.io",
      "adition.com",
      "media.net",
      "yieldmo.com",
      "contextweb.com",
      "kargo.com",
      "appsflyersdk.com",
      "app-measurement.com",
      "braze.com",
      "posthog.consumer.worldcoin.org",
      "toolsforhumanity.com",
      "lokalise.co",
      "doubleclick.net",
      "google-analytics.com",
      "googletagmanager.com",
      "use-application-dns.net",
      "mask.icloud.com",
      "mask-h2.icloud.com",
    ];
    return noiseList.some((n) => d === n || d.endsWith(`.${n}`));
  };

  // Filter logs by search query, category, and optional background noise
  const filteredLogs = useMemo(
    () =>
      logs.filter((log) => {
        if (hideNoise && isSystemNoise(log.domain) && !searchQuery) {
          return false;
        }
        if (!searchQuery) return true;
        const q = searchQuery.toLowerCase().trim();
        return (
          (log.domain || "").toLowerCase().includes(q) ||
          (log.hostname || "").toLowerCase().includes(q) ||
          (log.ip_address || "").toLowerCase().includes(q) ||
          (log.category || "").toLowerCase().includes(q) ||
          (log.action || "").toLowerCase().includes(q)
        );
      }),
    [logs, hideNoise, searchQuery]
  );

  // Group filtered logs by machine for consolidated table viewing
  const groupedMachineLogs = useMemo(
    () =>
      Object.values(
        filteredLogs.reduce((acc, log) => {
          const key = log.ip_address || log.hostname || "unknown";
          if (!acc[key]) {
            acc[key] = {
              ip_address: log.ip_address,
              hostname: log.hostname || log.ip_address,
              mac_address: log.mac_address,
              lastActive: log.timestamp,
              hasViolation: log.is_violation,
              blockedCount: 0,
              totalHits: 0,
              sites: {},
            };
          }
          acc[key].totalHits += log.hit_count || 1;
          if (log.is_violation) acc[key].hasViolation = true;
          if (log.action === "blocked") acc[key].blockedCount += log.hit_count || 1;
          if (new Date(log.timestamp) > new Date(acc[key].lastActive)) {
            acc[key].lastActive = log.timestamp;
          }
          if (!acc[key].sites[log.domain]) {
            acc[key].sites[log.domain] = {
              domain: log.domain,
              category: log.category,
              is_violation: log.is_violation,
              action: log.action,
              protocol: log.protocol,
              hit_count: log.hit_count || 1,
              last_timestamp: log.timestamp,
            };
          } else {
            acc[key].sites[log.domain].hit_count += log.hit_count || 1;
            if (log.is_violation) acc[key].sites[log.domain].is_violation = true;
            if (log.action === "blocked") acc[key].sites[log.domain].action = "blocked";
            if (
              new Date(log.timestamp) >
              new Date(acc[key].sites[log.domain].last_timestamp)
            ) {
              acc[key].sites[log.domain].last_timestamp = log.timestamp;
            }
          }
          return acc;
        }, {})
      ).sort((a, b) => new Date(b.lastActive) - new Date(a.lastActive)),
    [filteredLogs]
  );

  const getCategoryBadge = (cat) => {
    switch (cat) {
      case "streaming":
        return {
          label: "Streaming",
          Icon: Film,
          bg: "rgba(239, 68, 68, 0.14)",
          color: "#ef4444",
          border: "rgba(239, 68, 68, 0.35)",
        };
      case "gaming":
        return {
          label: "Gaming",
          Icon: Gamepad2,
          bg: "rgba(168, 85, 247, 0.14)",
          color: "#9333ea",
          border: "rgba(168, 85, 247, 0.35)",
        };
      case "social_media":
        return {
          label: "Social Media",
          Icon: Smartphone,
          bg: "rgba(59, 130, 246, 0.14)",
          color: "#2563eb",
          border: "rgba(59, 130, 246, 0.35)",
        };
      case "gambling_adult":
        return {
          label: "High Risk / Adult",
          Icon: ShieldAlert,
          bg: "rgba(220, 38, 38, 0.2)",
          color: "#dc2626",
          border: "rgba(220, 38, 38, 0.55)",
        };
      case "productivity":
        return {
          label: "Productivity",
          Icon: Briefcase,
          bg: "rgba(16, 185, 129, 0.14)",
          color: "#059669",
          border: "rgba(16, 185, 129, 0.35)",
        };
      default:
        return {
          label: "General Web",
          Icon: Globe,
          bg: "rgba(100, 116, 139, 0.12)",
          color: "var(--text-muted)",
          border: "var(--border-strong)",
        };
    }
  };

  const dnsServerInfo = dnsStatus?.dns_server || {};
  const snifferInfo = dnsStatus?.sniffer || {};
  const setupGuide = dnsStatus?.setup_guide || {};
  const displayDnsIp =
    dnsServerInfo.recommended_dns_ip || setupGuide.display_dns_ip || "192.168.0.111";

  return (
    <div
      style={{
        padding: "20px 24px",
        color: "var(--text-primary)",
        maxWidth: "1400px",
        margin: "0 auto",
      }}
    >
      <style>{`
        @keyframes spinSlow {
          0% { transform: rotate(0deg); }
          100% { transform: rotate(360deg); }
        }
        @keyframes pulseDot {
          0% { transform: scale(0.95); opacity: 0.75; }
          50% { transform: scale(1.2); opacity: 1; }
          100% { transform: scale(0.95); opacity: 0.75; }
        }
        .spin-active {
          animation: spinSlow 0.8s linear infinite;
        }
        .live-dot {
          animation: pulseDot 2s infinite ease-in-out;
        }
      `}</style>

      {/* Header */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          marginBottom: "16px",
          flexWrap: "wrap",
          gap: "12px",
        }}
      >
        <div>
          <h1
            style={{
              fontSize: "22px",
              fontWeight: "800",
              color: "var(--text-primary)",
              margin: "0 0 4px 0",
              display: "flex",
              alignItems: "center",
              gap: "8px",
            }}
          >
            <Globe size={22} color="var(--accent)" />
            <span>Network-Wide Web Activity Monitor</span>
          </h1>
          <p style={{ margin: 0, fontSize: "13px", color: "var(--text-muted)" }}>
            Zero-agent visibility into websites, streaming, gaming, and unwanted sites accessed by any device on your company network.
          </p>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "6px",
              fontSize: "12px",
              color: "var(--text-muted)",
              background: "var(--bg-surface)",
              border: "1px solid var(--border-strong)",
              padding: "6px 12px",
              borderRadius: "8px",
            }}
          >
            <span
              style={{
                display: "inline-block",
                width: "8px",
                height: "8px",
                borderRadius: "50%",
                background: "#10b981",
              }}
              className="live-dot"
            />
            <span>
              Updated:{" "}
              <strong style={{ color: "var(--text-primary)" }}>
                {lastRefreshedAt.toLocaleTimeString([], {
                  hour: "2-digit",
                  minute: "2-digit",
                  second: "2-digit",
                })}
              </strong>
            </span>
          </div>

          <button
            type="button"
            className="secondary-button"
            onClick={() => setShowPolicyModal(true)}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              fontSize: "12px",
              padding: "7px 14px",
            }}
          >
            <Settings size={13} /> Policy & Blocklist
          </button>

          {isAdmin && (
            <button
              type="button"
              className="secondary-button"
              onClick={handleClearHistory}
              disabled={clearingHistory}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                fontSize: "12px",
                padding: "7px 12px",
              }}
              title="Clear historical logs"
            >
              <Trash2 size={13} /> Clear History
            </button>
          )}

          <button
            type="button"
            className="primary-button"
            onClick={handleScanWebActivity}
            disabled={scanning}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "7px",
              fontSize: "12px",
              fontWeight: "700",
              padding: "7px 14px",
              background: scanning ? "#0369a1" : "linear-gradient(135deg, #0284c7, #0369a1)",
              borderColor: "#0284c7",
              cursor: scanning ? "not-allowed" : "pointer",
            }}
            title="Poll router devices and refresh active browsing sessions"
          >
            <span style={{ display: "inline-flex" }} className={scanning ? "spin-active" : ""}>
              {scanning ? <RefreshCw size={14} /> : <Radar size={14} />}
            </span>
            {scanning ? "Scanning..." : "Scan Network"}
          </button>

          <button
            type="button"
            className="primary-button"
            onClick={loadAll}
            disabled={refreshing}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "7px",
              fontSize: "12px",
              fontWeight: "700",
              padding: "7px 14px",
            }}
          >
            <span style={{ display: "inline-flex" }} className={refreshing ? "spin-active" : ""}>
              <RefreshCw size={14} />
            </span>
            {refreshing ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* Transient Feedback Banner */}
      {actionBanner && (
        <div
          style={{
            marginBottom: "14px",
            padding: "10px 14px",
            borderRadius: "8px",
            fontSize: "12px",
            fontWeight: "600",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "10px",
            background:
              actionBanner.tone === "error"
                ? "rgba(239, 68, 68, 0.12)"
                : "rgba(16, 185, 129, 0.12)",
            border:
              actionBanner.tone === "error"
                ? "1px solid rgba(239, 68, 68, 0.4)"
                : "1px solid rgba(16, 185, 129, 0.4)",
            color: actionBanner.tone === "error" ? "#ef4444" : "#059669",
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
            {actionBanner.tone === "error" ? (
              <AlertTriangle size={15} />
            ) : (
              <CheckCircle2 size={15} />
            )}
            {actionBanner.text}
          </span>
          <button
            type="button"
            onClick={() => setActionBanner(null)}
            style={{
              background: "none",
              border: "none",
              color: "inherit",
              cursor: "pointer",
              padding: 0,
              display: "inline-flex",
            }}
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* Zero-Agent Network Monitoring Status & Quick Block Bar */}
      <div
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border)",
          borderRadius: "10px",
          padding: "14px 16px",
          marginBottom: "18px",
          boxShadow: "var(--shadow-sm)",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "12px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                fontSize: "12px",
                fontWeight: "700",
                padding: "4px 10px",
                borderRadius: "999px",
                background: dnsServerInfo.running
                  ? "rgba(16, 185, 129, 0.14)"
                  : dnsServerInfo.cloud_mode
                  ? "var(--accent-soft)"
                  : "rgba(245, 158, 11, 0.14)",
                color: dnsServerInfo.running
                  ? "#059669"
                  : dnsServerInfo.cloud_mode
                  ? "var(--accent-text)"
                  : "#d97706",
                border: dnsServerInfo.running
                  ? "1px solid rgba(16, 185, 129, 0.35)"
                  : dnsServerInfo.cloud_mode
                  ? "1px solid var(--accent-border)"
                  : "1px solid rgba(245, 158, 11, 0.35)",
              }}
            >
              <Network size={13} />
              {dnsServerInfo.running
                ? `NETOPS DNS Active: ${displayDnsIp}:53`
                : dnsServerInfo.cloud_mode
                ? "Cloud Console • Synced from Local LAN Server"
                : `NETOPS DNS Standby (${displayDnsIp}:53)`}
            </span>

            {!dnsServerInfo.cloud_mode && (
              <button
                type="button"
                onClick={() => handleCopyDnsIp(displayDnsIp)}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "5px",
                  fontSize: "11px",
                  fontWeight: "600",
                  padding: "4px 9px",
                  borderRadius: "6px",
                  border: "1px solid var(--border-strong)",
                  background: "var(--bg-subtle)",
                  color: "var(--text-secondary)",
                  cursor: "pointer",
                }}
                title="Copy NETOPS DNS IP for your router DHCP settings"
              >
                {copiedDns ? <Check size={12} color="#10b981" /> : <Copy size={12} />}
                {copiedDns ? "Copied DNS IP" : `Copy ${displayDnsIp}`}
              </button>
            )}

            <span
              style={{
                fontSize: "11px",
                color: "var(--text-muted)",
                display: "inline-flex",
                alignItems: "center",
                gap: "10px",
                flexWrap: "wrap",
              }}
            >
              <span>
                DNS Sniffer:{" "}
                <strong style={{ color: snifferInfo.sniffer_running ? "#059669" : "var(--text-secondary)" }}>
                  {snifferInfo.sniffer_running ? "Active" : dnsServerInfo.cloud_mode ? "Local Agent" : "Idle"}
                </strong>
              </span>
              <span>•</span>
              <span>
                TLS SNI:{" "}
                <strong style={{ color: snifferInfo.sni_running ? "#059669" : "var(--text-secondary)" }}>
                  {snifferInfo.sni_running ? "Active" : dnsServerInfo.cloud_mode ? "Local Agent" : "SPAN/Gateway"}
                </strong>
              </span>
              {dnsServerInfo.running && (
                <>
                  <span>•</span>
                  <span>
                    Served: <strong style={{ color: "var(--text-primary)" }}>{dnsServerInfo.queries_served ?? 0}</strong>
                  </span>
                  <span>•</span>
                  <span>
                    Blocked:{" "}
                    <strong style={{ color: "#ef4444" }}>{dnsServerInfo.queries_blocked ?? 0}</strong>
                  </span>
                  <span>•</span>
                  <span>
                    LAN Clients:{" "}
                    <strong style={{ color: "var(--text-primary)" }}>
                      {dnsServerInfo.unique_clients_seen ?? 0}
                    </strong>
                  </span>
                </>
              )}
            </span>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            {isAdmin && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (quickBlockInput.trim()) {
                    handleToggleBlockDomain(quickBlockInput.trim(), false);
                  }
                }}
                style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
              >
                <input
                  type="text"
                  placeholder="Block domain (e.g. betika.com)"
                  value={quickBlockInput}
                  onChange={(e) => setQuickBlockInput(e.target.value)}
                  style={{
                    fontSize: "12px",
                    padding: "5px 10px",
                    width: "210px",
                    background: "var(--input-bg)",
                    border: "1px solid var(--border-strong)",
                    color: "var(--text-primary)",
                    borderRadius: "6px",
                  }}
                />
                <button
                  type="submit"
                  disabled={!quickBlockInput.trim() || Boolean(blockingDomain)}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "5px",
                    fontSize: "12px",
                    fontWeight: "700",
                    padding: "5px 11px",
                    borderRadius: "6px",
                    border: "1px solid #dc2626",
                    background: "#dc2626",
                    color: "#ffffff",
                    cursor: !quickBlockInput.trim() ? "not-allowed" : "pointer",
                    opacity: !quickBlockInput.trim() ? 0.6 : 1,
                  }}
                >
                  <Plus size={13} /> Block Site
                </button>
              </form>
            )}

            <button
              type="button"
              onClick={() => setShowSetupGuide((prev) => !prev)}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "5px",
                fontSize: "12px",
                fontWeight: "600",
                padding: "5px 10px",
                borderRadius: "6px",
                border: "1px solid var(--accent-border)",
                background: "var(--accent-soft)",
                color: "var(--accent-text)",
                cursor: "pointer",
              }}
            >
              <Shield size={13} />
              Zero-Agent Router Setup
              {showSetupGuide ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            </button>
          </div>
        </div>

        {showSetupGuide && (
          <div
            style={{
              marginTop: "14px",
              paddingTop: "14px",
              borderTop: "1px solid var(--border)",
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
              gap: "14px",
            }}
          >
            <div
              style={{
                background: "var(--bg-subtle)",
                border: "1px solid var(--border)",
                borderRadius: "8px",
                padding: "12px 14px",
              }}
            >
              <div
                style={{
                  fontSize: "13px",
                  fontWeight: "700",
                  color: "var(--text-primary)",
                  marginBottom: "8px",
                  display: "flex",
                  alignItems: "center",
                  gap: "6px",
                }}
              >
                <Network size={14} color="var(--accent)" />
                Recommended: Router DHCP DNS (Zero Software on User PCs)
              </div>
              <ol
                style={{
                  margin: 0,
                  paddingLeft: "18px",
                  fontSize: "12px",
                  color: "var(--text-secondary)",
                  lineHeight: 1.65,
                }}
              >
                {(setupGuide.steps && setupGuide.steps.length > 0
                  ? setupGuide.steps
                  : [
                      "Log into your company router admin panel (e.g. http://192.168.0.1).",
                      `Open DHCP / LAN Settings and set Primary DNS Server to ${displayDnsIp} (leave Secondary DNS blank or set to ${displayDnsIp}).`,
                      "Save settings. Every computer and smartphone joining the Wi-Fi or LAN will automatically appear here and obey blocked-site rules with nothing installed on user devices.",
                    ]
                ).map((step, idx) => (
                  <li key={idx} style={{ marginBottom: "4px" }}>
                    {step}
                  </li>
                ))}
              </ol>
            </div>

            <div
              style={{
                background: "var(--bg-subtle)",
                border: "1px solid var(--border)",
                borderRadius: "8px",
                padding: "12px 14px",
                display: "flex",
                flexDirection: "column",
                gap: "8px",
              }}
            >
              <div
                style={{
                  fontSize: "13px",
                  fontWeight: "700",
                  color: "var(--text-primary)",
                  display: "flex",
                  alignItems: "center",
                  gap: "6px",
                }}
              >
                <Shield size={14} color="#059669" />
                Active Policy Summary & Additional Capture Modes
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-secondary)", lineHeight: 1.6 }}>
                <div>
                  • <strong>Active Blocklist:</strong> {customBlockedList.length} custom domain
                  {customBlockedList.length === 1 ? "" : "s"} blocked 24/7
                  {customBlockedList.length > 0 && (
                    <span style={{ color: "var(--text-muted)" }}>
                      {" "}
                      ({customBlockedList.slice(0, 5).join(", ")}
                      {customBlockedList.length > 5 ? "…" : ""})
                    </span>
                  )}
                </div>
                <div>
                  • <strong>Schedule Mode:</strong>{" "}
                  {policy?.enforce_schedule !== false
                    ? "Category blocks active Mon–Fri 08:00–17:00 EAT (Adult/Gambling & Custom Blocklist 24/7)"
                    : "Category blocks enforced 24/7"}
                </div>
                <div>
                  • <strong>Switch Port Mirroring (SPAN):</strong> Mirror the router uplink port to this NETOPS host to inspect HTTPS TLS SNI & HTTP Host headers passively without decrypting traffic.
                </div>
                <div>
                  • <strong>Router Syslog Ingestion:</strong> Forward MikroTik, Sophos, OpenWrt, or pfSense DNS logs to{" "}
                  <code
                    style={{
                      fontSize: "11px",
                      padding: "1px 5px",
                      borderRadius: "4px",
                      background: "var(--bg-muted)",
                    }}
                  >
                    POST /web-activity/syslog-ingest
                  </code>
                  .
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Live Active Connections Card */}
      {(() => {
        const groupedDevices = activeSessions.reduce((acc, s) => {
          const key = s.ip_address || s.hostname || "unknown";
          if (!acc[key]) {
            acc[key] = {
              ip_address: s.ip_address,
              hostname: s.hostname || s.ip_address,
              mac_address: s.mac_address,
              device_id: s.device_id,
              status: s.status,
              minSecondsAgo: s.seconds_ago !== undefined ? s.seconds_ago : 9999,
              hasViolation: s.is_violation,
              sitesMap: {},
            };
          }
          if (s.seconds_ago !== undefined && s.seconds_ago < acc[key].minSecondsAgo) {
            acc[key].minSecondsAgo = s.seconds_ago;
            acc[key].status = s.status;
          }
          if (s.is_violation) {
            acc[key].hasViolation = true;
          }
          if (s.domain && s.domain !== "__idle__" && (!hideNoise || !isSystemNoise(s.domain))) {
            if (!acc[key].sitesMap[s.domain]) {
              acc[key].sitesMap[s.domain] = { ...s, count: s.hit_count || 1 };
            } else {
              acc[key].sitesMap[s.domain].count += s.hit_count || 1;
              if (s.action === "blocked") {
                acc[key].sitesMap[s.domain].action = "blocked";
              }
              if (s.seconds_ago < acc[key].sitesMap[s.domain].seconds_ago) {
                acc[key].sitesMap[s.domain].seconds_ago = s.seconds_ago;
                acc[key].sitesMap[s.domain].status = s.status;
              }
            }
          }
          return acc;
        }, {});

        const deviceList = Object.values(groupedDevices)
          .map((dev) => ({
            ...dev,
            sites: Object.values(dev.sitesMap).sort((a, b) => a.seconds_ago - b.seconds_ago),
          }))
          .sort((a, b) => a.minSecondsAgo - b.minSecondsAgo);

        const displayedDevices = deviceList
          .map((dev) => {
            const q = searchQuery.toLowerCase().trim();
            const devMatches =
              !q ||
              (dev.hostname || "").toLowerCase().includes(q) ||
              (dev.ip_address || "").toLowerCase().includes(q) ||
              (dev.mac_address || "").toLowerCase().includes(q);

            const filteredSites = dev.sites.filter((site) => {
              if (categoryFilter !== "all" && site.category !== categoryFilter) return false;
              if (violationsOnly && !site.is_violation) return false;
              if (!q || devMatches) return true;
              return (site.domain || "").toLowerCase().includes(q);
            });

            if (
              (categoryFilter !== "all" || violationsOnly || (q && !devMatches)) &&
              filteredSites.length === 0
            ) {
              return null;
            }

            return {
              ...dev,
              sites: filteredSites,
            };
          })
          .filter(Boolean);

        const visibleActiveSitesCount = displayedDevices.reduce(
          (sum, d) => sum + d.sites.length,
          0
        );
        const visibleSessions = activeSessions.filter((s) => {
          if (!s.domain || s.domain === "__idle__") return false;
          if (hideNoise && isSystemNoise(s.domain)) return false;
          if (categoryFilter !== "all" && s.category !== categoryFilter) return false;
          if (violationsOnly && !s.is_violation) return false;
          if (searchQuery) {
            const q = searchQuery.toLowerCase().trim();
            const match =
              (s.domain || "").toLowerCase().includes(q) ||
              (s.hostname || "").toLowerCase().includes(q) ||
              (s.ip_address || "").toLowerCase().includes(q);
            if (!match) return false;
          }
          return true;
        });

        return (
          <div
            style={{
              background: "var(--bg-surface)",
              border: "1px solid var(--border)",
              borderRadius: "10px",
              padding: "16px",
              marginBottom: "20px",
              boxShadow: "var(--shadow-sm)",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: "14px",
                flexWrap: "wrap",
                gap: "10px",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                <span
                  style={{
                    display: "inline-block",
                    width: "10px",
                    height: "10px",
                    borderRadius: "50%",
                    background: "#10b981",
                  }}
                  className="live-dot"
                />
                <span style={{ fontSize: "15px", fontWeight: "700", color: "var(--text-primary)" }}>
                  Connected Devices & Live Browsing
                </span>
                <span
                  style={{
                    background: "rgba(16, 185, 129, 0.14)",
                    color: "#059669",
                    border: "1px solid rgba(16, 185, 129, 0.35)",
                    borderRadius: "12px",
                    padding: "2px 9px",
                    fontSize: "11px",
                    fontWeight: "700",
                  }}
                >
                  {deviceList.length} device{deviceList.length === 1 ? "" : "s"} •{" "}
                  {visibleActiveSitesCount} active site{visibleActiveSitesCount === 1 ? "" : "s"}
                </span>
              </div>

              {/* Search, Window, Noise, View Controls */}
              <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                <div style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
                  <Search
                    size={13}
                    style={{
                      position: "absolute",
                      left: "9px",
                      color: "var(--text-muted)",
                      pointerEvents: "none",
                    }}
                  />
                  <input
                    type="text"
                    placeholder="Search device, IP, site..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    style={{
                      fontSize: "12px",
                      padding: "5px 26px 5px 28px",
                      width: "200px",
                      background: "var(--input-bg)",
                      border: "1px solid var(--border-strong)",
                      color: "var(--text-primary)",
                      borderRadius: "6px",
                    }}
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      onClick={() => setSearchQuery("")}
                      style={{
                        position: "absolute",
                        right: "6px",
                        background: "none",
                        border: "none",
                        color: "var(--text-muted)",
                        cursor: "pointer",
                        padding: 0,
                        display: "inline-flex",
                      }}
                      title="Clear search"
                    >
                      <X size={13} />
                    </button>
                  )}
                </div>

                {/* Live Session Time Window */}
                <div
                  style={{
                    display: "flex",
                    background: "var(--bg-subtle)",
                    padding: "2px",
                    borderRadius: "6px",
                    border: "1px solid var(--border-strong)",
                    gap: "2px",
                  }}
                >
                  {[
                    { m: 5, label: "5m", activeBg: "#10b981" },
                    { m: 15, label: "15m", activeBg: "#2563eb" },
                    { m: 60, label: "1h", activeBg: "#2563eb" },
                  ].map((opt) => (
                    <button
                      key={opt.m}
                      type="button"
                      onClick={() => {
                        setActiveMinutes(opt.m);
                        fetchActiveSessions(opt.m);
                      }}
                      style={{
                        background: activeMinutes === opt.m ? opt.activeBg : "transparent",
                        color: activeMinutes === opt.m ? "#ffffff" : "var(--text-muted)",
                        border: "none",
                        borderRadius: "4px",
                        padding: "4px 8px",
                        fontSize: "11px",
                        cursor: "pointer",
                        fontWeight: activeMinutes === opt.m ? "700" : "600",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "4px",
                      }}
                    >
                      <Clock size={11} /> {opt.label}
                    </button>
                  ))}
                </div>

                {/* Hide OS Noise */}
                <label
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "6px",
                    fontSize: "12px",
                    color: hideNoise ? "var(--accent-text)" : "var(--text-muted)",
                    cursor: "pointer",
                    userSelect: "none",
                    fontWeight: "600",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={hideNoise}
                    onChange={(e) => setHideNoise(e.target.checked)}
                    style={{ cursor: "pointer", accentColor: "var(--accent)" }}
                  />
                  <Shield size={12} /> Hide OS Noise
                </label>

                {/* View Mode */}
                <div
                  style={{
                    display: "flex",
                    background: "var(--bg-subtle)",
                    padding: "2px",
                    borderRadius: "6px",
                    border: "1px solid var(--border-strong)",
                  }}
                >
                  <button
                    type="button"
                    onClick={() => setViewMode("grouped")}
                    style={{
                      background: viewMode === "grouped" ? "var(--accent)" : "transparent",
                      color: viewMode === "grouped" ? "#ffffff" : "var(--text-muted)",
                      border: "none",
                      borderRadius: "4px",
                      padding: "4px 10px",
                      fontSize: "11px",
                      cursor: "pointer",
                      fontWeight: viewMode === "grouped" ? "700" : "600",
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "4px",
                    }}
                  >
                    <Laptop size={12} /> By Device
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode("flat")}
                    style={{
                      background: viewMode === "flat" ? "var(--accent)" : "transparent",
                      color: viewMode === "flat" ? "#ffffff" : "var(--text-muted)",
                      border: "none",
                      borderRadius: "4px",
                      padding: "4px 10px",
                      fontSize: "11px",
                      cursor: "pointer",
                      fontWeight: viewMode === "flat" ? "700" : "600",
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "4px",
                    }}
                  >
                    <Globe size={12} /> Individual Sites
                  </button>
                </div>
              </div>
            </div>

            {/* Category Filter Pills */}
            <div
              style={{
                display: "flex",
                gap: "6px",
                alignItems: "center",
                marginBottom: "14px",
                flexWrap: "wrap",
              }}
            >
              <span
                style={{
                  fontSize: "11px",
                  color: "var(--text-muted)",
                  fontWeight: "700",
                  marginRight: "2px",
                }}
              >
                FILTER:
              </span>
              {[
                { key: "all", label: "All Activity", Icon: null, activeBg: "#2563eb", activeColor: "#ffffff", activeBorder: "#2563eb" },
                { key: "streaming", label: "Streaming", Icon: Film, activeBg: "rgba(239,68,68,0.16)", activeColor: "#ef4444", activeBorder: "#ef4444" },
                { key: "gaming", label: "Gaming", Icon: Gamepad2, activeBg: "rgba(168,85,247,0.16)", activeColor: "#9333ea", activeBorder: "#9333ea" },
                { key: "social_media", label: "Social Media", Icon: Smartphone, activeBg: "rgba(59,130,246,0.16)", activeColor: "#2563eb", activeBorder: "#3b82f6" },
                { key: "gambling_adult", label: "Gambling / Adult", Icon: ShieldAlert, activeBg: "rgba(220,38,38,0.18)", activeColor: "#dc2626", activeBorder: "#dc2626" },
              ].map((pill) => {
                const isActive = !violationsOnly && categoryFilter === pill.key;
                const IconComp = pill.Icon;
                return (
                  <button
                    key={pill.key}
                    type="button"
                    onClick={() => {
                      setCategoryFilter(pill.key);
                      setViolationsOnly(false);
                    }}
                    style={{
                      fontSize: "11px",
                      padding: "4px 10px",
                      borderRadius: "14px",
                      border: `1px solid ${isActive ? pill.activeBorder : "var(--border-strong)"}`,
                      background: isActive ? pill.activeBg : "var(--bg-subtle)",
                      color: isActive ? pill.activeColor : "var(--text-secondary)",
                      cursor: "pointer",
                      fontWeight: "600",
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "4px",
                    }}
                  >
                    {IconComp && <IconComp size={11} />}
                    {pill.label}
                  </button>
                );
              })}

              <button
                type="button"
                onClick={() => {
                  setViolationsOnly((prev) => !prev);
                  setCategoryFilter("all");
                }}
                style={{
                  fontSize: "11px",
                  padding: "4px 10px",
                  borderRadius: "14px",
                  border: `1px solid ${violationsOnly ? "#dc2626" : "var(--border-strong)"}`,
                  background: violationsOnly ? "#dc2626" : "var(--bg-subtle)",
                  color: violationsOnly ? "#ffffff" : "var(--text-secondary)",
                  cursor: "pointer",
                  fontWeight: "600",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "4px",
                }}
              >
                <AlertTriangle size={11} /> Violations & Blocked Only
              </button>
            </div>

            {loading ? (
              <div
                style={{
                  padding: "28px",
                  textAlign: "center",
                  color: "var(--text-muted)",
                  fontSize: "13px",
                }}
              >
                Loading live network browsing activity...
              </div>
            ) : displayedDevices.length === 0 ? (
              <div
                style={{
                  padding: "28px 20px",
                  textAlign: "center",
                  background: "var(--bg-subtle)",
                  border: "1px dashed var(--border-strong)",
                  borderRadius: "8px",
                  color: "var(--text-secondary)",
                  fontSize: "13px",
                }}
              >
                <div style={{ fontWeight: "600" }}>
                  No web browsing activity matched in the last {activeMinutes} minutes.
                </div>
                <div
                  style={{
                    marginTop: "6px",
                    fontSize: "12px",
                    color: "var(--text-muted)",
                    maxWidth: "620px",
                    marginLeft: "auto",
                    marginRight: "auto",
                  }}
                >
                  To capture websites from every phone and PC on your Wi-Fi/LAN without installing software on them, set your router&apos;s DHCP Primary DNS to{" "}
                  <strong style={{ color: "var(--text-primary)", fontFamily: "monospace" }}>
                    {displayDnsIp}
                  </strong>{" "}
                  (see <strong>Zero-Agent Router Setup</strong> above).
                </div>
              </div>
            ) : viewMode === "grouped" ? (
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fill, minmax(380px, 1fr))",
                  gap: "14px",
                }}
              >
                {displayedDevices.map((dev, dIdx) => (
                  <div
                    key={`device-card-${dev.ip_address || dIdx}`}
                    style={{
                      background: "var(--bg-subtle)",
                      border: dev.hasViolation
                        ? "1px solid rgba(239, 68, 68, 0.55)"
                        : "1px solid var(--border-strong)",
                      borderRadius: "8px",
                      padding: "14px",
                      display: "flex",
                      flexDirection: "column",
                      gap: "10px",
                      boxShadow: dev.hasViolation
                        ? "0 0 0 1px rgba(239, 68, 68, 0.12)"
                        : "none",
                    }}
                  >
                    {/* Device Header */}
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "flex-start",
                        borderBottom: "1px solid var(--border)",
                        paddingBottom: "10px",
                        gap: "8px",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: "10px", minWidth: 0 }}>
                        <Laptop size={20} color="var(--accent)" style={{ flexShrink: 0 }} />
                        <div style={{ minWidth: 0 }}>
                          <div
                            style={{
                              fontWeight: "700",
                              color: "var(--text-primary)",
                              fontSize: "14px",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {dev.hostname}
                          </div>
                          <div
                            style={{
                              fontSize: "11px",
                              color: "var(--text-muted)",
                              fontFamily: "monospace",
                            }}
                          >
                            {dev.ip_address}
                            {dev.mac_address ? ` • ${dev.mac_address}` : ""}
                          </div>
                        </div>
                      </div>

                      <div
                        style={{
                          display: "flex",
                          flexDirection: "column",
                          alignItems: "flex-end",
                          gap: "4px",
                          flexShrink: 0,
                        }}
                      >
                        {dev.sites.length > 0 ? (
                          <span
                            style={{
                              fontSize: "10px",
                              fontWeight: "700",
                              padding: "2px 8px",
                              borderRadius: "4px",
                              background:
                                dev.status === "active"
                                  ? "rgba(16, 185, 129, 0.16)"
                                  : "rgba(245, 158, 11, 0.16)",
                              color: dev.status === "active" ? "#059669" : "#d97706",
                              border:
                                dev.status === "active"
                                  ? "1px solid rgba(16, 185, 129, 0.45)"
                                  : "1px solid rgba(245, 158, 11, 0.45)",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                          >
                            <span
                              style={{
                                width: "6px",
                                height: "6px",
                                borderRadius: "50%",
                                background: dev.status === "active" ? "#10b981" : "#f59e0b",
                              }}
                              className={dev.status === "active" ? "live-dot" : ""}
                            />
                            {dev.minSecondsAgo < 60
                              ? `${dev.minSecondsAgo}s ago`
                              : `${Math.floor(dev.minSecondsAgo / 60)}m ago`}
                          </span>
                        ) : (
                          <span
                            style={{
                              fontSize: "10px",
                              fontWeight: "700",
                              padding: "2px 8px",
                              borderRadius: "4px",
                              background: "rgba(16, 185, 129, 0.14)",
                              color: "#059669",
                              border: "1px solid rgba(16, 185, 129, 0.35)",
                            }}
                          >
                            Online (Idle)
                          </span>
                        )}
                        <span
                          style={{
                            fontSize: "10px",
                            color: "var(--text-muted)",
                            background: "var(--bg-surface)",
                            border: "1px solid var(--border)",
                            padding: "1px 6px",
                            borderRadius: "4px",
                          }}
                        >
                          {dev.sites.length} site{dev.sites.length === 1 ? "" : "s"}
                        </span>
                      </div>
                    </div>

                    {/* Websites Browsed */}
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: "6px",
                        maxHeight: "260px",
                        overflowY: "auto",
                        paddingRight: "2px",
                      }}
                    >
                      {dev.sites.length === 0 ? (
                        <div
                          style={{
                            padding: "12px",
                            textAlign: "center",
                            background: "var(--bg-surface)",
                            borderRadius: "6px",
                            border: "1px solid var(--border)",
                            color: "var(--text-muted)",
                            fontSize: "11px",
                          }}
                        >
                          Connected — no new browsing queries in the last {activeMinutes}m.
                        </div>
                      ) : (
                        dev.sites.map((site, sIdx) => {
                          const badge = getCategoryBadge(site.category);
                          const isCustomBlocked = domainMatchesList(
                            site.domain,
                            customBlockedList
                          );
                          const isBlocked = site.action === "blocked" || isCustomBlocked;
                          return (
                            <div
                              key={`site-${site.domain}-${sIdx}`}
                              style={{
                                background: isBlocked
                                  ? "rgba(220, 38, 38, 0.08)"
                                  : site.is_violation
                                  ? "rgba(245, 158, 11, 0.08)"
                                  : "var(--bg-surface)",
                                border: isBlocked
                                  ? "1px solid rgba(220, 38, 38, 0.35)"
                                  : site.is_violation
                                  ? "1px solid rgba(245, 158, 11, 0.35)"
                                  : "1px solid var(--border)",
                                borderRadius: "6px",
                                padding: "6px 9px",
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "center",
                                gap: "8px",
                              }}
                            >
                              <div
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  gap: "6px",
                                  minWidth: 0,
                                  overflow: "hidden",
                                }}
                              >
                                <span
                                  style={{
                                    fontWeight: "600",
                                    color: isBlocked ? "#dc2626" : "var(--accent-text)",
                                    fontFamily: "monospace",
                                    fontSize: "12px",
                                    textOverflow: "ellipsis",
                                    overflow: "hidden",
                                    whiteSpace: "nowrap",
                                  }}
                                  title={site.domain}
                                >
                                  {site.domain}
                                </span>
                                {site.count > 1 && (
                                  <span
                                    style={{
                                      fontSize: "10px",
                                      background: "var(--bg-muted)",
                                      borderRadius: "10px",
                                      padding: "0px 5px",
                                      color: "var(--text-secondary)",
                                      fontWeight: "700",
                                      flexShrink: 0,
                                    }}
                                  >
                                    ×{site.count}
                                  </span>
                                )}
                                {isBlocked && (
                                  <span
                                    style={{
                                      fontSize: "9px",
                                      fontWeight: "800",
                                      padding: "1px 5px",
                                      borderRadius: "4px",
                                      background: "#dc2626",
                                      color: "#ffffff",
                                      flexShrink: 0,
                                    }}
                                  >
                                    BLOCKED
                                  </span>
                                )}
                                {!isBlocked && site.is_violation && (
                                  <AlertTriangle size={12} color="#f59e0b" style={{ flexShrink: 0 }} />
                                )}
                              </div>

                              <div
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  gap: "6px",
                                  flexShrink: 0,
                                }}
                              >
                                <span
                                  style={{
                                    fontSize: "9px",
                                    fontWeight: "700",
                                    padding: "1px 6px",
                                    borderRadius: "4px",
                                    background: badge.bg,
                                    color: badge.color,
                                    border: `1px solid ${badge.border}`,
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: "3px",
                                  }}
                                >
                                  {badge.Icon && <badge.Icon size={10} />}
                                  {badge.label}
                                </span>
                                <span style={{ fontSize: "10px", color: "var(--text-muted)" }}>
                                  {site.seconds_ago < 60
                                    ? `${site.seconds_ago}s`
                                    : `${Math.floor(site.seconds_ago / 60)}m`}
                                </span>
                                {isAdmin && (
                                  <button
                                    type="button"
                                    disabled={blockingDomain === site.domain.toLowerCase()}
                                    onClick={() =>
                                      handleToggleBlockDomain(site.domain, isCustomBlocked)
                                    }
                                    title={
                                      isCustomBlocked
                                        ? `Unblock ${site.domain}`
                                        : `Block ${site.domain} on company DNS`
                                    }
                                    style={{
                                      display: "inline-flex",
                                      alignItems: "center",
                                      gap: "3px",
                                      fontSize: "10px",
                                      fontWeight: "700",
                                      padding: "2px 6px",
                                      borderRadius: "4px",
                                      border: isCustomBlocked
                                        ? "1px solid var(--border-strong)"
                                        : "1px solid rgba(220, 38, 38, 0.45)",
                                      background: isCustomBlocked
                                        ? "var(--bg-subtle)"
                                        : "rgba(220, 38, 38, 0.1)",
                                      color: isCustomBlocked
                                        ? "var(--text-secondary)"
                                        : "#dc2626",
                                      cursor: "pointer",
                                    }}
                                  >
                                    {isCustomBlocked ? <Unlock size={10} /> : <Ban size={10} />}
                                    {isCustomBlocked ? "Unblock" : "Block"}
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              /* FLAT VIEW */
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fill, minmax(290px, 1fr))",
                  gap: "12px",
                }}
              >
                {visibleSessions.map((s, idx) => {
                  const badge = getCategoryBadge(s.category);
                  const isCustomBlocked = domainMatchesList(s.domain, customBlockedList);
                  const isBlocked = s.action === "blocked" || isCustomBlocked;
                  return (
                    <div
                      key={`active-session-${idx}`}
                      style={{
                        background: "var(--bg-subtle)",
                        border: isBlocked
                          ? "1px solid rgba(220, 38, 38, 0.55)"
                          : s.is_violation
                          ? "1px solid rgba(245, 158, 11, 0.5)"
                          : "1px solid var(--border-strong)",
                        borderRadius: "8px",
                        padding: "12px",
                        display: "flex",
                        flexDirection: "column",
                        gap: "8px",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <div style={{ fontWeight: "700", color: "var(--text-primary)", fontSize: "13px" }}>
                          {s.hostname || s.ip_address}
                        </div>
                        <span
                          style={{
                            fontSize: "10px",
                            fontWeight: "700",
                            padding: "2px 6px",
                            borderRadius: "4px",
                            background:
                              s.status === "active"
                                ? "rgba(16, 185, 129, 0.16)"
                                : "rgba(245, 158, 11, 0.16)",
                            color: s.status === "active" ? "#059669" : "#d97706",
                          }}
                        >
                          {s.seconds_ago < 60
                            ? `${s.seconds_ago}s ago`
                            : `${Math.floor(s.seconds_ago / 60)}m ago`}
                        </span>
                      </div>

                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "12px" }}>
                        <span style={{ fontFamily: "monospace", color: "var(--text-muted)" }}>
                          {s.ip_address}
                        </span>
                        <span
                          style={{
                            fontSize: "10px",
                            fontWeight: "700",
                            padding: "1px 6px",
                            borderRadius: "4px",
                            background: badge.bg,
                            color: badge.color,
                            border: `1px solid ${badge.border}`,
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "3px",
                          }}
                        >
                          {badge.Icon && <badge.Icon size={10} />}
                          {badge.label}
                        </span>
                      </div>

                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: "8px",
                        }}
                      >
                        <div
                          style={{
                            fontSize: "13px",
                            fontWeight: "700",
                            color: isBlocked ? "#dc2626" : "var(--accent-text)",
                            fontFamily: "monospace",
                            wordBreak: "break-all",
                          }}
                        >
                          {s.domain}
                        </div>
                        {isAdmin && (
                          <button
                            type="button"
                            onClick={() => handleToggleBlockDomain(s.domain, isCustomBlocked)}
                            style={{
                              fontSize: "10px",
                              fontWeight: "700",
                              padding: "2px 7px",
                              borderRadius: "4px",
                              border: "1px solid rgba(220,38,38,0.45)",
                              background: isCustomBlocked
                                ? "var(--bg-surface)"
                                : "rgba(220,38,38,0.1)",
                              color: isCustomBlocked ? "var(--text-secondary)" : "#dc2626",
                              cursor: "pointer",
                              flexShrink: 0,
                            }}
                          >
                            {isCustomBlocked ? "Unblock" : "Block"}
                          </button>
                        )}
                      </div>

                      {(isBlocked || s.is_violation) && (
                        <div
                          style={{
                            fontSize: "11px",
                            color: isBlocked ? "#dc2626" : "#d97706",
                            background: isBlocked
                              ? "rgba(220, 38, 38, 0.1)"
                              : "rgba(245, 158, 11, 0.1)",
                            padding: "4px 8px",
                            borderRadius: "4px",
                            display: "flex",
                            alignItems: "center",
                            gap: "4px",
                            fontWeight: "600",
                          }}
                        >
                          {isBlocked ? <Ban size={11} /> : <AlertTriangle size={11} />}
                          {isBlocked
                            ? "Blocked by company DNS policy"
                            : "Policy violation flagged"}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );
      })()}

      {/* Metrics Summary Cards */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
          gap: "14px",
          marginBottom: "20px",
        }}
      >
        <div
          style={{
            background: "var(--bg-surface)",
            border: "1px solid var(--border)",
            borderRadius: "10px",
            padding: "16px",
            boxShadow: "var(--shadow-sm)",
          }}
        >
          <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", fontWeight: "700" }}>
            Total Queries (24h)
          </div>
          <div style={{ fontSize: "26px", fontWeight: "800", color: "var(--text-primary)", marginTop: "4px" }}>
            {analytics?.total_queries?.toLocaleString() ?? 0}
          </div>
          <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" }}>
            Across {analytics?.unique_devices_count ?? 0} unique device
            {(analytics?.unique_devices_count ?? 0) === 1 ? "" : "s"}
          </div>
        </div>

        <div
          style={{
            background: "var(--bg-surface)",
            border: "1px solid rgba(239, 68, 68, 0.35)",
            borderRadius: "10px",
            padding: "16px",
            boxShadow: "var(--shadow-sm)",
          }}
        >
          <div style={{ fontSize: "11px", color: "#ef4444", textTransform: "uppercase", fontWeight: "700", display: "flex", alignItems: "center", gap: "6px" }}>
            <Film size={13} /> Audio & Video Streaming
          </div>
          <div style={{ fontSize: "26px", fontWeight: "800", color: "#ef4444", marginTop: "4px" }}>
            {analytics?.category_counts?.streaming ?? 0}
          </div>
          <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" }}>
            YouTube, Netflix, Spotify, radio
          </div>
        </div>

        <div
          style={{
            background: "var(--bg-surface)",
            border: "1px solid rgba(168, 85, 247, 0.35)",
            borderRadius: "10px",
            padding: "16px",
            boxShadow: "var(--shadow-sm)",
          }}
        >
          <div style={{ fontSize: "11px", color: "#9333ea", textTransform: "uppercase", fontWeight: "700", display: "flex", alignItems: "center", gap: "6px" }}>
            <Gamepad2 size={13} /> Online Gaming
          </div>
          <div style={{ fontSize: "26px", fontWeight: "800", color: "#9333ea", marginTop: "4px" }}>
            {analytics?.category_counts?.gaming ?? 0}
          </div>
          <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" }}>
            Steam, Roblox, Epic, Discord
          </div>
        </div>

        <div
          style={{
            background: "var(--bg-surface)",
            border: "1px solid rgba(59, 130, 246, 0.35)",
            borderRadius: "10px",
            padding: "16px",
            boxShadow: "var(--shadow-sm)",
          }}
        >
          <div style={{ fontSize: "11px", color: "#2563eb", textTransform: "uppercase", fontWeight: "700", display: "flex", alignItems: "center", gap: "6px" }}>
            <Smartphone size={13} /> Social Media
          </div>
          <div style={{ fontSize: "26px", fontWeight: "800", color: "#2563eb", marginTop: "4px" }}>
            {analytics?.category_counts?.social_media ?? 0}
          </div>
          <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" }}>
            Facebook, TikTok, Instagram, X
          </div>
        </div>

        <div
          style={{
            background: "var(--bg-surface)",
            border: "1px solid rgba(220, 38, 38, 0.4)",
            borderRadius: "10px",
            padding: "16px",
            boxShadow: "var(--shadow-sm)",
          }}
        >
          <div style={{ fontSize: "11px", color: "#dc2626", textTransform: "uppercase", fontWeight: "700", display: "flex", alignItems: "center", gap: "6px" }}>
            <ShieldAlert size={13} /> Violations / Blocked
          </div>
          <div style={{ fontSize: "26px", fontWeight: "800", color: "#dc2626", marginTop: "4px" }}>
            {analytics?.violations_count ?? 0}
          </div>
          <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" }}>
            {analytics?.blocked_count ?? 0} actively blocked by DNS
          </div>
        </div>
      </div>

      {/* Top Consumers Leaderboards */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
          gap: "16px",
          marginBottom: "20px",
        }}
      >
        <div
          style={{
            background: "var(--bg-surface)",
            border: "1px solid var(--border)",
            borderRadius: "10px",
            padding: "16px",
            boxShadow: "var(--shadow-sm)",
          }}
        >
          <div
            style={{
              fontSize: "13px",
              fontWeight: "700",
              color: "#ef4444",
              display: "flex",
              alignItems: "center",
              gap: "6px",
              marginBottom: "12px",
            }}
          >
            <Film size={15} /> Top Audio & Video Streaming Computers
          </div>
          {analytics?.top_streaming_devices?.length > 0 ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {analytics.top_streaming_devices.map((d, i) => (
                <div
                  key={`stream-dev-${i}`}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    fontSize: "12px",
                    padding: "7px 10px",
                    background: "var(--bg-subtle)",
                    border: "1px solid var(--border)",
                    borderRadius: "6px",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <span style={{ fontWeight: "700", color: "var(--text-muted)" }}>#{i + 1}</span>
                    <span style={{ fontWeight: "600", color: "var(--text-primary)" }}>{d.device}</span>
                  </div>
                  <span
                    style={{
                      background: "rgba(239, 68, 68, 0.14)",
                      color: "#ef4444",
                      padding: "2px 8px",
                      borderRadius: "4px",
                      fontSize: "11px",
                      fontWeight: "700",
                    }}
                  >
                    {d.hits} requests
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ fontSize: "12px", color: "var(--text-muted)", fontStyle: "italic", padding: "8px 0" }}>
              No streaming activity detected in the last 24h.
            </div>
          )}
        </div>

        <div
          style={{
            background: "var(--bg-surface)",
            border: "1px solid var(--border)",
            borderRadius: "10px",
            padding: "16px",
            boxShadow: "var(--shadow-sm)",
          }}
        >
          <div
            style={{
              fontSize: "13px",
              fontWeight: "700",
              color: "#9333ea",
              display: "flex",
              alignItems: "center",
              gap: "6px",
              marginBottom: "12px",
            }}
          >
            <Gamepad2 size={15} /> Top Online Gaming Computers
          </div>
          {analytics?.top_gaming_devices?.length > 0 ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {analytics.top_gaming_devices.map((d, i) => (
                <div
                  key={`gaming-dev-${i}`}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    fontSize: "12px",
                    padding: "7px 10px",
                    background: "var(--bg-subtle)",
                    border: "1px solid var(--border)",
                    borderRadius: "6px",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <span style={{ fontWeight: "700", color: "var(--text-muted)" }}>#{i + 1}</span>
                    <span style={{ fontWeight: "600", color: "var(--text-primary)" }}>{d.device}</span>
                  </div>
                  <span
                    style={{
                      background: "rgba(168, 85, 247, 0.14)",
                      color: "#9333ea",
                      padding: "2px 8px",
                      borderRadius: "4px",
                      fontSize: "11px",
                      fontWeight: "700",
                    }}
                  >
                    {d.hits} requests
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ fontSize: "12px", color: "var(--text-muted)", fontStyle: "italic", padding: "8px 0" }}>
              No gaming activity detected in the last 24h.
            </div>
          )}
        </div>
      </div>

      {/* Network Web Activity Audit Log Table */}
      <div
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border)",
          borderRadius: "10px",
          padding: "16px",
          boxShadow: "var(--shadow-sm)",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: "12px",
            flexWrap: "wrap",
            gap: "10px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <Globe size={16} color="var(--accent)" />
            <span style={{ fontSize: "14px", fontWeight: "700", color: "var(--text-primary)" }}>
              Recent Network Browsing Log
            </span>
            <span
              style={{
                fontSize: "11px",
                fontWeight: "700",
                color: "var(--text-muted)",
                background: "var(--bg-subtle)",
                border: "1px solid var(--border)",
                padding: "2px 8px",
                borderRadius: "10px",
              }}
            >
              {filteredLogs.length} record{filteredLogs.length === 1 ? "" : "s"}
            </span>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            {/* History Time Window */}
            <div
              style={{
                display: "flex",
                background: "var(--bg-subtle)",
                padding: "2px",
                borderRadius: "6px",
                border: "1px solid var(--border-strong)",
                gap: "2px",
              }}
            >
              {[
                { key: "live", label: "5m" },
                { key: "15m", label: "15m" },
                { key: "1h", label: "1h" },
                { key: "24h", label: "24h" },
                { key: "all", label: "All" },
              ].map((t) => (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setTimeRange(t.key)}
                  style={{
                    background: timeRange === t.key ? "var(--accent)" : "transparent",
                    color: timeRange === t.key ? "#ffffff" : "var(--text-muted)",
                    border: "none",
                    borderRadius: "4px",
                    padding: "4px 8px",
                    fontSize: "11px",
                    fontWeight: timeRange === t.key ? "700" : "600",
                    cursor: "pointer",
                  }}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div
              style={{
                display: "flex",
                background: "var(--bg-subtle)",
                padding: "2px",
                borderRadius: "6px",
                border: "1px solid var(--border-strong)",
              }}
            >
              <button
                type="button"
                onClick={() => setTableMode("stream")}
                style={{
                  background: tableMode === "stream" ? "var(--accent)" : "transparent",
                  color: tableMode === "stream" ? "#ffffff" : "var(--text-muted)",
                  border: "none",
                  borderRadius: "4px",
                  padding: "4px 9px",
                  fontSize: "11px",
                  fontWeight: "600",
                  cursor: "pointer",
                }}
              >
                Live Stream
              </button>
              <button
                type="button"
                onClick={() => setTableMode("grouped")}
                style={{
                  background: tableMode === "grouped" ? "var(--accent)" : "transparent",
                  color: tableMode === "grouped" ? "#ffffff" : "var(--text-muted)",
                  border: "none",
                  borderRadius: "4px",
                  padding: "4px 9px",
                  fontSize: "11px",
                  fontWeight: "600",
                  cursor: "pointer",
                }}
              >
                By Machine
              </button>
            </div>
          </div>
        </div>

        <div style={{ overflowX: "auto" }}>
          {tableMode === "stream" ? (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12px" }}>
              <thead>
                <tr
                  style={{
                    background: "var(--table-header-bg)",
                    color: "var(--table-header-text)",
                    textAlign: "left",
                  }}
                >
                  <th style={{ padding: "9px 10px" }}>Time</th>
                  <th style={{ padding: "9px 10px" }}>Device / IP</th>
                  <th style={{ padding: "9px 10px" }}>Website / Domain</th>
                  <th style={{ padding: "9px 10px" }}>Category</th>
                  <th style={{ padding: "9px 10px" }}>Source</th>
                  <th style={{ padding: "9px 10px" }}>Hits</th>
                  <th style={{ padding: "9px 10px" }}>Status</th>
                  {isAdmin && <th style={{ padding: "9px 10px", textAlign: "right" }}>Action</th>}
                </tr>
              </thead>
              <tbody>
                {filteredLogs.length === 0 ? (
                  <tr>
                    <td
                      colSpan={isAdmin ? 8 : 7}
                      style={{
                        padding: "20px",
                        textAlign: "center",
                        color: "var(--text-muted)",
                      }}
                    >
                      No browsing logs found for the selected time range and filter.
                    </td>
                  </tr>
                ) : (
                  filteredLogs.slice(0, 100).map((log) => {
                    const badge = getCategoryBadge(log.category);
                    const isCustomBlocked = domainMatchesList(log.domain, customBlockedList);
                    const isBlocked = log.action === "blocked" || isCustomBlocked;
                    return (
                      <tr
                        key={log.id}
                        style={{
                          borderBottom: "1px solid var(--border)",
                          background: isBlocked ? "rgba(220, 38, 38, 0.04)" : "transparent",
                        }}
                      >
                        <td style={{ padding: "8px 10px", color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                          {formatTimestamp(log.timestamp)}
                        </td>
                        <td style={{ padding: "8px 10px" }}>
                          <div style={{ fontWeight: "600", color: "var(--text-primary)" }}>
                            {log.hostname || log.ip_address}
                          </div>
                          <div style={{ fontSize: "11px", color: "var(--text-muted)", fontFamily: "monospace" }}>
                            {log.ip_address}
                          </div>
                        </td>
                        <td
                          style={{
                            padding: "8px 10px",
                            fontFamily: "monospace",
                            fontWeight: "600",
                            color: isBlocked ? "#dc2626" : "var(--accent-text)",
                          }}
                        >
                          {log.domain}
                        </td>
                        <td style={{ padding: "8px 10px" }}>
                          <span
                            style={{
                              fontSize: "10px",
                              fontWeight: "700",
                              padding: "2px 7px",
                              borderRadius: "4px",
                              background: badge.bg,
                              color: badge.color,
                              border: `1px solid ${badge.border}`,
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "3px",
                            }}
                          >
                            {badge.Icon && <badge.Icon size={10} />}
                            {badge.label}
                          </span>
                        </td>
                        <td style={{ padding: "8px 10px" }}>
                          <span
                            style={{
                              fontSize: "10px",
                              fontWeight: "700",
                              fontFamily: "monospace",
                              padding: "2px 6px",
                              borderRadius: "4px",
                              background: "var(--bg-subtle)",
                              border: "1px solid var(--border)",
                              color: "var(--text-secondary)",
                            }}
                          >
                            {log.protocol || "DNS"}
                          </span>
                        </td>
                        <td style={{ padding: "8px 10px", fontWeight: "700", color: "var(--text-primary)" }}>
                          {log.hit_count || 1}
                        </td>
                        <td style={{ padding: "8px 10px" }}>
                          {isBlocked ? (
                            <span
                              style={{
                                fontSize: "10px",
                                fontWeight: "800",
                                padding: "2px 7px",
                                borderRadius: "4px",
                                background: "#dc2626",
                                color: "#ffffff",
                              }}
                            >
                              BLOCKED
                            </span>
                          ) : log.is_violation ? (
                            <span
                              style={{
                                fontSize: "10px",
                                fontWeight: "700",
                                padding: "2px 7px",
                                borderRadius: "4px",
                                background: "rgba(245, 158, 11, 0.16)",
                                color: "#d97706",
                                border: "1px solid rgba(245, 158, 11, 0.4)",
                              }}
                            >
                              FLAGGED
                            </span>
                          ) : (
                            <span
                              style={{
                                fontSize: "10px",
                                fontWeight: "600",
                                padding: "2px 7px",
                                borderRadius: "4px",
                                background: "rgba(16, 185, 129, 0.12)",
                                color: "#059669",
                              }}
                            >
                              Monitored
                            </span>
                          )}
                        </td>
                        {isAdmin && (
                          <td style={{ padding: "8px 10px", textAlign: "right" }}>
                            <button
                              type="button"
                              disabled={blockingDomain === (log.domain || "").toLowerCase()}
                              onClick={() =>
                                handleToggleBlockDomain(log.domain, isCustomBlocked)
                              }
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "4px",
                                fontSize: "11px",
                                fontWeight: "700",
                                padding: "3px 8px",
                                borderRadius: "5px",
                                border: isCustomBlocked
                                  ? "1px solid var(--border-strong)"
                                  : "1px solid rgba(220, 38, 38, 0.45)",
                                background: isCustomBlocked
                                  ? "var(--bg-subtle)"
                                  : "rgba(220, 38, 38, 0.1)",
                                color: isCustomBlocked ? "var(--text-secondary)" : "#dc2626",
                                cursor: "pointer",
                              }}
                            >
                              {isCustomBlocked ? <Unlock size={11} /> : <Ban size={11} />}
                              {isCustomBlocked ? "Unblock" : "Block"}
                            </button>
                          </td>
                        )}
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12px" }}>
              <thead>
                <tr
                  style={{
                    background: "var(--table-header-bg)",
                    color: "var(--table-header-text)",
                    textAlign: "left",
                  }}
                >
                  <th style={{ padding: "9px 10px" }}>Device</th>
                  <th style={{ padding: "9px 10px" }}>IP / MAC</th>
                  <th style={{ padding: "9px 10px" }}>Visited Domains</th>
                  <th style={{ padding: "9px 10px" }}>Total Hits</th>
                  <th style={{ padding: "9px 10px" }}>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {groupedMachineLogs.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      style={{ padding: "20px", textAlign: "center", color: "var(--text-muted)" }}
                    >
                      No machine activity found for this window.
                    </td>
                  </tr>
                ) : (
                  groupedMachineLogs.map((m) => (
                    <tr key={m.ip_address} style={{ borderBottom: "1px solid var(--border)" }}>
                      <td style={{ padding: "9px 10px", fontWeight: "700", color: "var(--text-primary)" }}>
                        {m.hostname}
                      </td>
                      <td style={{ padding: "9px 10px", fontFamily: "monospace", color: "var(--text-muted)" }}>
                        <div>{m.ip_address}</div>
                        {m.mac_address && <div style={{ fontSize: "10px" }}>{m.mac_address}</div>}
                      </td>
                      <td style={{ padding: "9px 10px" }}>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: "5px" }}>
                          {Object.values(m.sites)
                            .slice(0, 12)
                            .map((s) => {
                              const isBlocked =
                                s.action === "blocked" ||
                                domainMatchesList(s.domain, customBlockedList);
                              return (
                                <span
                                  key={s.domain}
                                  style={{
                                    fontSize: "11px",
                                    fontFamily: "monospace",
                                    padding: "2px 7px",
                                    borderRadius: "4px",
                                    background: isBlocked
                                      ? "rgba(220, 38, 38, 0.14)"
                                      : s.is_violation
                                      ? "rgba(245, 158, 11, 0.14)"
                                      : "var(--bg-subtle)",
                                    color: isBlocked
                                      ? "#dc2626"
                                      : s.is_violation
                                      ? "#d97706"
                                      : "var(--text-primary)",
                                    border: "1px solid var(--border)",
                                  }}
                                >
                                  {s.domain} ({s.hit_count})
                                </span>
                              );
                            })}
                        </div>
                      </td>
                      <td style={{ padding: "9px 10px", fontWeight: "700" }}>{m.totalHits}</td>
                      <td style={{ padding: "9px 10px", color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                        {formatTimestamp(m.lastActive)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Institution Policy & Custom Blocklist Modal */}
      {showPolicyModal && policy && (
        <div
          className="modal-overlay"
          onClick={() => setShowPolicyModal(false)}
          style={{
            position: "fixed",
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: "rgba(15, 23, 42, 0.65)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 1000,
            padding: "16px",
          }}
        >
          <div
            className="automation-modal"
            onClick={(e) => e.stopPropagation()}
            style={{
              background: "var(--bg-surface)",
              border: "1px solid var(--border-strong)",
              borderRadius: "12px",
              width: "580px",
              maxWidth: "95vw",
              maxHeight: "90vh",
              overflowY: "auto",
              padding: "20px",
              boxShadow: "var(--shadow-lg)",
              color: "var(--text-primary)",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: "16px",
                borderBottom: "1px solid var(--border)",
                paddingBottom: "10px",
              }}
            >
              <div
                style={{
                  fontSize: "16px",
                  fontWeight: "700",
                  color: "var(--text-primary)",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <Settings size={18} color="var(--accent)" /> Institution Web Filtering & DNS Blocklist
              </div>
              <button
                type="button"
                onClick={() => setShowPolicyModal(false)}
                style={{
                  background: "none",
                  border: "none",
                  color: "var(--text-muted)",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                  padding: 0,
                }}
              >
                <X size={18} />
              </button>
            </div>

            {policyNotice && (
              <div
                style={{
                  padding: "8px 12px",
                  borderRadius: "6px",
                  marginBottom: "12px",
                  background:
                    policyNotice.toLowerCase().includes("fail") ||
                    policyNotice.toLowerCase().includes("error")
                      ? "rgba(239, 68, 68, 0.14)"
                      : "rgba(16, 185, 129, 0.14)",
                  border:
                    policyNotice.toLowerCase().includes("fail") ||
                    policyNotice.toLowerCase().includes("error")
                      ? "1px solid #ef4444"
                      : "1px solid #10b981",
                  fontSize: "12px",
                  color:
                    policyNotice.toLowerCase().includes("fail") ||
                    policyNotice.toLowerCase().includes("error")
                      ? "#ef4444"
                      : "#059669",
                  display: "flex",
                  alignItems: "center",
                  gap: "6px",
                }}
              >
                {policyNotice.toLowerCase().includes("fail") ||
                policyNotice.toLowerCase().includes("error") ? (
                  <AlertTriangle size={14} />
                ) : (
                  <CheckCircle2 size={14} />
                )}
                <span>{policyNotice}</span>
              </div>
            )}

            <div style={{ display: "flex", flexDirection: "column", gap: "13px", fontSize: "13px" }}>
              <label style={{ display: "flex", alignItems: "flex-start", gap: "10px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={Boolean(policy.block_streaming_work_hours)}
                  onChange={(e) =>
                    setPolicy({ ...policy, block_streaming_work_hours: e.target.checked })
                  }
                  style={{ marginTop: "3px" }}
                />
                <div>
                  <strong style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <Film size={14} color="#ef4444" /> Block Audio & Video Streaming
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Online radio, YouTube, Netflix, Prime Video, Spotify, Showmax
                  </div>
                </div>
              </label>

              <label style={{ display: "flex", alignItems: "flex-start", gap: "10px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={Boolean(policy.block_gaming_work_hours)}
                  onChange={(e) =>
                    setPolicy({ ...policy, block_gaming_work_hours: e.target.checked })
                  }
                  style={{ marginTop: "3px" }}
                />
                <div>
                  <strong style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <Gamepad2 size={14} color="#9333ea" /> Block Online Gaming
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Steam, Epic Games, Roblox, Riot Games, Discord
                  </div>
                </div>
              </label>

              <label style={{ display: "flex", alignItems: "flex-start", gap: "10px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={Boolean(policy.block_social_media_work_hours)}
                  onChange={(e) =>
                    setPolicy({ ...policy, block_social_media_work_hours: e.target.checked })
                  }
                  style={{ marginTop: "3px" }}
                />
                <div>
                  <strong style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <Smartphone size={14} color="#2563eb" /> Block Social Media
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Facebook, Instagram, TikTok, Twitter/X, Reddit, Snapchat
                  </div>
                </div>
              </label>

              <label style={{ display: "flex", alignItems: "flex-start", gap: "10px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={Boolean(policy.block_adult_always)}
                  onChange={(e) =>
                    setPolicy({ ...policy, block_adult_always: e.target.checked })
                  }
                  style={{ marginTop: "3px" }}
                />
                <div>
                  <strong style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <ShieldAlert size={14} color="#dc2626" /> Block Adult & Betting / Gambling Sites (24/7)
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Betika, SportPesa, Odibets, Betway, MozzartBet, 1xBet, online casinos, and adult sites
                  </div>
                </div>
              </label>

              <label style={{ display: "flex", alignItems: "flex-start", gap: "10px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={policy.enforce_schedule !== false}
                  onChange={(e) =>
                    setPolicy({ ...policy, enforce_schedule: e.target.checked })
                  }
                  style={{ marginTop: "3px" }}
                />
                <div>
                  <strong style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <Clock size={14} color="#f59e0b" /> Limit Category Blocks to Work Hours Only (Mon–Fri 08:00–17:00)
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Uncheck to block enabled categories 24/7. Adult/Gambling & Custom Blocked Domains are always enforced 24/7.
                  </div>
                </div>
              </label>

              <label style={{ display: "flex", alignItems: "flex-start", gap: "10px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={Boolean(policy.sniffer_enabled)}
                  onChange={(e) =>
                    setPolicy({ ...policy, sniffer_enabled: e.target.checked })
                  }
                  style={{ marginTop: "3px" }}
                />
                <div>
                  <strong style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <Radar size={14} color="#0284c7" /> Passive Network DNS & TLS SNI Capture Active
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Captures live network queries across LAN & Wi-Fi interfaces
                  </div>
                </div>
              </label>

              {/* Custom Blocked Domains */}
              <div style={{ marginTop: "4px" }}>
                <label
                  style={{
                    display: "block",
                    fontSize: "12px",
                    fontWeight: "700",
                    color: "#dc2626",
                    marginBottom: "4px",
                  }}
                >
                  Custom Blocked Domains (Always Blocked 24/7 via NETOPS DNS)
                </label>
                <textarea
                  rows={3}
                  placeholder="betika.com, tiktok.com, youtube.com (comma or newline separated)"
                  value={policy.custom_blocked_domains || ""}
                  onChange={(e) =>
                    setPolicy({ ...policy, custom_blocked_domains: e.target.value })
                  }
                  style={{
                    width: "100%",
                    fontSize: "12px",
                    fontFamily: "monospace",
                    padding: "8px 10px",
                    borderRadius: "6px",
                    border: "1px solid var(--border-strong)",
                    background: "var(--input-bg)",
                    color: "var(--text-primary)",
                    resize: "vertical",
                  }}
                />
              </div>

              {/* Custom Allowed Domains */}
              <div>
                <label
                  style={{
                    display: "block",
                    fontSize: "12px",
                    fontWeight: "700",
                    color: "#059669",
                    marginBottom: "4px",
                  }}
                >
                  Custom Allowed Domains / Whitelist (Always Allowed)
                </label>
                <textarea
                  rows={2}
                  placeholder="docs.google.com, company-intranet.co.ke (overrides category blocks)"
                  value={policy.custom_allowed_domains || ""}
                  onChange={(e) =>
                    setPolicy({ ...policy, custom_allowed_domains: e.target.value })
                  }
                  style={{
                    width: "100%",
                    fontSize: "12px",
                    fontFamily: "monospace",
                    padding: "8px 10px",
                    borderRadius: "6px",
                    border: "1px solid var(--border-strong)",
                    background: "var(--input-bg)",
                    color: "var(--text-primary)",
                    resize: "vertical",
                  }}
                />
              </div>
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: "10px",
                marginTop: "20px",
                borderTop: "1px solid var(--border)",
                paddingTop: "14px",
              }}
            >
              <button
                type="button"
                className="secondary-button"
                onClick={() => setShowPolicyModal(false)}
              >
                Close
              </button>
              <button
                type="button"
                className="primary-button"
                onClick={handleSavePolicy}
                disabled={savingPolicy}
                style={{ background: "#10b981", borderColor: "#059669" }}
              >
                {savingPolicy ? "Saving..." : "Save & Enforce Policy"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
