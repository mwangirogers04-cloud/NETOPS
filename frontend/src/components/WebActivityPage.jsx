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

const MULTI_PART_TLDS = new Set([
  "co.ke", "ac.ke", "or.ke", "go.ke", "ne.ke", "me.ke", "sc.ke", "info.ke",
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.za", "org.za", "ac.za", "gov.za", "net.za",
  "com.ng", "org.ng", "gov.ng", "edu.ng",
  "co.tz", "or.tz", "ac.tz", "go.tz",
  "co.ug", "or.ug", "ac.ug", "go.ug",
  "com.br", "net.br", "org.br",
  "co.jp", "ne.jp", "or.jp",
  "co.in", "net.in", "org.in",
  "com.cn", "com.hk", "com.sg", "com.my", "com.mx", "com.tr", "com.gh",
]);

const getRootDomain = (raw) => {
  if (!raw) return "";
  const d = String(raw)
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/^\.+|\.+$/g, "");
  if (!d || !d.includes(".")) return d;
  const parts = d.split(".").filter(Boolean);
  if (parts.length <= 2) return d;
  if (parts.every((p) => /^\d+$/.test(p))) return d;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
};

const domainMatchesList = (domain, list) => {
  if (!domain || !list.length) return false;
  const d = domain.toLowerCase();
  return list.some((entry) => d === entry || d.endsWith(`.${entry}`));
};

const ruleMatchesDeviceCard = (rule, device) => {
  if (!rule || !device) return false;
  const rIp = (rule.target_ip || "").trim();
  const rMac = (rule.target_mac || "").trim().replace(/-/g, ":").toUpperCase();
  const rHost = (rule.target_hostname || "").trim().toLowerCase();

  const dIp = (device.ip_address || "").trim();
  const dMac = (device.mac_address || "").trim().replace(/-/g, ":").toUpperCase();
  const dHost = (device.hostname || "").trim().toLowerCase();

  if (rIp && dIp && rIp === dIp) return true;
  if (rMac && dMac && rMac === dMac) return true;
  if (rHost && dHost && rHost === dHost) return true;
  return false;
};

const sortSitesAlphabetically = (list) => {
  if (!Array.isArray(list)) return [];
  const norm = (d) => String(d || "").trim().toLowerCase().replace(/^www\./, "");
  return [...list].sort((a, b) =>
    norm(a?.domain).localeCompare(norm(b?.domain), undefined, { sensitivity: "base" })
  );
};

const getDeviceBlockStatus = (domain, device, customBlockedList, deviceBlocks) => {
  const clean = (domain || "").trim().toLowerCase();
  if (!clean) return { blocked: false, scope: null };
  const matchingRules = (deviceBlocks || []).filter(
    (r) => ruleMatchesDeviceCard(r, device) && domainMatchesList(clean, [(r.domain || "").toLowerCase()])
  );
  if (matchingRules.some((r) => r.action === "allow")) {
    return { blocked: false, scope: "device_allow" };
  }
  if (matchingRules.some((r) => r.action === "block")) {
    return { blocked: true, scope: "device" };
  }
  if (domainMatchesList(clean, customBlockedList)) {
    return { blocked: true, scope: "global" };
  }
  return { blocked: false, scope: null };
};

export default function WebActivityPage({
  API_URL,
  currentUser,
  getAuthHeaders,
}) {
  const [activeSessions, setActiveSessions] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [policy, setPolicy] = useState(null);
  const [dnsStatus, setDnsStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [violationsOnly, setViolationsOnly] = useState(false);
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
  const [togglingObserver, setTogglingObserver] = useState(false);
  const [discoveredSites, setDiscoveredSites] = useState([]);
  const [deviceBlocks, setDeviceBlocks] = useState([]);
  const [scanMeta, setScanMeta] = useState(null);
  const [siteFilterStatus, setSiteFilterStatus] = useState("all"); // 'all' | 'allowed' | 'blocked'
  const [siteSearch, setSiteSearch] = useState("");
  const [viewMode, setViewMode] = useState("grouped"); // 'grouped' | 'flat'
  const [hideNoise, setHideNoise] = useState(true);
  const [activeMinutes, setActiveMinutes] = useState(15);

  const pollInFlightRef = useRef(false);
  const isAdmin =
    currentUser?.role === "admin" || currentUser?.role === "super_admin";
  const canManageBlocks = Boolean(currentUser);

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

  // Fetch deduplicated list of all sites browsed by devices in the network
  const fetchDiscoveredSites = async () => {
    try {
      const res = await fetch(`${API_URL}/web-activity/discovered-sites?minutes=60`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setDiscoveredSites(sortSitesAlphabetically(data.sites));
      }
    } catch (err) {
      console.error("Error fetching discovered sites:", err);
    }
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

  // Fetch active per-computer domain block/allow rules
  const fetchDeviceBlocks = async () => {
    try {
      const res = await fetch(`${API_URL}/web-activity/device-blocks`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setDeviceBlocks(Array.isArray(data.device_blocks) ? data.device_blocks : []);
      }
    } catch (err) {
      console.error("Error fetching per-device domain blocks:", err);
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
        fetchAnalytics(),
        fetchPolicy(),
        fetchDnsStatus(),
        fetchDiscoveredSites(),
        fetchDeviceBlocks(),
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
  }, [categoryFilter, violationsOnly]);

  // Smart auto-refresh: skips when tab is hidden or previous request still in flight
  useEffect(() => {
    if (autoRefreshSecs <= 0) return;
    const interval = setInterval(async () => {
      if (document.hidden || pollInFlightRef.current) return;
      pollInFlightRef.current = true;
      try {
        await Promise.all([
          fetchActiveSessions(activeMinutes),
          fetchAnalytics(),
          fetchDnsStatus(),
          fetchDeviceBlocks(),
        ]);
        setLastRefreshedAt(new Date());
      } finally {
        pollInFlightRef.current = false;
      }
    }, autoRefreshSecs * 1000);
    return () => clearInterval(interval);
  }, [autoRefreshSecs, categoryFilter, violationsOnly, activeMinutes]);

  // Scan all connected endpoints for browsing and DNS activity
  const handleScanWebActivity = async () => {
    setScanning(true);
    try {
      const res = await fetch(`${API_URL}/web-activity/trigger-scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.discovered_sites)) {
          setDiscoveredSites(sortSitesAlphabetically(data.discovered_sites));
        }
        setScanMeta({
          timestamp: data.timestamp,
          devices_monitored: data.devices_monitored ?? 0,
          discovered_sites_count: data.discovered_sites_count ?? (data.discovered_sites?.length || 0),
          live_harvested_count: data.live_harvested_count ?? 0,
        });
        showBanner(data.message || "Network browsing scan completed.", "success");
      }
      await Promise.all([
        fetchActiveSessions(activeMinutes),
        fetchAnalytics(),
        fetchDnsStatus(),
        fetchDiscoveredSites(),
      ]);
      setLastRefreshedAt(new Date());
    } catch (err) {
      console.error("Error triggering web activity scan:", err);
      showBanner("Scan failed. Check backend connectivity.", "error");
    } finally {
      setScanning(false);
    }
  };

  // Quick 1-click block or unblock a domain (network-wide or scoped to a particular computer)
  const handleToggleBlockDomain = async (domain, currentlyBlocked, targetDevice = null) => {
    const clean = (domain || "").trim().toLowerCase();
    if (!clean) return;
    const busyKey = targetDevice
      ? `${targetDevice.ip_address || targetDevice.hostname || "dev"}:${clean}`
      : clean;
    setBlockingDomain(busyKey);
    try {
      const endpoint = currentlyBlocked
        ? `${API_URL}/web-activity/unblock-domain`
        : `${API_URL}/web-activity/block-domain`;
      const payload = { domain: clean };
      if (targetDevice) {
        if (targetDevice.ip_address) payload.target_ip = targetDevice.ip_address;
        if (targetDevice.mac_address) payload.target_mac = targetDevice.mac_address;
        if (targetDevice.hostname) payload.target_hostname = targetDevice.hostname;
      }
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify(payload),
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
        if (Array.isArray(data.device_blocks)) {
          setDeviceBlocks(data.device_blocks);
        }
        if (!targetDevice) {
          setDiscoveredSites((prev) =>
            prev.map((s) =>
              s.domain === clean || clean.endsWith(`.${s.domain}`)
                ? { ...s, is_blocked: !currentlyBlocked, is_violation: !currentlyBlocked }
                : s
            )
          );
        }
        setQuickBlockInput("");
        const devLabel = targetDevice
          ? targetDevice.hostname || targetDevice.ip_address || "this computer"
          : null;
        const enfWarn = data.enforcement?.warning;
        if (enfWarn && !currentlyBlocked) {
          showBanner(
            `${data.message || `Blocked ${clean}.`} Note: ${enfWarn}`,
            "error"
          );
        } else {
          showBanner(
            data.message ||
              (currentlyBlocked
                ? devLabel
                  ? `Unblocked ${clean} on ${devLabel} — internet access restored.`
                  : `Unblocked ${clean} — removed from Firewall Engine, DNS, hosts file & connected agents.`
                : devLabel
                ? `Blocked ${clean} on ${devLabel} — internet access to this site is now denied on that computer.`
                : `Blocked ${clean} — site is now unreachable (enforced via Firewall Engine, DNS, hosts file & connected agents).`),
            "success"
          );
        }
        fetchDnsStatus();
        fetchActiveSessions();
        fetchAnalytics();
        fetchDiscoveredSites();
        fetchDeviceBlocks();
      } else {
        showBanner(data.detail || "Failed to update domain block rule.", "error");
      }
    } catch (err) {
      showBanner(`Error updating blocklist: ${err.message}`, "error");
    } finally {
      setBlockingDomain("");
    }
  };

  // One-click toggle for Transparent L2 LAN Observer (captures peer PCs/phones without changing router DNS)
  const handleToggleLanObserver = async (nextEnabled) => {
    setTogglingObserver(true);
    try {
      const res = await fetch(`${API_URL}/web-activity/lan-observer`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify({ enabled: Boolean(nextEnabled) }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setPolicy((prev) =>
          prev
            ? {
                ...prev,
                lan_observer_enabled: Boolean(data.enabled),
                sniffer_enabled: data.enabled ? true : prev.sniffer_enabled,
              }
            : prev
        );
        const obsErr = data.lan_observer?.last_error;
        showBanner(
          data.message ||
            (data.enabled
              ? "Transparent LAN Observer enabled."
              : "Transparent LAN Observer stopped and ARP tables restored."),
          obsErr && data.enabled && !data.lan_observer?.cloud_mode ? "error" : "success"
        );
        await Promise.all([fetchDnsStatus(), fetchActiveSessions(activeMinutes)]);
      } else {
        showBanner(data.detail || "Failed to toggle Transparent LAN Observer (sign in required).", "error");
      }
    } catch (err) {
      showBanner(`Error updating LAN Observer: ${err.message}`, "error");
    } finally {
      setTogglingObserver(false);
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
          lan_observer_enabled: Boolean(policy.lan_observer_enabled),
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
        setDiscoveredSites([]);
        await loadAll();
        showBanner("Historical web activity logs cleared.", "success");
      } else {
        const errData = await res.json().catch(() => ({}));
        showBanner(errData.detail || "Failed to clear logs. Please ensure you are signed in.", "error");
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
  const lanObserverInfo = dnsStatus?.lan_observer || {};
  const visibilityDiag = dnsStatus?.visibility_diagnosis || null;
  const setupGuide = dnsStatus?.setup_guide || {};
  const displayDnsIp =
    dnsServerInfo.recommended_dns_ip || setupGuide.display_dns_ip || "192.168.0.111";
  const lanObserverEnabled = Boolean(
    lanObserverInfo.enabled ?? policy?.lan_observer_enabled ?? false
  );
  const idleDevicesCount = activeSessions.filter((s) => !s.domain || s.domain === "__idle__").length;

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

          {canManageBlocks && (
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

      {/* NETWORK SCAN DISCOVERED SITES PANEL (1-CLICK BLOCK / UNBLOCK) */}
      <div
        className="panel"
        style={{
          marginBottom: "18px",
          padding: "16px 18px",
          border: "1px solid #cbd5e1",
          borderLeft: "4px solid #0284c7",
        }}
      >
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "10px",
            marginBottom: "12px",
          }}
        >
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <Globe size={17} color="var(--accent)" />
              <h3 style={{ margin: 0, fontFamily: "var(--font-display)", fontSize: "15.5px", fontWeight: 800, color: "var(--text-primary)" }}>
                Sites Browsed by Network Devices ({discoveredSites.length})
              </h3>
              {scanMeta && (
                <span
                  style={{
                    fontSize: "11px",
                    fontWeight: 700,
                    padding: "2px 9px",
                    borderRadius: "999px",
                    background: "var(--accent-soft)",
                    color: "var(--accent-text)",
                    border: "1px solid var(--accent-border)",
                  }}
                >
                  Last Scan: {scanMeta.devices_monitored} device(s) · {scanMeta.discovered_sites_count} site(s)
                </span>
              )}
            </div>
            <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "3px" }}>
              Click <strong>Scan Network</strong> to harvest active sites across all devices, then click{" "}
              <strong>Block</strong> or <strong>Unblock</strong> on any site — synced instantly with the Firewall Console &amp; connected agents.
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            {[
              ["all", `All (${discoveredSites.length})`],
              ["allowed", `Allowed (${discoveredSites.filter((s) => !s.is_blocked).length})`],
              ["blocked", `Blocked (${discoveredSites.filter((s) => s.is_blocked).length})`],
            ].map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setSiteFilterStatus(val)}
                style={{
                  padding: "4px 10px",
                  borderRadius: "999px",
                  fontSize: "11.5px",
                  fontWeight: 600,
                  cursor: "pointer",
                  border: siteFilterStatus === val ? "1px solid transparent" : "1px solid var(--border-strong)",
                  background: siteFilterStatus === val ? "var(--brand-gradient)" : "var(--bg-subtle)",
                  color: siteFilterStatus === val ? "#ffffff" : "var(--text-secondary)",
                }}
              >
                {label}
              </button>
            ))}

            <div style={{ position: "relative" }}>
              <Search
                size={13}
                style={{ position: "absolute", left: "9px", top: "50%", transform: "translateY(-50%)", color: "#94a3b8" }}
              />
              <input
                type="text"
                value={siteSearch}
                onChange={(e) => setSiteSearch(e.target.value)}
                placeholder="Filter sites or device..."
                style={{
                  padding: "5px 10px 5px 28px",
                  borderRadius: "8px",
                  border: "1px solid #cbd5e1",
                  fontSize: "12px",
                  width: "180px",
                }}
              />
            </div>
          </div>
        </div>

        {(() => {
          const visibleSites = sortSitesAlphabetically(
            discoveredSites.filter((site) => {
              if (siteFilterStatus === "blocked" && !site.is_blocked) return false;
              if (siteFilterStatus === "allowed" && site.is_blocked) return false;
              if (siteSearch.trim()) {
                const q = siteSearch.trim().toLowerCase();
                const devMatch = (site.devices || []).some(
                  (d) =>
                    (d.hostname || "").toLowerCase().includes(q) ||
                    (d.ip_address || "").toLowerCase().includes(q)
                );
                return (
                  (site.domain || "").toLowerCase().includes(q) ||
                  (site.category || "").toLowerCase().includes(q) ||
                  devMatch
                );
              }
              return true;
            })
          );

          if (visibleSites.length === 0) {
            return (
              <div
                style={{
                  padding: "20px",
                  textAlign: "center",
                  color: "#64748b",
                  fontSize: "13px",
                  background: "#f8fafc",
                  borderRadius: "8px",
                  border: "1px dashed #cbd5e1",
                }}
              >
                No sites match this filter yet. Click <strong>Scan Network</strong> above to harvest active browsing across devices.
              </div>
            );
          }

          return (
            <div style={{ overflowX: "auto", maxHeight: "340px", overflowY: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12.5px" }}>
                <thead>
                  <tr
                    style={{
                      borderBottom: "2px solid #e2e8f0",
                      textAlign: "left",
                      color: "#64748b",
                      fontSize: "11px",
                      textTransform: "uppercase",
                    }}
                  >
                    <th style={{ padding: "8px" }}>Website / Domain</th>
                    <th style={{ padding: "8px" }}>Category</th>
                    <th style={{ padding: "8px" }}>Browsed By Devices</th>
                    <th style={{ padding: "8px" }}>Hits</th>
                    <th style={{ padding: "8px" }}>Status</th>
                    <th style={{ padding: "8px", textAlign: "right" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleSites.map((site) => {
                    const isBusy = blockingDomain === site.domain;
                    const isBlocked = Boolean(site.is_blocked || domainMatchesList(site.domain, customBlockedList));
                    return (
                      <tr key={site.domain} style={{ borderBottom: "1px solid #f1f5f9" }}>
                        <td style={{ padding: "9px 8px", fontWeight: 700, color: "#0f172a", fontFamily: "var(--font-mono)" }}>
                          {site.domain}
                          {site.protocols?.length > 0 && (
                            <div style={{ fontSize: "10.5px", fontWeight: 500, color: "#94a3b8", fontFamily: "sans-serif" }}>
                              {site.protocols.join(" · ")}
                            </div>
                          )}
                        </td>
                        <td style={{ padding: "9px 8px" }}>
                          <span
                            style={{
                              padding: "2px 8px",
                              borderRadius: "999px",
                              fontSize: "11px",
                              fontWeight: 600,
                              background: "#f1f5f9",
                              color: "#334155",
                              textTransform: "capitalize",
                            }}
                          >
                            {(site.category || "general").replace("_", " ")}
                          </span>
                        </td>
                        <td style={{ padding: "9px 8px" }}>
                          {site.devices && site.devices.length > 0 ? (
                            <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                              {site.devices.slice(0, 4).map((d) => (
                                <span
                                  key={`${site.domain}-${d.ip_address}`}
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: "4px",
                                    padding: "2px 7px",
                                    borderRadius: "6px",
                                    fontSize: "11px",
                                    background: "#f0f9ff",
                                    color: "#0369a1",
                                    border: "1px solid #bae6fd",
                                  }}
                                >
                                  <Laptop size={11} />
                                  {d.hostname && d.hostname !== d.ip_address
                                    ? `${d.hostname} (${d.ip_address})`
                                    : d.ip_address}
                                </span>
                              ))}
                              {site.devices.length > 4 && (
                                <span style={{ fontSize: "11px", color: "#64748b" }}>
                                  +{site.devices.length - 4} more
                                </span>
                              )}
                            </div>
                          ) : (
                            <span style={{ fontSize: "11.5px", color: "#94a3b8" }}>Firewall Policy</span>
                          )}
                        </td>
                        <td style={{ padding: "9px 8px", fontFamily: "var(--font-mono)", fontWeight: 700, color: "#334155" }}>
                          {site.hit_count || 0}
                        </td>
                        <td style={{ padding: "9px 8px" }}>
                          <span
                            style={{
                              padding: "3px 8px",
                              borderRadius: "999px",
                              fontSize: "11px",
                              fontWeight: 700,
                              background: isBlocked ? "#fee2e2" : "#dcfce7",
                              color: isBlocked ? "#991b1b" : "#166534",
                            }}
                          >
                            {isBlocked ? "BLOCKED" : "ALLOWED"}
                          </span>
                        </td>
                        <td style={{ padding: "9px 8px", textAlign: "right" }}>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleToggleBlockDomain(site.domain, isBlocked)}
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "5px",
                              padding: "5px 12px",
                              borderRadius: "7px",
                              border: "none",
                              fontSize: "12px",
                              fontWeight: 700,
                              cursor: isBusy ? "wait" : "pointer",
                              background: isBlocked ? "#059669" : "#dc2626",
                              color: "#ffffff",
                              opacity: isBusy ? 0.65 : 1,
                            }}
                          >
                            {isBlocked ? <Unlock size={13} /> : <Ban size={13} />}
                            {isBusy ? "Updating..." : isBlocked ? "Unblock" : "Block"}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          );
        })()}
      </div>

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
                  {snifferInfo.sni_running ? `Active (${snifferInfo.sni_packets_captured ?? 0})` : dnsServerInfo.cloud_mode ? "Local Agent" : "SPAN/Gateway"}
                </strong>
              </span>
              <span>•</span>
              <span>
                QUIC/HTTP3:{" "}
                <strong style={{ color: (snifferInfo.quic_packets_captured ?? 0) > 0 || snifferInfo.sni_running ? "#059669" : "var(--text-secondary)" }}>
                  {snifferInfo.quic_packets_captured ?? 0}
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

            {canManageBlocks && (
              <button
                type="button"
                disabled={togglingObserver}
                onClick={() => handleToggleLanObserver(!lanObserverEnabled)}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  fontSize: "11.5px",
                  fontWeight: "700",
                  padding: "4px 10px",
                  borderRadius: "999px",
                  cursor: togglingObserver ? "wait" : "pointer",
                  background: lanObserverEnabled
                    ? "rgba(16, 185, 129, 0.16)"
                    : "rgba(2, 132, 199, 0.12)",
                  color: lanObserverEnabled ? "#059669" : "#0284c7",
                  border: lanObserverEnabled
                    ? "1px solid rgba(16, 185, 129, 0.45)"
                    : "1px solid rgba(2, 132, 199, 0.35)",
                }}
                title="Safely forward non-quarantined LAN peer traffic through NETOPS (with IP forwarding ON) to inspect DNS, TLS SNI, QUIC/HTTP3, and HTTP without changing router settings"
              >
                <Radar size={12} className={togglingObserver ? "spin-active" : ""} />
                {togglingObserver
                  ? "Updating..."
                  : lanObserverEnabled
                  ? lanObserverInfo.active
                    ? `LAN Observer ON (${lanObserverInfo.observed_devices_count ?? 0} peers)`
                    : "LAN Observer ON (Agent Sync)"
                  : "Enable LAN Observer"}
              </button>
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            {canManageBlocks && (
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

        {/* Actionable Visibility Notice when peer devices show 0 sites */}
        {((visibilityDiag?.status === "needs_setup" && idleDevicesCount > 0) ||
          (lanObserverEnabled && lanObserverInfo.last_error && !lanObserverInfo.cloud_mode)) && (
          <div
            style={{
              marginTop: "12px",
              padding: "10px 14px",
              borderRadius: "8px",
              background: "rgba(245, 158, 11, 0.10)",
              border: "1px solid rgba(245, 158, 11, 0.40)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: "10px",
              fontSize: "12px",
              color: "var(--text-primary)",
            }}
          >
            <div style={{ display: "flex", alignItems: "flex-start", gap: "8px", maxWidth: "820px" }}>
              <AlertTriangle size={16} color="#d97706" style={{ flexShrink: 0, marginTop: "1px" }} />
              <div>
                <strong style={{ color: "#b45309" }}>
                  {lanObserverEnabled && lanObserverInfo.last_error && !lanObserverInfo.cloud_mode
                    ? "Transparent LAN Observer Notice: "
                    : `${idleDevicesCount} connected device${idleDevicesCount === 1 ? "" : "s"} currently show 0 sites visited — `}
                </strong>
                <span style={{ color: "var(--text-secondary)" }}>
                  {lanObserverEnabled && lanObserverInfo.last_error && !lanObserverInfo.cloud_mode
                    ? lanObserverInfo.last_error
                    : visibilityDiag?.reason ||
                      `On a switched Wi-Fi/LAN, other computers send traffic directly to your router. Enable Transparent LAN Observer (no router login required) or set Router DHCP Primary DNS to ${displayDnsIp}.`}
                </span>
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexShrink: 0 }}>
              {canManageBlocks && !lanObserverEnabled && (
                <button
                  type="button"
                  disabled={togglingObserver}
                  onClick={() => handleToggleLanObserver(true)}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "5px",
                    fontSize: "11.5px",
                    fontWeight: "700",
                    padding: "5px 11px",
                    borderRadius: "6px",
                    border: "1px solid #0284c7",
                    background: "#0284c7",
                    color: "#ffffff",
                    cursor: togglingObserver ? "wait" : "pointer",
                  }}
                >
                  <Radar size={12} /> Enable Transparent LAN Observer
                </button>
              )}
              <button
                type="button"
                onClick={() => setShowSetupGuide(true)}
                style={{
                  fontSize: "11.5px",
                  fontWeight: "600",
                  padding: "5px 10px",
                  borderRadius: "6px",
                  border: "1px solid var(--border-strong)",
                  background: "var(--bg-surface)",
                  color: "var(--text-primary)",
                  cursor: "pointer",
                }}
              >
                Router DNS Guide
              </button>
            </div>
          </div>
        )}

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
            const rootDomain = getRootDomain(s.domain) || s.domain;
            const hits = s.hit_count || 1;
            if (!acc[key].sitesMap[rootDomain]) {
              acc[key].sitesMap[rootDomain] = {
                ...s,
                domain: rootDomain,
                count: hits,
              };
            } else {
              acc[key].sitesMap[rootDomain].count += hits;
              if (
                acc[key].sitesMap[rootDomain].category === "general" &&
                s.category &&
                s.category !== "general"
              ) {
                acc[key].sitesMap[rootDomain].category = s.category;
              }
              if (s.is_violation) {
                acc[key].sitesMap[rootDomain].is_violation = true;
              }
              if (s.action === "blocked") {
                acc[key].sitesMap[rootDomain].action = "blocked";
              }
              if (s.seconds_ago < acc[key].sitesMap[rootDomain].seconds_ago) {
                acc[key].sitesMap[rootDomain].seconds_ago = s.seconds_ago;
                acc[key].sitesMap[rootDomain].status = s.status;
              }
            }
          }
          return acc;
        }, {});

        const deviceList = Object.values(groupedDevices)
          .map((dev) => ({
            ...dev,
            sites: sortSitesAlphabetically(Object.values(dev.sitesMap)),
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
        const visibleSessions = sortSitesAlphabetically(
          Object.values(
            activeSessions.reduce((map, s) => {
              if (!s.domain || s.domain === "__idle__") return map;
              if (hideNoise && isSystemNoise(s.domain)) return map;
              const rootDomain = getRootDomain(s.domain) || s.domain;
              const sessKey = `${s.ip_address || s.hostname || "unknown"}__${rootDomain}`;
              const hits = s.hit_count || 1;
              if (!map[sessKey]) {
                map[sessKey] = { ...s, domain: rootDomain, hit_count: hits };
              } else {
                map[sessKey].hit_count += hits;
                if (map[sessKey].category === "general" && s.category && s.category !== "general") {
                  map[sessKey].category = s.category;
                }
                if (s.is_violation) map[sessKey].is_violation = true;
                if (s.action === "blocked") map[sessKey].action = "blocked";
                if (s.seconds_ago < map[sessKey].seconds_ago) {
                  map[sessKey].seconds_ago = s.seconds_ago;
                  map[sessKey].status = s.status;
                }
              }
              return map;
            }, {})
          ).filter((s) => {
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
          })
        );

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
                  <strong style={{ color: "var(--text-primary)", fontFamily: "var(--font-mono)" }}>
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
                              fontFamily: "var(--font-mono)",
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
                          const blockState = getDeviceBlockStatus(
                            site.domain,
                            dev,
                            customBlockedList,
                            deviceBlocks
                          );
                          const isCustomBlocked = blockState.blocked;
                          const isBlocked =
                            isCustomBlocked ||
                            (site.action === "blocked" && blockState.scope !== "device_allow");
                          const siteBusyKey = site.domain.toLowerCase();
                          const devLabel = dev.hostname || dev.ip_address || "this computer";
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
                                    fontFamily: "var(--font-mono)",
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
                                    {blockState.scope === "device" ? "BLOCKED ON PC" : "BLOCKED"}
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
                                {canManageBlocks && (
                                  <button
                                    type="button"
                                    disabled={blockingDomain === siteBusyKey}
                                    onClick={() =>
                                      handleToggleBlockDomain(site.domain, isCustomBlocked)
                                    }
                                    title={
                                      isCustomBlocked
                                        ? `Unblock ${site.domain} and all related domains network-wide`
                                        : `Block ${site.domain} and all related domains network-wide`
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
                  const blockState = getDeviceBlockStatus(
                    s.domain,
                    s,
                    customBlockedList,
                    deviceBlocks
                  );
                  const isCustomBlocked = blockState.blocked;
                  const isBlocked =
                    isCustomBlocked ||
                    (s.action === "blocked" && blockState.scope !== "device_allow");
                  const flatBusyKey = s.domain.toLowerCase();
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
                        <span style={{ fontFamily: "var(--font-mono)", color: "var(--text-muted)" }}>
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
                            display: "flex",
                            alignItems: "center",
                            gap: "6px",
                            minWidth: 0,
                          }}
                        >
                          <div
                            style={{
                              fontSize: "13px",
                              fontWeight: "700",
                              color: isBlocked ? "#dc2626" : "var(--accent-text)",
                              fontFamily: "var(--font-mono)",
                              wordBreak: "break-all",
                            }}
                          >
                            {s.domain}
                          </div>
                          {(s.hit_count || 1) > 1 && (
                            <span
                              style={{
                                fontSize: "10px",
                                background: "var(--bg-muted)",
                                borderRadius: "10px",
                                padding: "1px 6px",
                                color: "var(--text-secondary)",
                                fontWeight: "700",
                                flexShrink: 0,
                              }}
                            >
                              ×{s.hit_count}
                            </span>
                          )}
                        </div>
                        {canManageBlocks && (
                          <button
                            type="button"
                            disabled={blockingDomain === flatBusyKey}
                            onClick={() => handleToggleBlockDomain(s.domain, isCustomBlocked)}
                            title={
                              isCustomBlocked
                                ? `Unblock ${s.domain} and all related domains network-wide`
                                : `Block ${s.domain} and all related domains network-wide`
                            }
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
                    <Radar size={14} color="#0284c7" /> Passive Network DNS, TLS SNI &amp; QUIC/HTTP3 Capture Active
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Captures live IPv4 &amp; IPv6 browsing queries across LAN &amp; Wi-Fi interfaces
                  </div>
                </div>
              </label>

              <label style={{ display: "flex", alignItems: "flex-start", gap: "10px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={Boolean(policy.lan_observer_enabled)}
                  onChange={(e) =>
                    setPolicy({ ...policy, lan_observer_enabled: e.target.checked })
                  }
                  style={{ marginTop: "3px" }}
                />
                <div>
                  <strong style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <Network size={14} color="#059669" /> Transparent L2 LAN Observer (No Router DNS Change Needed)
                  </strong>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    Safely forwards non-quarantined LAN peers through NETOPS (with kernel IP forwarding enabled) to read DNS, HTTPS TLS SNI, QUIC/HTTP3, and HTTP Host headers. Automatically restores ARP tables when disabled.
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
                    fontFamily: "var(--font-mono)",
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
                    fontFamily: "var(--font-mono)",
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
