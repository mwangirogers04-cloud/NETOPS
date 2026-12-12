import React, { useEffect, useState, useCallback, useMemo } from "react";
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Flame,
  Ban,
  CheckCircle2,
  Plus,
  Trash2,
  RefreshCw,
  Search,
  Globe,
  Server,
  Network,
  Laptop,
  Lock,
  Zap,
  X,
  Activity,
  Terminal,
  SlidersHorizontal,
  Radio,
} from "lucide-react";

const CATEGORY_KEYS = new Set([
  "social_media",
  "streaming",
  "gaming",
  "gambling_adult",
  "adult",
  "gambling",
  "doh_bypass",
]);

const SERVICE_ALIASES = new Set([
  "ssh",
  "telnet",
  "ftp",
  "smtp",
  "http",
  "smb",
  "rdp",
  "vnc",
  "bittorrent",
  "torrent",
]);

function detectQuickInputType(raw) {
  const val = (raw || "").trim();
  if (!val) return null;
  const lower = val.toLowerCase();
  const cat = lower.replace(/[\s-]+/g, "_");
  if (CATEGORY_KEYS.has(cat)) return { type: "CATEGORY", color: "#7c3aed", bg: "#f5f3ff" };
  if (SERVICE_ALIASES.has(lower)) return { type: "PORT / SERVICE", color: "#d97706", bg: "#fffbeb" };
  if (/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(val)) return { type: "DEVICE MAC", color: "#0284c7", bg: "#f0f9ff" };
  if (/^(?:(?:tcp|udp|any)\s*[:/\s]\s*)?(?:port\s+)?\d{1,5}(?:\s*[-:]\s*\d{1,5})?$/i.test(val)) {
    return { type: "PORT", color: "#d97706", bg: "#fffbeb" };
  }
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(val) || val.includes(":")) {
    if (!val.includes("/") && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(val)) {
      return { type: "LAN DEVICE", color: "#0284c7", bg: "#f0f9ff" };
    }
    return { type: "IP / SUBNET", color: "#dc2626", bg: "#fef2f2" };
  }
  if (val.includes(".")) return { type: "DOMAIN", color: "#059669", bg: "#ecfdf5" };
  return null;
}

const RULE_TYPE_META = {
  domain: { label: "Domain", color: "#059669", bg: "#ecfdf5", Icon: Globe },
  ip: { label: "IP / Subnet", color: "#dc2626", bg: "#fef2f2", Icon: Network },
  port: { label: "Port / Proto", color: "#d97706", bg: "#fffbeb", Icon: Terminal },
  device: { label: "Device", color: "#0284c7", bg: "#f0f9ff", Icon: Laptop },
  category: { label: "Category", color: "#7c3aed", bg: "#f5f3ff", Icon: ShieldAlert },
};

export default function FirewallConsolePage({
  API_URL,
  currentUser,
  getAuthHeaders,
}) {
  const [rules, setRules] = useState([]);
  const [summary, setSummary] = useState(null);
  const [presets, setPresets] = useState([]);
  const [agents, setAgents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);

  // Quick-block bar state
  const [quickInput, setQuickInput] = useState("");
  const [quickAction, setQuickAction] = useState("block");
  const [quickBusy, setQuickBusy] = useState(false);

  // Table filter state
  const [typeFilter, setTypeFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");

  // Toast / banner
  const [toast, setToast] = useState(null);

  // New Rule Modal state
  const [showModal, setShowModal] = useState(false);
  const [newRule, setNewRule] = useState({
    name: "",
    rule_type: "domain",
    target: "",
    protocol: "any",
    direction: "both",
    action: "block",
    priority: 100,
    scope: "all",
    notes: "",
  });
  const [modalBusy, setModalBusy] = useState(false);

  const showNotice = useCallback((text, kind = "success") => {
    setToast({ text, kind });
    setTimeout(() => {
      setToast((prev) => (prev && prev.text === text ? null : prev));
    }, 5000);
  }, []);

  const fetchAll = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const headers = getAuthHeaders ? getAuthHeaders() : {};
      const [rulesRes, presetsRes, agentsRes] = await Promise.all([
        fetch(`${API_URL}/firewall/rules`, { headers }),
        fetch(`${API_URL}/firewall/rules/presets`, { headers }),
        fetch(`${API_URL}/firewall/agents-status`, { headers }),
      ]);

      if (rulesRes.ok) {
        const data = await rulesRes.json();
        setRules(data.rules || []);
        setSummary(data.summary || null);
      }
      if (presetsRes.ok) {
        const data = await presetsRes.json();
        setPresets(data.presets || []);
      }
      if (agentsRes.ok) {
        const data = await agentsRes.json();
        setAgents(data.agents || []);
      }
    } catch (err) {
      console.error("Failed to load firewall console data:", err);
    } finally {
      if (!silent) setLoading(false);
    }
  }, [API_URL, getAuthHeaders]);

  useEffect(() => {
    fetchAll(false);
    const interval = setInterval(() => fetchAll(true), 12000);
    return () => clearInterval(interval);
  }, [fetchAll]);

  const detectedQuick = useMemo(() => detectQuickInputType(quickInput), [quickInput]);

  const handleQuickBlock = async (e) => {
    e.preventDefault();
    const target = quickInput.trim();
    if (!target) return;
    setQuickBusy(true);
    try {
      const headers = {
        "Content-Type": "application/json",
        ...(getAuthHeaders ? getAuthHeaders() : {}),
      };
      const res = await fetch(`${API_URL}/firewall/rules/quick-block`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          target,
          action: quickAction,
          scope: "all",
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showNotice(data.detail || "Could not enforce firewall rule.", "error");
      } else {
        setQuickInput("");
        showNotice(data.message || `Enforced ${quickAction} for ${target}`, "success");
        await fetchAll(true);
      }
    } catch (err) {
      showNotice(`Network error: ${err.message}`, "error");
    } finally {
      setQuickBusy(false);
    }
  };

  const handleToggleRule = async (rule) => {
    try {
      const headers = {
        "Content-Type": "application/json",
        ...(getAuthHeaders ? getAuthHeaders() : {}),
      };
      const res = await fetch(`${API_URL}/firewall/rules/${rule.id}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      const data = await res.json();
      if (!res.ok) {
        showNotice(data.detail || "Failed to update rule", "error");
      } else {
        showNotice(
          `Rule '${rule.name}' ${!rule.enabled ? "enabled & enforced" : "paused"}.`,
          "success"
        );
        await fetchAll(true);
      }
    } catch (err) {
      showNotice(`Error toggling rule: ${err.message}`, "error");
    }
  };

  const handleDeleteRule = async (rule) => {
    try {
      const headers = getAuthHeaders ? getAuthHeaders() : {};
      const res = await fetch(`${API_URL}/firewall/rules/${rule.id}`, {
        method: "DELETE",
        headers,
      });
      const data = await res.json();
      if (!res.ok) {
        showNotice(data.detail || "Failed to delete rule", "error");
      } else {
        showNotice(data.message || `Removed rule '${rule.name}'`, "success");
        await fetchAll(true);
      }
    } catch (err) {
      showNotice(`Error deleting rule: ${err.message}`, "error");
    }
  };

  const handleTogglePreset = async (preset) => {
    try {
      const headers = {
        "Content-Type": "application/json",
        ...(getAuthHeaders ? getAuthHeaders() : {}),
      };
      const nextEnabled = !preset.active;
      const res = await fetch(`${API_URL}/firewall/rules/presets/toggle`, {
        method: "POST",
        headers,
        body: JSON.stringify({ preset_id: preset.id, enabled: nextEnabled }),
      });
      const data = await res.json();
      if (!res.ok) {
        showNotice(data.detail || "Could not toggle preset", "error");
      } else {
        showNotice(
          `${preset.name}: ${nextEnabled ? "ACTIVE & ENFORCED" : "DISABLED"}`,
          "success"
        );
        await fetchAll(true);
      }
    } catch (err) {
      showNotice(`Error toggling preset: ${err.message}`, "error");
    }
  };

  const handleSyncNow = async () => {
    setSyncing(true);
    try {
      const headers = getAuthHeaders ? getAuthHeaders() : {};
      const res = await fetch(`${API_URL}/firewall/rules/sync-now`, {
        method: "POST",
        headers,
      });
      const data = await res.json();
      if (res.ok) {
        showNotice(data.message || "Firewall rules synced immediately.", "success");
        await fetchAll(true);
      } else {
        showNotice(data.detail || "Sync failed.", "error");
      }
    } catch (err) {
      showNotice(`Sync error: ${err.message}`, "error");
    } finally {
      setSyncing(false);
    }
  };

  const handleCreateCustomRule = async (e) => {
    e.preventDefault();
    if (!newRule.target.trim()) return;
    setModalBusy(true);
    try {
      const headers = {
        "Content-Type": "application/json",
        ...(getAuthHeaders ? getAuthHeaders() : {}),
      };
      const res = await fetch(`${API_URL}/firewall/rules`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          ...newRule,
          name: newRule.name.trim() || null,
          priority: Number(newRule.priority) || 100,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showNotice(data.detail || "Could not create rule.", "error");
      } else {
        setShowModal(false);
        setNewRule({
          name: "",
          rule_type: "domain",
          target: "",
          protocol: "any",
          direction: "both",
          action: "block",
          priority: 100,
          scope: "all",
          notes: "",
        });
        showNotice(data.message || "Firewall rule created and enforced.", "success");
        await fetchAll(true);
      }
    } catch (err) {
      showNotice(`Error creating rule: ${err.message}`, "error");
    } finally {
      setModalBusy(false);
    }
  };

  const filteredRules = useMemo(() => {
    return rules.filter((r) => {
      if (typeFilter !== "all" && r.rule_type !== typeFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        return (
          (r.name || "").toLowerCase().includes(q) ||
          (r.target || "").toLowerCase().includes(q) ||
          (r.notes || "").toLowerCase().includes(q) ||
          (r.created_by || "").toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [rules, typeFilter, searchQuery]);

  const totalHits = (summary?.total_hits || 0) + (summary?.dns_queries_blocked || 0);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
      {/* FIREWALL COMMAND HEADER */}
      <div
        style={{
          background: "linear-gradient(135deg, #0f172a 0%, #1e293b 55%, #3f0d12 100%)",
          borderRadius: "14px",
          padding: "22px 24px",
          color: "#f8fafc",
          border: "1px solid rgba(248, 113, 113, 0.25)",
          boxShadow: "0 10px 28px rgba(15, 23, 42, 0.22)",
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "16px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          <div
            style={{
              width: "48px",
              height: "48px",
              borderRadius: "12px",
              background: "rgba(239, 68, 68, 0.18)",
              border: "1px solid rgba(248, 113, 113, 0.45)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              color: "#f87171",
            }}
          >
            <Flame size={26} />
          </div>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <h2 style={{ margin: 0, fontSize: "21px", fontWeight: 700, letterSpacing: "-0.01em" }}>
                NETOPS Unified Firewall Console
              </h2>
              <span
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  padding: "3px 10px",
                  borderRadius: "999px",
                  fontSize: "11px",
                  fontWeight: 700,
                  background: "rgba(16, 185, 129, 0.18)",
                  color: "#34d399",
                  border: "1px solid rgba(52, 211, 153, 0.4)",
                }}
              >
                <Radio size={12} /> ENFORCING LIVE
              </span>
              {summary?.rules_version && (
                <span
                  style={{
                    fontSize: "11px",
                    fontFamily: "var(--font-mono)",
                    padding: "2px 8px",
                    borderRadius: "6px",
                    background: "rgba(255,255,255,0.08)",
                    color: "#cbd5e1",
                  }}
                >
                  Policy v{summary.rules_version}
                </span>
              )}
            </div>
            <p style={{ margin: "4px 0 0", fontSize: "13px", color: "#cbd5e1" }}>
              Block websites, IPs, subnets, ports, protocols, or LAN devices in one click — enforced
              instantly on the gateway and automatically synced to all connected agents.
            </p>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <button
            type="button"
            onClick={handleSyncNow}
            disabled={syncing}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              padding: "9px 14px",
              borderRadius: "8px",
              border: "1px solid rgba(255,255,255,0.2)",
              background: "rgba(255,255,255,0.08)",
              color: "#f8fafc",
              fontWeight: 600,
              fontSize: "13px",
              cursor: syncing ? "wait" : "pointer",
            }}
          >
            <RefreshCw size={15} className={syncing ? "spin" : ""} />
            {syncing ? "Syncing..." : "Force Sync"}
          </button>
          <button
            type="button"
            onClick={() => setShowModal(true)}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              padding: "9px 16px",
              borderRadius: "8px",
              border: "none",
              background: "#ef4444",
              color: "#ffffff",
              fontWeight: 700,
              fontSize: "13px",
              cursor: "pointer",
              boxShadow: "0 4px 12px rgba(239, 68, 68, 0.35)",
            }}
          >
            <Plus size={16} /> New Firewall Rule
          </button>
        </div>
      </div>

      {/* TOAST NOTIFICATION */}
      {toast && (
        <div
          style={{
            padding: "12px 16px",
            borderRadius: "10px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            fontSize: "13px",
            fontWeight: 600,
            background: toast.kind === "error" ? "#fef2f2" : "#ecfdf5",
            color: toast.kind === "error" ? "#991b1b" : "#065f46",
            border: `1px solid ${toast.kind === "error" ? "#fecaca" : "#a7f3d0"}`,
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
            {toast.kind === "error" ? <ShieldAlert size={16} /> : <CheckCircle2 size={16} />}
            {toast.text}
          </span>
          <button
            type="button"
            onClick={() => setToast(null)}
            style={{ background: "none", border: "none", cursor: "pointer", color: "inherit" }}
          >
            <X size={15} />
          </button>
        </div>
      )}

      {/* KPI SUMMARY CARDS */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
          gap: "14px",
        }}
      >
        <div className="panel" style={{ padding: "16px 18px", borderLeft: "4px solid #dc2626" }}>
          <div style={{ fontSize: "11.5px", fontWeight: 700, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em" }}>
            Active Block Rules
          </div>
          <div style={{ fontFamily: "var(--font-display)", fontVariantNumeric: "tabular-nums", fontSize: "28px", fontWeight: 800, color: "var(--text-primary)", marginTop: "5px" }}>
            {summary?.active_blocks ?? 0}
            <span style={{ fontSize: "13px", fontWeight: 500, color: "var(--text-muted)", marginLeft: "6px" }}>
              / {summary?.total_rules ?? 0} total
            </span>
          </div>
          <div style={{ fontSize: "12px", color: "#10b981", marginTop: "4px", fontWeight: 600 }}>
            {summary?.active_allows ?? 0} explicit allow rule(s)
          </div>
        </div>

        <div className="panel" style={{ padding: "16px 18px", borderLeft: "4px solid #10b981" }}>
          <div style={{ fontSize: "11.5px", fontWeight: 700, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em" }}>
            Blocked Domains
          </div>
          <div style={{ fontFamily: "var(--font-display)", fontVariantNumeric: "tabular-nums", fontSize: "28px", fontWeight: 800, color: "var(--text-primary)", marginTop: "5px" }}>
            {summary?.blocked_domains_count ?? 0}
          </div>
          <div style={{ fontSize: "12px", color: summary?.dns_running ? "#10b981" : "#f59e0b", marginTop: "4px", fontWeight: 600 }}>
            DNS Sinkhole: {summary?.dns_running ? "Listening (Port 53)" : "Host + Agent Mode"}
          </div>
        </div>

        <div className="panel" style={{ padding: "16px 18px", borderLeft: "4px solid #8b5cf6" }}>
          <div style={{ fontSize: "11.5px", fontWeight: 700, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em" }}>
            Blocked Hits (Live)
          </div>
          <div style={{ fontFamily: "var(--font-display)", fontVariantNumeric: "tabular-nums", fontSize: "28px", fontWeight: 800, color: "var(--text-primary)", marginTop: "5px" }}>
            {totalHits.toLocaleString()}
          </div>
          <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px" }}>
            Kernel packets + DNS sinkhole blocks
          </div>
        </div>

        <div className="panel" style={{ padding: "16px 18px", borderLeft: "4px solid var(--accent)" }}>
          <div style={{ fontSize: "11.5px", fontWeight: 700, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em" }}>
            Connected Agents Synced
          </div>
          <div style={{ fontFamily: "var(--font-display)", fontVariantNumeric: "tabular-nums", fontSize: "28px", fontWeight: 800, color: "var(--text-primary)", marginTop: "5px" }}>
            {summary?.synced_agents ?? 0}
            <span style={{ fontSize: "13px", fontWeight: 500, color: "var(--text-muted)", marginLeft: "6px" }}>
              / {summary?.connected_agents ?? 0} online
            </span>
          </div>
          <div style={{ fontSize: "12px", color: "var(--accent-text)", marginTop: "4px", fontWeight: 600 }}>
            Auto-enforced on Linux, Windows & macOS
          </div>
        </div>
      </div>

      {/* INSTANT "BLOCK ANYTHING" BAR */}
      <div
        className="panel"
        style={{
          padding: "20px",
          background: "var(--bg-surface)",
          border: "1px solid var(--border)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "10px", flexWrap: "wrap" }}>
          <Zap size={18} color="#dc2626" />
          <h3 style={{ margin: 0, fontFamily: "var(--font-display)", fontSize: "15.5px", fontWeight: 800, color: "var(--text-primary)" }}>
            Instant Block Anything
          </h3>
          <span style={{ fontSize: "12px", color: "var(--text-muted)" }}>
            Type a website, IP, CIDR subnet, port (e.g. tcp:3389 or rdp), device IP/MAC, or category
          </span>
        </div>

        <form
          onSubmit={handleQuickBlock}
          style={{ display: "flex", flexWrap: "wrap", gap: "10px", alignItems: "center" }}
        >
          <div style={{ position: "relative", flex: "1 1 320px" }}>
            <input
              type="text"
              value={quickInput}
              onChange={(e) => setQuickInput(e.target.value)}
              placeholder="e.g. youtube.com, 185.220.101.0/24, tcp:3389, 192.168.0.55, AA:BB:CC:DD:EE:FF, social_media"
              style={{
                width: "100%",
                padding: "11px 120px 11px 14px",
                borderRadius: "10px",
                border: "1.5px solid #cbd5e1",
                fontSize: "14px",
                outline: "none",
                boxSizing: "border-box",
              }}
            />
            {detectedQuick && (
              <span
                style={{
                  position: "absolute",
                  right: "10px",
                  top: "50%",
                  transform: "translateY(-50%)",
                  padding: "3px 8px",
                  borderRadius: "6px",
                  fontSize: "11px",
                  fontWeight: 700,
                  color: detectedQuick.color,
                  background: detectedQuick.bg,
                  border: `1px solid ${detectedQuick.color}33`,
                }}
              >
                {detectedQuick.type}
              </span>
            )}
          </div>

          <select
            value={quickAction}
            onChange={(e) => setQuickAction(e.target.value)}
            style={{
              padding: "11px 12px",
              borderRadius: "10px",
              border: "1.5px solid #cbd5e1",
              fontSize: "13px",
              fontWeight: 700,
              color: quickAction === "block" ? "#dc2626" : "#059669",
              background: "#ffffff",
            }}
          >
            <option value="block">BLOCK</option>
            <option value="allow">ALLOW</option>
          </select>

          <button
            type="submit"
            disabled={quickBusy || !quickInput.trim()}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              padding: "11px 20px",
              borderRadius: "10px",
              border: "none",
              background: quickAction === "block" ? "#dc2626" : "#059669",
              color: "#ffffff",
              fontWeight: 700,
              fontSize: "14px",
              cursor: quickBusy || !quickInput.trim() ? "not-allowed" : "pointer",
              opacity: quickBusy || !quickInput.trim() ? 0.65 : 1,
            }}
          >
            {quickAction === "block" ? <Ban size={16} /> : <ShieldCheck size={16} />}
            {quickBusy ? "Enforcing..." : quickAction === "block" ? "Block Now" : "Allow Now"}
          </button>
        </form>

        <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", marginTop: "10px", alignItems: "center" }}>
          <span style={{ fontSize: "12px", color: "#64748b" }}>Quick try:</span>
          {["tiktok.com", "youtube.com", "tcp:3389", "udp:6881-6889", "185.220.101.0/24", "rdp"].map((chip) => (
            <button
              key={chip}
              type="button"
              onClick={() => setQuickInput(chip)}
              style={{
                padding: "3px 9px",
                borderRadius: "999px",
                border: "1px solid #e2e8f0",
                background: "#ffffff",
                fontSize: "12px",
                color: "#334155",
                cursor: "pointer",
                fontFamily: "monospace",
              }}
            >
              {chip}
            </button>
          ))}
        </div>
      </div>

      {/* 1-CLICK SECURITY PRESETS */}
      <div className="panel" style={{ padding: "18px 20px" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <SlidersHorizontal size={17} color="#0f172a" />
            <h3 style={{ margin: 0, fontSize: "15px", fontWeight: 700 }}>
              1-Click Firewall Protection Presets
            </h3>
          </div>
          <span style={{ fontSize: "12px", color: "#64748b" }}>
            Toggle any shield on or off — takes effect immediately
          </span>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
            gap: "12px",
          }}
        >
          {presets.map((preset) => (
            <div
              key={preset.id}
              onClick={() => handleTogglePreset(preset)}
              style={{
                padding: "13px 14px",
                borderRadius: "10px",
                border: preset.active ? "1.5px solid #dc2626" : "1px solid var(--border)",
                background: preset.active ? "rgba(220, 38, 38, 0.1)" : "var(--bg-subtle)",
                cursor: "pointer",
                display: "flex",
                alignItems: "flex-start",
                justifyContent: "space-between",
                gap: "10px",
                transition: "all 0.15s ease",
              }}
            >
              <div>
                <div style={{ fontFamily: "var(--font-display)", fontSize: "13px", fontWeight: 700, color: "var(--text-primary)" }}>
                  {preset.name}
                </div>
                <div style={{ fontSize: "11.5px", color: "var(--text-muted)", marginTop: "3px", lineHeight: 1.35 }}>
                  {preset.description}
                </div>
              </div>
              <span
                style={{
                  flexShrink: 0,
                  padding: "3px 9px",
                  borderRadius: "999px",
                  fontSize: "11px",
                  fontWeight: 700,
                  background: preset.active ? "#dc2626" : "var(--bg-muted)",
                  color: preset.active ? "#ffffff" : "var(--text-secondary)",
                }}
              >
                {preset.active ? "BLOCKED" : "OFF"}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* FIREWALL POLICY RULES TABLE */}
      <div className="panel" style={{ padding: "18px 20px" }}>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "12px",
            marginBottom: "14px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <Shield size={18} color="#dc2626" />
            <h3 style={{ margin: 0, fontSize: "15px", fontWeight: 700 }}>
              Firewall Policy Table ({filteredRules.length})
            </h3>
            <div style={{ display: "flex", gap: "6px", marginLeft: "8px", flexWrap: "wrap" }}>
              {[
                ["all", "All"],
                ["domain", "Domains"],
                ["ip", "IPs & Subnets"],
                ["port", "Ports"],
                ["device", "Devices"],
                ["category", "Categories"],
              ].map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setTypeFilter(val)}
                  style={{
                    padding: "4px 10px",
                    borderRadius: "999px",
                    fontSize: "12px",
                    fontWeight: 600,
                    cursor: "pointer",
                    border: typeFilter === val ? "1px solid transparent" : "1px solid var(--border-strong)",
                    background: typeFilter === val ? "var(--brand-gradient)" : "var(--bg-subtle)",
                    color: typeFilter === val ? "#ffffff" : "var(--text-secondary)",
                  }}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div style={{ position: "relative", minWidth: "220px" }}>
            <Search
              size={14}
              style={{ position: "absolute", left: "10px", top: "50%", transform: "translateY(-50%)", color: "#94a3b8" }}
            />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search rules..."
              style={{
                width: "100%",
                padding: "7px 10px 7px 30px",
                borderRadius: "8px",
                border: "1px solid #cbd5e1",
                fontSize: "13px",
                boxSizing: "border-box",
              }}
            />
          </div>
        </div>

        {loading ? (
          <div style={{ padding: "32px", textAlign: "center", color: "#64748b" }}>
            Loading firewall rules...
          </div>
        ) : filteredRules.length === 0 ? (
          <div
            style={{
              padding: "36px 20px",
              textAlign: "center",
              color: "#64748b",
              background: "#f8fafc",
              borderRadius: "10px",
              border: "1px dashed #cbd5e1",
            }}
          >
            <ShieldCheck size={32} color="#94a3b8" style={{ marginBottom: "8px" }} />
            <div style={{ fontWeight: 600, color: "#334155" }}>No firewall rules match this filter yet</div>
            <div style={{ fontSize: "13px", marginTop: "4px" }}>
              Use the <strong>Instant Block Anything</strong> bar above or enable a 1-Click Preset to start blocking traffic.
            </div>
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
              <thead>
                <tr style={{ borderBottom: "2px solid #e2e8f0", textAlign: "left", color: "#64748b", fontSize: "11.5px", textTransform: "uppercase" }}>
                  <th style={{ padding: "10px 8px" }}>Priority</th>
                  <th style={{ padding: "10px 8px" }}>State</th>
                  <th style={{ padding: "10px 8px" }}>Action</th>
                  <th style={{ padding: "10px 8px" }}>Rule &amp; Target</th>
                  <th style={{ padding: "10px 8px" }}>Type / Proto</th>
                  <th style={{ padding: "10px 8px" }}>Scope</th>
                  <th style={{ padding: "10px 8px" }}>Hits</th>
                  <th style={{ padding: "10px 8px" }}>Created By</th>
                  <th style={{ padding: "10px 8px", textAlign: "right" }}>Delete</th>
                </tr>
              </thead>
              <tbody>
                {filteredRules.map((rule) => {
                  const meta = RULE_TYPE_META[rule.rule_type] || RULE_TYPE_META.domain;
                  const TypeIcon = meta.Icon;
                  return (
                    <tr
                      key={rule.id}
                      style={{
                        borderBottom: "1px solid #f1f5f9",
                        opacity: rule.enabled ? 1 : 0.55,
                      }}
                    >
                      <td style={{ padding: "10px 8px", fontFamily: "var(--font-mono)", fontWeight: 600, color: "var(--text-muted)" }}>
                        #{rule.priority}
                      </td>
                      <td style={{ padding: "10px 8px" }}>
                        <button
                          type="button"
                          onClick={() => handleToggleRule(rule)}
                          title={rule.enabled ? "Click to pause rule" : "Click to enable rule"}
                          style={{
                            padding: "4px 10px",
                            borderRadius: "999px",
                            border: "none",
                            fontSize: "11px",
                            fontWeight: 700,
                            cursor: "pointer",
                            background: rule.enabled ? "#dcfce7" : "#f1f5f9",
                            color: rule.enabled ? "#166534" : "#64748b",
                          }}
                        >
                          {rule.enabled ? "ON" : "PAUSED"}
                        </button>
                      </td>
                      <td style={{ padding: "10px 8px" }}>
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "4px",
                            padding: "3px 9px",
                            borderRadius: "6px",
                            fontSize: "11px",
                            fontWeight: 800,
                            background: rule.action === "block" ? "#fee2e2" : "#dcfce7",
                            color: rule.action === "block" ? "#991b1b" : "#166534",
                          }}
                        >
                          {rule.action === "block" ? <Ban size={12} /> : <ShieldCheck size={12} />}
                          {rule.action.toUpperCase()}
                        </span>
                      </td>
                      <td style={{ padding: "10px 8px" }}>
                        <div style={{ fontWeight: 700, color: "var(--text-primary)" }}>{rule.name}</div>
                        <div style={{ fontFamily: "var(--font-mono)", fontSize: "12px", color: "var(--text-muted)" }}>
                          {rule.target}
                        </div>
                      </td>
                      <td style={{ padding: "10px 8px" }}>
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "5px",
                            padding: "2px 8px",
                            borderRadius: "6px",
                            fontSize: "11.5px",
                            fontWeight: 600,
                            color: meta.color,
                            background: meta.bg,
                          }}
                        >
                          <TypeIcon size={12} /> {meta.label}
                        </span>
                        <div style={{ fontSize: "11px", color: "#64748b", marginTop: "3px" }}>
                          {rule.protocol.toUpperCase()} · {rule.direction}
                        </div>
                      </td>
                      <td style={{ padding: "10px 8px", fontSize: "12px", color: "#334155" }}>
                        {rule.scope === "all"
                          ? "Gateway + Agents"
                          : rule.scope === "gateway"
                          ? "Gateway Only"
                          : "Agents Only"}
                      </td>
                      <td style={{ padding: "10px 8px", fontFamily: "var(--font-mono)", fontWeight: 700, color: "var(--text-primary)" }}>
                        {(rule.hit_count || 0).toLocaleString()}
                      </td>
                      <td style={{ padding: "10px 8px", fontSize: "12px", color: "#64748b" }}>
                        {rule.created_by || "system"}
                      </td>
                      <td style={{ padding: "10px 8px", textAlign: "right" }}>
                        <button
                          type="button"
                          onClick={() => handleDeleteRule(rule)}
                          title="Delete firewall rule"
                          style={{
                            padding: "6px",
                            borderRadius: "6px",
                            border: "1px solid #fecaca",
                            background: "#fff5f5",
                            color: "#dc2626",
                            cursor: "pointer",
                          }}
                        >
                          <Trash2 size={14} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* CONNECTED AGENTS SYNC STATUS */}
      <div className="panel" style={{ padding: "18px 20px" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <Activity size={17} color="#0284c7" />
            <h3 style={{ margin: 0, fontSize: "15px", fontWeight: 700 }}>
              Connected Endpoint Agents ({agents.length})
            </h3>
          </div>
          <span style={{ fontSize: "12px", color: "#64748b" }}>
            Machines running <code>netops_probe.py --watch</code> enforce rules automatically
          </span>
        </div>

        {agents.length === 0 ? (
          <div
            style={{
              padding: "16px",
              borderRadius: "10px",
              background: "#f8fafc",
              border: "1px solid #e2e8f0",
              fontSize: "13px",
              color: "#475569",
            }}
          >
            No remote endpoint agents have reported a firewall sync yet. Local gateway enforcement is active;
            to enforce rules on any remote Linux/Windows/macOS machine, run:
            <pre
              style={{
                marginTop: "8px",
                marginBottom: 0,
                padding: "10px 12px",
                borderRadius: "8px",
                background: "#0f172a",
                color: "#e2e8f0",
                fontSize: "12px",
                overflowX: "auto",
              }}
            >
              {`python3 agent/netops_probe.py --watch --server ${API_URL}`}
            </pre>
          </div>
        ) : (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
              gap: "12px",
            }}
          >
            {agents.map((ag) => (
              <div
                key={ag.agent_id}
                style={{
                  padding: "12px 14px",
                  borderRadius: "10px",
                  border: "1px solid #e2e8f0",
                  background: "#ffffff",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "10px",
                }}
              >
                <div>
                  <div style={{ fontWeight: 700, fontSize: "13px", color: "var(--text-primary)" }}>
                    {ag.hostname || ag.agent_id}
                  </div>
                  <div style={{ fontSize: "12px", color: "#64748b" }}>
                    {ag.ip_address || "Unknown IP"} · {ag.os_name || "Endpoint"}
                  </div>
                  <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "2px", fontFamily: "var(--font-mono)" }}>
                    v{ag.rules_version || "-"} · {ag.applied_count} applied
                  </div>
                </div>
                <span
                  style={{
                    padding: "3px 9px",
                    borderRadius: "999px",
                    fontSize: "11px",
                    fontWeight: 700,
                    background: ag.in_sync ? "#dcfce7" : "#fef3c7",
                    color: ag.in_sync ? "#166534" : "#92400e",
                  }}
                >
                  {ag.in_sync ? "SYNCED" : "PENDING"}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* NEW CUSTOM FIREWALL RULE MODAL */}
      {showModal && (
        <div
          className="modal-overlay"
          onClick={() => !modalBusy && setShowModal(false)}
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(15, 23, 42, 0.55)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 1000,
            padding: "16px",
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: "#ffffff",
              borderRadius: "14px",
              width: "100%",
              maxWidth: "520px",
              padding: "22px 24px",
              boxShadow: "0 20px 50px rgba(15, 23, 42, 0.3)",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
              <h3 style={{ margin: 0, fontSize: "17px", fontWeight: 700, display: "flex", alignItems: "center", gap: "8px" }}>
                <Flame size={18} color="#dc2626" /> Create Firewall Rule
              </h3>
              <button
                type="button"
                onClick={() => setShowModal(false)}
                style={{ background: "none", border: "none", cursor: "pointer", color: "#64748b" }}
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleCreateCustomRule} style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                <div>
                  <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Rule Type</label>
                  <select
                    value={newRule.rule_type}
                    onChange={(e) => setNewRule({ ...newRule, rule_type: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px" }}
                  >
                    <option value="domain">Website / Domain</option>
                    <option value="ip">IP Address / CIDR Subnet</option>
                    <option value="port">Port / Port Range</option>
                    <option value="device">LAN Device (IP or MAC)</option>
                    <option value="category">Web Category</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Action</label>
                  <select
                    value={newRule.action}
                    onChange={(e) => setNewRule({ ...newRule, action: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px" }}
                  >
                    <option value="block">BLOCK (Drop / Reset)</option>
                    <option value="allow">ALLOW (Permit / Whitelist)</option>
                  </select>
                </div>
              </div>

              <div>
                <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Target</label>
                {newRule.rule_type === "category" ? (
                  <select
                    value={newRule.target}
                    onChange={(e) => setNewRule({ ...newRule, target: e.target.value })}
                    required
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px" }}
                  >
                    <option value="">Select category...</option>
                    <option value="social_media">Social Media</option>
                    <option value="streaming">Video &amp; Audio Streaming</option>
                    <option value="gambling_adult">Betting &amp; Adult</option>
                    <option value="gaming">Online Gaming</option>
                    <option value="doh_bypass">DNS-over-HTTPS Bypass</option>
                  </select>
                ) : (
                  <input
                    type="text"
                    required
                    value={newRule.target}
                    onChange={(e) => setNewRule({ ...newRule, target: e.target.value })}
                    placeholder={
                      newRule.rule_type === "domain"
                        ? "e.g. youtube.com"
                        : newRule.rule_type === "ip"
                        ? "e.g. 185.220.101.0/24"
                        : newRule.rule_type === "port"
                        ? "e.g. 3389 or 6881-6889"
                        : "e.g. 192.168.0.55 or AA:BB:CC:DD:EE:FF"
                    }
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px", boxSizing: "border-box" }}
                  />
                )}
              </div>

              <div>
                <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Rule Name (optional)</label>
                <input
                  type="text"
                  value={newRule.name}
                  onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
                  placeholder="Auto-generated if left blank"
                  style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px", boxSizing: "border-box" }}
                />
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "10px" }}>
                <div>
                  <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Protocol</label>
                  <select
                    value={newRule.protocol}
                    onChange={(e) => setNewRule({ ...newRule, protocol: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px" }}
                  >
                    <option value="any">ANY</option>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="icmp">ICMP</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Direction</label>
                  <select
                    value={newRule.direction}
                    onChange={(e) => setNewRule({ ...newRule, direction: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px" }}
                  >
                    <option value="both">Both</option>
                    <option value="outbound">Outbound</option>
                    <option value="inbound">Inbound</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Priority</label>
                  <input
                    type="number"
                    min={1}
                    max={9999}
                    value={newRule.priority}
                    onChange={(e) => setNewRule({ ...newRule, priority: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px", boxSizing: "border-box" }}
                  />
                </div>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                <div>
                  <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Enforcement Scope</label>
                  <select
                    value={newRule.scope}
                    onChange={(e) => setNewRule({ ...newRule, scope: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px" }}
                  >
                    <option value="all">Gateway + All Connected Agents</option>
                    <option value="gateway">Local Gateway Only</option>
                    <option value="agents">Connected Agents Only</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: "12px", fontWeight: 600, color: "#475569" }}>Notes</label>
                  <input
                    type="text"
                    value={newRule.notes}
                    onChange={(e) => setNewRule({ ...newRule, notes: e.target.value })}
                    placeholder="Reason for rule..."
                    style={{ width: "100%", padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1", marginTop: "4px", boxSizing: "border-box" }}
                  />
                </div>
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "8px" }}>
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  style={{
                    padding: "9px 16px",
                    borderRadius: "8px",
                    border: "1px solid #cbd5e1",
                    background: "#ffffff",
                    fontWeight: 600,
                    cursor: "pointer",
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={modalBusy}
                  style={{
                    padding: "9px 18px",
                    borderRadius: "8px",
                    border: "none",
                    background: "#dc2626",
                    color: "#ffffff",
                    fontWeight: 700,
                    cursor: modalBusy ? "wait" : "pointer",
                  }}
                >
                  {modalBusy ? "Enforcing..." : "Create & Enforce Rule"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
