import React, { useEffect, useRef, useState } from "react";
import {
  LayoutDashboard,
  Laptop,
  Radar,
  AlertTriangle,
  ShieldCheck,
  ShieldAlert,
  PackageCheck,
  Network,
  Map as MapIcon,
  FileText,
  Users,
  Activity,
  Globe,
  Settings,
  Phone,
  Mail,
  RefreshCw,
  Check,
  CheckCircle2,
  X,
  XCircle,
  Lock,
  Unlock,
  Ban,
  Clock,
  Wifi,
  WifiOff,
  Cable,
  Trash2,
  Pencil,
  RotateCcw,
  Bell,
  Sliders,
  Filter,
  Plus,
  Eye,
  EyeOff,
  KeyRound,
  Download,
  Upload,
  BellOff,
  Play,
  HelpCircle,
  Smartphone,
  Camera,
  Printer,
  Server,
  Radio,
  Moon,
  Sun,
  Palette,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  LogOut,
  CheckCheck,
  Shield,
  Crown as CrownIcon,
  User,
  MessageCircle,
  Cpu,
  Search,
  Calendar,
  Zap,
  Package,
  ClipboardList,
  Stethoscope,
  Building2,
  Terminal,
  Code2,
  Sparkles,
  Wrench,
  Edit3,
  TrendingUp,
  Folder,
  Pause,
  Send,
  Save,
  FileCode,
  FlaskConical,
  Lightbulb,
  Flame,
} from "lucide-react";
import LoginPage from "./components/LoginPage";
import UsersPage from "./components/UsersPage";
import UserMonitoringPage from "./components/UserMonitoringPage";
import WebActivityPage from "./components/WebActivityPage";
import FirewallConsolePage from "./components/FirewallConsolePage";
import SwitchVlanPage from "./components/SwitchVlanPage";
import NetworkTopologyMap from "./components/NetworkTopologyMap";
import NetOpsLogo from "./components/NetOpsLogo";
import { NETOPS_FAQS, FAQ_CATEGORIES } from "./data/faqs";
import {
  getDeviceInternetStatus,
  DeviceInterfaceBadge,
  TYPE_TO_VLAN,
  VLAN_TO_TYPE,
  isTypeAndVlanMatching,
  getExpectedVlanForType,
  isDeviceActuallyOnline,
  isDeviceInQuarantine,
  isDeviceOfflineRegistered,
} from "./utils/networkInterfaceStatus";
import { playBellSound } from "./utils/bellAudio";

const getDefaultApiUrl = () => {
  const configured = (import.meta.env.VITE_API_URL || "").trim().replace(/\/+$/, "");
  if (configured) {
    return configured;
  }
  if (import.meta.env.DEV) {
    return "http://localhost:8000";
  }
  return "https://api.netops.co.ke";
};

const getDefaultWsUrl = () => {
  const configuredWs = (import.meta.env.VITE_WS_URL || "").trim();
  if (configuredWs) {
    return configuredWs;
  }
  const configuredApi = (import.meta.env.VITE_API_URL || "").trim().replace(/\/+$/, "");
  if (configuredApi) {
    const wsBase = configuredApi
      .replace(/^https:\/\//i, "wss://")
      .replace(/^http:\/\//i, "ws://");
    return `${wsBase}/ws/events`;
  }
  if (import.meta.env.DEV) {
    return "ws://localhost:8000/ws/events";
  }
  return "wss://api.netops.co.ke/ws/events";
};

const API_URL = getDefaultApiUrl();
const WS_URL = getDefaultWsUrl();

export const fetchWithRetry = async (
  url,
  options = {},
  retries = 2,
  backoffMs = 800,
  timeoutMs = 15000
) => {
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(url, { ...options, signal: controller.signal });
      clearTimeout(timeoutId);
      return resp;
    } catch (err) {
      clearTimeout(timeoutId);
      const isLastAttempt = attempt === retries;
      const isNetworkError =
        err.name === 'AbortError' ||
        err.message?.includes('fetch') ||
        err.message?.includes('NetworkError') ||
        err.message?.includes('Failed to fetch');

      if (isLastAttempt || !isNetworkError) {
        throw err;
      }
      console.warn(
        `[NETOPS] Action fetch to ${url} failed (attempt ${attempt + 1}/${retries + 1}), retrying in ${backoffMs}ms...`,
        err
      );
      await new Promise((resolve) => setTimeout(resolve, backoffMs));
    }
  }
};

export const getDeviceIcon = (type, size = 16) => {
  switch (type) {
    case "phone":
    case "mobile":
    case "smartphone":
      return <Smartphone size={size} color="#10b981" />;
    case "ip_phone":
    case "voip":
      return <Phone size={size} color="#0284c7" />;
    case "computer":
      return <Laptop size={size} color="#3b82f6" />;
    case "cctv":
      return <Camera size={size} color="#8b5cf6" />;
    case "printer":
      return <Printer size={size} color="#64748b" />;
    case "server":
      return <Server size={size} color="#f59e0b" />;
    case "access_point":
    case "ap":
    case "wifi_ap":
      return <Radio size={size} color="#06b6d4" />;
    case "router":
      return <Globe size={size} color="#2563eb" />;
    case "firewall":
      return <ShieldCheck size={size} color="#dc2626" />;
    default:
      return <Laptop size={size} color="#64748b" />;
  }
};

function App() {
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const token = localStorage.getItem("netops_token");
      const user = localStorage.getItem("netops_user");
      if (token && user) {
        return JSON.parse(user);
      }
      return null;
    } catch {
      return null;
    }
  });

  const [activePage, setActivePage] = useState("dashboard");
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem("netops_theme") === "dark" ? "dark" : "light";
    } catch {
      return "light";
    }
  });
  const [accentTheme, setAccentTheme] = useState(() => {
    try {
      const saved = localStorage.getItem("netops_accent");
      return ["cobalt", "emerald", "violet", "amber", "rose"].includes(saved) ? saved : "cobalt";
    } catch {
      return "cobalt";
    }
  });
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return localStorage.getItem("netops_sidebar_collapsed") === "true";
    } catch {
      return false;
    }
  });
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("netops_theme", theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    document.documentElement.setAttribute("data-accent", accentTheme);
    try {
      localStorage.setItem("netops_accent", accentTheme);
    } catch {
      // ignore
    }
  }, [accentTheme]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  };

  const ACCENT_OPTIONS = [
    { id: "cobalt", label: "Cobalt Cyan", swatch: "linear-gradient(135deg, #2563eb, #06b6d4)" },
    { id: "emerald", label: "Emerald Matrix", swatch: "linear-gradient(135deg, #059669, #14b8a6)" },
    { id: "violet", label: "Royal Violet", swatch: "linear-gradient(135deg, #7c3aed, #4f46e5)" },
    { id: "amber", label: "Amber Sunset", swatch: "linear-gradient(135deg, #f59e0b, #ea580c)" },
    { id: "rose", label: "Rose Crimson", swatch: "linear-gradient(135deg, #e11d48, #db2777)" },
  ];

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("netops_sidebar_collapsed", String(next));
      } catch {
        // ignore
      }
      return next;
    });
  };

  const navigateToPage = (page, beforeNavigate) => {
    if (typeof beforeNavigate === "function") {
      beforeNavigate();
    }
    setActivePage(page);
    setMobileNavOpen(false);
  };

  const isDeveloper =
    currentUser?.role?.toLowerCase() === "super_admin" ||
    currentUser?.role?.toLowerCase() === "developer" ||
    currentUser?.username?.toLowerCase() === "developer";
  const isSuperAdmin =
    currentUser?.role === "super_admin" ||
    currentUser?.role === "developer" ||
    isDeveloper;
  const isAdmin =
    currentUser?.role === "admin" ||
    isSuperAdmin;

  const getAuthHeaders = (extra = {}) => {
    const token = localStorage.getItem("netops_token");
    const headers = { ...extra };
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    return headers;
  };

  const INACTIVITY_TIMEOUT_MS = 180000; // 3 minutes of inactivity
  const INACTIVITY_WARNING_MS = 30000;  // 30 seconds warning countdown

  const [inactivityNotice, setInactivityNotice] = useState(() => {
    try {
      const saved = sessionStorage.getItem("netops_logout_notice");
      if (saved) {
        sessionStorage.removeItem("netops_logout_notice");
        return saved;
      }
    } catch (_) {}
    return "";
  });
  const [inactivitySecondsLeft, setInactivitySecondsLeft] = useState(null);

  // Authenticated Change Password modal state
  const [showChangePasswordModal, setShowChangePasswordModal] = useState(false);
  const [showContactModal, setShowContactModal] = useState(false);
  const [showFaqModal, setShowFaqModal] = useState(false);
  const [faqSearchQuery, setFaqSearchQuery] = useState("");
  const [faqSelectedCategory, setFaqSelectedCategory] = useState("All");
  const [expandedFaqIndex, setExpandedFaqIndex] = useState(null);
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [pwChangeError, setPwChangeError] = useState("");
  const [pwChangeSuccess, setPwChangeSuccess] = useState("");
  const [pwChangeLoading, setPwChangeLoading] = useState(false);

  const handleChangePassword = async (e) => {
    if (e) e.preventDefault();
    if (!currentPw || !newPw || !confirmPw) {
      setPwChangeError("Please fill in all fields.");
      return;
    }
    if (newPw !== confirmPw) {
      setPwChangeError("New passwords do not match.");
      return;
    }
    if (newPw.length < 8) {
      setPwChangeError("Password must be at least 8 characters long.");
      return;
    }
    if (!/[A-Z]/.test(newPw) || !/[a-z]/.test(newPw) || !/[!@#$%^&*(),.?":{}|<>]/.test(newPw)) {
      setPwChangeError("Password must include uppercase, lowercase, and a special character.");
      return;
    }

    // Disallow password containing username or email
    const pwdLower = newPw.toLowerCase();
    const disallowed = [currentUser?.username, currentUser?.email].filter(Boolean);
    const checkTerms = new Set();
    disallowed.forEach((raw) => {
      const term = String(raw).trim().toLowerCase();
      if (!term) return;
      if (term.length >= 3) checkTerms.add(term);
      if (term.includes("@")) {
        const local = term.split("@")[0];
        if (local.length >= 3) checkTerms.add(local);
        local.split(/[._\-+]/).forEach((part) => {
          if (part.length >= 3) checkTerms.add(part);
        });
      } else {
        term.split(/[\s._\-]+/).forEach((word) => {
          if (word.length >= 3) checkTerms.add(word);
        });
      }
    });
    for (const t of checkTerms) {
      if (pwdLower.includes(t)) {
        setPwChangeError("Password cannot contain your name or email address.");
        return;
      }
    }

    setPwChangeLoading(true);
    setPwChangeError("");
    setPwChangeSuccess("");
    try {
      const res = await fetch(`${API_URL}/auth/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...getAuthHeaders(),
        },
        body: JSON.stringify({
          current_password: currentPw,
          new_password: newPw,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Failed to update password.");
      }
      setPwChangeSuccess("Password changed successfully!");
      setCurrentPw("");
      setNewPw("");
      setConfirmPw("");
      setTimeout(() => {
        setShowChangePasswordModal(false);
        setPwChangeSuccess("");
      }, 1500);
    } catch (err) {
      setPwChangeError(err.message || "Failed to change password.");
    } finally {
      setPwChangeLoading(false);
    }
  };

  const handleLoginSuccess = (user, token) => {
    localStorage.setItem("netops_token", token);
    localStorage.setItem("netops_user", JSON.stringify(user));
    localStorage.setItem("netops_last_activity", Date.now().toString());
    setInactivityNotice("");
    setInactivitySecondsLeft(null);
    setCurrentUser(user);
    setActivePage("dashboard");
  };

  const handleLogout = async (reason = null) => {
    const notice = typeof reason === "string" ? reason : null;
    const token = localStorage.getItem("netops_token");
    if (token) {
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 600);
        await fetch(`${API_URL}/auth/logout`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
          keepalive: true,
          signal: controller.signal,
        });
        clearTimeout(timeoutId);
      } catch (_) {}
    }
    localStorage.removeItem("netops_token");
    localStorage.removeItem("netops_user");
    localStorage.removeItem("netops_last_activity");
    if (notice) {
      try {
        sessionStorage.setItem("netops_logout_notice", notice);
      } catch (_) {}
    }
    setCurrentUser(null);
    setActivePage("dashboard");
    setInactivitySecondsLeft(null);

    // Refresh the system completely and return cleanly to the login page
    try {
      window.history.replaceState(null, "", window.location.pathname);
    } catch (_) {}
    window.location.reload();
  };

  // 3-Minute Inactivity Tracker: Auto-logout after 3 minutes without user interaction
  useEffect(() => {
    if (!currentUser) return;

    let lastRecorded = Date.now();
    localStorage.setItem("netops_last_activity", lastRecorded.toString());

    const handleUserActivity = () => {
      const now = Date.now();
      if (now - lastRecorded > 1000) {
        lastRecorded = now;
        localStorage.setItem("netops_last_activity", now.toString());
        setInactivitySecondsLeft((prev) => (prev !== null ? null : prev));
      }
    };

    const activityEvents = [
      "mousemove",
      "mousedown",
      "keydown",
      "touchstart",
      "scroll",
      "click",
    ];

    activityEvents.forEach((evt) => {
      window.addEventListener(evt, handleUserActivity, { passive: true });
    });

    const inactivityInterval = setInterval(() => {
      const storedLast = Number(localStorage.getItem("netops_last_activity") || lastRecorded);
      const elapsed = Date.now() - storedLast;

      if (elapsed >= INACTIVITY_TIMEOUT_MS) {
        handleLogout("You have been automatically logged out due to 3 minutes of inactivity.");
      } else if (elapsed >= INACTIVITY_TIMEOUT_MS - INACTIVITY_WARNING_MS) {
        const remaining = Math.max(1, Math.ceil((INACTIVITY_TIMEOUT_MS - elapsed) / 1000));
        setInactivitySecondsLeft(remaining);
      } else {
        setInactivitySecondsLeft((prev) => (prev !== null ? null : prev));
      }
    }, 1000);

    return () => {
      clearInterval(inactivityInterval);
      activityEvents.forEach((evt) => {
        window.removeEventListener(evt, handleUserActivity);
      });
    };
  }, [currentUser]);

  // Keep active user session duration updated in real time via heartbeat (only while active)
  useEffect(() => {
    if (!currentUser) return;
    const interval = setInterval(() => {
      const token = localStorage.getItem("netops_token");
      if (!token) return;
      const storedLast = Number(localStorage.getItem("netops_last_activity") || 0);
      if (Date.now() - storedLast >= INACTIVITY_TIMEOUT_MS) return;

      fetch(`${API_URL}/auth/heartbeat`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ current_page: activePage }),
      })
        .then((res) => {
          if (res.status === 401) {
            handleLogout("You have been automatically logged out due to 3 minutes of inactivity.");
          }
        })
        .catch(() => {});
    }, 30000);
    return () => clearInterval(interval);
  }, [currentUser, activePage]);

  useEffect(() => {
    const token = localStorage.getItem("netops_token");
    if (!token) {
      setCurrentUser(null);
      return;
    }

    let isMounted = true;
    const verifySession = async (retries = 3) => {
      try {
        const res = await fetch(`${API_URL}/auth/me`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401 || res.status === 403) {
          if (!isMounted) return;
          localStorage.removeItem("netops_token");
          localStorage.removeItem("netops_user");
          localStorage.removeItem("netops_last_activity");
          setCurrentUser(null);
          return;
        }
        if (!res.ok) throw new Error("Invalid session");
        const userData = await res.json();
        if (!isMounted) return;
        setCurrentUser(userData);
        localStorage.setItem("netops_user", JSON.stringify(userData));
        localStorage.setItem("netops_last_activity", Date.now().toString());
      } catch (err) {
        if (!isMounted) return;
        // If it's a network error or cold start, retry before giving up
        if (retries > 0) {
          setTimeout(() => {
            if (isMounted) verifySession(retries - 1);
          }, 3500);
          return;
        }
        // After retries exhausted, check if we have cached user data to keep user logged in during network blip
        const cachedUser = localStorage.getItem("netops_user");
        if (cachedUser) {
          try {
            setCurrentUser(JSON.parse(cachedUser));
            return;
          } catch (_) {}
        }
        localStorage.removeItem("netops_token");
        localStorage.removeItem("netops_user");
        localStorage.removeItem("netops_last_activity");
        setCurrentUser(null);
        if (err && err.message && err.message.toLowerCase().includes("inactivity")) {
          setInactivityNotice("You have been automatically logged out due to 3 minutes of inactivity.");
        }
      }
    };
    verifySession();
    return () => {
      isMounted = false;
    };
  }, []);

  const [devices, setDevices] = useState([]);
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [newDeviceAlert, setNewDeviceAlert] = useState(null);
  const [highlightedDeviceId, setHighlightedDeviceId] =
    useState(null);
  const highlightTimeoutRef = useRef(null);
  const loadingDevicesRef = useRef(false);
  const loadingPatchJobsRef = useRef(false);
  const loadingEventsRef = useRef(false);
  const loadingSchedulesRef = useRef(false);
  const loadingSubnetsRef = useRef(false);
  const loadingEndpointUpdatesRef = useRef(false);
  const pollingLatestEventsRef = useRef(false);
  const wsConnectedRef = useRef(false);
  const actionLoadingRef = useRef(null);

  useEffect(() => {
    wsConnectedRef.current = wsConnected;
  }, [wsConnected]);

  useEffect(() => {
    actionLoadingRef.current = actionLoading;
  }, [actionLoading]);
  const [automationResult, setAutomationResult] = useState(null);
  const [accessSchedules, setAccessSchedules] = useState({});
  const [scheduleLoading, setScheduleLoading] = useState(null);
  const [scheduleForm, setScheduleForm] = useState({
    schedule_id: null,
    device_id: null,
    start_time: "08:00:00",
    end_time: "17:00:00",
    days: "daily",
    enabled: true,
  });
  const [deviceFilter, setDeviceFilter] = useState("all");
  const [dashboardDeviceFilter, setDashboardDeviceFilter] = useState("all");
  const [selectedDeviceIds, setSelectedDeviceIds] = useState(new Set());
  const [bulkDeleting, setBulkDeleting] = useState(false);
  const [bulkActionLoading, setBulkActionLoading] = useState(null);
  const [vlanFilter, setVlanFilter] = useState("all");
  const [eventTypeFilter, setEventTypeFilter] = useState("all");
  const [eventLimit, setEventLimit] = useState(50);
  const [eventOffset, setEventOffset] = useState(0);
  const [lanScanLoading, setLanScanLoading] = useState(false);
  const [lanScanResult, setLanScanResult] = useState(null);
  const [lanDevicesScanning, setLanDevicesScanning] = useState(false);
  const [lanDevicesResult, setLanDevicesResult] = useState(null);
  const isPrivateLanIp = (ip) => {
    if (!ip || typeof ip !== "string") return false;
    const parts = ip.trim().split(".").map((p) => parseInt(p, 10));
    if (parts.length !== 4 || parts.some((n) => isNaN(n) || n < 0 || n > 255)) return false;
    const [a, b] = parts;
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  };

  const isPrivateLanCidr = (cidr) => {
    if (!cidr || typeof cidr !== "string") return false;
    const trimmed = cidr.trim();
    const [ipPart, maskPart] = trimmed.split("/");
    if (!isPrivateLanIp(ipPart)) return false;
    if (maskPart !== undefined) {
      const bits = parseInt(maskPart, 10);
      if (isNaN(bits) || bits < 8 || bits > 32) return false;
    }
    return true;
  };

  const [detectedSubnet, setDetectedSubnet] = useState(() => {
    try {
      const custom = localStorage.getItem("netops_custom_subnet");
      if (custom) {
        if (!isPrivateLanCidr(custom)) {
          // Purge any previously cached public ISP IP (e.g. 102.0.19.0/24)
          localStorage.removeItem("netops_custom_subnet");
        } else if (custom !== "192.168.0.0/24") {
          return custom.trim();
        }
      }
      const host = window.location.hostname;
      if (host && isPrivateLanIp(host)) {
        const parts = host.split(".");
        return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
      }
      return (custom && isPrivateLanCidr(custom)) ? custom.trim() : "";
    } catch {
      return "";
    }
  });
  const [showCustomSubnetOverride, setShowCustomSubnetOverride] = useState(false);
  const [activeNetworkDetails, setActiveNetworkDetails] = useState(null);
  const customSubnetInputRef = useRef(null);
  const subnetManuallyClearedRef = useRef(false);

  const updateCustomSubnet = (newSubnet) => {
    if (newSubnet !== undefined) {
      setDetectedSubnet(newSubnet);
      if (newSubnet && newSubnet.trim()) {
        subnetManuallyClearedRef.current = false;
        try {
          if (isPrivateLanCidr(newSubnet.trim())) {
            localStorage.setItem("netops_custom_subnet", newSubnet.trim());
          }
        } catch {
          // ignore
        }
      } else {
        subnetManuallyClearedRef.current = true;
        try {
          localStorage.removeItem("netops_custom_subnet");
        } catch {
          // ignore
        }
      }
    }
  };

  const clearCustomSubnet = () => {
    subnetManuallyClearedRef.current = true;
    setDetectedSubnet("");
    try {
      localStorage.removeItem("netops_custom_subnet");
    } catch {
      // ignore
    }
    setTimeout(() => {
      customSubnetInputRef.current?.focus();
    }, 0);
  };

  const resetSubnetToAuto = () => {
    subnetManuallyClearedRef.current = false;
    try {
      localStorage.removeItem("netops_custom_subnet");
    } catch {
      // ignore
    }
    const ifaceSubnet =
      selectedInterface !== "all" && Array.isArray(detectedInterfaces)
        ? detectedInterfaces.find((i) => i.interface === selectedInterface)?.network
        : null;
    const candidateAuto =
      ifaceSubnet ||
      activeNetworkDetails?.client_network ||
      activeNetworkDetails?.default_network;
    if (candidateAuto && isPrivateLanCidr(candidateAuto)) {
      setDetectedSubnet(candidateAuto);
    }
    loadDetectedSubnets();
  };

  const getConnectedNetworkLabel = () => {
    const rawSub = detectedSubnet || activeNetworkDetails?.client_network || activeNetworkDetails?.default_network || "";
    const activeSubnet = isPrivateLanCidr(rawSub) ? rawSub : "Auto-Detecting Private LAN";
    if (activeNetworkDetails?.agent_connected && activeNetworkDetails?.agent_info) {
      const hostLabel = activeNetworkDetails.agent_info.hostname || "Local Machine";
      const ssidPart = activeNetworkDetails.active_ssid ? ` • Wi-Fi (${activeNetworkDetails.active_ssid})` : "";
      return `Connected: ${hostLabel}${ssidPart} • ${activeSubnet}`;
    }
    if (activeNetworkDetails?.detection_source === "remote_unpaired") {
      return `Remote Browser • Connect Machine to Detect Local LAN`;
    }
    if (selectedInterface === "wlan0") {
      const wlan = detectedInterfaces.find((i) => i.interface === "wlan0" || i.is_wireless);
      return `${wlan?.ssid ? `Wi-Fi (${wlan.ssid})` : "Wi-Fi"} • ${activeSubnet}`;
    } else if (selectedInterface === "eth0") {
      const eth = detectedInterfaces.find((i) => i.interface === "eth0" || (!i.is_wireless && !i.is_virtual));
      return `Wired (${eth?.interface || "eth0"}) • ${activeSubnet}`;
    }
    if (activeNetworkDetails?.active_ssid) {
      return `Wi-Fi (${activeNetworkDetails.active_ssid}) • ${activeSubnet}`;
    }
    return `Auto-Detected • ${activeSubnet}`;
  };
  const [detectedInterfaces, setDetectedInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState(() => {
    try {
      return localStorage.getItem("netops_selected_interface") || "all";
    } catch {
      return "all";
    }
  });

  const handleSelectInterface = (ifaceName) => {
    const val = ifaceName || "all";
    setSelectedInterface(val);
    try {
      localStorage.setItem("netops_selected_interface", val);
    } catch (_) {}
    if (val !== "all" && Array.isArray(detectedInterfaces)) {
      const match = detectedInterfaces.find((i) =>
        i.interface === val ||
        (val === "wlan0" && i.is_wireless) ||
        (val === "eth0" && !i.is_wireless && !i.is_virtual)
      );
      if (match && match.network && isPrivateLanCidr(match.network)) {
        setDetectedSubnet(match.network);
      }
    }
  };
  const [lanSearchQuery, setLanSearchQuery] = useState("");
  const [deviceSearchQuery, setDeviceSearchQuery] = useState("");
  const [lanFilterStatus, setLanFilterStatus] = useState("all");
  const [filterTableByInterface, setFilterTableByInterface] = useState(false);

  const [selectedNetwork, setSelectedNetwork] = useState(() => {
    try {
      const saved = localStorage.getItem("netops_selected_network");
      if (saved && saved !== "Remote Network") {
        return saved;
      }
      return "current";
    } catch {
      return "current";
    }
  });

  const handleSelectNetwork = (netName) => {
    setSelectedNetwork(netName);
    try {
      localStorage.setItem("netops_selected_network", netName);
    } catch (_) {}
    loadDevices(netName);
    loadEndpointUpdates(true, netName);
  };

  // Device Troubleshooting & Root Cause Diagnostics
  const [troubleshootModalDevice, setTroubleshootModalDevice] = useState(null);
  const [troubleshootLoading, setTroubleshootLoading] = useState(false);
  const [troubleshootResult, setTroubleshootResult] = useState(null);
  const [troubleshootFixLoading, setTroubleshootFixLoading] = useState(false);
  const [troubleshootError, setTroubleshootError] = useState(null);

  // CVE Vulnerability & Firmware Scanner
  const [cveModalDevice, setCveModalDevice] = useState(null);
  const [cveLoading, setCveLoading] = useState(false);
  const [cveResult, setCveResult] = useState(null);
  const [cveError, setCveError] = useState(null);

  // Client Scanner Probe
  const [probeCopied, setProbeCopied] = useState(false);
  const [showProbeModal, setShowProbeModal] = useState(false);
  const [showClientUpdaterModal, setShowClientUpdaterModal] = useState(false);
  const [updaterCopied, setUpdaterCopied] = useState(false);

  // Auto VLAN Automation
  const [automatingAllVlans, setAutomatingAllVlans] = useState(false);

  const [alertSoundEnabled, setAlertSoundEnabled] = useState(() => {
    try {
      const saved = localStorage.getItem("netops_alert_sound_enabled");
      return saved === null ? true : saved === "true";
    } catch (_) {
      return true;
    }
  });
  const alertSoundEnabledRef = useRef(alertSoundEnabled);

  useEffect(() => {
    alertSoundEnabledRef.current = alertSoundEnabled;
  }, [alertSoundEnabled]);

  const toggleAlertSound = () => {
    setAlertSoundEnabled((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("netops_alert_sound_enabled", String(next));
      } catch (_) {}
      alertSoundEnabledRef.current = next;
      if (next) {
        playLanNotificationChime(true);
      }
      return next;
    });
  };

  const openScheduleModal = (device) => {
    if (!isAdmin) {
      alert("Permission Denied: Standard users cannot configure access schedules. Only Administrators and Super Administrators can manage schedules.");
      return;
    }
    if (!device) return;
    if (scheduleForm.device_id === device.id) {
      setScheduleForm({
        schedule_id: null,
        device_id: null,
        start_time: "08:00:00",
        end_time: "17:00:00",
        days: "daily",
        enabled: true,
      });
      return;
    }
    const existingSchedule = accessSchedules[device.id]?.[0];
    setScheduleForm({
      schedule_id: existingSchedule?.id || null,
      device_id: device.id,
      start_time: existingSchedule?.start_time || "08:00:00",
      end_time: existingSchedule?.end_time || "17:00:00",
      days: existingSchedule?.days || "daily",
      enabled: existingSchedule?.enabled ?? existingSchedule?.is_active ?? true,
    });
  };

  const loadDetectedSubnets = async () => {
    if (loadingSubnetsRef.current) return;
    loadingSubnetsRef.current = true;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 12000);
    try {
      const host = window.location.hostname;
      const clientParam = (host && isPrivateLanIp(host))
        ? `?client_ip=${encodeURIComponent(host)}`
        : "";
      const response = await fetch(`${API_URL}/discovery/local-subnets${clientParam}`, {
        headers: getAuthHeaders(),
        signal: controller.signal,
      });
      if (response.ok) {
        const data = await response.json();
        setActiveNetworkDetails(data);
        const candidateAuto = data.client_network || data.default_network;
        const autoNet = isPrivateLanCidr(candidateAuto) ? candidateAuto : null;
        if (autoNet) {
          setDetectedSubnet((prev) => {
            if (subnetManuallyClearedRef.current) {
              return prev;
            }
            const custom = localStorage.getItem("netops_custom_subnet");
            if (custom && !isPrivateLanCidr(custom)) {
              try { localStorage.removeItem("netops_custom_subnet"); } catch (_) {}
            }
            // When a live local agent connects for this site, prioritize its real private LAN subnet
            // and purge any stale cached subnet from a previous Wi-Fi/LAN network.
            if (data.agent_connected) {
              if (custom && custom.trim() !== autoNet) {
                try { localStorage.removeItem("netops_custom_subnet"); } catch (_) {}
              }
              return autoNet;
            }
            if (custom && custom.trim() && isPrivateLanCidr(custom.trim())) {
              return custom.trim();
            }
            return autoNet;
          });
        }
        if (Array.isArray(data.interfaces)) {
          setDetectedInterfaces(data.interfaces.filter((i) => !i?.network || isPrivateLanCidr(i.network)));
        }
      }
    } catch (err) {
      console.warn("Could not fetch detected subnets:", err);
    } finally {
      clearTimeout(timeoutId);
      loadingSubnetsRef.current = false;
    }
  };

  const scanAllLanDevices = async (overrideNetwork = null, overrideInterface = null) => {
    setShowProbeModal(false);
    const targetInterface = overrideInterface !== null ? overrideInterface : (selectedInterface || "all");
    let targetNetwork = (overrideNetwork || detectedSubnet || "auto").trim();
    let wasAutoResolved = false;

    // Never allow a public ISP IP (e.g. 102.0.19.0/24) to be scanned as a LAN target
    if (targetNetwork && targetNetwork !== "auto" && targetNetwork !== "current") {
      const normalizedCheck = targetNetwork.includes("/") ? targetNetwork : `${targetNetwork}/24`;
      if (!isPrivateLanCidr(normalizedCheck)) {
        try { localStorage.removeItem("netops_custom_subnet"); } catch (_) {}
        targetNetwork = "auto";
      }
    }

    // Dynamically auto-resolve connected private LAN/WLAN network if none or "auto"
    if (!targetNetwork || targetNetwork === "auto" || targetNetwork === "current") {
      wasAutoResolved = true;
      try {
        const host = window.location.hostname;
        const clientParam = (host && isPrivateLanIp(host))
          ? `?client_ip=${encodeURIComponent(host)}`
          : "";
        const netRes = await fetch(`${API_URL}/discovery/local-subnets${clientParam}`, {
          headers: getAuthHeaders(),
        });
        if (netRes.ok) {
          const netData = await netRes.json();
          setActiveNetworkDetails(netData);
          const candidateAuto = netData.client_network || netData.default_network;
          if (candidateAuto && isPrivateLanCidr(candidateAuto)) {
            targetNetwork = candidateAuto;
            subnetManuallyClearedRef.current = false;
            setDetectedSubnet(candidateAuto);
          }
          if (Array.isArray(netData.interfaces)) {
            setDetectedInterfaces(netData.interfaces.filter((i) => !i?.network || isPrivateLanCidr(i.network)));
          }
        }
      } catch (_) {}
    }

    if (!targetNetwork || targetNetwork === "auto") {
      targetNetwork = isPrivateLanCidr(detectedSubnet) ? detectedSubnet : "auto";
    }

    // Auto-normalize CIDR mask if omitted by user (e.g. "192.168.50.1" -> "192.168.50.0/24")
    if (targetNetwork && targetNetwork !== "auto" && !targetNetwork.includes("/")) {
      const parts = targetNetwork.split(".");
      if (parts.length === 4) {
        targetNetwork = `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
      } else if (parts.length === 3) {
        targetNetwork = `${targetNetwork}.0/24`;
      } else {
        targetNetwork = `${targetNetwork}/24`;
      }
    }

    handleSelectInterface(targetInterface);
    if (wasAutoResolved && isPrivateLanCidr(targetNetwork)) {
      subnetManuallyClearedRef.current = false;
      setDetectedSubnet(targetNetwork);
    }
    setLanDevicesScanning(true);

    // Live continuous polling so devices start appearing immediately as the scan progresses!
    const pollInterval = setInterval(() => {
      loadDevices(undefined, isPrivateLanCidr(targetNetwork) ? targetNetwork : undefined);
    }, 1200);

    // Initial instant poll after 300ms for immediate kernel ARP cache hits
    const quickTimer = setTimeout(() => {
      loadDevices(undefined, isPrivateLanCidr(targetNetwork) ? targetNetwork : undefined);
    }, 300);

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 35000);
    try {
      const response = await fetch(`${API_URL}/discovery/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...getAuthHeaders(),
        },
        body: JSON.stringify({
          network: targetNetwork,
          interface: targetInterface,
          network_name: (!selectedNetwork || selectedNetwork === "all" || selectedNetwork === "current")
            ? "auto"
            : selectedNetwork,
        }),
        signal: controller.signal,
      });
      clearTimeout(timeoutId);
      clearInterval(pollInterval);
      clearTimeout(quickTimer);
      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.detail || `Scan failed: ${response.status}`);
      }
      const data = await response.json();
      setLanDevicesResult(data);
      const resolvedNet = (data.network && isPrivateLanCidr(data.network)) ? data.network : undefined;
      if (resolvedNet) {
        subnetManuallyClearedRef.current = false;
        setDetectedSubnet(resolvedNet);
      }
      await loadDevices(undefined, resolvedNet);
      await loadEvents();
      await loadAccessSchedules();
      await loadDetectedSubnets();
    } catch (err) {
      clearTimeout(timeoutId);
      clearInterval(pollInterval);
      clearTimeout(quickTimer);
      console.error("Discovery scan error:", err);
      if (err.name === "AbortError") {
        await loadDevices();
      } else if (err.message && (err.message.toLowerCase().includes("failed to fetch") || err.message.toLowerCase().includes("networkerror"))) {
        alert("Connection to NETOPS API timed out or server is starting up. Please wait a moment, then retry.");
      } else {
        alert("LAN/WLAN Discovery scan: " + err.message);
      }
    } finally {
      clearInterval(pollInterval);
      clearTimeout(quickTimer);
      setLanDevicesScanning(false);
      await loadDevices();
    }
  };

  const scanLanUpdates = async () => {
    if (!isAdmin) {
      alert("Permission Denied: Standard users cannot initiate endpoint update scans.");
      return;
    }
    setLanScanLoading(true);
    setLanScanResult(null);
    try {
      const targetSubnet =
        (detectedSubnet && isPrivateLanCidr(detectedSubnet) ? detectedSubnet : null) ||
        (activeNetworkDetails?.default_network && isPrivateLanCidr(activeNetworkDetails.default_network)
          ? activeNetworkDetails.default_network
          : null) ||
        (selectedNetwork && selectedNetwork.includes("/") ? selectedNetwork : null);
      const response = await fetch(`${API_URL}/endpoint-updates/scan-lan`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify({
          network: targetSubnet,
          network_name: selectedNetwork !== "all" && selectedNetwork !== "current" ? selectedNetwork : null,
        }),
      });
      if (!response.ok) {
        throw new Error(`LAN scan failed: ${response.status}`);
      }
      const data = await response.json();
      setLanScanResult(data);
      await loadDevices();
      await loadEndpointUpdates(true);
    } catch (err) {
      console.error("LAN scan error:", err);
      alert("Failed to complete LAN update scan: " + err.message);
    } finally {
      setLanScanLoading(false);
    }
  };



  const [patchJobs, setPatchJobs] = useState([]);
  const [deployModalDevice, setDeployModalDevice] = useState(null);
  const [deployingStatus, setDeployingStatus] = useState(null);
  const [showJobsModal, setShowJobsModal] = useState(false);
  const [selectedJobDetails, setSelectedJobDetails] = useState(null);
  const [scheduleMode, setScheduleMode] = useState("off_hours");
  const [scheduledDateTime, setScheduledDateTime] = useState("");
  const [modalWorkingHours, setModalWorkingHours] = useState(null);
  const [modalScheduleCheck, setModalScheduleCheck] = useState(null);
  const [forceWorkingHours, setForceWorkingHours] = useState(false);
  const [updatePolicy, setUpdatePolicy] = useState({
    default_working_start: "08:00",
    default_working_end: "17:00",
    default_working_days: "weekdays",
    auto_off_hours_enabled: false,
    block_working_hours_schedule: true,
    post_work_delay_minutes: 5,
  });
  const [policySaving, setPolicySaving] = useState(false);
  const [bulkOffHoursLoading, setBulkOffHoursLoading] = useState(false);
  const [remotePushEnabled, setRemotePushEnabled] = useState(false);
  const [remotePushProtocol, setRemotePushProtocol] = useState("auto");
  const [remotePushUsername, setRemotePushUsername] = useState("");
  const [remotePushPassword, setRemotePushPassword] = useState("");
  const [remotePushPort, setRemotePushPort] = useState("");
  const [remotePushTesting, setRemotePushTesting] = useState(false);
  const [remotePushTestResult, setRemotePushTestResult] = useState(null);

  const loadUpdatePolicy = async () => {
    try {
      const response = await fetch(`${API_URL}/endpoint-updates/policy`, {
        headers: { ...getAuthHeaders() },
      });
      if (response.ok) {
        const data = await response.json();
        setUpdatePolicy(data);
      }
    } catch (err) {
      console.error("Failed to load update policy:", err);
    }
  };

  const saveUpdatePolicy = async (nextPolicy) => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Only Developers (Super Admins) can modify central update deployment policies.");
      return null;
    }
    setPolicySaving(true);
    try {
      const response = await fetch(`${API_URL}/endpoint-updates/policy`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify(nextPolicy),
      });
      if (!response.ok) {
        throw new Error(`Failed to save update policy (${response.status})`);
      }
      const saved = await response.json();
      setUpdatePolicy(saved);
      await loadPatchJobs();
      return saved;
    } catch (err) {
      console.error("Save update policy error:", err);
      alert("Failed to save off-hours update policy: " + err.message);
      return null;
    } finally {
      setPolicySaving(false);
    }
  };

  const scheduleAllPendingOffHours = async () => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Only Developers (Super Admins) can schedule central updates remotely. Administrators have view-only access.");
      return [];
    }
    setBulkOffHoursLoading(true);
    try {
      const response = await fetch(`${API_URL}/endpoint-updates/schedule-off-hours-all`, {
        method: "POST",
        headers: { ...getAuthHeaders() },
      });
      if (!response.ok) {
        throw new Error(`Failed to schedule off-hours updates (${response.status})`);
      }
      const jobs = await response.json();
      await loadPatchJobs();
      await loadDevices();
      if (Array.isArray(jobs) && jobs.length > 0) {
        setSelectedJobDetails(jobs[0]);
      }
      setShowJobsModal(true);
      return jobs;
    } catch (err) {
      console.error("Bulk off-hours schedule error:", err);
      alert("Failed to schedule off-hours updates: " + err.message);
      return [];
    } finally {
      setBulkOffHoursLoading(false);
    }
  };

  const checkDeviceWorkingHours = async (device, targetDateTimeStr = null) => {
    if (!device) return null;
    try {
      const payload = {
        hostname: device.hostname || null,
        ip_address: device.ip_address || device.device_ip || null,
        mac_address: device.mac_address || null,
        device_id: device.device_id || (device.vlan_id !== undefined ? device.id : null),
        scheduled_at: targetDateTimeStr ? new Date(targetDateTimeStr).toISOString() : null,
      };
      const response = await fetch(`${API_URL}/endpoint-updates/working-hours-check`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify(payload),
      });
      if (response.ok) {
        const data = await response.json();
        setModalWorkingHours(data.working_hours || null);
        setModalScheduleCheck(data.schedule_check || null);
        return data;
      }
    } catch (err) {
      console.error("Working hours check error:", err);
    }
    return null;
  };

  const loadPatchJobs = async () => {
    if (loadingPatchJobsRef.current) return;
    loadingPatchJobsRef.current = true;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(`${API_URL}/endpoint-updates/jobs?limit=100`, {
        headers: { ...getAuthHeaders() },
        signal: controller.signal,
      });
      if (response.ok) {
        const data = await response.json();
        const jobs = Array.isArray(data) ? data : [];
        setPatchJobs(jobs);
        setSelectedJobDetails((prev) => {
          if (!prev) return null;
          const fresh = jobs.find((j) => j.id === prev.id);
          return fresh || prev;
        });
      }
    } catch (err) {
      console.error("Failed to load patch jobs:", err);
    } finally {
      clearTimeout(timeoutId);
      loadingPatchJobsRef.current = false;
    }
  };

  const getActiveJobForDevice = (device) => {
    if (!device || !Array.isArray(patchJobs)) return null;
    return patchJobs.find(
      (job) =>
        (job.status === "PENDING" || job.status === "IN_PROGRESS" || job.status === "SCHEDULED") &&
        ((device.hostname && job.hostname && device.hostname.toLowerCase() === job.hostname.toLowerCase()) ||
         (device.mac_address && job.mac_address && device.mac_address.replace(/[:-]/g, "").toUpperCase() === job.mac_address.replace(/[:-]/g, "").toUpperCase()) ||
         (device.id && job.device_id && device.id === job.device_id) ||
         (device.device_id && job.device_id && device.device_id === job.device_id))
    );
  };

  const isDeviceScheduledForUpdates = (device) => {
    if (!device || !Array.isArray(patchJobs)) return false;
    return patchJobs.some((job) => {
      if (job.status !== "SCHEDULED" && !job.scheduled_at) return false;
      return (
        (device.hostname && job.hostname && device.hostname.toLowerCase() === job.hostname.toLowerCase()) ||
        (device.mac_address && job.mac_address && device.mac_address.replace(/[:-]/g, "").toUpperCase() === job.mac_address.replace(/[:-]/g, "").toUpperCase()) ||
        (device.id && job.device_id && device.id === job.device_id) ||
        (device.device_id && job.device_id && device.device_id === job.device_id)
      );
    });
  };

  const isDeviceScheduledForAccess = (device) => {
    if (!device || !accessSchedules) return false;
    const list = accessSchedules[device.id];
    return Array.isArray(list) && list.some((s) => s.enabled !== false);
  };

  const isPhoneDevice = (device) => {
    if (!device) return false;
    const t = (device.device_type || "").toLowerCase().trim();
    if (t === "access_point" || t === "router" || t === "switch" || t === "printer" || t === "camera" || t === "server") {
      return false;
    }
    const h = (device.hostname || "").toLowerCase().trim();
    const os = (device.operating_system || "").toLowerCase().trim();
    const v = (device.vendor || "").toLowerCase().trim();
    if (t === "phone" || t === "mobile" || t === "tablet") return true;
    if (
      h.startsWith("phone-") ||
      h.includes("iphone") ||
      h.includes("android") ||
      h.includes("ipad") ||
      h.includes("galaxy") ||
      h.includes("tecno") ||
      h.includes("infinix") ||
      h.includes("redmi") ||
      h.includes("oppo") ||
      h.includes("vivo") ||
      h.includes("pixel")
    ) return true;
    if (os === "ios" || os === "android" || os === "mobile os" || (os.includes("mobile") && !os.includes("embedded"))) return true;
    if (v.includes("mobile phone") || v.includes("smartphone")) return true;
    return false;
  };

  const isDeviceScheduled = (device) => {
    return isDeviceScheduledForUpdates(device) || isDeviceScheduledForAccess(device);
  };

  const openDeployModal = async (device, preferredMode = null) => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Only Developers (Super Admins) can deploy updates remotely to machines. Administrators have view-only access.");
      return;
    }
    if (isPhoneDevice(device)) {
      alert("Updates Frozen: This device is a mobile phone (iOS / Android). Remote network patch push is not supported on mobile devices. Updates must be installed directly on the phone via Settings > Software Update.");
      return;
    }
    setForceWorkingHours(false);
    setModalScheduleCheck(null);
    const existingWh = device.working_hours || null;
    setModalWorkingHours(existingWh);

    const defaultMode = preferredMode || (existingWh?.is_working_hours_now !== false ? "off_hours" : "now");
    setScheduleMode(defaultMode);
    if (existingWh?.next_off_hours_local) {
      setScheduledDateTime(existingWh.next_off_hours_local);
    } else {
      setScheduledDateTime("");
    }

    const isLocalDev =
      (device.hostname || "").toLowerCase().includes("kali") ||
      device.hostname === "localhost" ||
      device.ip_address === "127.0.0.1" ||
      ["192.168.0.111", "192.168.0.107", "192.168.0.101"].includes(device.ip_address);
    const isWinDev = (device.operating_system || "").toLowerCase().includes("win");
    setRemotePushProtocol(isWinDev ? "winrm" : "ssh");
    setRemotePushPort(isWinDev ? "5985" : "22");
    setRemotePushUsername(isWinDev ? "Administrator" : "root");
    setRemotePushPassword("");
    setRemotePushEnabled(!isLocalDev);
    setRemotePushTestResult(null);

    setDeployModalDevice(device);

    const whData = await checkDeviceWorkingHours(device);
    if (whData?.working_hours) {
      const wh = whData.working_hours;
      if (!preferredMode) {
        setScheduleMode(wh.is_working_hours_now ? "off_hours" : "off_hours");
      }
      if (wh.next_off_hours_local) {
        setScheduledDateTime(wh.next_off_hours_local);
      }
    }
  };

  const handleTestRemoteConnection = async () => {
    if (!remotePushUsername) {
      alert("Please enter a username to test the remote connection.");
      return;
    }
    setRemotePushTesting(true);
    setRemotePushTestResult(null);
    try {
      const response = await fetch(`${API_URL}/endpoint-updates/test-remote-connection`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify({
          ip_address: deployModalDevice?.ip_address,
          protocol: remotePushProtocol,
          username: remotePushUsername,
          password: remotePushPassword || null,
          port: remotePushPort ? parseInt(remotePushPort, 10) : (remotePushProtocol === "ssh" ? 22 : 5985),
          hostname: deployModalDevice?.hostname,
          mac_address: deployModalDevice?.mac_address,
          save_credentials: true,
        }),
      });
      const data = await response.json();
      setRemotePushTestResult(data);
    } catch (err) {
      setRemotePushTestResult({
        connected: false,
        protocol: remotePushProtocol,
        message: err.message || "Failed to contact NetOps backend",
      });
    } finally {
      setRemotePushTesting(false);
    }
  };

  const deployUpdates = async (target, scheduledTime = null, mode = "now", forceOverride = false, remoteCreds = null) => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Only Developers (Super Admins) can deploy updates remotely to machines. Administrators have view-only access.");
      return null;
    }
    const hostname = target.hostname || "local";
    const ip_address = target.ip_address || target.device_ip || null;
    const mac_address = target.mac_address || null;
    const machine_id = target.machine_id || null;
    const device_id = target.device_id || (target.vlan_id !== undefined ? target.id : null);
    const scheduled_at = scheduledTime ? new Date(scheduledTime).toISOString() : null;

    setDeployingStatus("dispatching");
    try {
      const bodyPayload = {
        hostname,
        ip_address,
        mac_address,
        machine_id,
        device_id,
        action: "INSTALL_ALL_UPDATES",
        initiated_by: currentUser?.username || "Developer Console",
        scheduled_at,
        schedule_mode: mode,
        respect_working_hours: mode === "scheduled" || mode === "off_hours",
        force_working_hours: forceOverride,
      };
      if (remoteCreds && remoteCreds.enabled) {
        bodyPayload.remote_protocol = remoteCreds.protocol || "auto";
        bodyPayload.remote_username = remoteCreds.username || null;
        bodyPayload.remote_password = remoteCreds.password || null;
        if (remoteCreds.port) bodyPayload.remote_port = parseInt(remoteCreds.port, 10);
      }

      const response = await fetch(`${API_URL}/endpoint-updates/jobs`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...getAuthHeaders() },
        body: JSON.stringify(bodyPayload),
      });

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.detail || `Failed to queue update job (${response.status})`);
      }

      const job = await response.json();
      setDeployingStatus("success");
      setSelectedJobDetails(job);
      await loadPatchJobs();
      await loadDevices();
      return job;
    } catch (err) {
      console.error("Deploy updates error:", err);
      alert("Failed to deploy updates: " + err.message);
      setDeployingStatus("error");
      return null;
    }
  };

  const runJobNow = async (jobId) => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Only Developers (Super Admins) can trigger immediate update deployment.");
      return null;
    }
    try {
      const response = await fetch(`${API_URL}/endpoint-updates/jobs/${jobId}/run-now`, {
        method: "POST",
        headers: { ...getAuthHeaders() },
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.detail || `Server error (${response.status})`);
      }
      const updatedJob = await response.json();
      setSelectedJobDetails(updatedJob);
      await loadPatchJobs();
      await loadDevices();
      return updatedJob;
    } catch (err) {
      console.error("Run job error:", err);
      alert("Failed to start update: " + err.message);
      return null;
    }
  };

  // ------------------------------------------------------------
  // LOAD DEVICES
  // ------------------------------------------------------------
  
  const compareIpAddresses = (ipA, ipB) => {
    if (!ipA && !ipB) return 0;
    if (!ipA) return 1;
    if (!ipB) return -1;
    const partsA = String(ipA).trim().split(".").map((n) => parseInt(n, 10));
    const partsB = String(ipB).trim().split(".").map((n) => parseInt(n, 10));
    if (
      partsA.length === 4 &&
      partsB.length === 4 &&
      partsA.every((n) => !isNaN(n)) &&
      partsB.every((n) => !isNaN(n))
    ) {
      for (let i = 0; i < 4; i++) {
        if (partsA[i] !== partsB[i]) {
          return partsA[i] - partsB[i];
        }
      }
      return 0;
    }
    return String(ipA).localeCompare(String(ipB));
  };

  const ipToNum = (ip) => {
    if (!ip || typeof ip !== "string") return 999999999999;
    const parts = ip.trim().split(".").map((n) => parseInt(n, 10));
    if (parts.length !== 4 || parts.some((n) => isNaN(n))) return 999999999999;
    return parts[0] * 16777216 + parts[1] * 65536 + parts[2] * 256 + parts[3];
  };

  // Smart search: a complete IPv4 address or full MAC address is matched
  // EXACTLY (so 192.168.0.15 will not also return 192.168.0.150).
  // Anything else falls back to partial text matching.
  const deviceMatchesSearch = (device, rawQuery, extraFields = []) => {
    const q = (rawQuery || "").trim().toLowerCase();
    if (!q) return true;

    const ip = (device.ip_address || "").toLowerCase();
    const mac = (device.mac_address || "").toLowerCase();

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) {
      return ip === q;
    }
    if (/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/.test(q)) {
      return mac === q.replace(/-/g, ":");
    }

    const fields = [
      ip,
      mac,
      device.hostname,
      device.vendor,
      ...extraFields,
    ];
    return fields.some((f) => (f || "").toString().toLowerCase().includes(q));
  };

  const isIpInCidr = (ip, cidr) => {
    if (!ip || !cidr || !cidr.includes("/")) return false;
    try {
      const [subIp, bitsStr] = cidr.split("/");
      const bits = parseInt(bitsStr, 10);
      if (isNaN(bits) || bits < 0 || bits > 32) return false;
      const ipToInt = (addr) =>
        addr.split(".").reduce((acc, oct) => (acc << 8) + parseInt(oct, 10), 0) >>> 0;
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      return (ipToInt(ip) & mask) === (ipToInt(subIp) & mask);
    } catch {
      return false;
    }
  };

  const isDeviceOnWlan = (device) => {
    if (!device) return false;
    const iface = (device.network_interface || "").trim().toLowerCase();
    if (iface) {
      if (
        iface === "wlan0" ||
        iface.startsWith("wl") ||
        iface.includes("wifi") ||
        iface.includes("wireless") ||
        iface.includes("probe")
      ) return true;
    }
    const med = (device.medium || "").trim().toLowerCase();
    if (med === "wireless" || med === "wifi") return true;
    if (Array.isArray(detectedInterfaces) && device.ip_address) {
      const wlanIface = detectedInterfaces.find((i) => i.interface === "wlan0" || i.is_wireless);
      if (wlanIface && wlanIface.network && isIpInCidr(device.ip_address, wlanIface.network)) return true;
    }
    return false;
  };

  const isDeviceOnEth0 = (device) => {
    if (!device) return false;
    const iface = (device.network_interface || "").trim().toLowerCase();
    if (iface) {
      if (iface === "eth0" || iface === "lan" || iface.startsWith("eth") || iface.startsWith("en") || iface.includes("wired") || iface.includes("ethernet")) return true;
    }
    const med = (device.medium || "").trim().toLowerCase();
    if (med === "wired" || med === "ethernet") return true;
    if (Array.isArray(detectedInterfaces) && device.ip_address) {
      const ethIface = detectedInterfaces.find((i) => i.interface === "eth0" || (!i.is_wireless && !i.is_virtual));
      if (ethIface && ethIface.network && isIpInCidr(device.ip_address, ethIface.network)) return true;
    }
    return false;
  };

  const matchesSelectedInterface = (device) => {
    if (!selectedInterface || selectedInterface === "all") return true;
    if (selectedInterface === "lan" || selectedInterface === "eth0" || selectedInterface === "wired") {
      return isDeviceOnEth0(device);
    }
    if (selectedInterface === "wlan0" || selectedInterface === "wireless" || selectedInterface === "wifi") {
      return isDeviceOnWlan(device);
    }
    const iface = (device.network_interface || "").trim().toLowerCase();
    return iface === selectedInterface.toLowerCase();
  };

  const matchesSelectedNetwork = (device) => {
    if (!selectedNetwork || selectedNetwork === "all") return true;

    if (selectedNetwork === "current") {
      const validDetected = detectedSubnet && isPrivateLanCidr(detectedSubnet);
      const validIfaces = Array.isArray(detectedInterfaces)
        ? detectedInterfaces.filter((iface) => !iface.is_virtual && iface.network && isPrivateLanCidr(iface.network))
        : [];
      // Before subnets finish loading, do not hide devices returned by the backend
      if (!validDetected && validIfaces.length === 0) return true;
      if (validDetected && device.ip_address) {
        if (isIpInCidr(device.ip_address, detectedSubnet)) return true;
      }
      if (validIfaces.length > 0 && device.ip_address) {
        for (const iface of validIfaces) {
          if (isIpInCidr(device.ip_address, iface.network)) return true;
        }
      }
      return false;
    }

    const devNet = (device.network_name || "Home Network").toLowerCase();
    const selNet = selectedNetwork.toLowerCase();
    if (selNet === "home network") {
      return devNet === "home network" || !device.network_name;
    }
    return devNet === selNet;
  };

  const isConnectedNetopsHostDevice = (device) => {
    if (!device) return false;
    if (device.is_netops_host) return true;
    const info = activeNetworkDetails?.agent_info;
    if (!activeNetworkDetails?.agent_connected || !info) return false;
    const normMac = (m) => String(m || "").trim().toUpperCase().replace(/-/g, ":");
    const devMac = normMac(device.mac_address);
    const hostMacs = Array.isArray(info.host_macs) ? info.host_macs.map(normMac).filter(Boolean) : [];
    if (devMac && !devMac.startsWith("02:00:") && hostMacs.includes(devMac)) {
      return true;
    }
    const devIp = String(device.ip_address || "").trim();
    const hostIps = Array.isArray(info.host_ips) ? info.host_ips.map((x) => String(x || "").trim()).filter(Boolean) : [];
    if (devIp && hostIps.includes(devIp)) {
      if (devMac && !devMac.startsWith("02:00:") && hostMacs.length > 0 && !hostMacs.includes(devMac)) {
        return false;
      }
      return true;
    }
    return false;
  };

  const siteScopedDevices = devices.filter(matchesSelectedNetwork);

  const lanScopedCount = siteScopedDevices.filter(isDeviceOnEth0).length;

  const wlanScopedCount = siteScopedDevices.filter(isDeviceOnWlan).length;

  const rawScopedDevices = (selectedInterface && selectedInterface !== "all")
    ? siteScopedDevices.filter(matchesSelectedInterface).slice().sort((a, b) => compareIpAddresses(a.ip_address, b.ip_address))
    : siteScopedDevices.slice().sort((a, b) => compareIpAddresses(a.ip_address, b.ip_address));

  const hasScopedMismatch = (selectedInterface && selectedInterface !== "all") && rawScopedDevices.length === 0 && siteScopedDevices.length > 0;
  const scopedDevices = hasScopedMismatch ? siteScopedDevices.slice().sort((a, b) => compareIpAddresses(a.ip_address, b.ip_address)) : rawScopedDevices;

  const totalDevices = siteScopedDevices.length;
  const onlineDevices = siteScopedDevices.filter((device) => isDeviceActuallyOnline(device)).length;
  const offlineDevices = siteScopedDevices.filter((device) => isDeviceOfflineRegistered(device)).length;
  const pendingDevices = siteScopedDevices.filter(
    (device) => device.approval_status === "pending"
  ).length;

  const rejectedDevices = siteScopedDevices.filter(
    (device) => device.approval_status === "rejected"
  ).length;

  const quarantinedDevices = siteScopedDevices.filter(
    (device) => isDeviceInQuarantine(device)
  ).length;

  const isolatedDevices = siteScopedDevices.filter(
    (device) => device.enforcement_status === "isolated"
  ).length;

  const loadDevices = async (networkOverride, subnetOverride) => {
    if (loadingDevicesRef.current) return;
    loadingDevicesRef.current = true;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);
    try {
      const net = networkOverride !== undefined ? networkOverride : selectedNetwork;
      const effectiveSubnet = subnetOverride !== undefined ? subnetOverride : detectedSubnet;
      const params = new URLSearchParams();
      if (isAdmin || isSuperAdmin) {
        params.set("scope", "all");
      }
      if (net && net !== "all") {
        params.set("network_name", net);
      }
      if (net === "current" && effectiveSubnet && isPrivateLanCidr(effectiveSubnet)) {
        params.set("subnet", effectiveSubnet);
      }
      const response = await fetch(`${API_URL}/devices/?${params.toString()}`, {
        headers: getAuthHeaders(),
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error("Failed to load devices");
      }

      const data = await response.json();
      const sorted = Array.isArray(data)
        ? [...data].sort((a, b) => compareIpAddresses(a.ip_address, b.ip_address))
        : [];
      setDevices(sorted);
    } catch (error) {
      console.error("Device loading error:", error);
    } finally {
      clearTimeout(timeoutId);
      loadingDevicesRef.current = false;
      setLoading(false);
    }
  };

  // ------------------------------------------------------------
  // LOAD EVENTS
  // ------------------------------------------------------------

const loadEvents = async () => {
  if (loadingEventsRef.current) return;
  loadingEventsRef.current = true;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);
  try {
    const params = new URLSearchParams();

    params.set("limit", String(eventLimit));
    params.set("offset", String(eventOffset));

    if (eventTypeFilter !== "all") {
      params.set("event_type", eventTypeFilter);
    }

    const response = await fetch(
      `${API_URL}/events/?${params.toString()}`,
      { signal: controller.signal }
    );

    if (!response.ok) {
      throw new Error("Failed to load events");
    }

    const data = await response.json();

    setEvents(Array.isArray(data) ? data : []);
  } catch (error) {
    console.error("Event loading error:", error);
  } finally {
    clearTimeout(timeoutId);
    loadingEventsRef.current = false;
  }
};



  // ------------------------------------------------------------
  // CREATE ACCESS SCHEDULE
  // ------------------------------------------------------------

    const createAccessSchedule = async () => {
    if (!scheduleForm.device_id) {
      return;
    }

    setScheduleLoading(scheduleForm.device_id);

    try {
      const isEditing = Boolean(scheduleForm.schedule_id);

      const response = await fetch(
        isEditing
          ? `${API_URL}/access-schedules/${scheduleForm.schedule_id}`
          : `${API_URL}/access-schedules/`,
        {
          method: isEditing ? "PUT" : "POST",
          headers: getAuthHeaders({
            "Content-Type": "application/json",
          }),
          body: JSON.stringify({
            device_id: scheduleForm.device_id,
            start_time: scheduleForm.start_time,
            end_time: scheduleForm.end_time,
            days: scheduleForm.days,
            enabled: scheduleForm.enabled,
          }),
        }
      );

      if (!response.ok) {
        throw new Error(
          isEditing
            ? "Failed to update access schedule"
            : "Failed to create access schedule"
        );
      }

      await loadAccessSchedules();
      await loadDevices();
      await loadEvents();

      setScheduleForm({
        schedule_id: null,
        device_id: null,
        start_time: "08:00:00",
        end_time: "17:00:00",
        days: "daily",
        enabled: true,
      });
    } catch (error) {
      console.error(
        "Access schedule save error:",
        error
      );
    } finally {
      setScheduleLoading(null);
    }
  };
  // ------------------------------------------------------------
  // RESET ACCESS SCHEDULE
  // ------------------------------------------------------------

  const resetAccessSchedule = async (deviceId) => {
    const schedules = accessSchedules[deviceId] || [];

    if (schedules.length === 0) {
      return;
    }

    const confirmed = window.confirm(
      `Reset the access schedule for device #${deviceId}? This will remove the device from quarantine and restore internet access awaiting the next schedule.`
    );

    if (!confirmed) {
      return;
    }

    setScheduleLoading(deviceId);

    try {
      const response = await fetch(
        `${API_URL}/access-schedules/device/${deviceId}/reset`,
        {
          method: "POST",
          headers: getAuthHeaders(),
        }
      );

      let resetOk = response.ok;
      let errDetail = "";
      if (!response.ok) {
        try {
          const errJson = await response.json();
          errDetail = errJson?.detail || "";
        } catch {}
        // Only fall back to individual DELETE if the endpoint itself is missing (404/405)
        if (response.status === 404 || response.status === 405) {
          let allDeleted = true;
          for (const schedule of schedules) {
            const delRes = await fetch(
              `${API_URL}/access-schedules/${schedule.id}`,
              {
                method: "DELETE",
                headers: getAuthHeaders(),
              }
            );
            if (!delRes.ok) allDeleted = false;
          }
          resetOk = allDeleted;
        }
      }

      if (!resetOk) {
        window.alert(
          errDetail || "Could not reset access schedule. Make sure you are signed in as a Super Admin / Developer."
        );
      }

      await loadAccessSchedules();
      await loadDevices();
      await loadEvents();
      setScheduleForm((current) => {
        if (current.device_id === deviceId) {
          return {
            schedule_id: null,
            device_id: null,
            start_time: "08:00",
            end_time: "17:00",
            days: "daily",
            enabled: true,
          };
        }

        return current;
      });
    } catch (error) {
      console.error(
        "Access schedule reset error:",
        error
      );
    } finally {
      setScheduleLoading(null);
    }
  };
  // ------------------------------------------------------------
  // LOAD ACCESS SCHEDULES
  // ------------------------------------------------------------

  const loadAccessSchedules = async () => {
    if (loadingSchedulesRef.current) return;
    loadingSchedulesRef.current = true;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(
        `${API_URL}/access-schedules/`,
        { signal: controller.signal }
      );

      if (!response.ok) {
        throw new Error(
          "Failed to load access schedules"
        );
      }

      const data = await response.json();

      const groupedSchedules = {};

      if (Array.isArray(data)) {
        data.forEach((schedule) => {
          if (!groupedSchedules[schedule.device_id]) {
            groupedSchedules[schedule.device_id] = [];
          }

          groupedSchedules[schedule.device_id].push(
            schedule
          );
        });
      }

      setAccessSchedules(groupedSchedules);
    } catch (error) {
      console.error(
        "Access schedule loading error:",
        error
      );
    } finally {
      clearTimeout(timeoutId);
      loadingSchedulesRef.current = false;
    }
  };
  // ------------------------------------------------------------
  // INITIAL LOAD + AUTO REFRESH
  // ------------------------------------------------------------

  useEffect(() => {
    if (!currentUser) return;
    loadDevices();
    loadEvents();
    loadAccessSchedules();
    loadPatchJobs();
    loadUpdatePolicy();
    loadDetectedSubnets();
  }, [currentUser]);

  useEffect(() => {
    if (!currentUser) return;
    loadDevices();
  }, [selectedNetwork, detectedSubnet]);

  // Fast-poll agent connection status while the Connect Machine modal is open
  useEffect(() => {
    if (!currentUser || !showProbeModal) return;
    loadDetectedSubnets();
    const probePoll = setInterval(() => {
      loadDetectedSubnets();
      loadDevices();
    }, 3000);
    return () => clearInterval(probePoll);
  }, [currentUser, showProbeModal]);

  // ------------------------------------------------------------
  // REAL-TIME BACKGROUND AUTO-REFRESH & DATA SYNCHRONIZATION
  // Continuously refreshes devices, pending approvals, patch jobs,
  // access schedules, and events in the background so pending items
  // update automatically without requiring manual page reloads.
  // ------------------------------------------------------------
  useEffect(() => {
    if (!currentUser) return;

    let cycle = 0;
    const timer = setInterval(() => {
      if (document.hidden || actionLoadingRef.current) return;
      cycle += 1;
      // Core devices & patch jobs refresh every 10 seconds
      loadDevices();
      loadPatchJobs();

      // Schedules & events refresh every 20 seconds
      if (cycle % 2 === 0) {
        loadAccessSchedules();
        loadEvents();
      }

      // Subnets refresh every 60 seconds
      if (cycle % 6 === 0) {
        loadDetectedSubnets();
      }
    }, 10000);

    const onWindowActive = () => {
      loadDetectedSubnets();
      loadDevices();
      loadPatchJobs();
      loadAccessSchedules();
      loadEvents();
      window.dispatchEvent(new CustomEvent("netops:refresh"));
    };

    window.addEventListener("focus", onWindowActive);
    window.addEventListener("online", onWindowActive);

    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", onWindowActive);
      window.removeEventListener("online", onWindowActive);
    };
  }, [currentUser]);

  useEffect(() => {
    if (!currentUser) return;
    loadEvents();
  }, [currentUser, eventTypeFilter, eventLimit, eventOffset]);

  // ------------------------------------------------------------
  // WEBSOCKET + REAL-TIME LAN CONNECTION NOTIFICATION
  // ------------------------------------------------------------

  const playLanNotificationChime = (force = false) => {
    if (!force && !alertSoundEnabledRef.current) return;
    try {
      playBellSound();
    } catch (_) {}
  };

  // Tracks the latest device list and recent notifications so that
  // approved devices never trigger (or keep) a "new device" popup.
  const devicesRef = useRef([]);
  const recentNotifiedRef = useRef({});

  useEffect(() => {
    devicesRef.current = devices;
    // Auto-dismiss the popup as soon as its device is approved/rejected.
    setNewDeviceAlert((current) => {
      if (!current || !current.device_id) return current;
      const dev = devices.find((d) => d.id === current.device_id);
      if (dev && dev.approval_status !== "pending") return null;
      return current;
    });
  }, [devices]);

  useEffect(() => {
    if (!newDeviceAlert) return;
    const timer = setTimeout(() => setNewDeviceAlert(null), 20000);
    return () => clearTimeout(timer);
  }, [newDeviceAlert]);

  // Global refresh: reloads every data source so any Refresh button updates everything.
  const [refreshingAll, setRefreshingAll] = useState(false);
  const refreshAll = async () => {
    if (refreshingAll) return;
    setRefreshingAll(true);
    try {
      await Promise.allSettled([
        loadDevices(),
        loadEvents(),
        loadAccessSchedules(),
        loadPatchJobs(),
        loadUpdatePolicy(),
        loadDetectedSubnets(),
      ]);
      window.dispatchEvent(new CustomEvent("netops:refresh"));
    } finally {
      setRefreshingAll(false);
    }
  };

  // Jump straight to a specific machine (used by the new-device popup).
  const goToDevice = (target, page = "devices") => {
    if (!target) return;
    const dev = devicesRef.current.find((d) => d.id === target.device_id) || null;
    const searchValue = dev?.ip_address || dev?.mac_address || "";

    setDeviceFilter("all");
    handleSelectInterface("all");
    setLanFilterStatus("all");
    setDeviceSearchQuery(searchValue);
    setLanSearchQuery(searchValue);
    setHighlightedDeviceId(target.device_id || null);
    setActivePage(page);
    setNewDeviceAlert(null);

    [250, 700, 1400].forEach((delay) =>
      setTimeout(() => {
        const row = document.getElementById(`device-row-${target.device_id}`);
        if (row) row.scrollIntoView({ behavior: "smooth", block: "center" });
      }, delay)
    );
    setTimeout(() => setHighlightedDeviceId(null), 8000);
  };

  const viewDeviceInInventory = (deviceId) => {
    if (!deviceId) return;
    if (highlightTimeoutRef.current) {
      clearTimeout(highlightTimeoutRef.current);
    }
    setHighlightedDeviceId(deviceId);
    setDeviceFilter("all");
    setActivePage("devices");

    [150, 400, 800].forEach((delay) =>
      setTimeout(() => {
        const row = document.getElementById(`device-row-${deviceId}`);
        if (row) {
          row.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      }, delay)
    );

    highlightTimeoutRef.current = setTimeout(() => {
      setHighlightedDeviceId(null);
    }, 6000);
  };

  useEffect(() => {
    if (!highlightedDeviceId) return;
    if (highlightTimeoutRef.current) {
      clearTimeout(highlightTimeoutRef.current);
    }
    // Highlight auto-expires after 6 seconds so it never lingers indefinitely
    highlightTimeoutRef.current = setTimeout(() => {
      setHighlightedDeviceId(null);
    }, 6000);

    return () => {
      if (highlightTimeoutRef.current) {
        clearTimeout(highlightTimeoutRef.current);
      }
    };
  }, [highlightedDeviceId]);

  useEffect(() => {
    // When navigating away from inventory views, end any active highlight
    if (activePage !== "devices" && activePage !== "lan-scanner") {
      if (highlightTimeoutRef.current) {
        clearTimeout(highlightTimeoutRef.current);
      }
      setHighlightedDeviceId(null);
    }
  }, [activePage]);

  const handleIncomingLanEvent = async (rawPayload) => {
    if (!rawPayload || rawPayload.type === "connection") return;
    const event = rawPayload.event || rawPayload;
    if (!event || !event.event_type) return;

    setEvents((previous) => {
      const exists = previous.some(
        (item) => item.id && event.id && item.id === event.id
      );
      if (exists) return previous;
      return [event, ...previous];
    });

    if (event.event_type.startsWith("patch_job_")) {
      loadPatchJobs();
      loadDevices();
      window.dispatchEvent(new CustomEvent("netops:refresh"));
    }

    if (
      event.event_type === "new_device" ||
      event.event_type === "device_detected" ||
      event.event_type === "device_online"
    ) {
      loadDevices();
      loadAccessSchedules();
      window.dispatchEvent(new CustomEvent("netops:refresh"));

      // Only notify while the device is still awaiting approval.
      let stillPending = false;
      try {
        const scopeParam = (isAdmin || isSuperAdmin) ? "?scope=all" : "";
        const res = await fetch(`${API_URL}/devices/${scopeParam}`, {
          headers: getAuthHeaders(),
        });
        if (res.ok) {
          const list = await res.json();
          const dev = Array.isArray(list)
            ? list.find((d) => d.id === event.device_id)
            : null;
          stillPending = Boolean(dev && dev.approval_status === "pending");
        }
      } catch (_) {}
      if (!stillPending) return;

      // Cooldown: do not re-pop for the same device within 60 seconds.
      const now = Date.now();
      const last = recentNotifiedRef.current[event.device_id] || 0;
      if (now - last < 60000) return;
      recentNotifiedRef.current[event.device_id] = now;

      setNewDeviceAlert(event);
      if (event.device_id) {
        setHighlightedDeviceId(event.device_id);
      }
      playLanNotificationChime();
    } else {
      // Any other connection, access, isolation, or schedule transition event
      loadDevices();
      loadPatchJobs();
      loadAccessSchedules();
      window.dispatchEvent(new CustomEvent("netops:refresh"));
    }
  };

  useEffect(() => {
    if (!currentUser) return;
    let highestSeenId = null;

    const pollLatestEvents = async () => {
      // Only poll as a fallback when WebSocket is disconnected and tab is visible
      if (document.hidden || wsConnectedRef.current || pollingLatestEventsRef.current) return;
      pollingLatestEventsRef.current = true;
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 12000);
      try {
        const res = await fetch(`${API_URL}/events/?limit=10&offset=0`, {
          signal: controller.signal,
        });
        if (!res.ok) return;
        const data = await res.json();
        if (!Array.isArray(data) || data.length === 0) return;

        if (highestSeenId === null) {
          highestSeenId = Math.max(...data.map((e) => e.id || 0));
          return;
        }

        const freshEvents = data
          .filter((e) => e.id && e.id > highestSeenId)
          .sort((a, b) => a.id - b.id);

        if (freshEvents.length > 0) {
          highestSeenId = Math.max(...freshEvents.map((e) => e.id));
          freshEvents.forEach((ev) => handleIncomingLanEvent(ev));
        }
      } catch (_) {
      } finally {
        clearTimeout(timeoutId);
        pollingLatestEventsRef.current = false;
      }
    };

    const interval = setInterval(pollLatestEvents, 12000);
    return () => clearInterval(interval);
  }, [currentUser]);

  useEffect(() => {
    if (!currentUser) return;
    let socket;
    let reconnectTimer;

    const connect = () => {
      try {
        socket = new WebSocket(WS_URL);

        socket.onopen = () => {
          console.log("NETOPS WebSocket connected");
          setWsConnected(true);
        };

        socket.onmessage = (message) => {
          try {
            const payload = JSON.parse(message.data);
            handleIncomingLanEvent(payload);
          } catch (error) {
            console.error(
              "WebSocket event error:",
              error
            );
          }
        };

        socket.onerror = () => {
          setWsConnected(false);
        };

        socket.onclose = () => {
          setWsConnected(false);

          reconnectTimer = setTimeout(
            connect,
            3000
          );
        };
      } catch (error) {
        console.error(
          "WebSocket connection error:",
          error
        );

        reconnectTimer = setTimeout(
          connect,
          3000
        );
      }
    };

    connect();

    return () => {
      clearTimeout(reconnectTimer);

      if (socket) {
        socket.close();
      }
    };
  }, [currentUser]);

  // ------------------------------------------------------------
  // DEVICE ACTION
  // ------------------------------------------------------------

  const deviceAction = async (
  deviceId,
  action,
  value = null
) => {
  if (!isAdmin) {
    alert("Permission Denied: Standard users have read-only access. Only Administrators and Super Administrators can approve devices, alter VLANs, or change Internet access.");
    return;
  }
  if (action === "delete" && !isSuperAdmin) {
    alert("Permission Denied: Permanent deletion of devices is strictly restricted to Developers only. Administrators do not have deletion rights for security and audit integrity.");
    return;
  }
  const actionKey = `${action}-${deviceId}`;

  try {
    setActionLoading(actionKey);

    let url = `${API_URL}/devices/${deviceId}`;
    let method = "PATCH";
    let body = null;

    // ----------------------------------------------------------
    // APPROVE DEVICE
    // ----------------------------------------------------------

    if (action === "approve") {
      url += "/approve";
      method = "PATCH";
    }

    // ----------------------------------------------------------
    // REJECT DEVICE
    // ----------------------------------------------------------

    else if (action === "reject") {
      url += "/reject";
      method = "PATCH";
    }

    // ----------------------------------------------------------
    // CLASSIFY DEVICE
    // computer -> VLAN 20
    // cctv     -> VLAN 30
    // printer  -> VLAN 40
    // unknown  -> VLAN 90
    // ----------------------------------------------------------

    else if (action === "type") {
      url += "/type";
      method = "PATCH";

      body = JSON.stringify({
        device_type: value,
      });
    }

    // ----------------------------------------------------------
    // UPDATE VLAN DIRECTLY
    // ----------------------------------------------------------

    else if (action === "vlan") {
      url += "/vlan";
      method = "PATCH";

      body = JSON.stringify({
        vlan_id: parseInt(value, 10),
      });
    }

    // ----------------------------------------------------------
    // UPDATE IP ASSIGNMENT (DHCP vs STATIC)
    // ----------------------------------------------------------

    else if (action === "ip-assignment") {
      url += "/ip-assignment";
      method = "PATCH";

      body = JSON.stringify({
        ip_assignment: value,
      });
    }

    // ----------------------------------------------------------
    // ALLOW INTERNET ACCESS
    // ----------------------------------------------------------

    else if (action === "allow" || action === "unblock") {
      url += "/allow";
      method = "POST";
    }

    // ----------------------------------------------------------
    // DISALLOW / QUARANTINE / BLOCK INTERNET ACCESS
    // ----------------------------------------------------------

    else if (
      action === "disallow" ||
      action === "quarantine" ||
      action === "block"
    ) {
      url += "/disallow";
      method = "POST";
    }

    // ----------------------------------------------------------
    // ENFORCE CURRENT POLICY
    // ----------------------------------------------------------

    else if (action === "enforce") {
      url += "/enforce";
      method = "POST";
    }

    // ----------------------------------------------------------
    // AUTOMATIC VLAN ASSIGNMENT
    // ----------------------------------------------------------

    else if (action === "automate-vlan") {
      url += "/automate-vlan";
      method = "POST";
    }

    // ----------------------------------------------------------
    // ISOLATE DEVICE
    // ----------------------------------------------------------

    else if (action === "isolate") {
      url += "/isolate";
      method = "POST";
    }

    // ----------------------------------------------------------
    // UNISOLATE / RELEASE DEVICE FROM ISOLATION
    // ----------------------------------------------------------

    else if (action === "unisolate") {
      url += "/unisolate";
      method = "POST";
    }

    // ----------------------------------------------------------
    // RESET DEVICE FOR LAN CONNECTION EXPERIMENT
    // ----------------------------------------------------------

    else if (action === "reset-experiment") {
      url += "/reset-experiment";
      method = "POST";
    }

    // ----------------------------------------------------------
    // PERMANENTLY DELETE DEVICE
    // ----------------------------------------------------------

    else if (action === "delete") {
      method = "DELETE";
    }

    else {
      throw new Error(
        `Unsupported action: ${action}`
      );
    }

    const options = {
      method,
      headers: getAuthHeaders({
        "Content-Type": "application/json",
      }),
    };

    if (body !== null) {
      options.body = body;
    }

    const response = await fetchWithRetry(
      url,
      options,
      2,
      800,
      15000
    );

    const responseText =
      await response.text();

    if (!response.ok) {
      let errMsg = responseText || `HTTP ${response.status}`;
      try {
        const parsedErr = JSON.parse(responseText);
        if (parsedErr && parsedErr.detail) {
          errMsg = String(parsedErr.detail);
        }
      } catch {
        // keep raw text
      }
      throw new Error(errMsg);
    }

    let result = {};

    if (responseText) {
      try {
        result = JSON.parse(
          responseText
        );
      } catch {
        result = {
          message: responseText,
        };
      }
    }

    console.log(
      "NETOPS action successful:",
      result
    );

    // Save VLAN automation result
    if (action === "automate-vlan") {
      setAutomationResult(result);
    }

    if (action === "approve" || action === "reject") {
      setNewDeviceAlert((cur) => (cur && cur.device_id === deviceId ? null : cur));
    }

    // Dismiss active device highlight as soon as the user completes any action on the device
    if (highlightTimeoutRef.current) {
      clearTimeout(highlightTimeoutRef.current);
    }
    setHighlightedDeviceId(null);

    if (action === "delete") {
      setNewDeviceAlert((cur) => (cur && cur.device_id === deviceId ? null : cur));
      setHighlightedDeviceId(null);
      setSelectedDeviceIds((prev) => {
        const next = new Set(prev);
        next.delete(deviceId);
        return next;
      });
      setDevices((prev) => prev.filter((d) => d.id !== deviceId));
      await Promise.allSettled([
        loadDevices(),
        loadEvents(),
        loadAccessSchedules(),
        loadPatchJobs(),
      ]);
      return;
    }

    // Dismiss loading state and update local state immediately so action buttons respond instantly
    setActionLoading(null);

    if (result && typeof result === "object") {
      setDevices((prev) =>
        prev.map((d) => (d.id === deviceId ? { ...d, ...result } : d))
      );
    }

    // Refresh devices and events in background without blocking the UI
    loadDevices().catch(console.error);
    loadEvents().catch(console.error);

    if (action === "approve") {
      const devName = result.hostname || result.ip_address || "Device";
      alert(`${devName} approved successfully!\n\nAssigned to VLAN ${result.vlan_id || "20"}.\nNext step: Click "Allow Internet" in the Action column to authorize internet access.`);
    } else if (action === "allow" || action === "unblock") {
      const devName = result.hostname || result.ip_address || "Device";
      alert(`Internet access authorized for ${devName}!\nLayer 2 quarantine released.`);
    } else if (action === "disallow" || action === "quarantine" || action === "block") {
      const devName = result.hostname || result.ip_address || "Device";
      alert(`${devName} internet access blocked.\nDevice placed in quarantine.`);
    } else if (action === "reject") {
      const devName = result.hostname || result.ip_address || "Device";
      alert(`${devName} rejected.\nDevice blocked and quarantined on VLAN 90.`);
    } else if (action === "isolate") {
      const devName = result.hostname || result.ip_address || "Device";
      alert(`${devName} isolated on Quarantine VLAN 90.\nAll network access disabled.`);
    } else if (action === "unisolate") {
      const devName = result.hostname || result.ip_address || "Device";
      alert(`${devName} released from isolation.\nRestored to operational VLAN.`);
    }

  } catch (error) {
    console.error(
      `Device action ${action} failed:`,
      error
    );

    alert(
      `Action failed: ${
        error.message ||
        "Unknown error"
      }`
    );

  } finally {
    setActionLoading(null);
  }
};

  const automateAllVlans = async () => {
    if (!isAdmin) {
      alert("Permission Denied: Standard users cannot alter VLAN assignments. Only Administrators can use Auto VLAN.");
      return;
    }
    const confirmed = window.confirm(
      "Auto-Assign VLANs for all devices?\n\nThis will detect each device's MAC address, vendor (e.g. Dell, Sophos, Tenda, Hikvision), and hardware type to automatically assign the matching VLAN segment (VoIP: 10, Computers: 20, CCTV: 30, Printers: 40, Servers: 50, APs: 60)."
    );
    if (!confirmed) return;

    setAutomatingAllVlans(true);
    try {
      const response = await fetch(`${API_URL}/devices/automate-all-vlans`, {
        method: "POST",
        headers: getAuthHeaders({
          "Content-Type": "application/json",
        }),
      });
      if (!response.ok) {
        throw new Error(`Failed to automate VLANs: HTTP ${response.status}`);
      }
      const data = await response.json();
      await loadDevices();
      await loadEvents();
      alert(`Success! Auto-assigned matching VLANs for ${data.total_processed || data.devices?.length || 0} device(s) based on detected MAC addresses and vendors.`);
    } catch (err) {
      console.error("Auto VLAN error:", err);
      alert("Auto VLAN failed: " + err.message);
    } finally {
      setAutomatingAllVlans(false);
    }
  };

  const deleteDevicePermanently = async (device) => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Permanent deletion of devices is strictly restricted to Developers only. Administrators do not have deletion rights for security and audit integrity.");
      return;
    }
    const name = device.hostname || device.mac_address || "this machine";
    const confirmed = window.confirm(
      `PERMANENTLY DELETE MACHINE?\n\n` +
      `Machine: ${name}\n` +
      `MAC Address: ${device.mac_address}\n` +
      `IP Address: ${device.ip_address || "—"}\n` +
      `VLAN: ${device.vlan_id || "90"}\n\n` +
      `This will completely erase the device from inventory, removing all access schedules, patch jobs, telemetry, and event history.\n\n` +
      `If this machine connects to the network again, it will be detected and treated as a BRAND NEW machine.\n\n` +
      `Are you sure you want to permanently delete this device?`
    );
    if (!confirmed) return;
    await deviceAction(device.id, "delete");
  };

  const deleteBulkDevices = async (idsToDelete = null) => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Permanent deletion of devices is strictly restricted to Developers only. Administrators do not have deletion rights for security and audit integrity.");
      return;
    }
    const ids = idsToDelete || Array.from(selectedDeviceIds);
    if (!ids || ids.length === 0) {
      alert("No devices selected for deletion.");
      return;
    }
    const confirmed = window.confirm(
      `PERMANENTLY DELETE ${ids.length} MACHINE(S)?\n\n` +
      `All selected devices, along with their schedules, patch remediation jobs, and telemetry history, will be permanently purged from the database.\n\n` +
      `Any machine that reconnects to the network later will be detected and treated as a BRAND NEW machine.\n\n` +
      `Are you sure you want to proceed with permanent deletion?`
    );
    if (!confirmed) return;

    try {
      setBulkDeleting(true);
      const res = await fetch(`${API_URL}/devices/bulk-delete`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ device_ids: ids }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `HTTP ${res.status}`);
      }
      setDevices((prev) => prev.filter((d) => !ids.includes(d.id)));
      setSelectedDeviceIds(new Set());
      await Promise.allSettled([
        loadDevices(),
        loadEvents(),
        loadAccessSchedules(),
        loadPatchJobs(),
      ]);
    } catch (err) {
      console.error("Bulk deletion failed:", err);
      alert("Failed to delete devices: " + err.message);
    } finally {
      setBulkDeleting(false);
    }
  };

  const approveBulkDevices = async (idsToApprove = null) => {
    if (!isAdmin) {
      alert("Permission Denied: Standard users have read-only access. Only Administrators and Super Administrators can approve devices.");
      return;
    }
    const ids = idsToApprove || Array.from(selectedDeviceIds);
    if (!ids || ids.length === 0) {
      alert("No devices selected for approval.");
      return;
    }

    const pendingCount = devices.filter(
      (d) => ids.includes(d.id) && d.approval_status !== "approved"
    ).length;

    if (pendingCount === 0) {
      alert("All selected devices are already approved.");
      return;
    }

    try {
      setBulkActionLoading("approve");
      const res = await fetchWithRetry(
        `${API_URL}/devices/bulk-approve`,
        {
          method: "POST",
          headers: getAuthHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ device_ids: ids }),
        },
        2,
        800,
        20000
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }

      const approvedSet = new Set(data.approved_ids || []);
      if (approvedSet.size > 0) {
        setNewDeviceAlert((cur) => (cur && approvedSet.has(cur.device_id) ? null : cur));
      }

      await Promise.allSettled([loadDevices(), loadEvents()]);
      alert(
        `${data.message || `Approved ${data.approved_count || pendingCount} device(s).`}\n\nNext step: Click "Allow Internet" while these devices are still selected to authorize internet access.`
      );
    } catch (err) {
      console.error("Bulk approval failed:", err);
      alert("Failed to approve selected devices: " + err.message);
    } finally {
      setBulkActionLoading(null);
    }
  };

  const allowBulkDevices = async (idsToAllow = null) => {
    if (!isAdmin) {
      alert("Permission Denied: Standard users have read-only access. Only Administrators and Super Administrators can authorize Internet access.");
      return;
    }
    const ids = idsToAllow || Array.from(selectedDeviceIds);
    if (!ids || ids.length === 0) {
      alert("No devices selected for Internet access.");
      return;
    }

    try {
      setBulkActionLoading("allow");
      const res = await fetchWithRetry(
        `${API_URL}/devices/bulk-allow`,
        {
          method: "POST",
          headers: getAuthHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ device_ids: ids }),
        },
        2,
        800,
        20000
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }

      const allowedSet = new Set(data.allowed_ids || []);
      if (allowedSet.size > 0) {
        setSelectedDeviceIds((prev) => {
          const next = new Set(prev);
          allowedSet.forEach((id) => next.delete(id));
          return next;
        });
      }

      await Promise.allSettled([loadDevices(), loadEvents()]);
      alert(data.message || `Allowed internet access for ${data.allowed_count || 0} device(s).`);
    } catch (err) {
      console.error("Bulk allow internet failed:", err);
      alert("Failed to allow internet access for selected devices: " + err.message);
    } finally {
      setBulkActionLoading(null);
    }
  };

  const renderBulkActionBar = (extraStyle = {}) => {
    if (!isAdmin || selectedDeviceIds.size === 0) return null;

    const selectedList = devices.filter((d) => selectedDeviceIds.has(d.id));
    const unapprovedCount = selectedList.filter((d) => d.approval_status !== "approved").length;
    const allowableCount = selectedList.filter(
      (d) =>
        d.approval_status === "approved" &&
        (!d.internet_access_authorized || d.enforcement_status !== "allowed")
    ).length;
    const isBusy = bulkDeleting || bulkActionLoading !== null;

    return (
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "10px",
          padding: "10px 16px",
          background: "#eff6ff",
          border: "1px solid #bfdbfe",
          borderRadius: "8px",
          boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
          ...extraStyle,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <span style={{ fontWeight: "700", color: "#1e3a8a", fontSize: "13px" }}>
            Selected: {selectedDeviceIds.size} device(s)
          </span>
          <button
            type="button"
            className="secondary-button small"
            style={{ fontSize: "11px", padding: "2px 8px" }}
            disabled={isBusy}
            onClick={() => setSelectedDeviceIds(new Set())}
          >
            Clear Selection
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          {unapprovedCount > 0 && (
            <button
              type="button"
              className="secondary-button small"
              style={{
                background: "#16a34a",
                color: "#ffffff",
                borderColor: "#15803d",
                fontWeight: "700",
                padding: "6px 14px",
                display: "inline-flex",
                alignItems: "center",
                gap: "5px",
              }}
              disabled={isBusy}
              onClick={() => approveBulkDevices()}
              title="Approve all selected unapproved devices and assign operational VLANs"
            >
              <CheckCheck size={13} />
              {bulkActionLoading === "approve"
                ? "Approving..."
                : `Approve Selected (${unapprovedCount})`}
            </button>
          )}

          {allowableCount > 0 && (
            <button
              type="button"
              className="secondary-button small"
              style={{
                background: "#2563eb",
                color: "#ffffff",
                borderColor: "#1d4ed8",
                fontWeight: "700",
                padding: "6px 14px",
                display: "inline-flex",
                alignItems: "center",
                gap: "5px",
              }}
              disabled={isBusy}
              onClick={() => allowBulkDevices()}
              title="Authorize internet access for all selected approved devices"
            >
              <Globe size={13} />
              {bulkActionLoading === "allow"
                ? "Allowing Internet..."
                : `Allow Internet (${allowableCount})`}
            </button>
          )}

          {isSuperAdmin && (
            <button
              type="button"
              className="secondary-button small"
              style={{
                background: "#dc2626",
                color: "#ffffff",
                borderColor: "#b91c1c",
                fontWeight: "700",
                padding: "6px 14px",
                display: "inline-flex",
                alignItems: "center",
                gap: "5px",
              }}
              disabled={isBusy}
              onClick={() => deleteBulkDevices()}
              title="Permanently delete all selected devices and their associated records"
            >
              {bulkDeleting ? (
                "Deleting..."
              ) : (
                <>
                  <Trash2 size={12} style={{ marginRight: "4px" }} /> Delete Selected ({selectedDeviceIds.size}) Permanently
                </>
              )}
            </button>
          )}
        </div>
      </div>
    );
  };

  // ------------------------------------------------------------
  // DEVICE TROUBLESHOOTING & DIAGNOSTICS
  // ------------------------------------------------------------

  const handleRunTroubleshoot = async (device) => {
    if (!device) return;
    setTroubleshootModalDevice(device);
    setTroubleshootLoading(true);
    setTroubleshootResult(null);
    setTroubleshootError(null);

    try {
      const response = await fetch(`${API_URL}/devices/${device.id}/troubleshoot`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...getAuthHeaders(),
        },
      });
      if (!response.ok) {
        const err = await response.json().catch(() => ({}));
        throw new Error(err.detail || `Diagnostic failed (HTTP ${response.status})`);
      }
      const data = await response.json();
      setTroubleshootResult(data);
      loadDevices();
    } catch (err) {
      console.error("Troubleshoot error:", err);
      setTroubleshootError(err.message || "Diagnostic scan failed");
    } finally {
      setTroubleshootLoading(false);
    }
  };

  const handleApplyTroubleshootFix = async (action, newIp = null) => {
    if (!troubleshootModalDevice) return;
    setTroubleshootFixLoading(true);

    try {
      const response = await fetch(
        `${API_URL}/devices/${troubleshootModalDevice.id}/troubleshoot/apply-fix`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...getAuthHeaders(),
          },
          body: JSON.stringify({ action, new_ip: newIp }),
        }
      );
      if (!response.ok) {
        const err = await response.json().catch(() => ({}));
        throw new Error(err.detail || "Failed to apply remediation fix");
      }
      await handleRunTroubleshoot(troubleshootModalDevice);
      await loadDevices();
    } catch (err) {
      alert(`Remediation Error: ${err.message}`);
    } finally {
      setTroubleshootFixLoading(false);
    }
  };

  const handleOpenCveModal = async (device) => {
    if (!device) return;
    setCveModalDevice(device);
    setCveLoading(true);
    setCveResult(null);
    setCveError(null);
    try {
      const res = await fetch(`${API_URL}/devices/${device.id}/vulnerabilities`, {
        headers: getAuthHeaders ? getAuthHeaders() : {},
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to load vulnerability assessment");
      setCveResult(data);
    } catch (err) {
      setCveError(err.message);
    } finally {
      setCveLoading(false);
    }
  };

  const handleRescanCve = async (device) => {
    if (!device) return;
    setCveLoading(true);
    setCveError(null);
    try {
      const res = await fetch(`${API_URL}/devices/${device.id}/scan-cve`, {
        method: "POST",
        headers: getAuthHeaders ? getAuthHeaders() : {},
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to execute on-demand CVE scan");
      setCveResult(data);
    } catch (err) {
      setCveError(err.message);
    } finally {
      setCveLoading(false);
    }
  };

// ------------------------------------------------------------
// TIME SCHEDULE HELPERS
// ------------------------------------------------------------

const HOURS_24 = Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0"));
const MINUTES_60 = Array.from({ length: 60 }, (_, i) => String(i).padStart(2, "0"));
const SECONDS_60 = Array.from({ length: 60 }, (_, i) => String(i).padStart(2, "0"));

const parseTimeParts = (timeStr, fallbackH = "08", fallbackM = "00", fallbackS = "00") => {
  if (!timeStr) return { h: fallbackH, m: fallbackM, s: fallbackS };
  const parts = String(timeStr).split(":");
  return {
    h: (parts[0] || fallbackH).padStart(2, "0"),
    m: (parts[1] || fallbackM).padStart(2, "0"),
    s: (parts[2] || fallbackS).padStart(2, "0"),
  };
};

const renderInlineScheduleRow = (device, colSpan = 10) => {
  if (scheduleForm.device_id !== device.id) return null;
  return (
    <tr key={`schedule-row-${device.id}`}>
      <td
        colSpan={colSpan}
        style={{
          background: "linear-gradient(180deg, #eff6ff 0%, #f8fafc 100%)",
          borderTop: "1px solid #3b82f6",
          borderBottom: "2px solid #3b82f6",
          padding: "14px 18px",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <Clock size={16} color="#2563eb" />
            <strong style={{ color: "#0f172a", fontSize: "13px" }}>
              Access Schedule for {device.hostname || device.ip_address || `Device #${device.id}`}
            </strong>
            <span style={{ fontSize: "12px", color: "#475569", fontFamily: "var(--font-mono)" }}>
              ({device.ip_address || "No IP"} • {device.mac_address})
            </span>
          </div>
          <button
            type="button"
            className="secondary-button small"
            onClick={() =>
              setScheduleForm({
                schedule_id: null,
                device_id: null,
                start_time: "08:00:00",
                end_time: "17:00:00",
                days: "daily",
                enabled: true,
              })
            }
            style={{ padding: "2px 8px", fontSize: "11px", display: "inline-flex", alignItems: "center", gap: "4px" }}
          >
            <X size={12} /> Close
          </button>
        </div>

        <div
          style={{
            display: "flex",
            gap: "16px",
            flexWrap: "wrap",
            alignItems: "end",
          }}
        >
          {/* START TIME (HOURS, MINUTES, SECONDS) */}
          <div>
            <label style={{ display: "block", marginBottom: "4px", fontSize: "12px", fontWeight: "700", color: "#1d4ed8" }}>
              Start Time (Hours : Minutes : Seconds)
            </label>
            <div style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
              <select
                value={parseTimeParts(scheduleForm.start_time, "08", "00", "00").h}
                onChange={(e) => {
                  const cur = parseTimeParts(scheduleForm.start_time, "08", "00", "00");
                  setScheduleForm({
                    ...scheduleForm,
                    start_time: `${e.target.value}:${cur.m}:${cur.s}`,
                  });
                }}
                style={{
                  padding: "6px 8px",
                  borderRadius: "6px",
                  background: "#f1f5f9",
                  color: "#0f172a",
                  border: "1px solid #475569",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "700",
                  fontSize: "13px",
                }}
              >
                {HOURS_24.map((h) => (
                  <option key={`sh-${h}`} value={h}>{h} hr</option>
                ))}
              </select>
              <span style={{ fontWeight: "800", color: "#475569" }}>:</span>
              <select
                value={parseTimeParts(scheduleForm.start_time, "08", "00", "00").m}
                onChange={(e) => {
                  const cur = parseTimeParts(scheduleForm.start_time, "08", "00", "00");
                  setScheduleForm({
                    ...scheduleForm,
                    start_time: `${cur.h}:${e.target.value}:${cur.s}`,
                  });
                }}
                style={{
                  padding: "6px 8px",
                  borderRadius: "6px",
                  background: "#f1f5f9",
                  color: "#0f172a",
                  border: "1px solid #475569",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "700",
                  fontSize: "13px",
                }}
              >
                {MINUTES_60.map((m) => (
                  <option key={`sm-${m}`} value={m}>{m} min</option>
                ))}
              </select>
              <span style={{ fontWeight: "800", color: "#475569" }}>:</span>
              <select
                value={parseTimeParts(scheduleForm.start_time, "08", "00", "00").s}
                onChange={(e) => {
                  const cur = parseTimeParts(scheduleForm.start_time, "08", "00", "00");
                  setScheduleForm({
                    ...scheduleForm,
                    start_time: `${cur.h}:${cur.m}:${e.target.value}`,
                  });
                }}
                style={{
                  padding: "6px 8px",
                  borderRadius: "6px",
                  background: "#f1f5f9",
                  color: "#0f172a",
                  border: "1px solid #475569",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "700",
                  fontSize: "13px",
                }}
              >
                {SECONDS_60.map((s) => (
                  <option key={`ss-${s}`} value={s}>{s} sec</option>
                ))}
              </select>
            </div>
          </div>

          {/* END TIME (HOURS, MINUTES, SECONDS) */}
          <div>
            <label style={{ display: "block", marginBottom: "4px", fontSize: "12px", fontWeight: "700", color: "#b91c1c" }}>
              End Time (Hours : Minutes : Seconds)
            </label>
            <div style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
              <select
                value={parseTimeParts(scheduleForm.end_time, "17", "00", "00").h}
                onChange={(e) => {
                  const cur = parseTimeParts(scheduleForm.end_time, "17", "00", "00");
                  setScheduleForm({
                    ...scheduleForm,
                    end_time: `${e.target.value}:${cur.m}:${cur.s}`,
                  });
                }}
                style={{
                  padding: "6px 8px",
                  borderRadius: "6px",
                  background: "#f1f5f9",
                  color: "#0f172a",
                  border: "1px solid #475569",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "700",
                  fontSize: "13px",
                }}
              >
                {HOURS_24.map((h) => (
                  <option key={`eh-${h}`} value={h}>{h} hr</option>
                ))}
              </select>
              <span style={{ fontWeight: "800", color: "#475569" }}>:</span>
              <select
                value={parseTimeParts(scheduleForm.end_time, "17", "00", "00").m}
                onChange={(e) => {
                  const cur = parseTimeParts(scheduleForm.end_time, "17", "00", "00");
                  setScheduleForm({
                    ...scheduleForm,
                    end_time: `${cur.h}:${e.target.value}:${cur.s}`,
                  });
                }}
                style={{
                  padding: "6px 8px",
                  borderRadius: "6px",
                  background: "#f1f5f9",
                  color: "#0f172a",
                  border: "1px solid #475569",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "700",
                  fontSize: "13px",
                }}
              >
                {MINUTES_60.map((m) => (
                  <option key={`em-${m}`} value={m}>{m} min</option>
                ))}
              </select>
              <span style={{ fontWeight: "800", color: "#475569" }}>:</span>
              <select
                value={parseTimeParts(scheduleForm.end_time, "17", "00", "00").s}
                onChange={(e) => {
                  const cur = parseTimeParts(scheduleForm.end_time, "17", "00", "00");
                  setScheduleForm({
                    ...scheduleForm,
                    end_time: `${cur.h}:${cur.m}:${e.target.value}`,
                  });
                }}
                style={{
                  padding: "6px 8px",
                  borderRadius: "6px",
                  background: "#f1f5f9",
                  color: "#0f172a",
                  border: "1px solid #475569",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "700",
                  fontSize: "13px",
                }}
              >
                {SECONDS_60.map((s) => (
                  <option key={`es-${s}`} value={s}>{s} sec</option>
                ))}
              </select>
            </div>
          </div>

          {/* DAYS */}
          <div>
            <label style={{ display: "block", marginBottom: "4px", fontSize: "12px", fontWeight: "700" }}>Days</label>
            <select
              value={scheduleForm.days}
              onChange={(e) =>
                setScheduleForm({
                  ...scheduleForm,
                  days: e.target.value,
                })
              }
              style={{
                padding: "6px 10px",
                borderRadius: "6px",
                background: "#f1f5f9",
                color: "#0f172a",
                border: "1px solid #475569",
                fontWeight: "600",
                fontSize: "13px",
              }}
            >
              <option value="daily">Daily (Every Day)</option>
              <option value="weekdays">Weekdays (Mon - Fri)</option>
              <option value="weekends">Weekends (Sat - Sun)</option>
              <option value="monday">Monday Only</option>
              <option value="tuesday">Tuesday Only</option>
              <option value="wednesday">Wednesday Only</option>
              <option value="thursday">Thursday Only</option>
              <option value="friday">Friday Only</option>
              <option value="saturday">Saturday Only</option>
              <option value="sunday">Sunday Only</option>
            </select>
          </div>

          {/* ENABLED */}
          <label
            style={{
              display: "flex",
              gap: "6px",
              alignItems: "center",
              cursor: "pointer",
              fontSize: "13px",
              fontWeight: "600",
            }}
          >
            <input
              type="checkbox"
              checked={scheduleForm.enabled}
              onChange={(e) =>
                setScheduleForm({
                  ...scheduleForm,
                  enabled: e.target.checked,
                })
              }
            />
            Enabled
          </label>

          {/* QUICK PRESETS */}
          <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
            <button
              type="button"
              className="secondary-button small"
              style={{ fontSize: "11px", padding: "4px 8px" }}
              onClick={() => {
                const now = new Date();
                const sH = String(now.getHours()).padStart(2, "0");
                const sM = String(now.getMinutes()).padStart(2, "0");
                const sS = String(now.getSeconds()).padStart(2, "0");
                const end = new Date(now.getTime() + 30 * 1000);
                const eH = String(end.getHours()).padStart(2, "0");
                const eM = String(end.getMinutes()).padStart(2, "0");
                const eS = String(end.getSeconds()).padStart(2, "0");
                setScheduleForm({
                  ...scheduleForm,
                  start_time: `${sH}:${sM}:${sS}`,
                  end_time: `${eH}:${eM}:${eS}`,
                  enabled: true,
                });
              }}
              title="Quick test: Allow internet for the next 30 seconds"
            >
              <Clock size={11} /> +30s Test
            </button>
            <button
              type="button"
              className="secondary-button small"
              style={{ fontSize: "11px", padding: "4px 8px", display: "inline-flex", alignItems: "center", gap: "4px" }}
              onClick={() => {
                const now = new Date();
                const sH = String(now.getHours()).padStart(2, "0");
                const sM = String(now.getMinutes()).padStart(2, "0");
                const sS = String(now.getSeconds()).padStart(2, "0");
                const end = new Date(now.getTime() + 60 * 1000);
                const eH = String(end.getHours()).padStart(2, "0");
                const eM = String(end.getMinutes()).padStart(2, "0");
                const eS = String(end.getSeconds()).padStart(2, "0");
                setScheduleForm({
                  ...scheduleForm,
                  start_time: `${sH}:${sM}:${sS}`,
                  end_time: `${eH}:${eM}:${eS}`,
                  enabled: true,
                });
              }}
              title="Quick test: Allow internet for the next 1 minute"
            >
              <Clock size={11} /> +1m Test
            </button>
            <button
              type="button"
              className="secondary-button small"
              style={{ fontSize: "11px", padding: "4px 8px", display: "inline-flex", alignItems: "center", gap: "4px" }}
              onClick={() => {
                setScheduleForm({
                  ...scheduleForm,
                  start_time: "08:00:00",
                  end_time: "17:00:00",
                  days: "weekdays",
                  enabled: true,
                });
              }}
              title="Standard work hours 08:00 - 17:00 (Weekdays)"
            >
              <Calendar size={11} /> Work Hours
            </button>
            <button
              type="button"
              className="secondary-button small"
              style={{ fontSize: "11px", padding: "4px 8px", display: "inline-flex", alignItems: "center", gap: "4px" }}
              onClick={() => {
                setScheduleForm({
                  ...scheduleForm,
                  start_time: "18:00:00",
                  end_time: "06:00:00",
                  days: "daily",
                  enabled: true,
                });
              }}
              title="Off-hours internet access: 18:00 to 06:00 (Daily)"
            >
              <Moon size={11} /> Off-Hours
            </button>
          </div>

          {/* ACTION BUTTONS */}
          <div style={{ display: "flex", gap: "6px", marginLeft: "auto" }}>
            <button
              type="button"
              className="primary-button small"
              onClick={createAccessSchedule}
              disabled={scheduleLoading === scheduleForm.device_id}
              style={{ fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "5px" }}
            >
              <Check size={12} />
              {scheduleLoading === scheduleForm.device_id ? "Saving..." : "Save Schedule"}
            </button>

            {scheduleForm.schedule_id && (
              <button
                type="button"
                className="secondary-button small"
                style={{ color: "#ef4444", borderColor: "#fca5a5", display: "inline-flex", alignItems: "center", gap: "4px" }}
                onClick={async () => {
                  if (!window.confirm("Remove this access schedule and return device to unrestricted access?")) return;
                  try {
                    const res = await fetch(`${API_URL}/access-schedules/${scheduleForm.schedule_id}`, {
                      method: "DELETE",
                      headers: getAuthHeaders(),
                    });
                    if (res.ok) {
                      setScheduleForm({
                        schedule_id: null,
                        device_id: null,
                        start_time: "08:00:00",
                        end_time: "17:00:00",
                        days: "daily",
                        enabled: true,
                      });
                      await loadAccessSchedules();
                      await loadDevices();
                    }
                  } catch (e) {
                    alert("Failed to delete schedule: " + e.message);
                  }
                }}
                title="Delete this access schedule and restore default network access"
              >
                <Trash2 size={12} /> Remove
              </button>
            )}

            <button
              type="button"
              className="secondary-button small"
              onClick={() =>
                setScheduleForm({
                  schedule_id: null,
                  device_id: null,
                  start_time: "08:00:00",
                  end_time: "17:00:00",
                  days: "daily",
                  enabled: true,
                })
              }
            >
              Cancel
            </button>
          </div>
        </div>
      </td>
    </tr>
  );
};

// ------------------------------------------------------------
// DEVICES PAGE
// ------------------------------------------------------------

const DevicesPage = () => {
  const getDeviceIcon = (type, size = 16) => {
    switch (type) {
      case "phone":
      case "mobile":
      case "smartphone":
        return <Smartphone size={size} color="#10b981" />;
      case "ip_phone":
      case "voip":
        return <Phone size={size} color="#0284c7" />;
      case "computer":
        return <Laptop size={size} color="#3b82f6" />;
      case "cctv":
        return <Camera size={size} color="#8b5cf6" />;
      case "printer":
        return <Printer size={size} color="#64748b" />;
      case "server":
        return <Server size={size} color="#f59e0b" />;
      case "access_point":
      case "ap":
      case "wifi_ap":
        return <Radio size={size} color="#06b6d4" />;
      default:
        return <Laptop size={size} color="#64748b" />;
    }
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <div className="page-title">
            Connected Devices
          </div>

          <div className="page-description">
            Devices detected on the LAN and their current
            classification, VLAN and Internet access state.
          </div>
        </div>

        <div style={{ display: "flex", gap: "8px" }}>
          <button
            className="primary-button"
            type="button"
            onClick={scanLanUpdates}
            disabled={lanScanLoading}
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            {lanScanLoading ? <Clock size={14} className="spin" /> : <Radar size={14} />}
            {lanScanLoading ? "Scanning LAN Machines..." : "Scan LAN for Updates (Agentless)"}
          </button>
          <button
            className="secondary-button"
            type="button"
            onClick={() => { loadPatchJobs(); setShowJobsModal(true); }}
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            <FileText size={14} /> Update Jobs ({patchJobs.length})
          </button>
          <button
            className="secondary-button"
            type="button"
            onClick={refreshAll}
            disabled={lanScanLoading || refreshingAll}
            style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontWeight: "700" }}
          >
            <NetOpsLogo size={18} style={{ animation: refreshingAll ? "spin 1s linear infinite" : "none" }} />
            {refreshingAll ? "Syncing..." : "Refresh Devices"}
          </button>
        </div>
      </div>

      {!isAdmin && (
        <div style={{ background: "rgba(59, 130, 246, 0.12)", border: "1px solid rgba(59, 130, 246, 0.4)", borderRadius: "8px", padding: "10px 16px", marginBottom: "16px", display: "flex", alignItems: "center", gap: "10px", fontSize: "13px", color: "#1d4ed8" }}>
          <Eye size={18} />
          <div><strong>Standard User (Read-Only Monitoring):</strong> You have view-only access to network devices and telemetry. Administrative actions (Approve, Disconnect, VLAN reassignments, Patch Deployment) require Administrator privileges.</div>
        </div>
      )}

      {/* NETWORK INTERFACE FILTER TABS (VIEW ETH0 VS WLAN0) */}
      <div className="panel" style={{ background: "linear-gradient(180deg, #f8fafc 0%, #ffffff 100%)", borderColor: "#334155", marginBottom: "16px", padding: "14px 18px" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "14px" }}>
          <div>
            <div style={{ fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.08em", color: "#475569", fontWeight: "700", marginBottom: "8px" }}>
              SELECT NETWORK INTERFACE (LAN vs WLAN0 WI-FI)
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <button
                type="button"
                onClick={() => handleSelectInterface("all")}
                style={{
                  padding: "8px 16px",
                  borderRadius: "8px",
                  fontSize: "13px",
                  fontWeight: "700",
                  background: selectedInterface === "all" ? "#2563eb" : "#f8fafc",
                  border: selectedInterface === "all" ? "1.5px solid #1d4ed8" : "1px solid #cbd5e1",
                  color: selectedInterface === "all" ? "#ffffff" : "#334155",
                  cursor: "pointer",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "7px",
                  boxShadow: selectedInterface === "all" ? "0 2px 6px rgba(37, 99, 235, 0.3)" : "none",
                  transition: "all 0.15s ease-in-out",
                }}
                title="View all connected devices across all network interfaces"
              >
                <Globe size={15} /> All Devices ({siteScopedDevices.length})
              </button>

              <button
                type="button"
                onClick={() => handleSelectInterface("eth0")}
                style={{
                  padding: "8px 16px",
                  borderRadius: "8px",
                  fontSize: "13px",
                  fontWeight: "700",
                  background: (selectedInterface === "eth0" || selectedInterface === "lan") ? "#1e293b" : "#f8fafc",
                  border: (selectedInterface === "eth0" || selectedInterface === "lan") ? "1.5px solid #0f172a" : "1.5px solid #cbd5e1",
                  color: (selectedInterface === "eth0" || selectedInterface === "lan") ? "#ffffff" : "#334155",
                  cursor: "pointer",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "7px",
                  boxShadow: (selectedInterface === "eth0" || selectedInterface === "lan") ? "0 2px 6px rgba(15, 23, 42, 0.3)" : "none",
                  transition: "all 0.15s ease-in-out",
                }}
                title="Filter to view all Wired LAN (eth0) connected devices"
              >
                <Cable size={15} /> Wired LAN (eth0) ({lanScopedCount})
              </button>

              <button
                type="button"
                onClick={() => handleSelectInterface("wlan0")}
                style={{
                  padding: "8px 16px",
                  borderRadius: "8px",
                  fontSize: "13px",
                  fontWeight: "700",
                  background: (selectedInterface === "wlan0" || selectedInterface === "wireless") ? "#059669" : "#f8fafc",
                  border: (selectedInterface === "wlan0" || selectedInterface === "wireless") ? "1.5px solid #047857" : "1.5px solid #cbd5e1",
                  color: (selectedInterface === "wlan0" || selectedInterface === "wireless") ? "#ffffff" : "#334155",
                  cursor: "pointer",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "7px",
                  boxShadow: (selectedInterface === "wlan0" || selectedInterface === "wireless") ? "0 2px 6px rgba(5, 150, 105, 0.3)" : "none",
                  transition: "all 0.15s ease-in-out",
                }}
                title="Filter to view all Wi-Fi (wlan0) connected devices"
              >
                <Wifi size={15} /> Wi-Fi (wlan0) ({wlanScopedCount})
              </button>

              {detectedInterfaces
                .filter((i) => !i.is_virtual && i.interface !== "eth0" && i.interface !== "wlan0")
                .map((iface) => {
                  const isSelected = selectedInterface === iface.interface;
                  const count = siteScopedDevices.filter(
                    (d) => (d.network_interface || "").toLowerCase() === iface.interface.toLowerCase()
                  ).length;
                  return (
                    <button
                      key={`inv-iface-${iface.interface}`}
                      type="button"
                      onClick={() => handleSelectInterface(iface.interface)}
                      style={{
                        padding: "8px 16px",
                        borderRadius: "8px",
                        fontSize: "13px",
                        fontWeight: "700",
                        background: isSelected ? "#475569" : "#f8fafc",
                        border: isSelected ? "1.5px solid #334155" : "1.5px solid #cbd5e1",
                        color: isSelected ? "#ffffff" : "#334155",
                        cursor: "pointer",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "7px",
                      }}
                    >
                      <Cable size={15} /> {iface.label || iface.interface} ({count})
                    </button>
                  );
                })}
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <div
              style={{
                fontSize: "12.5px",
                padding: "6px 12px",
                borderRadius: "6px",
                background: (selectedInterface === "eth0" || selectedInterface === "lan")
                  ? "#f1f5f9"
                  : (selectedInterface === "wlan0" || selectedInterface === "wireless")
                  ? "#ecfdf5"
                  : "#eff6ff",
                border: (selectedInterface === "eth0" || selectedInterface === "lan")
                  ? "1px solid #cbd5e1"
                  : (selectedInterface === "wlan0" || selectedInterface === "wireless")
                  ? "1px solid #a7f3d0"
                  : "1px solid #bfdbfe",
                color: (selectedInterface === "eth0" || selectedInterface === "lan")
                  ? "#1e293b"
                  : (selectedInterface === "wlan0" || selectedInterface === "wireless")
                  ? "#065f46"
                  : "#1e40af",
                fontWeight: "600",
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center" }}>
                {(selectedInterface === "eth0" || selectedInterface === "lan")
                  ? <Cable size={14} />
                  : (selectedInterface === "wlan0" || selectedInterface === "wireless")
                  ? <Wifi size={14} />
                  : <Globe size={14} />}
              </span>
              <span>
                {selectedInterface === "all"
                  ? `Showing all ${siteScopedDevices.length} devices across all interfaces`
                  : hasScopedMismatch
                  ? `Showing all ${scopedDevices.length} devices (0 found on ${selectedInterface === "eth0" ? "Wired LAN" : selectedInterface}; showing all network devices)`
                  : `Showing ${scopedDevices.length} of ${siteScopedDevices.length} devices on ${
                      (selectedInterface === "eth0" || selectedInterface === "lan")
                        ? "Wired LAN (eth0)"
                        : (selectedInterface === "wlan0" || selectedInterface === "wireless")
                        ? "Wi-Fi (wlan0)"
                        : selectedInterface
                    }`}
              </span>
            </div>

            {selectedInterface !== "all" && (
              <button
                type="button"
                className="secondary-button"
                onClick={() => handleSelectInterface("all")}
                style={{ fontSize: "12px", padding: "6px 12px", fontWeight: "600", display: "inline-flex", alignItems: "center", gap: "5px" }}
              >
                <X size={12} /> Show All Devices
              </button>
            )}

            {hasScopedMismatch && (
              <div
                style={{
                  width: "100%",
                  marginTop: "8px",
                  padding: "8px 14px",
                  borderRadius: "6px",
                  background: "#fffbeb",
                  border: "1.5px solid #f59e0b",
                  color: "#92400e",
                  fontSize: "12.5px",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "10px",
                  flexWrap: "wrap",
                }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                  <AlertTriangle size={15} color="#d97706" />
                  <span><strong>Interface Fallback:</strong> 0 devices detected on <strong>{selectedInterface === "eth0" ? "Wired LAN (eth0)" : selectedInterface}</strong>. Displaying all {scopedDevices.length} network devices below so you can approve, configure VLANs, or isolate them without restriction.</span>
                </span>
                <div style={{ display: "flex", gap: "6px" }}>
                  {wlanScopedCount > 0 && selectedInterface !== "wlan0" && (
                    <button
                      type="button"
                      className="secondary-button small"
                      onClick={() => handleSelectInterface("wlan0")}
                      style={{ fontSize: "11px", fontWeight: "700", background: "#ecfdf5", borderColor: "#10b981", color: "#065f46", display: "inline-flex", alignItems: "center", gap: "4px" }}
                    >
                      <Wifi size={12} /> Switch to Wi-Fi ({wlanScopedCount})
                    </button>
                  )}
                  <button
                    type="button"
                    className="secondary-button small"
                    onClick={() => handleSelectInterface("all")}
                    style={{ fontSize: "11px", fontWeight: "700" }}
                  >
                    Reset Filter
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {lanScanResult && (
        <div className="panel" style={{ background: "rgba(16, 185, 129, 0.12)", border: "1px solid #10b981", margin: "12px 0 16px", padding: "12px 16px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: "600", color: "#10b981", display: "flex", alignItems: "center", gap: "6px" }}>
                <CheckCircle2 size={16} /> Agentless LAN Scan Complete ({lanScanResult.network})
              </div>
              <div style={{ fontSize: "13px", color: "var(--text-secondary, #9ca3af)", marginTop: "4px" }}>
                Assessed {lanScanResult.machines_assessed} machine(s) across the LAN: <strong>{lanScanResult.updates_available_count} need updates</strong>, <strong>{lanScanResult.up_to_date_count} up to date</strong>.
              </div>
            </div>
            <button
              className="secondary-button small"
              onClick={() => setLanScanResult(null)}
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {pendingDevices > 0 && (
        <div className="panel">
          <div className="panel-header">
            <div>
              <div className="panel-title" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <AlertTriangle size={18} color="#f59e0b" /> New Devices Require Attention
              </div>

              <div className="panel-subtitle">
                {pendingDevices} device(s) are waiting
                for administrator approval.
              </div>
            </div>
          </div>
        </div>
      )}
      {devices.filter(
        (device) => device.approval_status === "rejected"
      ).length > 0 && (
        <div className="panel">
          <div className="panel-header">
            <div>
              <div className="panel-title" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <Ban size={18} color="#ef4444" /> Rejected Devices
              </div>

              <div className="panel-subtitle">
                Devices rejected by the administrator and
                available for later review.
              </div>
            </div>

            <div className="settings-status">
              <span className="status-dot offline" />
              {
                devices.filter(
                  (device) =>
                    device.approval_status === "rejected"
                ).length
              } Rejected
            </div>
          </div>
        

          <div className="table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>DEVICE</th>
                  <th>TYPE</th>
                  <th>VLAN</th>
                  <th>INTERNET</th>
                  <th>ACTION</th>
                </tr>
              </thead>

              <tbody>
                {devices
                  .filter(
                    (device) =>
                      device.approval_status === "rejected"
                  )
                  .map((device) => (
                    <tr key={device.id}>
                      <td>
                        <strong>
                          {device.hostname ||
                            device.ip_address ||
                            device.mac_address}
                        </strong>
                        <div style={{ marginTop: "3px" }}>
                          <DeviceInterfaceBadge device={device} compact={true} />
                        </div>
                      </td>

                      <td>
                        {getDeviceIcon(device.device_type)}{" "}
                        {device.device_type || "Unknown"}
                      </td>

                      <td>
                        VLAN {device.vlan_id || "—"}
                      </td>

                      <td>
                        <span className="status-badge rejected">
                          Blocked
                        </span>
                      </td>

                      <td>
                        <button
                          className="approve-button"
                          type="button"
                          onClick={() =>
                            deviceAction(
                              device.id,
                              "approve"
                            )
                          }
                          disabled={
                            actionLoading ===
                            `approve-${device.id}`
                          }
                        >
                          {actionLoading ===
                          `approve-${device.id}`
                            ? "Approving..."
                            : "Approve"}
                        </button>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ISOLATED DEVICES PLACE / PANEL */}
      <div
        className="panel"
        style={{
          border: isolatedDevices > 0 ? "1px solid #a855f7" : undefined,
          background:
            isolatedDevices > 0
              ? "linear-gradient(180deg, #f3e8ff 0%, #ffffff 100%)"
              : undefined,
        }}
      >
        <div className="panel-header">
          <div>
            <div className="panel-title" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Lock size={18} color="#a855f7" /> Isolated Devices
            </div>

            <div className="panel-subtitle">
              Devices explicitly isolated from the LAN into Quarantine VLAN 90 with network and Internet access blocked.
            </div>
          </div>

          <div
            className="settings-status"
            style={{
              color: isolatedDevices > 0 ? "#e9d5ff" : undefined,
              fontWeight: "700",
            }}
          >
            <span
              className={`status-dot ${isolatedDevices > 0 ? "offline" : "online"}`}
              style={isolatedDevices > 0 ? { background: "#a855f7", boxShadow: "0 0 8px #a855f7" } : {}}
            />
            {isolatedDevices} Isolated
          </div>
        </div>

        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>DEVICE</th>
                <th>CONNECTION</th>
                <th>TYPE</th>
                <th>VLAN</th>
                <th>ISOLATION STATUS</th>
                <th>ACTIONS</th>
              </tr>
            </thead>

            <tbody>
              {isolatedDevices === 0 ? (
                <tr>
                  <td colSpan="6">
                    <div className="empty-state" style={{ padding: "18px", color: "#475569" }}>
                      No devices are currently isolated on {selectedInterface === "all" ? "LAN/WLAN0" : selectedInterface.toUpperCase()}. Click <strong>Isolate</strong> on any device below to move it here.
                    </div>
                  </td>
                </tr>
              ) : (
                scopedDevices
                  .filter((device) => device.enforcement_status === "isolated")
                  .map((device) => (
                    <tr key={`isolated-${device.id}`}>
                      <td>
                        <div className="device-primary">
                          <strong>
                            {device.hostname ||
                              device.ip_address ||
                              device.mac_address}
                          </strong>
                        </div>
                        <div className="device-secondary">
                          {device.ip_address || "-"} • {device.mac_address || "-"}
                        </div>
                        <div style={{ marginTop: "3px" }}>
                          <DeviceInterfaceBadge device={device} compact={true} />
                        </div>
                      </td>

                      <td>
                        <span className="status-badge blocked" style={{ display: "inline-flex", alignItems: "center", gap: "5px", fontSize: "11px" }}>
                          <span className={`status-dot ${isDeviceActuallyOnline(device) ? "online" : "offline"}`} /> {isDeviceActuallyOnline(device) ? "ONLINE (Isolated)" : "OFFLINE (Isolated)"}
                        </span>
                      </td>

                      <td>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                          {getDeviceIcon(device.device_type)} {device.device_type || "Unknown"}
                        </span>
                      </td>

                      <td>
                        <span
                          className="status-badge blocked"
                          style={{
                            background: "#450a0a",
                            border: "1px solid #ef4444",
                            color: "#b91c1c",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "5px",
                          }}
                        >
                          <ShieldAlert size={12} /> VLAN {device.vlan_id || 90} (Quarantine)
                        </span>
                      </td>

                      <td>
                        <span
                          className="status-badge blocked"
                          style={{
                            background: "rgba(147, 51, 234, 0.25)",
                            border: "1px solid #a855f7",
                            color: "#7e22ce",
                            fontWeight: "700",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "5px",
                          }}
                        >
                          <Lock size={12} /> Isolated &amp; Blocked
                        </span>
                        <div className="device-secondary" style={{ fontSize: "11px", marginTop: "3px" }}>
                          {device.access_reason || "Isolated in VLAN 90 — Internet Disconnected"}
                        </div>
                      </td>

                      <td>
                        <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                          <button
                            className="primary-button small"
                            type="button"
                            style={{
                              backgroundColor: "#7e22ce",
                              borderColor: "#a855f7",
                              fontWeight: "600",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                            onClick={() => deviceAction(device.id, "unisolate")}
                            disabled={actionLoading === `unisolate-${device.id}`}
                            title="Release device from isolation and restore its operational VLAN"
                          >
                            <Unlock size={12} />
                            {actionLoading === `unisolate-${device.id}`
                              ? "Releasing..."
                              : "Release Isolation"}
                          </button>

                          {device.approval_status === "approved" && (
                            <button
                              className="secondary-button small"
                              type="button"
                              style={{
                                borderColor: "#10b981",
                                color: "#059669",
                                fontWeight: "600",
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "4px",
                              }}
                              onClick={() => deviceAction(device.id, "allow")}
                              disabled={actionLoading === `allow-${device.id}`}
                              title="Release from isolation and immediately authorize Internet access"
                            >
                              <Check size={12} />
                              {actionLoading === `allow-${device.id}`
                                ? "Allowing..."
                                : "Allow Internet"}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">
              LAN Device Inventory
            </div>

            <div className="panel-subtitle">
              Manage classification, approval and Internet
              access for devices detected on the LAN.
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            {isSuperAdmin && (
              <button
                type="button"
                className="secondary-button small"
                style={{
                  borderColor: "#ef4444",
                  color: "#dc2626",
                  background: "#fef2f2",
                  fontSize: "11px",
                  fontWeight: "700",
                  padding: "5px 12px",
                }}
                onClick={() => {
                  const simOrOffline = scopedDevices.filter(
                    (d) =>
                      d.status === "offline" ||
                      (d.hostname && d.hostname.toUpperCase().startsWith("SIM-")) ||
                      (d.notes && d.notes.includes("SIMULATION"))
                  );
                  if (simOrOffline.length === 0) {
                    alert("No test simulation or offline machines found to clean up.");
                    return;
                  }
                  deleteBulkDevices(simOrOffline.map((d) => d.id));
                }}
                disabled={bulkDeleting}
                title="Permanently delete test machines created during simulations (Developer only)"
              >
                <Sparkles size={13} style={{ marginRight: "6px" }} /> Clean Up Simulation Machines
              </button>
            )}
            <div className="settings-status">
              <span className="status-dot online" />
              {totalDevices} Devices
            </div>
          </div>
        </div>
        
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", padding: "12px 0", borderBottom: "1px solid var(--border-color, #cbd5e1)", marginBottom: "16px" }}>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "all" ? "active" : ""}`}
            style={deviceFilter === "all" ? { background: "var(--accent-color, #3b82f6)", color: "#fff" } : {}}
            onClick={() => setDeviceFilter("all")}
          >
            All LAN Devices ({devices.length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter.startsWith("scheduled") ? "active" : ""}`}
            style={
              deviceFilter.startsWith("scheduled")
                ? { background: "#4f46e5", color: "#fff", borderColor: "#4338ca", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "5px" }
                : { borderColor: "#6366f1", color: "#4f46e5", fontWeight: "600", display: "inline-flex", alignItems: "center", gap: "5px" }
            }
            onClick={() => setDeviceFilter("scheduled")}
            title="View devices with scheduled patch updates or network access schedules"
          >
            <Clock size={12} /> Scheduled ({scopedDevices.filter(isDeviceScheduled).length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "needs_updates" ? "active" : ""}`}
            style={deviceFilter === "needs_updates" ? { background: "#d97706", color: "#fff", display: "inline-flex", alignItems: "center", gap: "5px" } : { borderColor: "#f59e0b", display: "inline-flex", alignItems: "center", gap: "5px" }}
            onClick={() => setDeviceFilter("needs_updates")}
          >
            <AlertTriangle size={12} /> Needs Updates ({devices.filter(d => (d.update_status === "updates_available" || (d.pending_updates && d.pending_updates > 0)) && d.pending_updates !== 0).length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "queued" ? "active" : ""}`}
            style={deviceFilter === "queued" ? { background: "#f59e0b", color: "#000", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "5px" } : { borderColor: "#f59e0b", color: "#f59e0b", display: "inline-flex", alignItems: "center", gap: "5px" }}
            onClick={() => setDeviceFilter("queued")}
          >
            <RefreshCw size={12} /> Queued / Updating ({devices.filter(d => Boolean(getActiveJobForDevice(d))).length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "up_to_date" ? "active" : ""}`}
            style={deviceFilter === "up_to_date" ? { background: "#059669", color: "#fff", display: "inline-flex", alignItems: "center", gap: "5px" } : { borderColor: "#10b981", display: "inline-flex", alignItems: "center", gap: "5px" }}
            onClick={() => setDeviceFilter("up_to_date")}
          >
            <CheckCircle2 size={12} /> Up to Date ({devices.filter(d => d.update_status === "up_to_date" || d.pending_updates === 0).length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "unmonitored" ? "active" : ""}`}
            style={deviceFilter === "unmonitored" ? { background: "#4b5563", color: "#fff", display: "inline-flex", alignItems: "center", gap: "5px" } : { display: "inline-flex", alignItems: "center", gap: "5px" }}
            onClick={() => setDeviceFilter("unmonitored")}
          >
            <HelpCircle size={12} /> Unmonitored ({devices.filter(d => !d.update_status || d.update_status === "unmonitored").length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "online" ? "active" : ""}`}
            style={deviceFilter === "online" ? { background: "var(--accent-color, #3b82f6)", color: "#fff", display: "inline-flex", alignItems: "center", gap: "5px" } : { display: "inline-flex", alignItems: "center", gap: "5px" }}
            onClick={() => setDeviceFilter("online")}
          >
            <span style={{ width: "7px", height: "7px", borderRadius: "50%", background: "#10b981", display: "inline-block" }} /> Online ({scopedDevices.filter(d => isDeviceActuallyOnline(d)).length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "offline" ? "active" : ""}`}
            style={deviceFilter === "offline" ? { background: "#dc2626", color: "#fff", display: "inline-flex", alignItems: "center", gap: "5px" } : { borderColor: "#ef4444", color: "#dc2626", display: "inline-flex", alignItems: "center", gap: "5px" }}
            onClick={() => setDeviceFilter("offline")}
          >
            <span style={{ width: "7px", height: "7px", borderRadius: "50%", background: "#ef4444", display: "inline-block" }} /> Offline ({scopedDevices.filter(isDeviceOfflineRegistered).length})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "pending" ? "active" : ""}`}
            style={deviceFilter === "pending" ? { background: "#d97706", color: "#fff" } : {}}
            onClick={() => setDeviceFilter("pending")}
          >
            Pending ({pendingDevices})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "quarantined" ? "active" : ""}`}
            style={deviceFilter === "quarantined" ? { background: "#dc2626", color: "#fff" } : {}}
            onClick={() => setDeviceFilter("quarantined")}
          >
            Quarantined ({quarantinedDevices})
          </button>
          <button
            type="button"
            className={`secondary-button small ${deviceFilter === "isolated" ? "active" : ""}`}
            style={
              deviceFilter === "isolated"
                ? { background: "#9333ea", color: "#fff", borderColor: "#a855f7", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "5px" }
                : { borderColor: "#a855f7", color: "#7e22ce", display: "inline-flex", alignItems: "center", gap: "5px" }
            }
            onClick={() => setDeviceFilter("isolated")}
          >
            <Lock size={12} /> Isolated ({isolatedDevices})
          </button>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flex: "1", minWidth: "260px", maxWidth: "360px", marginLeft: "auto" }}>
            <div style={{ position: "relative", width: "100%" }}>
              <input
                type="text"
                placeholder={`Search ${deviceFilter === "online" ? "Online" : deviceFilter.startsWith("scheduled") ? "Scheduled" : deviceFilter === "all" ? "All" : deviceFilter} devices (IP, MAC, hostname, vendor, VLAN)...`}
                value={deviceSearchQuery}
                onChange={(e) => setDeviceSearchQuery(e.target.value)}
                style={{
                  width: "100%",
                  padding: "7px 28px 7px 12px",
                  background: "#ffffff",
                  border: "1px solid #cbd5e1",
                  borderRadius: "6px",
                  color: "#0f172a",
                  fontSize: "12px",
                }}
              />
              {deviceSearchQuery && (
                <button
                  type="button"
                  onClick={() => setDeviceSearchQuery("")}
                  title="Clear search"
                  style={{
                    position: "absolute",
                    right: "6px",
                    top: "50%",
                    transform: "translateY(-50%)",
                    background: "none",
                    border: "none",
                    color: "#64748b",
                    cursor: "pointer",
                    fontSize: "13px",
                    fontWeight: "700",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                  }}
                >
                  <X size={14} />
                </button>
              )}
            </div>
          </div>
        </div>

        {/* SCHEDULED SUB-FILTER PILLS BAR */}
        {deviceFilter.startsWith("scheduled") && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              flexWrap: "wrap",
              padding: "10px 14px",
              background: "#eef2ff",
              border: "1px solid #c7d2fe",
              borderRadius: "8px",
              marginBottom: "16px",
              fontSize: "12px",
            }}
          >
            <span style={{ fontWeight: "700", color: "#3730a3", display: "flex", alignItems: "center", gap: "6px" }}>
              <Clock size={14} style={{ marginRight: "6px" }} /> Scheduled Filters:
            </span>
            <button
              type="button"
              className="secondary-button small"
              style={
                deviceFilter === "scheduled"
                  ? { background: "#4f46e5", color: "#ffffff", fontWeight: "700", borderColor: "#4338ca", padding: "4px 12px", fontSize: "12px" }
                  : { background: "#ffffff", color: "#4338ca", borderColor: "#a5b4fc", padding: "4px 12px", fontSize: "12px" }
              }
              onClick={() => setDeviceFilter("scheduled")}
            >
              All Scheduled ({scopedDevices.filter(isDeviceScheduled).length})
            </button>
            <button
              type="button"
              className="secondary-button small"
              style={
                deviceFilter === "scheduled_updates"
                  ? { background: "#6366f1", color: "#ffffff", fontWeight: "700", borderColor: "#4f46e5", padding: "4px 12px", fontSize: "12px" }
                  : { background: "#ffffff", color: "#4f46e5", borderColor: "#a5b4fc", padding: "4px 12px", fontSize: "12px" }
              }
              onClick={() => setDeviceFilter("scheduled_updates")}
              title="Filter devices that have patch updates scheduled"
            >
              <Calendar size={12} style={{ marginRight: "4px" }} /> Scheduled Updates ({scopedDevices.filter(isDeviceScheduledForUpdates).length})
            </button>
            <button
              type="button"
              className="secondary-button small"
              style={
                deviceFilter === "scheduled_access"
                  ? { background: "#2563eb", color: "#ffffff", fontWeight: "700", borderColor: "#1d4ed8", padding: "4px 12px", fontSize: "12px" }
                  : { background: "#ffffff", color: "#1d4ed8", borderColor: "#93c5fd", padding: "4px 12px", fontSize: "12px" }
              }
              onClick={() => setDeviceFilter("scheduled_access")}
              title="Filter devices with active network access schedules"
            >
              <Clock size={12} style={{ marginRight: "4px" }} /> Scheduled Network Access ({scopedDevices.filter(isDeviceScheduledForAccess).length})
            </button>
          </div>
        )}

        {/* OFFLINE MACHINES TROUBLESHOOTING BANNER */}
        {deviceFilter === "offline" && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: "10px",
              padding: "12px 16px",
              background: "#fef2f2",
              border: "1px solid #fecaca",
              borderRadius: "8px",
              marginBottom: "16px",
              fontSize: "13px",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#991b1b" }}>
              <Stethoscope size={20} color="#b91c1c" />
              <div>
                <strong style={{ color: "#7f1d1d" }}>Offline Machine Diagnostics:</strong> Click <strong>Diagnose</strong> in the connection column or <strong>Troubleshoot</strong> in actions on any offline device below to analyze ARP link, DHCP IP drift, ICMP firewall drops, open TCP ports, and access policy rules.
              </div>
            </div>
          </div>
        )}
        {(() => {
          const inventoryFilteredDevices = scopedDevices.filter((device) => {
            if (deviceFilter === "online" && !isDeviceActuallyOnline(device)) return false;
            if (deviceFilter === "offline" && !isDeviceOfflineRegistered(device)) return false;
            if (deviceFilter === "needs_updates" && (device.update_status !== "updates_available" || device.pending_updates === 0)) return false;
            if (deviceFilter === "queued" && !Boolean(getActiveJobForDevice(device))) return false;
            if (deviceFilter === "up_to_date" && device.update_status !== "up_to_date" && device.pending_updates !== 0) return false;
            if (deviceFilter === "unmonitored" && device.update_status && device.update_status !== "unmonitored") return false;
            if (deviceFilter === "pending" && device.approval_status !== "pending") return false;
            if (deviceFilter === "rejected" && device.approval_status !== "rejected") return false;
            if (deviceFilter === "quarantined" && !isDeviceInQuarantine(device)) return false;
            if (deviceFilter === "isolated" && device.enforcement_status !== "isolated") return false;
            if (deviceFilter === "scheduled" && !isDeviceScheduled(device)) return false;
            if (deviceFilter === "scheduled_updates" && !isDeviceScheduledForUpdates(device)) return false;
            if (deviceFilter === "scheduled_access" && !isDeviceScheduledForAccess(device)) return false;
            if (deviceFilter === "ip_phone" && device.device_type !== "ip_phone") return false;
            if (deviceFilter === "computer" && device.device_type !== "computer") return false;
            if (deviceFilter === "cctv" && device.device_type !== "cctv") return false;
            if (deviceFilter === "printer" && device.device_type !== "printer") return false;
            if (deviceFilter === "server" && device.device_type !== "server") return false;
            if (deviceFilter === "access_point" && !["access_point", "ap", "wifi_ap"].includes(device.device_type)) return false;
            if (deviceFilter === "unknown" && ["ip_phone", "computer", "cctv", "printer", "server", "access_point", "ap", "wifi_ap"].includes(device.device_type)) return false;
            if (deviceFilter === "vlan10" && Number(device.vlan_id) !== 10) return false;
            if (deviceFilter === "vlan20" && Number(device.vlan_id) !== 20) return false;
            if (deviceFilter === "vlan30" && Number(device.vlan_id) !== 30) return false;
            if (deviceFilter === "vlan40" && Number(device.vlan_id) !== 40) return false;
            if (deviceFilter === "vlan50" && Number(device.vlan_id) !== 50) return false;
            if (deviceFilter === "vlan60" && Number(device.vlan_id) !== 60) return false;
            if (deviceFilter === "vlan90" && Number(device.vlan_id) !== 90) return false;

            if (
              !deviceMatchesSearch(device, deviceSearchQuery, [
                device.device_type,
                `vlan ${device.vlan_id || ""}`,
                device.network_interface,
              ])
            ) {
              return false;
            }

            return true;
          });

          const isAllVisibleSelected =
            inventoryFilteredDevices.length > 0 &&
            inventoryFilteredDevices.every((d) => selectedDeviceIds.has(d.id));

          return (
            <>
              {renderBulkActionBar({ marginBottom: "14px" })}

              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      {isAdmin && (
                        <th style={{ width: "36px", textAlign: "center" }}>
                          <input
                            type="checkbox"
                            checked={isAllVisibleSelected}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setSelectedDeviceIds((prev) => {
                                  const next = new Set(prev);
                                  inventoryFilteredDevices.forEach((d) => next.add(d.id));
                                  return next;
                                });
                              } else {
                                setSelectedDeviceIds((prev) => {
                                  const next = new Set(prev);
                                  inventoryFilteredDevices.forEach((d) => next.delete(d.id));
                                  return next;
                                });
                              }
                            }}
                            title="Select or deselect all visible devices"
                            style={{ cursor: "pointer", width: "16px", height: "16px" }}
                          />
                        </th>
                      )}
                      <th>DEVICE</th>
                      <th>CONNECTION</th>
                      <th>TYPE</th>
                      <th>VLAN</th>
                      <th>UPDATE STATUS</th>
                      <th>APPROVAL</th>
                      <th>INTERNET</th>
                      <th>ENFORCEMENT</th>
                      <th>SCHEDULE</th>
                      <th>ACTIONS</th>
                    </tr>
                  </thead>

                  <tbody>
                    {scopedDevices.length === 0 ? (
                      <tr>
                        <td colSpan={isAdmin ? 11 : 10}>
                          <div className="empty-state">
                            No devices detected on {selectedInterface === "all" ? "LAN/WLAN0" : selectedInterface.toUpperCase()}.
                          </div>
                        </td>
                      </tr>
                    ) : inventoryFilteredDevices.length === 0 ? (
                      <tr>
                        <td colSpan={isAdmin ? 11 : 10}>
                          <div className="empty-state" style={{ padding: "32px 16px", textAlign: "center" }}>
                            {deviceFilter.startsWith("scheduled") ? (
                              <>
                                <div style={{ marginBottom: "8px" }}><Clock size={28} color="#94a3b8" /></div>
                                <div style={{ fontWeight: "700", fontSize: "14px", color: "#334155" }}>
                                  No Scheduled Devices Found
                                </div>
                                <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                                  {deviceFilter === "scheduled_updates"
                                    ? "No LAN devices currently have scheduled update or patch remediation jobs."
                                    : deviceFilter === "scheduled_access"
                                    ? "No LAN devices currently have active network access schedules."
                                    : "No LAN devices currently have scheduled updates or network access schedules. You can schedule updates from Endpoint Updates or configure access schedules using 'Set Schedule'."}
                                </div>
                              </>
                            ) : (
                              `No devices found matching filter "${deviceFilter}".`
                            )}
                          </div>
                        </td>
                      </tr>
                    ) : (
                      inventoryFilteredDevices.map((device) => (
                        <React.Fragment key={device.id}>
                          <tr
                            id={`device-row-${device.id}`}
                            style={
                              highlightedDeviceId === device.id
                                ? {
                                    background: "rgba(59, 130, 246, 0.16)",
                                    outline: "2px solid #3b82f6",
                                    transition: "background 0.4s ease, outline 0.4s ease",
                                  }
                                : { transition: "background 0.4s ease, outline 0.4s ease" }
                            }
                            onClick={() => {
                              if (highlightedDeviceId === device.id) {
                                if (highlightTimeoutRef.current) clearTimeout(highlightTimeoutRef.current);
                                setHighlightedDeviceId(null);
                              }
                            }}
                          >
                            {isAdmin && (
                              <td style={{ textAlign: "center" }}>
                                <input
                                  type="checkbox"
                                  checked={selectedDeviceIds.has(device.id)}
                                  onChange={(e) => {
                                    const checked = e.target.checked;
                                    setSelectedDeviceIds((prev) => {
                                      const next = new Set(prev);
                                      if (checked) {
                                        next.add(device.id);
                                      } else {
                                        next.delete(device.id);
                                      }
                                      return next;
                                    });
                                  }}
                                  style={{ cursor: "pointer", width: "16px", height: "16px" }}
                                />
                              </td>
                            )}
                    <td>
                      <div className="device-primary" style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: "6px" }}>
                        <span
                          style={{
                            marginRight: "4px",
                            fontSize: "18px",
                          }}
                        >
                          {getDeviceIcon(
                            device.device_type
                          )}
                        </span>

                        <span>{device.hostname || "Unknown Device"}</span>

                        {highlightedDeviceId === device.id && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              if (highlightTimeoutRef.current) clearTimeout(highlightTimeoutRef.current);
                              setHighlightedDeviceId(null);
                            }}
                            style={{
                              marginLeft: "6px",
                              padding: "2px 8px",
                              fontSize: "10.5px",
                              fontWeight: "700",
                              borderRadius: "4px",
                              background: "#2563eb",
                              color: "#ffffff",
                              border: "none",
                              cursor: "pointer",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "3px",
                              boxShadow: "0 1px 2px rgba(0,0,0,0.1)",
                            }}
                            title="Finished viewing • Click to dismiss highlight"
                          >
                            <Check size={12} style={{ marginRight: "4px" }} /> Done Viewing
                          </button>
                        )}
                      </div>

                      <div className="device-secondary">
                        {device.ip_address || "-"}
                      </div>

                      <div className="device-secondary">
                        {device.mac_address || "-"}
                      </div>

                      <div style={{ marginTop: "4px", display: "flex", gap: "4px", flexWrap: "wrap", alignItems: "center" }}>
                        <DeviceInterfaceBadge device={device} compact={true} />
                        {isConnectedNetopsHostDevice(device) && (
                          <span
                            style={{
                              fontSize: "10px",
                              padding: "1px 6px",
                              borderRadius: "4px",
                              background: "rgba(16, 185, 129, 0.14)",
                              color: "#047857",
                              border: "1px solid rgba(16, 185, 129, 0.4)",
                              fontWeight: "700",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "3px",
                            }}
                            title="This machine is actively running NETOPS and is protected from internet denial."
                          >
                            <ShieldCheck size={11} /> NETOPS Host (Protected)
                          </span>
                        )}
                      </div>

                      {(isDeviceScheduledForUpdates(device) || isDeviceScheduledForAccess(device)) && (
                        <div style={{ display: "flex", gap: "4px", flexWrap: "wrap", marginTop: "4px" }}>
                          {isDeviceScheduledForUpdates(device) && (
                            <span
                              style={{
                                fontSize: "10px",
                                padding: "1px 6px",
                                borderRadius: "4px",
                                background: "#e0e7ff",
                                color: "#4338ca",
                                fontWeight: "700",
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "3px",
                              }}
                              title="Scheduled patch remediation update job"
                            >
                              <Calendar size={11} style={{ marginRight: "4px" }} /> Update Sched
                            </span>
                          )}
                          {isDeviceScheduledForAccess(device) && (
                            <span
                              style={{
                                fontSize: "10px",
                                padding: "1px 6px",
                                borderRadius: "4px",
                                background: "#dbeafe",
                                color: "#1e40af",
                                fontWeight: "700",
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "3px",
                              }}
                              title="Active network access schedule configured"
                            >
                              <Clock size={11} style={{ marginRight: "4px" }} /> Access Sched
                            </span>
                          )}
                        </div>
                      )}
                    </td>

                    <td>
                      {isDeviceActuallyOnline(device) ? (
                        <div style={{ display: "inline-flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" }}>
                          <span
                            className="status-badge allowed"
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "5px",
                              fontSize: "11px",
                              fontWeight: "700",
                              padding: "2px 8px",
                            }}
                          >
                            <span className="status-dot online" /> ONLINE ({getDeviceInternetStatus(device).isWireless ? "Wi-Fi" : "Wired"})
                          </span>
                          {!isTypeAndVlanMatching(device) && device.vlan_id !== 90 && device.enforcement_status !== "quarantined" && device.access_decision !== "quarantine" && (
                            <div style={{ display: "inline-flex", alignItems: "center", gap: "4px", marginTop: "2px" }}>
                              <span
                                className="status-badge warning"
                                style={{
                                  fontSize: "10px",
                                  padding: "1px 6px",
                                  background: "rgba(245, 158, 11, 0.15)",
                                  color: "#b45309",
                                  border: "1px solid #f59e0b",
                                  fontWeight: "700",
                                }}
                                title={`Device type '${device.device_type}' requires VLAN ${getExpectedVlanForType(device.device_type)}, but assigned VLAN is ${device.vlan_id || 90}.`}
                              >
                                <AlertTriangle size={12} style={{ marginRight: "4px" }} /> VLAN Mismatch (VLAN {device.vlan_id})
                              </span>
                              {isAdmin && (
                                <button
                                  type="button"
                                  className="primary-button small"
                                  style={{
                                    fontSize: "10px",
                                    padding: "1px 5px",
                                    background: "#f59e0b",
                                    borderColor: "#d97706",
                                    cursor: "pointer",
                                  }}
                                  onClick={() => deviceAction(device.id, "vlan", getExpectedVlanForType(device.device_type))}
                                  title={`Synchronize device to VLAN ${getExpectedVlanForType(device.device_type)}`}
                                >
                                  <RefreshCw size={11} style={{ marginRight: "3px" }} /> Sync
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      ) : (
                        <div style={{ display: "inline-flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" }}>
                          <span
                            className="status-badge blocked"
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "5px",
                              fontSize: "11px",
                              fontWeight: "700",
                              padding: "2px 8px",
                            }}
                          >
                            <span className="status-dot offline" /> OFFLINE ({getDeviceInternetStatus(device).isWireless ? "Wi-Fi Disconnected" : "Cable Disconnected"})
                          </span>
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{
                              fontSize: "11px",
                              padding: "2px 8px",
                              color: "#b91c1c",
                              borderColor: "#fca5a5",
                              background: "#fef2f2",
                              fontWeight: "700",
                              cursor: "pointer",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "3px",
                            }}
                            onClick={() => handleRunTroubleshoot(device)}
                            title="Run multi-layer root-cause diagnostics (ARP, IP drift, ICMP, firewall, ports)"
                          >
                            <Stethoscope size={11} style={{ marginRight: "3px" }} /> Diagnose
                          </button>
                        </div>
                      )}
                    </td>

                    <td>
                      <select
                        value={
                          device.device_type === "phone" ? "ip_phone" : (device.device_type || "unknown")
                        }
                        disabled={
                          actionLoading ===
                          `type-${device.id}`
                        }
                        onChange={(event) =>
                          deviceAction(
                            device.id,
                            "type",
                            event.target.value
                          )
                        }
                      >
                        <option value="unknown">
                          Unknown (Quarantine VLAN 90)
                        </option>

                        <option value="ip_phone">
                          Phone / VoIP / Mobile (VLAN 10)
                        </option>

                        <option value="computer">
                          Computer (VLAN 20)
                        </option>

                        <option value="cctv">
                          CCTV (VLAN 30)
                        </option>

                        <option value="printer">
                          Printer (VLAN 40)
                        </option>

                        <option value="server">
                          Server (VLAN 50)
                        </option>

                        <option value="access_point">
                          Access Point (VLAN 60)
                        </option>
                      </select>
                    </td>

                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                        <select
                          value={device.vlan_id || 90}
                          disabled={
                            actionLoading === `vlan-${device.id}` ||
                            actionLoading === `automate-vlan-${device.id}`
                          }
                          onChange={(event) => {
                            if (event.target.value === "auto") {
                              deviceAction(device.id, "automate-vlan");
                            } else {
                              deviceAction(
                                device.id,
                                "vlan",
                                event.target.value
                              );
                            }
                          }}
                          style={{
                            padding: "4px 8px",
                            borderRadius: "6px",
                            border:
                              device.vlan_id === 90 || !device.vlan_id
                                ? "1px solid #ef4444"
                                : "1px solid #3b82f6",
                            background:
                              device.vlan_id === 90 || !device.vlan_id
                                ? "#450a0a"
                                : "#f1f5f9",
                            color:
                              device.vlan_id === 90 || !device.vlan_id
                                ? "#fca5a5"
                                : "#93c5fd",
                            fontWeight: "600",
                            cursor: "pointer",
                          }}
                          title="Change VLAN: Select Auto VLAN to detect by MAC and vendor"
                        >
                          <option value="auto">Auto VLAN (Detect)</option>
                          <option value="10">VLAN 10 - IP Phones</option>
                          <option value="20">VLAN 20 - Workstation</option>
                          <option value="30">VLAN 30 - CCTV</option>
                          <option value="40">VLAN 40 - Printers</option>
                          <option value="50">VLAN 50 - Servers</option>
                          <option value="60">VLAN 60 - Access Points</option>
                          <option value="90">VLAN 90 - Quarantine</option>
                        </select>
                        <button
                          type="button"
                          className="secondary-button small"
                          title={`Auto-detect VLAN by MAC (${device.mac_address}) & vendor (${device.vendor || "Generic"})`}
                          disabled={
                            actionLoading === `automate-vlan-${device.id}` ||
                            actionLoading === `vlan-${device.id}`
                          }
                          onClick={() => deviceAction(device.id, "automate-vlan")}
                          style={{
                            padding: "3px 6px",
                            fontSize: "11px",
                            fontWeight: "700",
                            background: "#2563eb",
                            color: "#ffffff",
                            borderColor: "#1d4ed8",
                            borderRadius: "6px",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "3px",
                            cursor: "pointer",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {actionLoading === `automate-vlan-${device.id}` ? <RefreshCw size={12} className="spin" /> : <Zap size={12} />}
                          {actionLoading === `automate-vlan-${device.id}` ? "Auto..." : "Auto"}
                        </button>
                      </div>
                    </td>

                    <td>
                      {(() => {
                        const activeJob = getActiveJobForDevice(device);
                        if (activeJob) {
                          return (
                            <div>
                              <span
                                className="status-badge warning"
                                style={{
                                  cursor: "pointer",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "5px",
                                  background: activeJob.status === "SCHEDULED" ? "#6366f1" : "#f59e0b",
                                  color: activeJob.status === "SCHEDULED" ? "#ffffff" : "#000",
                                  fontWeight: "700",
                                }}
                                onClick={() => {
                                  setSelectedJobDetails(activeJob);
                                  setShowJobsModal(true);
                                }}
                                title="Click to view update progress and logs"
                              >
                                {activeJob.status === "SCHEDULED" ? <Calendar size={12} /> : <Zap size={12} />}
                                {activeJob.status === "IN_PROGRESS"
                                  ? `UPDATING ${activeJob.progress_percent}%`
                                  : activeJob.status === "SCHEDULED"
                                  ? "SCHEDULED"
                                  : "QUEUED"}
                              </span>
                              <div className="device-secondary" style={{ fontSize: "11px", marginTop: "3px" }}>
                                Job #{activeJob.id} {activeJob.status === "SCHEDULED" && activeJob.scheduled_at ? `(At ${new Date(activeJob.scheduled_at.endsWith("Z") ? activeJob.scheduled_at : activeJob.scheduled_at + "Z").toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })})` : activeJob.is_local ? "(Local)" : "(Remote Agent)"}
                              </div>
                              {(activeJob.status === "PENDING" || activeJob.status === "SCHEDULED") && (
                                <button
                                  type="button"
                                  className="primary-button small"
                                  style={{
                                    marginTop: "5px",
                                    fontSize: "11px",
                                    padding: "3px 8px",
                                    backgroundColor: "#10b981",
                                    borderColor: "#059669",
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: "4px",
                                    fontWeight: "600",
                                  }}
                                  onClick={async (e) => {
                                    e.stopPropagation();
                                    await runJobNow(activeJob.id);
                                    setShowJobsModal(true);
                                  }}
                                  title="Continue update deployment immediately"
                                >
                                  ▶️ Continue Update
                                </button>
                              )}
                            </div>
                          );
                        }

                        if (isPhoneDevice(device)) {
                          return (
                            <div>
                              <span
                                className="status-badge"
                                style={{
                                  fontSize: "11px",
                                  padding: "3px 8px",
                                  background: "rgba(100, 116, 139, 0.12)",
                                  color: "#64748b",
                                  border: "1px solid rgba(100, 116, 139, 0.25)",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "4px",
                                }}
                                title="Mobile devices (iOS/Android) cannot receive remote network patch pushes. Updates are frozen and managed on the phone."
                              >
                                <Lock size={11} style={{ marginRight: "3px" }} /> FROZEN (PHONE OTA)
                              </span>
                              {device.operating_system && (
                                <div className="device-secondary" style={{ fontSize: "11px", marginTop: "3px" }}>
                                  {device.operating_system} {device.os_version || ""}
                                </div>
                              )}
                            </div>
                          );
                        }

                        if (device.device_type === "access_point" || device.device_type === "router" || device.device_type === "switch") {
                          return (
                            <div>
                              <span
                                className="status-badge allowed"
                                style={{
                                  fontSize: "11px",
                                  padding: "3px 8px",
                                  background: "rgba(16, 185, 129, 0.12)",
                                  color: "#065f46",
                                  border: "1px solid rgba(16, 185, 129, 0.3)",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "4px",
                                }}
                                title="Network appliance running embedded firmware on VLAN 60."
                              >
                                <Radio size={12} style={{ marginRight: "4px" }} /> {device.device_type === "access_point" ? "AP FIRMWARE (VLAN 60)" : "ROUTER FIRMWARE"}
                              </span>
                              <div className="device-secondary" style={{ fontSize: "11px", marginTop: "3px" }}>
                                {device.vendor || "Network Device"} (Up to Date)
                              </div>
                            </div>
                          );
                        }

                        if (device.update_status === "up_to_date" || device.pending_updates === 0) {
                          return (
                            <div>
                              <span className="status-badge allowed" title={`Last checked: ${device.last_update_check || 'recently'}`}>
                                <CheckCircle2 size={12} style={{ marginRight: "4px" }} /> UP TO DATE
                              </span>
                              {device.operating_system && (
                                <div className="device-secondary" style={{ fontSize: "11px", marginTop: "3px" }}>
                                  {device.operating_system} {device.os_version || ""}
                                </div>
                              )}
                            </div>
                          );
                        }

                        if (device.update_status === "updates_available" && (device.pending_updates > 0 || device.pending_updates === null || device.pending_updates === undefined)) {
                          return (
                            <div>
                              <span className="status-badge warning" title={`${device.pending_updates ?? "—"} updates pending`}>
                                <AlertTriangle size={12} style={{ marginRight: "4px" }} /> {device.pending_updates ?? "—"} UPDATES
                              </span>
                              {device.operating_system && (
                                <div className="device-secondary" style={{ fontSize: "11px", marginTop: "3px" }}>
                                  {device.operating_system} {device.os_version || ""}
                                </div>
                              )}
                              {isSuperAdmin ? (
                                <button
                                  type="button"
                                  className="primary-button small"
                                  style={{
                                    marginTop: "6px",
                                    fontSize: "11px",
                                    padding: "3px 8px",
                                    backgroundColor: "#10b981",
                                    borderColor: "#059669",
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: "4px",
                                    fontWeight: "600",
                                  }}
                                  onClick={() => openDeployModal(device)}
                                  title="Centrally deploy pending updates to this machine"
                                >
                                  <Zap size={12} style={{ marginRight: "4px" }} /> Deploy Updates
                                </button>
                              ) : (
                                <div style={{ marginTop: "4px", fontSize: "11px", color: "#64748b" }}>
                                  <Lock size={11} style={{ marginRight: "4px" }} /> Updates pending (Deploy: Developer only)
                                </div>
                              )}
                            </div>
                          );
                        }

                        return (
                          <div>
                            <span className="status-badge warning" style={{ fontSize: "11px" }} title="Evaluated for updates on LAN">
                              <AlertTriangle size={12} style={{ marginRight: "4px" }} /> UPDATES PENDING
                            </span>
                            {isSuperAdmin && (
                              <button
                                type="button"
                                className="primary-button small"
                                style={{
                                  marginTop: "6px",
                                  fontSize: "11px",
                                  padding: "3px 8px",
                                  backgroundColor: "#10b981",
                                  borderColor: "#059669",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "4px",
                                  fontWeight: "600",
                                }}
                                onClick={() => openDeployModal(device)}
                                title="Centrally deploy updates to this machine"
                              >
                                <Zap size={12} style={{ marginRight: "4px" }} /> Deploy Updates
                              </button>
                            )}
                          </div>
                        );
                      })()}
                    </td>

                    <td>
                      {device.approval_status ===
                      "approved" ? (
                        <span className="status-badge allowed">
                          Approved
                        </span>
                      ) : device.approval_status ===
                        "rejected" ? (
                        <span className="status-badge blocked">
                          Rejected
                        </span>
                      ) : (
                        <span className="status-badge pending">
                          Pending
                        </span>
                      )}
                    </td>
                    <td>
                      {(() => {
                        const istat = getDeviceInternetStatus(device);
                        if (device.internet_access_authorized && !istat.hasNoInternet) {
                          return (
                            <span
                              className="status-badge allowed"
                              style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                              title="Internet access is permitted and actively routed"
                            >
                              {istat.isWireless ? <Wifi size={14} style={{ marginRight: "4px" }} /> : <Cable size={14} style={{ marginRight: "4px" }} />}
                              Authorized
                            </span>
                          );
                        }
                        return (
                          <div style={{ display: "flex", flexDirection: "column", gap: "2px", alignItems: "flex-start" }}>
                            <span
                              className="status-badge blocked"
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "4px",
                                background: istat.badgeBg,
                                borderColor: istat.badgeBorder,
                                color: istat.badgeColor,
                                fontWeight: "700",
                              }}
                              title={istat.reason}
                            >
                              <span>{istat.statusIcon}</span>
                              No Internet
                            </span>
                            <span style={{ fontSize: "10px", color: istat.badgeColor, fontWeight: "600" }}>
                              {istat.shortReason}
                            </span>
                          </div>
                        );
                      })()}
                    </td>

                    <td>
                      {device.enforcement_status ===
                      "allowed" ? (
                        <span className="status-badge allowed">
                          {isDeviceScheduledForAccess(device) ? "Allowed (Scheduled)" : "Allowed"}
                        </span>
                      ) : device.enforcement_status ===
                        "isolated" ? (
                        <span
                          className="status-badge blocked"
                          style={{
                            background: "rgba(147, 51, 234, 0.25)",
                            border: "1px solid #a855f7",
                            color: "#7e22ce",
                            fontWeight: "700",
                          }}
                        >
                          <Lock size={11} style={{ marginRight: "3px" }} /> Isolated
                        </span>
                      ) : (
                        <span className="status-badge blocked">
                          {isDeviceScheduledForAccess(device) ? "Quarantined (Scheduled)" : "Quarantined"}
                        </span>
                      )}
                    </td>
                    <td>
                      {accessSchedules[device.id] &&
                      accessSchedules[device.id].length > 0 ? (
                        <div>
                          {accessSchedules[device.id].map(
                            (schedule) => (
                              <div
                                key={schedule.id}
                                style={{
                                  marginBottom: "4px",
                                }}
                              >
                                <span className="status-badge allowed" style={{ fontFamily: "var(--font-mono)", fontSize: "11px" }}>
                                  {schedule.start_time} - {schedule.end_time}
                                </span>
                                <div className="device-secondary">
                                  {schedule.days}
                                </div>
                              </div>
                            )
                          )}
                        </div>
                      ) : (
                        <span className="status-badge blocked">
                          No Schedule
                        </span>
                      )}
                      {accessSchedules[device.id] &&
                        accessSchedules[device.id].length > 0 && (
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{ marginTop: "6px" }}
                            onClick={() =>
                              resetAccessSchedule(device.id)
                            }
                            disabled={
                              scheduleLoading === device.id
                            }
                          >
                            {scheduleLoading === device.id
                              ? "Resetting..."
                              : "Reset Schedule"}
                          </button>
                        )}
                    </td>
                    <td>
                      <div
                        style={{
                          display: "flex",
                          gap: "6px",
                          flexWrap: "wrap",
                        }}
                      >
                        <button
                          type="button"
                          className="secondary-button small"
                          style={{ background: "#fef2f2", borderColor: "#fca5a5", color: "#b91c1c", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "4px" }}
                          onClick={() => handleOpenCveModal(device)}
                          title="Scan firmware, OS & open services against CVE vulnerability database"
                        >
                          <ShieldAlert size={13} /> CVE Scan
                        </button>
                        <button
                          type="button"
                          className="secondary-button small"
                          style={
                            scheduleForm.device_id === device.id
                              ? { background: "rgba(59, 130, 246, 0.25)", borderColor: "#3b82f6", color: "#2563eb", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "4px" }
                              : { display: "inline-flex", alignItems: "center", gap: "4px" }
                          }
                          onClick={() => openScheduleModal(device)}
                        >
                          {scheduleForm.device_id === device.id ? (
                            <>
                              <X size={13} /> Close Schedule
                            </>
                          ) : (
                            <>
                              <Clock size={13} /> Set Schedule
                            </>
                          )}
                        </button>
                        {device.approval_status !==
                          "approved" && (
                          <button
                            type="button"
                            className="primary-button small"
                            disabled={
                              actionLoading ===
                              `approve-${device.id}`
                            }
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "approve"
                              )
                            }
                            style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                          >
                            {actionLoading ===
                            `approve-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <Check size={13} /> Approve
                              </>
                            )}
                          </button>
                        )}

                        {device.approval_status !==
                          "rejected" &&
                          !isConnectedNetopsHostDevice(device) && (
                          <button
                            type="button"
                            className="secondary-button small"
                            disabled={
                              actionLoading ===
                              `reject-${device.id}`
                            }
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "reject"
                              )
                            }
                            style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                          >
                            {actionLoading ===
                            `reject-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <XCircle size={13} /> Reject
                              </>
                            )}
                          </button>
                        )}

                        {device.approval_status ===
                          "approved" &&
                          device.enforcement_status !==
                            "allowed" && (
                          <button
                            type="button"
                            className="primary-button small"
                            disabled={
                              actionLoading ===
                              `allow-${device.id}`
                            }
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "allow"
                              )
                            }
                            style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                          >
                            {actionLoading ===
                            `allow-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <CheckCircle2 size={13} /> Allow Internet
                              </>
                            )}
                          </button>
                        )}

                        {isConnectedNetopsHostDevice(device) ? (
                          <span
                            className="status-badge allowed"
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                              fontSize: "11px",
                              padding: "4px 8px",
                              fontWeight: "700",
                            }}
                            title="This machine is running NETOPS; internet access cannot be denied while connected."
                          >
                            <ShieldCheck size={13} /> Protected NETOPS Host
                          </span>
                        ) : (
                          <>
                        {device.approval_status ===
                          "approved" &&
                          device.enforcement_status ===
                            "allowed" && (
                          <button
                            type="button"
                            className="secondary-button small"
                            disabled={
                              actionLoading ===
                              `disallow-${device.id}` ||
                              actionLoading ===
                              `block-${device.id}`
                            }
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "block"
                              )
                            }
                            style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                            title="Block internet access"
                          >
                            {actionLoading ===
                            `disallow-${device.id}` ||
                            actionLoading ===
                            `block-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <Ban size={13} /> Block Internet
                              </>
                            )}
                          </button>
                        )}

                        {device.enforcement_status === "isolated" ? (
                          <button
                            type="button"
                            className="primary-button small"
                            style={{
                              backgroundColor: "#7e22ce",
                              borderColor: "#a855f7",
                              fontWeight: "600",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                            disabled={
                              actionLoading === `unisolate-${device.id}`
                            }
                            onClick={() =>
                              deviceAction(device.id, "unisolate")
                            }
                            title="Release device from isolation and restore its operational VLAN"
                          >
                            {actionLoading === `unisolate-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <Unlock size={13} /> Release
                              </>
                            )}
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{
                              borderColor: "#a855f7",
                              color: "#7e22ce",
                              background: "rgba(147, 51, 234, 0.15)",
                              fontWeight: "600",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                            disabled={
                              actionLoading === `isolate-${device.id}`
                            }
                            onClick={() =>
                              deviceAction(device.id, "isolate")
                            }
                            title="Isolate device into Quarantine VLAN 90 and block network/Internet access"
                          >
                            {actionLoading === `isolate-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <Lock size={13} /> Isolate
                              </>
                            )}
                          </button>
                        )}
                          </>
                        )}

                        {device.status === "offline" && (
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{
                              borderColor: "#f87171",
                              color: "#b91c1c",
                              background: "#fef2f2",
                              fontWeight: "700",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                            onClick={() => handleRunTroubleshoot(device)}
                            title="Diagnose why this device is offline (ARP, IP drift, ICMP ping, Firewall drop, port scan)"
                          >
                            <Activity size={13} /> Troubleshoot
                          </button>
                        )}

                        {isSuperAdmin && (
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{
                              borderColor: "#ef4444",
                              color: "#dc2626",
                              background: "rgba(239, 68, 68, 0.1)",
                              fontWeight: "700",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                            disabled={actionLoading === `delete-${device.id}`}
                            onClick={() => deleteDevicePermanently(device)}
                            title="Permanently delete device, purging all history. If it connects again, it is treated as a brand new machine. (Developer only)"
                          >
                            {actionLoading === `delete-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <Trash2 size={13} /> Delete
                              </>
                            )}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                  {renderInlineScheduleRow(device, isAdmin ? 11 : 10)}
                  </React.Fragment>
                ))
              )}
            </tbody>
          </table>
        </div>
      </>
    );
  })()}
</div>
</div>
);
};

// ------------------------------------------------------------
// LAN SCANNER & DYNAMIC DISCOVERY PAGE
// ------------------------------------------------------------

const LanScannerPage = () => {
  const interfaceDevices = devices.filter(matchesSelectedNetwork);
  const isAllInterfaces = !selectedInterface || selectedInterface === "all";
  const rawInterfaceDevices = (!filterTableByInterface || isAllInterfaces)
    ? interfaceDevices
    : interfaceDevices.filter((d) => {
        if (selectedInterface === "eth0" || selectedInterface === "lan") {
          return isDeviceOnEth0(d);
        }
        if (selectedInterface === "wlan0" || selectedInterface === "wireless") {
          return isDeviceOnWlan(d);
        }
        return (d.network_interface || "").toLowerCase() === selectedInterface.toLowerCase();
      });

  const hasInterfaceMismatch = filterTableByInterface && !isAllInterfaces && rawInterfaceDevices.length === 0 && interfaceDevices.length > 0;
  // If the selected interface has 0 devices but other network interfaces have discovered devices,
  // do not hide them! Fall back to displaying all devices so the admin can approve and manage them.
  const displayedInterfaceDevices = hasInterfaceMismatch ? interfaceDevices : rawInterfaceDevices;

  const onlineDevices = displayedInterfaceDevices.filter((d) => isDeviceActuallyOnline(d));
  const offlineDevices = displayedInterfaceDevices.filter((d) => isDeviceOfflineRegistered(d));
  const ipChangedEvents = events.filter((e) => e.event_type === "ip_address_changed");
  const ipChangedDeviceIds = new Set(ipChangedEvents.map((e) => e.device_id));
  const latestIpChangeByDeviceId = new Map();
  ipChangedEvents.forEach((ev) => {
    if (!ev.device_id || latestIpChangeByDeviceId.has(ev.device_id)) return;
    const match = (ev.message || "").match(/from\s+([0-9.]+)\s+to\s+([0-9.]+)/i);
    if (match) {
      latestIpChangeByDeviceId.set(ev.device_id, { oldIp: match[1], newIp: match[2], message: ev.message });
    } else {
      latestIpChangeByDeviceId.set(ev.device_id, { oldIp: null, newIp: null, message: ev.message });
    }
  });

  const wlanDevicesCount = interfaceDevices.filter(isDeviceOnWlan).length;
  const ethDevicesCount = interfaceDevices.filter(isDeviceOnEth0).length;

  // Group devices by IP to detect duplicate IPs and avoid IP conflicting
  const ipConflictMap = new Map();
  displayedInterfaceDevices.forEach((d) => {
    const rawIp = (d.ip_address || "").trim();
    if (rawIp && rawIp !== "0.0.0.0" && rawIp.toLowerCase() !== "no ip assigned") {
      if (!ipConflictMap.has(rawIp)) {
        ipConflictMap.set(rawIp, []);
      }
      ipConflictMap.get(rawIp).push(d);
    }
  });

  const duplicateIpMap = new Map();
  ipConflictMap.forEach((devList, ip) => {
    if (devList.length > 1) {
      duplicateIpMap.set(ip, devList);
    }
  });
  const duplicateIpsList = Array.from(duplicateIpMap.keys());
  const conflictedDeviceIds = new Set();
  duplicateIpMap.forEach((devList) => {
    devList.forEach((d) => conflictedDeviceIds.add(d.id));
  });

  // Filter devices scoped to the selected interface (eth0 LAN vs wlan0 Wi-Fi vs all)
  const filteredDevices = displayedInterfaceDevices.filter((device) => {
    // Status filter
    if (lanFilterStatus === "online" && !isDeviceActuallyOnline(device)) return false;
    if (lanFilterStatus === "offline" && !isDeviceOfflineRegistered(device)) return false;
    if (lanFilterStatus === "ip-changed" && !ipChangedDeviceIds.has(device.id)) return false;
    if (lanFilterStatus === "ip-conflict" && !conflictedDeviceIds.has(device.id)) return false;
    if (lanFilterStatus === "allowed" && (!isDeviceActuallyOnline(device) || device.enforcement_status !== "allowed" || !device.internet_access_authorized)) return false;
    if (lanFilterStatus === "quarantined" && !isDeviceInQuarantine(device)) return false;
    if (lanFilterStatus === "scheduled" && !isDeviceScheduled(device)) return false;
    if (lanFilterStatus === "pending" && device.approval_status !== "pending") return false;

    // Search query
    return deviceMatchesSearch(device, lanSearchQuery);
  }).slice().sort((a, b) => compareIpAddresses(a.ip_address, b.ip_address));

  const getDeviceIcon = (type, size = 16) => {
    switch (type) {
      case "phone":
      case "mobile":
      case "smartphone": return <Smartphone size={size} color="#10b981" />;
      case "ip_phone":
      case "voip": return <Phone size={size} color="#0284c7" />;
      case "computer": return <Laptop size={size} color="#3b82f6" />;
      case "cctv": return <Camera size={size} color="#8b5cf6" />;
      case "printer": return <Printer size={size} color="#64748b" />;
      case "server": return <Server size={size} color="#f59e0b" />;
      case "access_point":
      case "ap":
      case "wifi_ap": return <Radio size={size} color="#06b6d4" />;
      case "router": return <Globe size={size} color="#2563eb" />;
      case "firewall": return <ShieldCheck size={size} color="#dc2626" />;
      default: return <Laptop size={size} color="#64748b" />;
    }
  };

  const allowedCount = displayedInterfaceDevices.filter((d) => isDeviceActuallyOnline(d) && d.enforcement_status === "allowed" && d.internet_access_authorized).length;
  const quarantinedCount = displayedInterfaceDevices.filter(isDeviceInQuarantine).length;

  return (
    <div className="page">
      {/* HEADER */}
      <div className="page-header">
        <div>
          <div className="page-title" style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <Radio size={18} style={{ marginRight: "8px" }} /> LAN Device Scanner & Dynamic Discovery
          </div>
          <div className="page-description">
            Scan your physical local network, discover all connected machines, automatically reconcile dynamic DHCP IP changes, and enforce firewall rules on the fly.
          </div>
        </div>

        <div style={{ display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" }}>
          <button
            type="button"
            className="secondary-button"
            onClick={() => handleSelectInterface("all")}
            style={{
              fontSize: "13px",
              fontWeight: "700",
              padding: "9px 16px",
              display: "inline-flex",
              alignItems: "center",
              gap: "8px",
              background: selectedInterface === "all" ? "#2563eb" : "#f1f5f9",
              color: selectedInterface === "all" ? "#ffffff" : "#334155",
              borderColor: selectedInterface === "all" ? "#1d4ed8" : "#cbd5e1",
              cursor: "pointer",
            }}
            title="Target all interfaces (Wired LAN and Wi-Fi) for discovery scan and monitoring"
          >
            <Globe size={14} />
            All Interfaces ({interfaceDevices.length})
          </button>

          <button
            type="button"
            className="secondary-button"
            onClick={() => handleSelectInterface("eth0")}
            style={{
              fontSize: "13px",
              fontWeight: "700",
              padding: "9px 16px",
              display: "inline-flex",
              alignItems: "center",
              gap: "8px",
              background: selectedInterface === "eth0" ? "#334155" : "#f1f5f9",
              color: selectedInterface === "eth0" ? "#ffffff" : "#0f172a",
              borderColor: selectedInterface === "eth0" ? "#1e293b" : "#cbd5e1",
              cursor: "pointer",
            }}
            title="Target Wired LAN (eth0) for discovery scan"
          >
            <Cable size={14} />
            Wired LAN (eth0) ({ethDevicesCount})
          </button>

          <button
            type="button"
            className="secondary-button"
            onClick={() => handleSelectInterface("wlan0")}
            style={{
              fontSize: "13px",
              fontWeight: "700",
              padding: "9px 16px",
              display: "inline-flex",
              alignItems: "center",
              gap: "8px",
              background: selectedInterface === "wlan0" ? "#059669" : "#f1f5f9",
              color: selectedInterface === "wlan0" ? "#ffffff" : "#065f46",
              borderColor: selectedInterface === "wlan0" ? "#047857" : "#cbd5e1",
              cursor: "pointer",
            }}
            title="Target Wi-Fi (wlan0) for discovery scan"
          >
            <Wifi size={14} />
            Wi-Fi (wlan0) ({wlanDevicesCount})
          </button>

          <button
            className="secondary-button"
            onClick={refreshAll}
            disabled={lanDevicesScanning || refreshingAll}
            style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontWeight: "700" }}
          >
            <NetOpsLogo size={18} style={{ animation: refreshingAll ? "spin 1s linear infinite" : "none" }} />
            {refreshingAll ? "Syncing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* BUILT-IN PHYSICAL NETWORK ENGINE STATUS */}
      <div
        className="panel"
        style={{
          background: selectedInterface === "wlan0"
            ? "linear-gradient(135deg, #ecfdf5 0%, #f8fafc 100%)"
            : selectedInterface === "eth0"
            ? "linear-gradient(135deg, #f1f5f9 0%, #f8fafc 100%)"
            : "linear-gradient(135deg, #eff6ff 0%, #f8fafc 100%)",
          border: selectedInterface === "wlan0" ? "1.5px solid #a7f3d0" : selectedInterface === "eth0" ? "1.5px solid #cbd5e1" : "1.5px solid #bfdbfe",
          borderRadius: "10px",
          padding: "16px 20px",
          marginBottom: "16px",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "14px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <div style={{
            width: "42px",
            height: "42px",
            borderRadius: "10px",
            background: selectedInterface === "wlan0" ? "#d1fae5" : selectedInterface === "eth0" ? "#e2e8f0" : "#dbeafe",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: "22px",
          }}>
            {selectedInterface === "wlan0" ? <Wifi size={14} /> : selectedInterface === "eth0" ? <Cable size={14} /> : <Globe size={14} />}
          </div>
          <div>
            <div style={{
              fontWeight: "700",
              fontSize: "14px",
              color: selectedInterface === "wlan0" ? "#065f46" : selectedInterface === "eth0" ? "#1e293b" : "#1e3a8a",
              display: "flex",
              alignItems: "center",
              gap: "8px",
              flexWrap: "wrap",
            }}>
              <span>
                {selectedInterface === "wlan0"
                  ? "Wi-Fi (wlan0) Network Scanner"
                  : selectedInterface === "eth0"
                  ? "Wired LAN (eth0) Network Scanner"
                  : "All Interfaces (Wired LAN + Wi-Fi) Scanner"}
              </span>
              {activeNetworkDetails?.agent_connected ? (
                <>
                  <span className="status-badge allowed" style={{ fontSize: "10px", padding: "2px 7px", display: "inline-flex", alignItems: "center", gap: "4px" }}>
                    <span className="status-dot online" /> MACHINE CONNECTED ({activeNetworkDetails.agent_info?.hostname || "Local Agent"})
                  </span>
                  {activeNetworkDetails.agent_info?.l2_enforcer_ready === true ? (
                    <span
                      className="status-badge allowed"
                      style={{ fontSize: "10px", padding: "2px 7px", display: "inline-flex", alignItems: "center", gap: "4px", background: "#ecfdf5", color: "#065f46", border: "1px solid #10b981" }}
                      title={`Active remote LAN quarantine enforcer (${activeNetworkDetails.agent_info?.l2_enforcer_method || "L2 ARP"})`}
                    >
                      <ShieldCheck size={11} />
                      {Number(activeNetworkDetails.agent_info?.l2_active_targets || 0) > 0
                        ? `L2 BLOCKING (${activeNetworkDetails.agent_info.l2_active_targets})`
                        : "L2 ENFORCER READY"}
                    </span>
                  ) : activeNetworkDetails.agent_info?.l2_enforcer_ready === false ? (
                    <button
                      type="button"
                      onClick={() => setShowProbeModal(true)}
                      className="status-badge warning"
                      style={{ fontSize: "10px", padding: "2px 7px", display: "inline-flex", alignItems: "center", gap: "4px", background: "#fef3c7", color: "#92400e", border: "1px solid #f59e0b", cursor: "pointer" }}
                      title={activeNetworkDetails.agent_info?.l2_enforcer_error || "L2 blocking unavailable — click to see setup fix"}
                    >
                      <ShieldAlert size={11} /> SCAN-ONLY (L2 BLOCKING OFF — CLICK TO FIX)
                    </button>
                  ) : null}
                </>
              ) : activeNetworkDetails?.detection_source === "remote_unpaired" ? (
                <span className="status-badge warning" style={{ fontSize: "10px", padding: "2px 7px", background: "#fef3c7", color: "#92400e", border: "1px solid #f59e0b" }}>
                  REMOTE BROWSER • CONNECT MACHINE TO SCAN LOCAL LAN
                </span>
              ) : (
                <span className="status-badge allowed" style={{ fontSize: "10px", padding: "1px 6px" }}>
                  ACTIVE ENGINE
                </span>
              )}
            </div>
            <div style={{ fontSize: "12px", color: "#475569", marginTop: "2px" }}>
              {activeNetworkDetails?.detection_source === "remote_unpaired" ? (
                <>
                  Browsing remotely (ISP WAN IP <code>{activeNetworkDetails.client_public_ip || "external"}</code> ignored for LAN scanning). Click <strong>Connect This Machine</strong> so NETOPS auto-detects your site&apos;s private LAN/WLAN subnet and streams all devices live.
                </>
              ) : selectedInterface === "wlan0" ? (
                <>Scanning <strong>Wi-Fi only (wlan0)</strong> on private subnet <strong>{detectedSubnet || activeNetworkDetails?.default_network || "Auto"}</strong>. Wired LAN devices will be excluded from this sweep.</>
              ) : selectedInterface === "eth0" ? (
                <>Scanning <strong>Wired Ethernet only (eth0)</strong> on private subnet <strong>{detectedSubnet || activeNetworkDetails?.default_network || "Auto"}</strong>. Wi-Fi devices will be excluded from this sweep.</>
              ) : (
                <>Scanning across <strong>all physical interfaces (Wired LAN + Wi-Fi WLAN)</strong> on private subnet <strong>{detectedSubnet || activeNetworkDetails?.default_network || "Auto"}</strong>.</>
              )}
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" }}>
          <button
            type="button"
            className="secondary-button"
            onClick={() => setShowProbeModal(true)}
            style={{
              fontSize: "13px",
              fontWeight: "700",
              padding: "9px 16px",
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              background: activeNetworkDetails?.agent_connected ? "#064e3b" : "#0f172a",
              color: activeNetworkDetails?.agent_connected ? "#6ee7b7" : "#38bdf8",
              border: activeNetworkDetails?.agent_connected ? "1px solid #10b981" : "1px solid #334155",
              cursor: "pointer",
              borderRadius: "6px",
              boxShadow: "0 2px 6px rgba(0, 0, 0, 0.15)",
            }}
            title="Connect this machine to NETOPS so it auto-detects your private LAN/WLAN and responds live to Scan & access actions"
          >
            <Radio size={14} style={{ marginRight: "4px" }} />
            {activeNetworkDetails?.agent_connected ? "Machine Connected" : "Connect This Machine"}
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={() => scanAllLanDevices(detectedSubnet, selectedInterface || "all")}
            disabled={lanDevicesScanning}
            style={{
              fontSize: "13px",
              fontWeight: "700",
              padding: "9px 20px",
              display: "inline-flex",
              alignItems: "center",
              gap: "8px",
              background: selectedInterface === "wlan0" ? "#059669" : selectedInterface === "eth0" ? "#334155" : "#2563eb",
              boxShadow: "0 4px 12px rgba(37, 99, 235, 0.25)",
              cursor: lanDevicesScanning ? "not-allowed" : "pointer",
            }}
          >
            {lanDevicesScanning ? <RefreshCw size={16} style={{ animation: "spin 1s linear infinite" }} /> : <Radar size={16} />}
            {lanDevicesScanning
              ? `Scanning ${selectedInterface === "all" ? "All Interfaces" : selectedInterface}...`
              : `Scan ${selectedInterface === "wlan0" ? "Wi-Fi (wlan0)" : selectedInterface === "eth0" ? "Wired (eth0)" : "All Devices"} Now`}
          </button>
        </div>
      </div>

      {/* CONTROL & SCAN PANEL */}
      <div className="panel" style={{ background: "linear-gradient(180deg, #f8fafc 0%, #ffffff 100%)", borderColor: "#334155", marginBottom: "16px" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "16px" }}>
          <div>
            <div style={{ fontSize: "12px", textTransform: "uppercase", letterSpacing: "0.08em", color: "#475569", fontWeight: "700" }}>
              TARGET INTERFACE TO SCAN
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", marginTop: "8px", flexWrap: "wrap" }}>
              <button
                type="button"
                onClick={() => handleSelectInterface("all")}
                style={{
                  padding: "7px 14px",
                  borderRadius: "8px",
                  fontSize: "12.5px",
                  fontWeight: "700",
                  background: selectedInterface === "all" ? "#2563eb" : "#f1f5f9",
                  border: selectedInterface === "all" ? "1.5px solid #1d4ed8" : "1.5px solid #cbd5e1",
                  color: selectedInterface === "all" ? "#ffffff" : "#334155",
                  cursor: "pointer",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  boxShadow: selectedInterface === "all" ? "0 2px 6px rgba(37, 99, 235, 0.3)" : "none",
                }}
                title="Select All Interfaces to scan both Wired LAN and Wi-Fi"
              >
                <Globe size={15} />
                All Interfaces ({interfaceDevices.length})
              </button>

              <button
                type="button"
                onClick={() => handleSelectInterface("wlan0")}
                style={{
                  padding: "7px 14px",
                  borderRadius: "8px",
                  fontSize: "12.5px",
                  fontWeight: "700",
                  background: selectedInterface === "wlan0" ? "#059669" : "#f1f5f9",
                  border: selectedInterface === "wlan0" ? "1.5px solid #047857" : "1.5px solid #cbd5e1",
                  color: selectedInterface === "wlan0" ? "#ffffff" : "#334155",
                  cursor: "pointer",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  boxShadow: selectedInterface === "wlan0" ? "0 2px 6px rgba(5, 150, 105, 0.3)" : "none",
                }}
                title="Select Wi-Fi (wlan0) to scan wireless connected devices"
              >
                <Wifi size={15} />
                Wi-Fi WLAN (wlan0) ({wlanDevicesCount})
              </button>

              <button
                type="button"
                onClick={() => handleSelectInterface("eth0")}
                style={{
                  padding: "7px 14px",
                  borderRadius: "8px",
                  fontSize: "12.5px",
                  fontWeight: "700",
                  background: selectedInterface === "eth0" ? "#334155" : "#f1f5f9",
                  border: selectedInterface === "eth0" ? "1.5px solid #1e293b" : "1.5px solid #cbd5e1",
                  color: selectedInterface === "eth0" ? "#ffffff" : "#334155",
                  cursor: "pointer",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  boxShadow: selectedInterface === "eth0" ? "0 2px 6px rgba(51, 65, 85, 0.3)" : "none",
                }}
                title="Select Wired LAN (eth0) to scan ethernet connected devices"
              >
                <Cable size={15} />
                Wired LAN (eth0) ({ethDevicesCount})
              </button>

              <div style={{ display: "inline-flex", alignItems: "center", gap: "8px", marginLeft: "4px", flexWrap: "wrap" }}>
                <div
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "6px",
                    background: "#f0fdf4",
                    border: "1.5px solid #86efac",
                    padding: "5px 12px",
                    borderRadius: "8px",
                    boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                  }}
                  title="NetOps automatically detects the network your machine is connected to"
                >
                  <span style={{ display: "inline-block", width: "8px", height: "8px", borderRadius: "50%", background: "#16a34a", boxShadow: "0 0 6px #22c55e" }}></span>
                  <span style={{ fontSize: "12px", color: "#166534", fontWeight: "700" }}>
                    Network: {getConnectedNetworkLabel()}
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowCustomSubnetOverride(!showCustomSubnetOverride)}
                    style={{
                      background: "transparent",
                      border: "none",
                      color: "#0369a1",
                      fontSize: "11px",
                      fontWeight: "600",
                      cursor: "pointer",
                      textDecoration: "underline",
                      padding: "0 2px",
                      marginLeft: "4px",
                    }}
                    title="Click if you want to manually type a different subnet"
                  >
                    {showCustomSubnetOverride ? "Hide Override" : <><Settings size={13} style={{ marginRight: "4px" }} /> Change Subnet</>}
                  </button>
                </div>

                {showCustomSubnetOverride && (
                  <div style={{ display: "inline-flex", alignItems: "center", gap: "6px", flexWrap: "wrap", background: "#f8fafc", padding: "4px 8px", borderRadius: "6px", border: "1px dashed #94a3b8" }}>
                    <span style={{ fontSize: "11px", color: "#334155", fontWeight: "700" }}>Custom:</span>
                    <div style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
                      <input
                        ref={customSubnetInputRef}
                        type="text"
                        value={detectedSubnet}
                        onChange={(e) => updateCustomSubnet(e.target.value)}
                        placeholder="e.g. 192.168.0.0/24"
                        style={{
                          background: "#eff6ff",
                          border: "1.5px solid #2563eb",
                          color: "#1e3a8a",
                          fontWeight: "700",
                          padding: detectedSubnet ? "4px 26px 4px 8px" : "4px 8px",
                          borderRadius: "6px",
                          fontSize: "12px",
                          fontFamily: "var(--font-mono)",
                          width: "156px",
                        }}
                        title="Enter any custom IPv4 CIDR subnet (e.g. 192.168.0.0/24, 192.168.1.0/24, 10.0.0.0/24)"
                      />
                      {detectedSubnet && (
                        <button
                          type="button"
                          onClick={clearCustomSubnet}
                          aria-label="Clear subnet"
                          title="Clear typed subnet"
                          style={{
                            position: "absolute",
                            right: "5px",
                            display: "inline-flex",
                            alignItems: "center",
                            justifyContent: "center",
                            width: "18px",
                            height: "18px",
                            padding: 0,
                            border: "none",
                            borderRadius: "50%",
                            background: "#dbeafe",
                            color: "#1e40af",
                            cursor: "pointer",
                          }}
                        >
                          <X size={12} />
                        </button>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={clearCustomSubnet}
                      disabled={!detectedSubnet}
                      title="Clear typed subnet"
                      style={{
                        padding: "3px 7px",
                        fontSize: "10.5px",
                        borderRadius: "4px",
                        border: detectedSubnet ? "1px solid #fecaca" : "1px solid #e2e8f0",
                        background: detectedSubnet ? "#fef2f2" : "#f8fafc",
                        color: detectedSubnet ? "#dc2626" : "#94a3b8",
                        fontWeight: "600",
                        cursor: detectedSubnet ? "pointer" : "not-allowed",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "3px",
                      }}
                    >
                      <X size={11} /> Clear
                    </button>
                    <button
                      type="button"
                      onClick={resetSubnetToAuto}
                      title="Reset to auto-detected subnet"
                      style={{
                        padding: "3px 7px",
                        fontSize: "10.5px",
                        borderRadius: "4px",
                        border: "1px solid #bbf7d0",
                        background: "#f0fdf4",
                        color: "#15803d",
                        fontWeight: "600",
                        cursor: "pointer",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "3px",
                      }}
                    >
                      <RotateCcw size={11} /> Auto
                    </button>
                    <div style={{ display: "inline-flex", gap: "4px", flexWrap: "wrap", alignItems: "center" }}>
                      {["192.168.88.0/24", "192.168.0.0/24", "192.168.1.0/24", "10.0.0.0/24", "172.16.0.0/24"].map((preset) => (
                        <button
                          key={`ls-preset-${preset}`}
                          type="button"
                          onClick={() => updateCustomSubnet(preset)}
                          style={{
                            padding: "3px 6px",
                            fontSize: "10.5px",
                            borderRadius: "4px",
                            border: detectedSubnet === preset ? "1.5px solid #2563eb" : "1px solid #cbd5e1",
                            background: detectedSubnet === preset ? "#2563eb" : "#ffffff",
                            color: detectedSubnet === preset ? "#ffffff" : "#475569",
                            fontWeight: detectedSubnet === preset ? "700" : "500",
                            cursor: "pointer",
                            fontFamily: "var(--font-mono)",
                          }}
                        >
                          {preset}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
            <button
              className="primary-button"
              type="button"
              onClick={() => scanAllLanDevices(detectedSubnet, "all")}
              disabled={lanDevicesScanning}
              style={{
                fontSize: "13px",
                fontWeight: "700",
                padding: "10px 16px",
                display: "inline-flex",
                alignItems: "center",
                gap: "8px",
                background: selectedInterface === "all" ? "#2563eb" : "#1e40af",
                boxShadow: "0 4px 14px rgba(59, 130, 246, 0.3)",
                cursor: lanDevicesScanning ? "not-allowed" : "pointer",
              }}
            >
              {lanDevicesScanning && selectedInterface === "all" ? (
                <>
                  <RefreshCw size={14} className="spin" />
                  Scanning All Interfaces...
                </>
              ) : (
                <>
                  <Globe size={14} />
                  Scan All Interfaces
                </>
              )}
            </button>

            <button
              className="primary-button"
              type="button"
              onClick={() => scanAllLanDevices(detectedSubnet, "wlan0")}
              disabled={lanDevicesScanning}
              style={{
                fontSize: "13px",
                fontWeight: "700",
                padding: "10px 16px",
                display: "inline-flex",
                alignItems: "center",
                gap: "8px",
                background: selectedInterface === "wlan0" ? "#059669" : "#047857",
                borderColor: "#10b981",
                boxShadow: "0 4px 14px rgba(16, 185, 129, 0.3)",
                cursor: lanDevicesScanning ? "not-allowed" : "pointer",
              }}
            >
              {lanDevicesScanning && selectedInterface === "wlan0" ? (
                <>
                  <RefreshCw size={14} className="spin" />
                  Scanning Wi-Fi (wlan0)...
                </>
              ) : (
                <>
                  <Wifi size={14} />
                  Scan Wi-Fi (wlan0)
                </>
              )}
            </button>

            <button
              className="secondary-button"
              type="button"
              onClick={() => scanAllLanDevices(detectedSubnet, "eth0")}
              disabled={lanDevicesScanning}
              style={{
                fontSize: "13px",
                fontWeight: "700",
                padding: "10px 16px",
                display: "inline-flex",
                alignItems: "center",
                gap: "8px",
                cursor: lanDevicesScanning ? "not-allowed" : "pointer",
              }}
            >
              {lanDevicesScanning && selectedInterface === "eth0" ? (
                <>
                  <RefreshCw size={14} className="spin" />
                  Scanning eth0...
                </>
              ) : (
                <>
                  <Cable size={14} />
                  Scan Wired LAN (eth0)
                </>
              )}
            </button>
          </div>
        </div>

        {/* SCAN RESULT BANNER */}
        {lanDevicesResult && (() => {
          const isAgentNeeded = ["agent_required", "waiting_for_agent", "unreachable_network", "public_ip_rejected"].includes(lanDevicesResult.status);
          const hasConflicts = (lanDevicesResult.duplicate_ips && lanDevicesResult.duplicate_ips.length > 0) || duplicateIpsList.length > 0;
          return (
          <div
            style={{
              marginTop: "16px",
              padding: "12px 16px",
              borderRadius: "8px",
              background: isAgentNeeded
                ? "#fffbeb"
                : hasConflicts
                ? "rgba(239, 68, 68, 0.08)"
                : "rgba(16, 185, 129, 0.12)",
              border: isAgentNeeded
                ? "1.5px solid #f59e0b"
                : hasConflicts
                ? "1.5px solid #ef4444"
                : "1px solid #10b981",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "10px",
            }}
          >
            <div style={{ fontSize: "13px", color: isAgentNeeded ? "#92400e" : (hasConflicts ? "#991b1b" : "#065f46"), flex: 1 }}>
              {isAgentNeeded ? (
                <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
                  <AlertTriangle size={16} color="#d97706" style={{ flexShrink: 0, marginTop: "2px" }} />
                  <div>
                    <strong>Local Machine Connection Required to Scan This Site:</strong>{" "}
                    {lanDevicesResult.message}
                  </div>
                </div>
              ) : (
                <>
                  <CheckCircle2 size={16} color="#16a34a" style={{ marginRight: "6px" }} />{" "}
                  <strong>
                    Network Scan Completed ({lanDevicesResult.interface && lanDevicesResult.interface !== "all" ? lanDevicesResult.interface : "All LAN + WLAN Interfaces"}
                    {lanDevicesResult.scan_source === "remote_agent" && lanDevicesResult.agent_hostname ? ` via ${lanDevicesResult.agent_hostname}` : ""}):
                  </strong>{" "}
                  Discovered <strong>{lanDevicesResult.devices_discovered}</strong> active device(s) on private network <code>{lanDevicesResult.network}</code>. Reconciled and synced with NETOPS database.
                  {hasConflicts && (
                    <div style={{ marginTop: "6px", fontWeight: "700", color: "#b91c1c", display: "flex", alignItems: "center", gap: "6px" }}>
                      <AlertTriangle size={14} color="#d97706" />
                      <span><strong>IP Conflict Alert:</strong> {lanDevicesResult.duplicate_ips?.length || duplicateIpsList.length} duplicate IP address(es) detected ({(lanDevicesResult.duplicate_ips?.map(d => d.ip_address) || duplicateIpsList).join(", ")}). See highlighted duplicate machines below to avoid network collision.</span>
                    </div>
                  )}
                </>
              )}
            </div>
            <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
              {isAgentNeeded && (
                <button
                  type="button"
                  className="primary-button small"
                  onClick={() => setShowProbeModal(true)}
                  style={{ background: "#d97706", borderColor: "#b45309", color: "#ffffff", fontWeight: "700", padding: "6px 12px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "5px" }}
                >
                  <Radio size={13} /> Connect This Machine
                </button>
              )}
              <button
                className="secondary-button small"
                onClick={() => setLanDevicesResult(null)}
                style={{ padding: "2px 8px", fontSize: "11px" }}
              >
                Dismiss
              </button>
            </div>
          </div>
          );
        })()}
        {/* ACTIVE FILTER NOTICE */}
        {((!isAllInterfaces && filterTableByInterface) || hasInterfaceMismatch) && (
          <div
            style={{
              marginTop: "16px",
              padding: "12px 16px",
              borderRadius: "8px",
              background: hasInterfaceMismatch ? "#fffbeb" : (selectedInterface === "wlan0" ? "#ecfdf5" : "#f1f5f9"),
              border: hasInterfaceMismatch ? "1.5px solid #f59e0b" : (selectedInterface === "wlan0" ? "1.5px solid #10b981" : "1.5px solid #64748b"),
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "12px",
            }}
          >
            <div style={{ fontSize: "13px", color: hasInterfaceMismatch ? "#92400e" : (selectedInterface === "wlan0" ? "#065f46" : "#1e293b"), display: "flex", alignItems: "center", gap: "8px" }}>
              {hasInterfaceMismatch ? <AlertTriangle size={14} color="#d97706" /> : <HelpCircle size={14} color="#3b82f6" />}
              <span>
                {hasInterfaceMismatch ? (
                  <>
                    No active devices detected strictly on <strong>{selectedInterface === "wlan0" ? "Wi-Fi (wlan0)" : `Wired LAN (${selectedInterface})`}</strong>. Showing all <strong>{displayedInterfaceDevices.length}</strong> active device(s) discovered on your network (including Wi-Fi & probes) so you can approve, give internet access, block, isolate, or assign VLANs without restriction.
                  </>
                ) : (
                  <>
                    Displaying <strong>{displayedInterfaceDevices.length}</strong> device(s) on <strong>{selectedInterface === "wlan0" ? "Wi-Fi (wlan0)" : `Wired LAN (${selectedInterface})`}</strong>. Devices on other interfaces ({interfaceDevices.length - displayedInterfaceDevices.length}) are hidden by this filter.
                  </>
                )}
              </span>
            </div>
            <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
              {hasInterfaceMismatch && selectedInterface !== "wlan0" && wlanDevicesCount > 0 && (
                <button
                  type="button"
                  className="secondary-button small"
                  onClick={() => {
                    handleSelectInterface("wlan0");
                    setFilterTableByInterface(true);
                  }}
                  style={{ fontWeight: "700", background: "#ecfdf5", borderColor: "#10b981", color: "#065f46" }}
                >
                  <Wifi size={13} style={{ marginRight: "4px" }} /> Switch to Wi-Fi ({wlanDevicesCount})
                </button>
              )}
              <button
                type="button"
                className="secondary-button small"
                onClick={() => {
                  setFilterTableByInterface(false);
                  handleSelectInterface("all");
                }}
                style={{ fontWeight: "700", background: "#ffffff", borderColor: "#cbd5e1" }}
              >
                <Globe size={13} style={{ marginRight: "4px" }} /> Show All ({interfaceDevices.length})
              </button>
            </div>
          </div>
        )}
      </div>

      {/* METRICS KPI CARDS */}
      <div className="report-grid">
        <ReportCard
          title="Online on LAN"
          value={onlineDevices.length}
          description="Active physical and virtual devices discovered on this subnet."
        />
        <ReportCard
          title="Offline / Disconnected"
          value={offlineDevices.length}
          description="Previously registered devices not responding to active ARP/ICMP probes."
        />
        <ReportCard
          title="Dynamic IP Changes"
          value={ipChangedDeviceIds.size}
          description="Devices that acquired new dynamic DHCP IP addresses."
        />
        <ReportCard
          title="IP Conflicts / Duplicates"
          value={conflictedDeviceIds.size}
          description={
            conflictedDeviceIds.size > 0
              ? `${duplicateIpsList.length} duplicate IP(s) detected across ${conflictedDeviceIds.size} machines. Action required to avoid IP conflicting.`
              : "No duplicate IPs detected. Network addressing is healthy."
          }
          badge={conflictedDeviceIds.size > 0 ? "CONFLICT DETECTED" : "HEALTHY"}
          badgeColor={conflictedDeviceIds.size > 0 ? "#ef4444" : "#10b981"}
        />
        <ReportCard
          title="Allowed Internet"
          value={allowedCount}
          description="Devices authorized and actively passing traffic through active firewall."
        />
        <ReportCard
          title="Quarantined on Firewall"
          value={quarantinedCount}
          description="Devices dropped by active firewall quarantine policy."
        />
      </div>

      {/* IP DUPLICATES & CONFLICT ALERT BANNER */}
      {duplicateIpsList.length > 0 && (
        <div
          className="panel"
          style={{
            background: "linear-gradient(135deg, #fef2f2 0%, #fff1f2 100%)",
            border: "2px solid #ef4444",
            borderRadius: "10px",
            padding: "16px 20px",
            marginBottom: "16px",
            boxShadow: "0 4px 14px rgba(239, 68, 68, 0.12)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px" }}>
            <div style={{ display: "flex", alignItems: "flex-start", gap: "12px", flex: 1, minWidth: "280px" }}>
              <div
                style={{
                  width: "42px",
                  height: "42px",
                  borderRadius: "10px",
                  background: "#fee2e2",
                  border: "1.5px solid #fca5a5",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  flexShrink: 0,
                }}
              >
                <AlertTriangle size={22} color="#dc2626" />
              </div>
              <div style={{ flex: 1 }}>
                <div style={{ fontWeight: "800", fontSize: "15px", color: "#991b1b", display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                  <span>IP Address Conflict Detected!</span>
                  <span style={{ fontSize: "11px", padding: "2px 8px", borderRadius: "999px", background: "#dc2626", color: "#ffffff", fontWeight: "700" }}>
                    {duplicateIpsList.length} Duplicated IP{duplicateIpsList.length > 1 ? "s" : ""}
                  </span>
                  <span style={{ fontSize: "11px", padding: "2px 8px", borderRadius: "999px", background: "#fef2f2", color: "#dc2626", border: "1px solid #f87171", fontWeight: "700" }}>
                    {conflictedDeviceIds.size} Devices In Conflict
                  </span>
                </div>
                <div style={{ fontSize: "12.5px", color: "#7f1d1d", marginTop: "4px", lineHeight: "1.45" }}>
                  The LAN Scanner has detected machines claiming identical IP addresses on this network. IP conflicts cause ARP collisions, packet loss, and connection drops. Review the conflicting machines below:
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: "6px", marginTop: "10px" }}>
                  {duplicateIpsList.map((dupIp) => {
                    const conflictingDevices = duplicateIpMap.get(dupIp) || [];
                    return (
                      <div
                        key={`conflict-bar-${dupIp}`}
                        style={{
                          background: "#ffffff",
                          border: "1.5px solid #f87171",
                          borderRadius: "6px",
                          padding: "6px 12px",
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          flexWrap: "wrap",
                          gap: "8px",
                          boxShadow: "0 1px 3px rgba(0,0,0,0.04)",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                          <span style={{ fontWeight: "800", color: "#b91c1c", fontFamily: "var(--font-mono)", fontSize: "13px" }}>
                            {dupIp}
                          </span>
                          <span style={{ fontSize: "11px", color: "#64748b", fontWeight: "600" }}>is shared by:</span>
                          {conflictingDevices.map((cDev, cIdx) => (
                            <span key={cDev.id} style={{ display: "inline-flex", alignItems: "center", gap: "4px", fontSize: "12px" }}>
                              {cIdx > 0 && <Zap size={12} color="#ef4444" />}
                              <strong style={{ color: "#0f172a" }}>{cDev.hostname || `Device #${cDev.id}`}</strong>
                              <span style={{ fontFamily: "var(--font-mono)", fontSize: "11px", color: "#475569" }}>({cDev.mac_address})</span>
                              {cDev.network_interface && (
                                <span style={{ fontSize: "10px", padding: "1px 5px", borderRadius: "3px", background: "#f1f5f9", color: "#475569" }}>
                                  {cDev.network_interface}
                                </span>
                              )}
                            </span>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
              <button
                type="button"
                className="primary-button small"
                onClick={() => setLanFilterStatus("ip-conflict")}
                style={{
                  background: lanFilterStatus === "ip-conflict" ? "#991b1b" : "#dc2626",
                  borderColor: "#b91c1c",
                  fontWeight: "700",
                  padding: "8px 14px",
                  fontSize: "12px",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  cursor: "pointer",
                }}
              >
                <Search size={14} />
                {lanFilterStatus === "ip-conflict" ? "Showing Conflicted Devices" : `View Conflicted Devices (${conflictedDeviceIds.size})`}
              </button>
              {lanFilterStatus === "ip-conflict" && (
                <button
                  type="button"
                  className="secondary-button small"
                  onClick={() => setLanFilterStatus("all")}
                  style={{ fontSize: "12px", padding: "8px 12px", cursor: "pointer" }}
                >
                  Show All Devices
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* FILTER & SEARCH BAR */}
      <div className="panel" style={{ padding: "14px 18px", margin: "16px 0 12px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <button
              type="button"
              className={lanFilterStatus === "all" ? "primary-button small" : "secondary-button small"}
              onClick={() => setLanFilterStatus("all")}
            >
              <Globe size={13} style={{ marginRight: "4px" }} /> All Devices ({displayedInterfaceDevices.length})
            </button>
            <button
              type="button"
              className={lanFilterStatus === "online" ? "primary-button small" : "secondary-button small"}
              onClick={() => setLanFilterStatus("online")}
            >
              <><span className="status-dot online" /> Online ({onlineDevices.length})</>
            </button>
            <button
              type="button"
              className={lanFilterStatus === "offline" ? "primary-button small" : "secondary-button small"}
              onClick={() => setLanFilterStatus("offline")}
              style={lanFilterStatus !== "offline" && offlineDevices.length > 0 ? { borderColor: "#ef4444", color: "#dc2626" } : {}}
            >
              <><span className="status-dot offline" /> Offline ({offlineDevices.length})</>
            </button>
            <button
              type="button"
              className={lanFilterStatus === "ip-conflict" ? "primary-button small" : "secondary-button small"}
              onClick={() => setLanFilterStatus("ip-conflict")}
              style={
                lanFilterStatus === "ip-conflict"
                  ? { background: "#dc2626", color: "#ffffff", borderColor: "#b91c1c", fontWeight: "700" }
                  : {
                      borderColor: conflictedDeviceIds.size > 0 ? "#ef4444" : "#cbd5e1",
                      color: conflictedDeviceIds.size > 0 ? "#dc2626" : "#64748b",
                      background: conflictedDeviceIds.size > 0 ? "#fef2f2" : "#ffffff",
                      fontWeight: conflictedDeviceIds.size > 0 ? "700" : "500",
                    }
              }
              title="Show devices sharing duplicate IP addresses to avoid IP conflicting"
            >
              <><AlertTriangle size={13} style={{ marginRight: "4px" }} /> IP Conflicts ({conflictedDeviceIds.size})</>
            </button>
            <button
              type="button"
              className={lanFilterStatus === "ip-changed" ? "primary-button small" : "secondary-button small"}
              onClick={() => setLanFilterStatus("ip-changed")}
              style={lanFilterStatus !== "ip-changed" && ipChangedDeviceIds.size > 0 ? { borderColor: "#f59e0b", color: "#d97706" } : {}}
            >
              <><RefreshCw size={13} style={{ marginRight: "4px" }} /> IP Changed ({ipChangedDeviceIds.size})</>
            </button>
            <button
              type="button"
              className={lanFilterStatus === "allowed" ? "primary-button small" : "secondary-button small"}
              onClick={() => setLanFilterStatus("allowed")}
            >
              Allowed ({allowedCount})
            </button>
            <button
              type="button"
              className={lanFilterStatus === "quarantined" ? "primary-button small" : "secondary-button small"}
              onClick={() => setLanFilterStatus("quarantined")}
            >
              Quarantined ({quarantinedCount})
            </button>
            <button
              type="button"
              className={lanFilterStatus === "scheduled" ? "primary-button small" : "secondary-button small"}
              style={
                lanFilterStatus === "scheduled"
                  ? { background: "#4f46e5", color: "#fff", borderColor: "#4338ca", fontWeight: "700" }
                  : { borderColor: "#6366f1", color: "#4f46e5", fontWeight: "600" }
              }
              onClick={() => setLanFilterStatus("scheduled")}
              title="Filter online LAN devices with active schedules"
            >
              <Clock size={13} style={{ marginRight: "4px" }} /> Scheduled ({displayedInterfaceDevices.filter(isDeviceScheduled).length})
            </button>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flex: "1", maxWidth: "320px" }}>
            <input
              type="text"
              placeholder="Search by IP, MAC, hostname, vendor..."
              value={lanSearchQuery}
              onChange={(e) => setLanSearchQuery(e.target.value)}
              style={{
                width: "100%",
                padding: "7px 12px",
                background: "#ffffff",
                border: "1px solid #cbd5e1",
                borderRadius: "6px",
                color: "#0f172a",
                fontSize: "13px",
              }}
            />
          </div>
        </div>
      </div>

      {/* DISCOVERED DEVICES TABLE */}
      <div className="panel">
        <div className="panel-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
          <div>
            <div className="panel-title">
              Connected {filterTableByInterface && !isAllInterfaces ? (selectedInterface === "wlan0" ? "WLAN0 (Wi-Fi)" : `LAN (${selectedInterface})`) : "Network"} Devices ({filteredDevices.length})
            </div>
            <div className="panel-subtitle">
              Live machines discovered across network ({detectedSubnet || activeNetworkDetails?.client_network || activeNetworkDetails?.default_network || "Auto"}) sorted in IP order. Click any action button to disconnect, allow, or isolate devices.
            </div>
          </div>
          {!isAllInterfaces && (
            <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
              <button
                type="button"
                className={!filterTableByInterface ? "primary-button small" : "secondary-button small"}
                onClick={() => setFilterTableByInterface(false)}
                style={{ fontSize: "11.5px", padding: "4px 10px" }}
              >
                <Globe size={13} style={{ marginRight: "4px" }} /> All Devices ({interfaceDevices.length})
              </button>
              <button
                type="button"
                className={filterTableByInterface ? "primary-button small" : "secondary-button small"}
                onClick={() => setFilterTableByInterface(true)}
                style={{ fontSize: "11.5px", padding: "4px 10px" }}
              >
                {selectedInterface === "wlan0" ? <Wifi size={12} style={{ marginRight: "4px" }} /> : <Cable size={12} style={{ marginRight: "4px" }} />} {selectedInterface.toUpperCase()} Only ({interfaceDevices.filter(selectedInterface === "wlan0" ? isDeviceOnWlan : isDeviceOnEth0).length})
              </button>
            </div>
          )}
        </div>

        {lanDevicesScanning && (
          <div
            style={{
              padding: "10px 18px",
              background: "#eff6ff",
              borderBottom: "1.5px solid #bfdbfe",
              display: "flex",
              alignItems: "center",
              gap: "10px",
              color: "#1d4ed8",
              fontSize: "12.5px",
              fontWeight: "600",
            }}
          >
            <RefreshCw size={15} className="spin" />
            <span>
              Network discovery sweep in progress on <strong>{selectedInterface === "all" ? "All Physical Interfaces" : selectedInterface.toUpperCase()}</strong> ({detectedSubnet || "Auto"}). Discovered machines will refresh automatically when scan finishes...
            </span>
          </div>
        )}

        {renderBulkActionBar({ margin: "12px 16px" })}

        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                {isAdmin && (
                  <th style={{ width: "36px", textAlign: "center" }}>
                    <input
                      type="checkbox"
                      checked={
                        filteredDevices.length > 0 &&
                        filteredDevices.every((d) => selectedDeviceIds.has(d.id))
                      }
                      onChange={() => {
                        const allSelected =
                          filteredDevices.length > 0 &&
                          filteredDevices.every((d) => selectedDeviceIds.has(d.id));
                        const next = new Set(selectedDeviceIds);
                        if (allSelected) {
                          filteredDevices.forEach((d) => next.delete(d.id));
                        } else {
                          filteredDevices.forEach((d) => next.add(d.id));
                        }
                        setSelectedDeviceIds(next);
                      }}
                      title="Select / Deselect all visible devices"
                      style={{ cursor: "pointer", width: "15px", height: "15px", accentColor: "#2563eb" }}
                    />
                  </th>
                )}
                <th>DEVICE / HOSTNAME</th>
                <th>CONNECTION</th>
                <th>CURRENT IP ADDRESS</th>
                <th>MAC ADDRESS</th>
                <th>VLAN SEGMENT</th>
                <th>FIREWALL ACCESS</th>
                <th style={{ textAlign: "right" }}>ACTIONS ("START FROM HERE")</th>
              </tr>
            </thead>
            <tbody>
              {filteredDevices.length === 0 ? (
                <tr>
                  <td colSpan={isAdmin ? 8 : 7} style={{ textAlign: "center", padding: "40px 20px", color: "#475569" }}>
                    <div style={{ fontSize: "28px", marginBottom: "8px" }}>
                      {selectedInterface === "wlan0" ? <Wifi size={14} /> : selectedInterface === "eth0" ? <Cable size={14} /> : <Globe size={14} />}
                    </div>
                    <div style={{ fontWeight: "700", color: "#1e293b", fontSize: "14px" }}>
                      {filterTableByInterface && !isAllInterfaces
                        ? `No devices currently recorded on ${selectedInterface === "wlan0" ? "Wi-Fi (wlan0)" : selectedInterface === "eth0" ? "Wired LAN (eth0)" : selectedInterface.toUpperCase()}`
                        : "No devices match the selected filter."}
                    </div>
                    <div style={{ fontSize: "12px", color: "#64748b", marginTop: "6px", marginBottom: "16px" }}>
                      {filterTableByInterface && !isAllInterfaces
                        ? `The network sweep for ${selectedInterface} has not discovered devices yet. Click below to scan this interface now, or view all discovered devices.`
                        : "Click below to scan and discover live machines on the subnet."}
                    </div>
                    <div style={{ display: "inline-flex", gap: "10px", alignItems: "center", flexWrap: "wrap", justifyContent: "center" }}>
                      <button
                        type="button"
                        className="primary-button"
                        onClick={() => scanAllLanDevices(detectedSubnet, selectedInterface || "all")}
                        disabled={lanDevicesScanning}
                      >
                        {lanDevicesScanning ? "Scanning..." : `Scan ${selectedInterface === "all" ? "All Interfaces" : selectedInterface.toUpperCase()} Now`}
                      </button>
                      {(filterTableByInterface || !isAllInterfaces) && (
                        <button
                          type="button"
                          className="secondary-button"
                          onClick={() => {
                            setFilterTableByInterface(false);
                            handleSelectInterface("all");
                          }}
                        >
                          <Globe size={13} style={{ marginRight: "4px" }} /> Show All {interfaceDevices.length} Discovered Devices
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                filteredDevices.map((device) => {
                  const hasIpChange = ipChangedDeviceIds.has(device.id);
                  const isAllowed = device.enforcement_status === "allowed";
                  const schedule = accessSchedules[device.id]?.[0];
                  const hasIpConflict = conflictedDeviceIds.has(device.id);
                  const otherConflictedDevs = hasIpConflict
                    ? (duplicateIpMap.get((device.ip_address || "").trim()) || []).filter((d) => d.id !== device.id)
                    : [];

                  return (
                    <React.Fragment key={device.id}>
                    <tr
                      id={`device-row-${device.id}`}
                      style={
                        hasIpConflict
                          ? { background: "rgba(239, 68, 68, 0.08)", borderLeft: "4px solid #ef4444" }
                          : highlightedDeviceId === device.id || hasIpChange
                          ? { background: "rgba(59, 130, 246, 0.08)" }
                          : selectedDeviceIds.has(device.id)
                          ? { background: "rgba(37, 99, 235, 0.06)" }
                          : {}
                      }
                    >
                      {isAdmin && (
                        <td style={{ textAlign: "center", width: "36px" }}>
                          <input
                            type="checkbox"
                            checked={selectedDeviceIds.has(device.id)}
                            onChange={() => {
                              const next = new Set(selectedDeviceIds);
                              if (next.has(device.id)) next.delete(device.id);
                              else next.add(device.id);
                              setSelectedDeviceIds(next);
                            }}
                            title={`Select ${device.hostname || device.ip_address || device.mac_address}`}
                            style={{ cursor: "pointer", width: "15px", height: "15px", accentColor: "#2563eb" }}
                          />
                        </td>
                      )}
                      {/* DEVICE / HOSTNAME */}
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <span style={{ fontSize: "20px" }}>
                            {getDeviceIcon(device.device_type)}
                          </span>
                          <div>
                            <div style={{ fontWeight: "700", color: "#0f172a" }}>
                              {device.hostname || `Device #${device.id}`}
                            </div>
                            <div style={{ display: "flex", gap: "6px", marginTop: "3px", flexWrap: "wrap", alignItems: "center" }}>
                              {device.vendor && (
                                <span
                                  style={{
                                    fontSize: "10px",
                                    padding: "1px 6px",
                                    borderRadius: "4px",
                                    background: "#f8fafc",
                                    color: "#334155",
                                    fontWeight: "600",
                                  }}
                                >
                                  {device.vendor}
                                </span>
                              )}
                              <DeviceInterfaceBadge device={device} compact={true} />
                              <span
                                style={{
                                  fontSize: "10px",
                                  padding: "1px 6px",
                                  borderRadius: "4px",
                                  background:
                                    device.approval_status === "approved"
                                      ? "rgba(16, 185, 129, 0.2)"
                                      : "rgba(245, 158, 11, 0.2)",
                                  color:
                                    device.approval_status === "approved"
                                      ? "#34d399"
                                      : "#d97706",
                                  fontWeight: "600",
                                }}
                              >
                                {device.approval_status?.toUpperCase()}
                              </span>
                              {hasIpConflict && (
                                <span
                                  style={{
                                    fontSize: "10px",
                                    padding: "1px 6px",
                                    borderRadius: "4px",
                                    background: "#fee2e2",
                                    color: "#b91c1c",
                                    border: "1px solid #f87171",
                                    fontWeight: "800",
                                  }}
                                  title={`IP Collision: Duplicated with ${otherConflictedDevs.map(d => `${d.hostname || 'Device'} (${d.mac_address})`).join(', ')}`}
                                >
                                  <AlertTriangle size={12} style={{ marginRight: "4px" }} /> IP CONFLICT
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* CONNECTION */}
                      <td>
                        {isDeviceActuallyOnline(device) ? (
                          <div style={{ display: "inline-flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" }}>
                            <span
                              className="status-badge allowed"
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "5px",
                                fontSize: "11px",
                                fontWeight: "700",
                                padding: "2px 8px",
                              }}
                            >
                              <span className="status-dot online" /> ONLINE ({getDeviceInternetStatus(device).isWireless ? "Wi-Fi" : "Wired"})
                            </span>
                            {!isTypeAndVlanMatching(device) && device.vlan_id !== 90 && device.enforcement_status !== "quarantined" && device.access_decision !== "quarantine" && (
                              <div style={{ display: "inline-flex", alignItems: "center", gap: "4px", marginTop: "2px" }}>
                                <span
                                  className="status-badge warning"
                                  style={{
                                    fontSize: "10px",
                                    padding: "1px 6px",
                                    background: "rgba(245, 158, 11, 0.15)",
                                    color: "#b45309",
                                    border: "1px solid #f59e0b",
                                    fontWeight: "700",
                                  }}
                                  title={`Device type '${device.device_type}' requires VLAN ${getExpectedVlanForType(device.device_type)}, but assigned VLAN is ${device.vlan_id || 90}.`}
                                >
                                  <AlertTriangle size={12} style={{ marginRight: "4px" }} /> VLAN Mismatch (VLAN {device.vlan_id})
                                </span>
                                {isAdmin && (
                                  <button
                                    type="button"
                                    className="primary-button small"
                                    style={{
                                      fontSize: "10px",
                                      padding: "1px 5px",
                                      background: "#f59e0b",
                                      borderColor: "#d97706",
                                      cursor: "pointer",
                                    }}
                                    onClick={() => deviceAction(device.id, "vlan", getExpectedVlanForType(device.device_type))}
                                    title={`Synchronize device to VLAN ${getExpectedVlanForType(device.device_type)}`}
                                  >
                                    <RefreshCw size={11} style={{ marginRight: "3px" }} /> Sync
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        ) : (
                          <div style={{ display: "inline-flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" }}>
                            <span
                              className="status-badge blocked"
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "5px",
                                fontSize: "11px",
                                fontWeight: "700",
                                padding: "2px 8px",
                              }}
                            >
                              <span className="status-dot offline" /> OFFLINE ({getDeviceInternetStatus(device).isWireless ? "Wi-Fi Disconnected" : "Cable Disconnected"})
                            </span>
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{
                                fontSize: "11px",
                                padding: "2px 8px",
                                color: "#b91c1c",
                                borderColor: "#fca5a5",
                                background: "#fef2f2",
                                fontWeight: "700",
                                cursor: "pointer",
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "3px",
                              }}
                              onClick={() => handleRunTroubleshoot(device)}
                              title="Run multi-layer root-cause diagnostics"
                            >
                              <Stethoscope size={11} style={{ marginRight: "3px" }} /> Diagnose
                            </button>
                          </div>
                        )}
                      </td>

                      {/* CURRENT IP ADDRESS */}
                      <td>
                        <div>
                          <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                            <span
                              style={{
                                fontSize: "14px",
                                fontWeight: "700",
                                fontFamily: "var(--font-mono)",
                                color: hasIpConflict ? "#dc2626" : "#2563eb",
                              }}
                            >
                              {device.ip_address || "No IP Assigned"}
                            </span>
                            {hasIpConflict && (
                              <span
                                style={{
                                  fontSize: "10px",
                                  padding: "2px 6px",
                                  borderRadius: "4px",
                                  background: "#fee2e2",
                                  color: "#b91c1c",
                                  border: "1px solid #f87171",
                                  fontWeight: "800",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "3px",
                                }}
                                title={`IP Conflict! Duplicated with ${otherConflictedDevs.map(d => `${d.hostname || 'Device'} (${d.mac_address})`).join(', ')}`}
                              >
                                <AlertTriangle size={12} style={{ marginRight: "4px" }} /> DUPLICATE IP
                              </span>
                            )}
                            <select
                              value={device.ip_assignment || "dhcp"}
                              onChange={(e) =>
                                deviceAction(device.id, "ip-assignment", e.target.value)
                              }
                              disabled={!isAdmin || actionLoading === `ip-assignment-${device.id}`}
                              title="IP Assignment mode: DHCP devices are re-quarantined as new machines on IP change; Static devices alert on mismatch"
                              style={{
                                fontSize: "10px",
                                padding: "1px 5px",
                                borderRadius: "4px",
                                background: (device.ip_assignment || "dhcp") === "static" ? "rgba(99, 102, 241, 0.15)" : "#f1f5f9",
                                color: (device.ip_assignment || "dhcp") === "static" ? "#4f46e5" : "#475569",
                                border: (device.ip_assignment || "dhcp") === "static" ? "1px solid rgba(99, 102, 241, 0.4)" : "1px solid #cbd5e1",
                                fontWeight: "700",
                                cursor: "pointer",
                              }}
                            >
                              <option value="dhcp">DHCP</option>
                              <option value="static">STATIC</option>
                            </select>
                          </div>
                          {hasIpConflict && (
                            <div
                              style={{
                                fontSize: "11px",
                                color: "#b91c1c",
                                fontWeight: "700",
                                marginTop: "3px",
                                display: "flex",
                                alignItems: "center",
                                gap: "4px",
                              }}
                            >
                              <Zap size={13} color="#f59e0b" />
                              <span>
                                In conflict with:{" "}
                                {otherConflictedDevs
                                  .map((d) => d.hostname || d.mac_address)
                                  .join(", ")}
                              </span>
                            </div>
                          )}
                          {hasIpChange && (() => {
                            const ipInfo = latestIpChangeByDeviceId.get(device.id);
                            const devName = device.hostname || device.mac_address || "Device";
                            const labelText =
                              ipInfo?.oldIp && ipInfo?.newIp
                                ? `Device ${devName} changed its IP from ${ipInfo.oldIp} to ${ipInfo.newIp} — therefore treated as a completely new device`
                                : "IP changed — treated as a completely new device";
                            return (
                              <div
                                style={{
                                  fontSize: "11px",
                                  color: "#d97706",
                                  fontWeight: "700",
                                  marginTop: "3px",
                                  display: "inline-flex",
                                  alignItems: "flex-start",
                                  gap: "4px",
                                  lineHeight: 1.35,
                                  maxWidth: "290px",
                                }}
                                title={ipInfo?.message || labelText}
                              >
                                <RefreshCw size={12} style={{ marginTop: "2px", flexShrink: 0 }} />
                                <span>{labelText}</span>
                              </div>
                            );
                          })()}
                        </div>
                      </td>

                      {/* MAC ADDRESS */}
                      <td>
                        <span
                          style={{
                            fontFamily: "var(--font-mono)",
                            fontSize: "12px",
                            color: "#475569",
                          }}
                        >
                          {device.mac_address}
                        </span>
                      </td>

                      {/* VLAN SEGMENT */}
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                          <select
                            value={device.vlan_id || 90}
                            onChange={(e) => {
                              if (e.target.value === "auto") {
                                deviceAction(device.id, "automate-vlan");
                              } else {
                                deviceAction(device.id, "vlan", e.target.value);
                              }
                            }}
                            disabled={actionLoading === `vlan-${device.id}` || actionLoading === `automate-vlan-${device.id}`}
                            style={{
                              background: "#ffffff",
                              color: device.vlan_id === 90 ? "#dc2626" : "#2563eb",
                              border:
                                device.vlan_id === 90
                                  ? "1px solid rgba(239, 68, 68, 0.4)"
                                  : "1px solid #cbd5e1",
                              borderRadius: "5px",
                              padding: "4px 8px",
                              fontSize: "12px",
                              fontWeight: "600",
                              cursor: "pointer",
                            }}
                            title="Select Auto VLAN or specific VLAN segment"
                          >
                            <option value="auto">Auto VLAN (Detect)</option>
                            <option value={10}>VLAN 10 (IP Phones)</option>
                            <option value={20}>VLAN 20 (Workstations)</option>
                            <option value={30}>VLAN 30 (CCTV)</option>
                            <option value={40}>VLAN 40 (Printers)</option>
                            <option value={50}>VLAN 50 (Servers)</option>
                            <option value={60}>VLAN 60 (Access Points)</option>
                            <option value={90}>VLAN 90 (Quarantine)</option>
                          </select>
                          <button
                            type="button"
                            className="secondary-button small"
                            title={`Auto-detect VLAN by MAC (${device.mac_address}) & vendor (${device.vendor || "Generic"})`}
                            disabled={actionLoading === `automate-vlan-${device.id}`}
                            onClick={() => deviceAction(device.id, "automate-vlan")}
                            style={{
                              padding: "3px 6px",
                              fontSize: "11px",
                              fontWeight: "700",
                              background: "#2563eb",
                              color: "#fff",
                              borderRadius: "5px",
                              border: "1px solid #1d4ed8",
                              cursor: "pointer",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {actionLoading === `automate-vlan-${device.id}` ? <RefreshCw size={12} className="spin" /> : <Zap size={12} />}
                            {actionLoading === `automate-vlan-${device.id}` ? "Auto..." : "Auto"}
                          </button>
                        </div>
                      </td>

                      {/* FIREWALL ACCESS */}
                      <td>
                        {(() => {
                          const istat = getDeviceInternetStatus(device);
                          if (isAllowed && !istat.hasNoInternet) {
                            return (
                              <div>
                                <span
                                  style={{
                                    color: "#10b981",
                                    fontWeight: "700",
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: "6px",
                                    fontSize: "12px",
                                  }}
                                >
                                  <span className="status-dot online" /> {istat.statusIcon} {isDeviceScheduledForAccess(device) ? "Allowed (Scheduled)" : "Allowed"}
                                </span>
                                <div
                                  style={{
                                    fontSize: "11px",
                                    color: "#64748b",
                                    marginTop: "2px",
                                  }}
                                >
                                  Firewall: Active Traffic ({istat.ifaceLabel})
                                </div>
                              </div>
                            );
                          }
                          return (
                            <div>
                              <span
                                style={{
                                  color: istat.badgeColor,
                                  fontWeight: "700",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "6px",
                                  fontSize: "12px",
                                }}
                                title={istat.reason}
                              >
                                <span className="status-dot offline" /> {istat.statusIcon} {isDeviceScheduledForAccess(device) ? "Quarantined (Scheduled)" : `No Internet (${istat.shortReason})`}
                              </span>
                              <div
                                style={{
                                  fontSize: "11px",
                                  color: istat.badgeColor,
                                  marginTop: "2px",
                                  fontWeight: "600",
                                }}
                              >
                                Firewall: Blocked / {istat.shortReason}
                              </div>
                            </div>
                          );
                        })()}
                        {schedule && schedule.is_active && (
                            <div
                              style={{
                                fontSize: "11px",
                                color: "#a855f7",
                                marginTop: "1px",
                                fontWeight: "600",
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "3px",
                              }}
                            >
                              <Clock size={11} /> {schedule.start_time} - {schedule.end_time}
                            </div>
                          )}
                      </td>

                      {/* ACTIONS */}
                      <td style={{ textAlign: "right" }}>
                        <div
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "6px",
                            flexWrap: "wrap",
                            justifyContent: "flex-end",
                          }}
                        >
                          {/* 1. IF PENDING: SHOW APPROVE (PRIMARY), SCHEDULE, REJECT */}
                          {device.approval_status === "pending" ? (
                            <>
                              <button
                                className="primary-button small"
                                type="button"
                                onClick={() =>
                                  deviceAction(device.id, "approve")
                                }
                                disabled={
                                  actionLoading === `approve-${device.id}`
                                }
                                style={{
                                  background: "#2563eb",
                                  borderColor: "#1d4ed8",
                                  fontWeight: "700",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "4px",
                                }}
                                title="Approve device into its functional VLAN (Internet remains blocked until explicitly allowed)"
                              >
                                {actionLoading === `approve-${device.id}` ? (
                                  "Approving..."
                                ) : (
                                  <>
                                    <Check size={13} /> Approve
                                  </>
                                )}
                              </button>

                              <button
                                className="secondary-button small"
                                type="button"
                                style={
                                  scheduleForm.device_id === device.id
                                    ? { background: "rgba(59, 130, 246, 0.25)", borderColor: "#3b82f6", color: "#2563eb", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "4px" }
                                    : { display: "inline-flex", alignItems: "center", gap: "4px" }
                                }
                                onClick={() => openScheduleModal(device)}
                                title="Schedule access instead of approving immediately"
                              >
                                {scheduleForm.device_id === device.id ? (
                                  <>
                                    <X size={13} /> Close Schedule
                                  </>
                                ) : (
                                  <>
                                    <Clock size={13} /> Schedule
                                  </>
                                )}
                              </button>

                              <button
                                className="secondary-button small"
                                type="button"
                                onClick={() =>
                                  deviceAction(device.id, "reject")
                                }
                                disabled={
                                  actionLoading === `reject-${device.id}`
                                }
                                style={{
                                  color: "#dc2626",
                                  borderColor: "rgba(239, 68, 68, 0.4)",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "4px",
                                }}
                                title="Reject this device"
                              >
                                {actionLoading === `reject-${device.id}` ? (
                                  "Rejecting..."
                                ) : (
                                  <>
                                    <XCircle size={13} /> Reject
                                  </>
                                )}
                              </button>
                            </>
                          ) : (
                            <>
                              {/* 2. IF APPROVED / ACTIVE: INTERNET AUTHORIZATION & ISOLATION */}
                              {device.enforcement_status === "isolated" ? (
                                <button
                                  className="primary-button small"
                                  type="button"
                                  style={{
                                    backgroundColor: "#7e22ce",
                                    borderColor: "#a855f7",
                                    fontWeight: "600",
                                    display: "inline-flex",
                                    alignItems: "center",
                                    gap: "4px",
                                  }}
                                  onClick={() =>
                                    deviceAction(device.id, "unisolate")
                                  }
                                  disabled={
                                    actionLoading === `unisolate-${device.id}`
                                  }
                                  title="Release device from isolation and restore operational VLAN"
                                >
                                  {actionLoading === `unisolate-${device.id}` ? (
                                    "Releasing..."
                                  ) : (
                                    <>
                                      <Unlock size={13} /> Release
                                    </>
                                  )}
                                </button>
                              ) : isAllowed ? (
                                <>
                                  <button
                                    className="danger-button small"
                                    type="button"
                                    onClick={() =>
                                      deviceAction(device.id, "block")
                                    }
                                    disabled={
                                      actionLoading === `block-${device.id}` ||
                                      actionLoading === `disallow-${device.id}`
                                    }
                                    style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                                    title="Block Internet access on Firewall"
                                  >
                                    {actionLoading === `block-${device.id}` ||
                                    actionLoading === `disallow-${device.id}` ? (
                                      "Blocking..."
                                    ) : (
                                      <>
                                        <Ban size={13} /> Block Internet
                                      </>
                                    )}
                                  </button>

                                  <button
                                    className="secondary-button small"
                                    type="button"
                                    style={{
                                      borderColor: "#a855f7",
                                      color: "#7e22ce",
                                      background: "rgba(147, 51, 234, 0.15)",
                                      fontWeight: "600",
                                      display: "inline-flex",
                                      alignItems: "center",
                                      gap: "4px",
                                    }}
                                    onClick={() =>
                                      deviceAction(device.id, "isolate")
                                    }
                                    disabled={
                                      actionLoading === `isolate-${device.id}`
                                    }
                                    title="Isolate device to Quarantine VLAN 90 and block network/Internet"
                                  >
                                    {actionLoading === `isolate-${device.id}` ? (
                                      "Isolating..."
                                    ) : (
                                      <>
                                        <Lock size={13} /> Isolate
                                      </>
                                    )}
                                  </button>
                                </>
                              ) : (
                                <>
                                  <button
                                    className="primary-button small"
                                    type="button"
                                    onClick={() =>
                                      deviceAction(device.id, "allow")
                                    }
                                    disabled={
                                      actionLoading === `allow-${device.id}`
                                    }
                                    style={{
                                      background: "#10b981",
                                      borderColor: "#10b981",
                                      fontWeight: "700",
                                      display: "inline-flex",
                                      alignItems: "center",
                                      gap: "4px",
                                    }}
                                    title="Device is approved. Click to authorize Internet access on Firewall"
                                  >
                                    {actionLoading === `allow-${device.id}` ? (
                                      "Allowing..."
                                    ) : (
                                      <>
                                        <CheckCircle2 size={13} /> Allow Internet
                                      </>
                                    )}
                                  </button>

                                  <button
                                    className="secondary-button small"
                                    type="button"
                                    style={{
                                      borderColor: "#a855f7",
                                      color: "#7e22ce",
                                      background: "rgba(147, 51, 234, 0.15)",
                                      fontWeight: "600",
                                      display: "inline-flex",
                                      alignItems: "center",
                                      gap: "4px",
                                    }}
                                    onClick={() =>
                                      deviceAction(device.id, "isolate")
                                    }
                                    disabled={
                                      actionLoading === `isolate-${device.id}`
                                    }
                                    title="Isolate device to Quarantine VLAN 90 and block network/Internet"
                                  >
                                    {actionLoading === `isolate-${device.id}` ? (
                                      "Isolating..."
                                    ) : (
                                      <>
                                        <Lock size={13} /> Isolate
                                      </>
                                    )}
                                  </button>
                                </>
                              )}

                              {/* SET ACCESS SCHEDULE */}
                              <button
                                className="secondary-button small"
                                type="button"
                                style={
                                  scheduleForm.device_id === device.id
                                    ? { background: "rgba(59, 130, 246, 0.25)", borderColor: "#3b82f6", color: "#2563eb", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "4px" }
                                    : { display: "inline-flex", alignItems: "center", gap: "4px" }
                                }
                                onClick={() => openScheduleModal(device)}
                                title="Set access schedule inline right below this device"
                              >
                                {scheduleForm.device_id === device.id ? (
                                  <>
                                    <X size={13} /> Close Schedule
                                  </>
                                ) : (
                                  <>
                                    <Clock size={13} /> Schedule
                                  </>
                                )}
                              </button>
                            </>
                          )}

                          {/* RESET FOR EXPERIMENT */}
                          <button
                            className="secondary-button small"
                            type="button"
                            onClick={() =>
                              deviceAction(device.id, "reset-experiment")
                            }
                            disabled={
                              actionLoading === `reset-experiment-${device.id}`
                            }
                            style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                            title="Reset this machine to unapproved Quarantine state and trigger the LAN Connection Notification to start the experiment from Step 1"
                          >
                            {actionLoading === `reset-experiment-${device.id}` ? (
                              "..."
                            ) : (
                              <>
                                <RotateCcw size={13} /> Reset
                              </>
                            )}
                          </button>
                        </div>
                      </td>
                    </tr>
                    {renderInlineScheduleRow(device, 7)}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

// ------------------------------------------------------------
// ACCESS CONTROL PAGE
// ------------------------------------------------------------

const AccessPage = () => {
  const accessDevices = siteScopedDevices;
  const totalDevices = accessDevices.length;

  const pendingDevices = accessDevices.filter(
    (device) => device.approval_status === "pending"
  ).length;
  const allowed = accessDevices.filter(
    (device) =>
      device.enforcement_status ===
      "allowed"
  );

  const quarantined = accessDevices.filter(
    (device) =>
      device.enforcement_status !==
      "allowed"
  );

  return (
    <div className="page">

      <div className="page-header">

        <div>

          <div className="page-title">
            Access Control
          </div>

          <div className="page-description">
            Control administrator approval and
            Internet access for LAN devices.
          </div>

        </div>

        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <button
            type="button"
            className="primary-button"
            onClick={automateAllVlans}
            disabled={automatingAllVlans}
            style={{
              background: "#2563eb",
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              fontWeight: "700",
              fontSize: "13px",
              padding: "8px 14px",
              boxShadow: "0 2px 6px rgba(37, 99, 235, 0.3)",
              cursor: automatingAllVlans ? "not-allowed" : "pointer",
            }}
            title="Automatically detect MAC address & vendor for all devices and assign the recommended VLAN segment"
          >
            {automatingAllVlans ? <RefreshCw size={12} className="spin" /> : <Zap size={12} />}
            {automatingAllVlans ? "Auto-Assigning VLANs..." : "Auto VLAN All Devices"}
          </button>
          <button
            className="secondary-button"
            onClick={refreshAll}
            disabled={refreshingAll}
            style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontWeight: "700" }}
          >
            <NetOpsLogo size={18} style={{ animation: refreshingAll ? "spin 1s linear infinite" : "none" }} />
            {refreshingAll ? "Syncing..." : "Refresh"}
          </button>
        </div>

      </div>

      {!isAdmin && (
        <div style={{ background: "rgba(59, 130, 246, 0.12)", border: "1px solid rgba(59, 130, 246, 0.4)", borderRadius: "8px", padding: "10px 16px", marginBottom: "16px", display: "flex", alignItems: "center", gap: "10px", fontSize: "13px", color: "#1d4ed8" }}>
          <Eye size={14} />
          <div><strong>Standard User (Read-Only Access Monitoring):</strong> You have read-only visibility into device access rules and enforcement. Access control changes and schedules require Administrator privileges.</div>
        </div>
      )}


      {/* SUMMARY */}

<div className="report-section">
  <div className="panel-title">
    Device Overview
  </div>
  <div className="panel-subtitle">
    Current LAN device status and access state.
  </div>
</div>      
<div className="report-grid">

        <ReportCard
          title="Allowed"
          value={allowed.length}
          description="Devices currently allowed Internet access."
        />

        <ReportCard
          title="Quarantined"
          value={quarantined.length}
          description="Devices currently blocked from Internet access."
        />

        <ReportCard
          title="Pending"
          value={pendingDevices}
          description="Devices awaiting administrator approval."
        />

        <ReportCard
          title="Total Devices"
          value={totalDevices}
          description="Devices detected by NETOPS."
        />

      </div>


      {/* ACCESS TABLE */}

      <div className="panel">

        <div className="panel-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>

          <div>

            <div className="panel-title">
              Internet Access Control
            </div>

            <div className="panel-subtitle">
              Approval and Internet enforcement are controlled separately ({selectedNetwork === "current" ? (detectedSubnet || activeNetworkDetails?.default_network || "Current Network") : selectedNetwork}). Auto VLAN detects vendor &amp; MAC to assign optimal network segments.
            </div>

          </div>

          <button
            type="button"
            className="primary-button small"
            onClick={automateAllVlans}
            disabled={automatingAllVlans}
            style={{
              background: "#059669",
              borderColor: "#047857",
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              fontWeight: "700",
              fontSize: "12px",
              padding: "6px 12px",
              cursor: automatingAllVlans ? "not-allowed" : "pointer",
            }}
            title="Auto-detect vendor & MAC for all devices to assign correct VLANs"
          >
            {automatingAllVlans ? <RefreshCw size={12} className="spin" /> : <Zap size={12} />}
            {automatingAllVlans ? "Auto-Assigning..." : <><Zap size={13} style={{ marginRight: "4px" }} /> Auto VLAN (All Devices)</>}
          </button>

        </div>

        {renderBulkActionBar({ margin: "12px 16px" })}

        <div className="table-container">

          <table className="data-table">

            <thead>

              <tr>
                {isAdmin && (
                  <th style={{ width: "36px", textAlign: "center" }}>
                    <input
                      type="checkbox"
                      checked={
                        accessDevices.length > 0 &&
                        accessDevices.every((d) => selectedDeviceIds.has(d.id))
                      }
                      onChange={() => {
                        const allSelected =
                          accessDevices.length > 0 &&
                          accessDevices.every((d) => selectedDeviceIds.has(d.id));
                        const next = new Set(selectedDeviceIds);
                        if (allSelected) {
                          accessDevices.forEach((d) => next.delete(d.id));
                        } else {
                          accessDevices.forEach((d) => next.add(d.id));
                        }
                        setSelectedDeviceIds(next);
                      }}
                      title="Select / Deselect all devices in this network"
                      style={{ cursor: "pointer", width: "15px", height: "15px", accentColor: "#2563eb" }}
                    />
                  </th>
                )}
                <th>DEVICE</th>
                <th>TYPE</th>
                <th>VLAN</th>
                <th>APPROVAL</th>
                <th>AUTHORIZATION</th>
                <th>ACCESS</th>
                <th>ACTION</th>
              </tr>

            </thead>


            <tbody>

              {accessDevices.length === 0 ? (

                <tr>

                  <td colSpan={isAdmin ? "9" : "8"}>

                    <div className="empty-state">
                      No devices found on {selectedNetwork === "current" ? (detectedSubnet || activeNetworkDetails?.default_network || "the current network") : selectedNetwork}.
                    </div>

                  </td>

                </tr>

              ) : (

                accessDevices.map((device) => (

                  <tr
                    key={device.id}
                    style={selectedDeviceIds.has(device.id) ? { background: "rgba(37, 99, 235, 0.06)" } : {}}
                  >

                    {isAdmin && (
                      <td style={{ textAlign: "center", width: "36px" }}>
                        <input
                          type="checkbox"
                          checked={selectedDeviceIds.has(device.id)}
                          onChange={() => {
                            const next = new Set(selectedDeviceIds);
                            if (next.has(device.id)) next.delete(device.id);
                            else next.add(device.id);
                            setSelectedDeviceIds(next);
                          }}
                          title={`Select ${device.hostname || device.ip_address || device.mac_address}`}
                          style={{ cursor: "pointer", width: "15px", height: "15px", accentColor: "#2563eb" }}
                        />
                      </td>
                    )}

                    <td>

                      <div className="device-primary">

                        {getDeviceIcon(device.device_type, 15)}{" "}

                        {device.hostname || "Unknown Device"}

                      </div>

                      <div className="device-secondary">
                        {device.ip_address || "No IP"} • <code style={{ fontSize: "11px" }}>{device.mac_address}</code>
                      </div>

                      {device.vendor && (
                        <div style={{ fontSize: "11px", color: "#64748b", marginTop: "2px" }}>
                          <Building2 size={12} style={{ marginRight: "4px" }} /> Vendor: <strong>{device.vendor}</strong>
                        </div>
                      )}

                    </td>


                    <td>

                      <TypeBadge
                        type={
                          device.device_type
                        }
                      />

                    </td>


                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                        <select
                          value={device.vlan_id || 90}
                          disabled={
                            actionLoading === `vlan-${device.id}` ||
                            actionLoading === `automate-vlan-${device.id}`
                          }
                          onChange={(event) => {
                            if (event.target.value === "auto") {
                              deviceAction(device.id, "automate-vlan");
                            } else {
                              deviceAction(
                                device.id,
                                "vlan",
                                event.target.value
                              );
                            }
                          }}
                          style={{
                            padding: "4px 8px",
                            borderRadius: "6px",
                            border:
                              device.vlan_id === 90 || !device.vlan_id
                                ? "1px solid #ef4444"
                                : "1px solid #3b82f6",
                            background:
                              device.vlan_id === 90 || !device.vlan_id
                                ? "#450a0a"
                                : "#f1f5f9",
                            color:
                              device.vlan_id === 90 || !device.vlan_id
                                ? "#fca5a5"
                                : "#1e40af",
                            fontWeight: "600",
                            cursor: "pointer",
                            fontSize: "12px",
                          }}
                          title="Change VLAN: Select Auto VLAN to detect by MAC and vendor"
                        >
                          <option value="auto">Auto VLAN (by Vendor/MAC)</option>
                          <option value="10">VLAN 10 (VoIP / Phone)</option>
                          <option value="20">VLAN 20 (Workstation / PC)</option>
                          <option value="30">VLAN 30 (CCTV Camera)</option>
                          <option value="40">VLAN 40 (Printer)</option>
                          <option value="50">VLAN 50 (Server / Infra)</option>
                          <option value="60">VLAN 60 (Access Point)</option>
                          <option value="90">VLAN 90 (Quarantine)</option>
                        </select>

                        <button
                          type="button"
                          className="secondary-button small"
                          title={`Auto-assign VLAN based on MAC (${device.mac_address}) & vendor (${device.vendor || "Generic"})`}
                          disabled={
                            actionLoading === `automate-vlan-${device.id}` ||
                            actionLoading === `vlan-${device.id}`
                          }
                          onClick={() => deviceAction(device.id, "automate-vlan")}
                          style={{
                            padding: "3px 8px",
                            fontSize: "11px",
                            fontWeight: "700",
                            background: "#2563eb",
                            color: "#ffffff",
                            borderColor: "#1d4ed8",
                            borderRadius: "6px",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "3px",
                            cursor: "pointer",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {actionLoading === `automate-vlan-${device.id}` ? <RefreshCw size={12} className="spin" /> : <Zap size={12} />}
                          {actionLoading === `automate-vlan-${device.id}` ? "Assigning..." : "Auto VLAN"}
                        </button>
                      </div>
                    </td>


                    <td>

                      {device.approval_status ===
                      "approved" ? (

                        <span className="status-badge allowed">
                          Approved
                        </span>

                      ) : device.approval_status ===
                        "rejected" ? (

                        <span className="status-badge blocked">
                          Rejected
                        </span>

                      ) : (

                        <span className="status-badge pending">
                          Pending
                        </span>

                      )}

                    </td>


                    <td>

                      {device.enforcement_status ===
                      "allowed" ? (

                        <span className="status-badge allowed">
                          {isDeviceScheduledForAccess(device) ? "Internet Allowed (Scheduled)" : "Internet Allowed"}
                        </span>

                      ) : (

                        <span className="status-badge blocked">
                          {isDeviceScheduledForAccess(device) ? "Quarantined (Scheduled)" : "Quarantined"}
                        </span>

                      )}

                    </td>


                    <td>

                      <div
                        style={{
                          display: "flex",
                          gap: "6px",
                          flexWrap: "wrap",
                        }}
                      >

                        {device.approval_status !==
                          "approved" && (

                          <button
                            className="primary-button small"
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "approve"
                              )
                            }
                          >
                            Approve
                          </button>

                        )}


                        {device.approval_status ===
                          "approved" &&
                          device.enforcement_status !==
                            "allowed" && (

                          <button
                            className="primary-button small"
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "allow"
                              )
                            }
                          >
                            Allow Internet
                          </button>

                        )}


                        {device.approval_status ===
                          "approved" &&
                          device.enforcement_status ===
                            "allowed" && (

                          <button
                            className="secondary-button small"
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "block"
                              )
                            }
                          >
                            <Ban size={12} style={{ marginRight: "4px" }} /> Block Internet
                          </button>

                        )}


                        {device.approval_status !==
                          "rejected" && (

                          <button
                            className="secondary-button small"
                            onClick={() =>
                              deviceAction(
                                device.id,
                                "reject"
                              )
                            }
                          >
                            Reject
                          </button>

                        )}

                      </div>

                    </td>

                  </tr>

                ))

              )}

            </tbody>

          </table>

        </div>

      </div>

    </div>
  );
};
  // ------------------------------------------------------------
  // VLAN PAGE
  // ------------------------------------------------------------
                 

  const VLANPage = () => {
    const vlanDevices =
      vlanFilter === "all"
        ? devices
        : devices.filter(
            (device) =>
              String(
                device.vlan_id
              ) === String(vlanFilter)
          );

    const vlan10 = devices.filter(
      (device) => device.vlan_id === 10
    );

    const vlan20 = devices.filter(
      (device) => device.vlan_id === 20
    );

    const vlan30 = devices.filter(
      (device) => device.vlan_id === 30
    );

    const vlan40 = devices.filter(
      (device) => device.vlan_id === 40
    );

    const vlan50 = devices.filter(
      (device) => device.vlan_id === 50
    );

    const vlan60 = devices.filter(
      (device) => device.vlan_id === 60
    );

    const vlan90 = devices.filter(
      (device) => device.vlan_id === 90
    );

    return (
      <div className="page">
        <div className="page-header">
          <div>
            <div className="page-title">
              VLAN Automation
            </div>

            <div className="page-description">
              Centralized device segmentation
              and simulated switch configuration.
            </div>
          </div>
        </div>

        <div className="vlan-card-grid">
          <VLANCard
            vlan="10"
            name="IP Phones"
            description="VoIP telephony and IP phone handsets"
            devices={vlan10}
            selected={
              vlanFilter === "10"
            }
            onClick={() =>
              setVlanFilter("10")
            }
          />

          <VLANCard
            vlan="20"
            name="Computers"
            description="LAN computers and workstations"
            devices={vlan20}
            selected={
              vlanFilter === "20"
            }
            onClick={() =>
              setVlanFilter("20")
            }
          />

          <VLANCard
            vlan="30"
            name="CCTV"
            description="Cameras and surveillance equipment"
            devices={vlan30}
            selected={
              vlanFilter === "30"
            }
            onClick={() =>
              setVlanFilter("30")
            }
          />

          <VLANCard
            vlan="40"
            name="Printers"
            description="Network printing devices"
            devices={vlan40}
            selected={
              vlanFilter === "40"
            }
            onClick={() =>
              setVlanFilter("40")
            }
          />

          <VLANCard
            vlan="50"
            name="Servers"
            description="Core infrastructure and servers"
            devices={vlan50}
            selected={
              vlanFilter === "50"
            }
            onClick={() =>
              setVlanFilter("50")
            }
          />

          <VLANCard
            vlan="60"
            name="Access Points"
            description="Wireless access points and APs"
            devices={vlan60}
            selected={
              vlanFilter === "60"
            }
            onClick={() =>
              setVlanFilter("60")
            }
          />

          <VLANCard
            vlan="90"
            name="Quarantine"
            description="Unknown or restricted devices"
            devices={vlan90}
            selected={
              vlanFilter === "90"
            }
            quarantine
            onClick={() =>
              setVlanFilter("90")
            }
          />
        </div>

        <FilterBar
          label={
            vlanFilter === "all"
              ? "All VLAN Devices"
              : `VLAN ${vlanFilter} Devices`
          }
          count={vlanDevices.length}
          active={vlanFilter !== "all"}
          clear={() =>
            setVlanFilter("all")
          }
        />

        <div className="panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">
                VLAN Assignment
              </div>

              <div className="panel-subtitle">
                Current device-to-VLAN mapping
              </div>
            </div>

            <div className="settings-status">
              <span className="status-dot online" />
              Policy Active
            </div>
          </div>

          <div className="table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>DEVICE</th>
                  <th>TYPE</th>
                  <th>VLAN</th>
                  <th>SWITCH</th>
                  <th>PORT</th>
                  <th>AUTOMATION</th>
                </tr>
              </thead>

              <tbody>
                {vlanDevices.length === 0 ? (
                  <tr>
                    <td colSpan="6">
                      <div className="empty-state">
                        No devices found.
                      </div>
                    </td>
                  </tr>
                ) : (
                  vlanDevices.map(
                    (device) => (
                      <tr key={device.id}>
                        <td>
                          <div className="device-primary">
                            {device.hostname ||
                              "Unknown Device"}
                          </div>

                          <div className="device-secondary">
                            {device.ip_address ||
                              "-"}
                          </div>
                        </td>

                        <td>
                          <TypeBadge
                            type={
                              device.device_type
                            }
                          />
                          {!isTypeAndVlanMatching(device) && (
                            <div style={{ marginTop: "4px" }}>
                              <span style={{ fontSize: "10px", color: "#b45309", background: "rgba(245, 158, 11, 0.15)", border: "1px solid #f59e0b", padding: "1px 6px", borderRadius: "4px", fontWeight: "700", display: "inline-block" }}>
                                <AlertTriangle size={12} style={{ marginRight: "4px" }} /> Requires VLAN {getExpectedVlanForType(device.device_type)} to connect
                              </span>
                            </div>
                          )}
                        </td>

                        <td>
                          <select
                            value={device.vlan_id || 90}
                            disabled={
                              actionLoading === `vlan-${device.id}` ||
                              actionLoading === `automate-vlan-${device.id}`
                            }
                            onChange={(event) => {
                              if (event.target.value === "auto") {
                                deviceAction(device.id, "automate-vlan");
                              } else {
                                deviceAction(
                                  device.id,
                                  "vlan",
                                  event.target.value
                                );
                              }
                            }}
                            style={{
                              padding: "4px 8px",
                              borderRadius: "6px",
                              border:
                                device.vlan_id === 90 || !device.vlan_id
                                  ? "1px solid #ef4444"
                                  : "1px solid #3b82f6",
                              background:
                                device.vlan_id === 90 || !device.vlan_id
                                  ? "#450a0a"
                                  : "#f1f5f9",
                              color:
                                device.vlan_id === 90 || !device.vlan_id
                                  ? "#fca5a5"
                                  : "#93c5fd",
                              fontWeight: "600",
                              cursor: "pointer",
                            }}
                            title="Change VLAN. Selecting VLAN 90 immediately disconnects internet access."
                          >
                            <option value="auto">Auto VLAN (Detect by Vendor/MAC)</option>
                            <option value="10">VLAN 10 (IP Phones)</option>
                            <option value="20">VLAN 20 (Computers)</option>
                            <option value="30">VLAN 30 (CCTV)</option>
                            <option value="40">VLAN 40 (Printers)</option>
                            <option value="50">VLAN 50 (Servers)</option>
                            <option value="60">VLAN 60 (Access Points)</option>
                            <option value="90">VLAN 90 (Quarantine)</option>
                          </select>
                        </td>

                        <td>
                          {device.switch_name ||
                            "Not identified"}
                        </td>

                        <td>
                          {device.switch_port ||
                            "Not identified"}
                        </td>

                        <td>
                          <div style={{ display: "flex", gap: "6px" }}>
                            <button
                              className="primary-button small"
                              disabled={
                                actionLoading ===
                                `automate-vlan-${device.id}`
                              }
                              onClick={() =>
                                deviceAction(
                                  device.id,
                                  "automate-vlan"
                                )
                              }
                            >
                              {actionLoading ===
                              `automate-vlan-${device.id}`
                                ? "Running..."
                                : "Auto VLAN"}
                            </button>
                            {device.vlan_id !== 90 && (
                              <button
                                className="secondary-button small"
                                style={{
                                  backgroundColor: "#7f1d1d",
                                  borderColor: "#ef4444",
                                  color: "#b91c1c",
                                  fontWeight: "600",
                                }}
                                disabled={
                                  actionLoading ===
                                  `vlan-${device.id}`
                                }
                                onClick={() =>
                                  deviceAction(
                                    device.id,
                                    "vlan",
                                    90
                                  )
                                }
                                title="Instantly isolate into Quarantine VLAN 90 & disconnect internet"
                              >
                                <ShieldAlert size={12} style={{ marginRight: "4px" }} /> Quarantine
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    )
                  )
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">
                VLAN Automation Policy
              </div>

              <div className="panel-subtitle">
                Device classification determines
                the target VLAN
              </div>
            </div>
          </div>

          <PolicyRow
            vlan="10"
            name="IP Phones"
            description="VoIP telephony and IP phone handsets"
            count={vlan10.length}
          />

          <PolicyRow
            vlan="20"
            name="Computers"
            description="Approved LAN computers and workstations"
            count={vlan20.length}
          />

          <PolicyRow
            vlan="30"
            name="CCTV"
            description="Cameras and surveillance equipment"
            count={vlan30.length}
          />

          <PolicyRow
            vlan="40"
            name="Printers"
            description="Network printing devices"
            count={vlan40.length}
          />

          <PolicyRow
            vlan="50"
            name="Servers"
            description="Core infrastructure and servers"
            count={vlan50.length}
          />

          <PolicyRow
            vlan="60"
            name="Access Points"
            description="Wireless access points and APs"
            count={vlan60.length}
          />

          <PolicyRow
            vlan="90"
            name="Quarantine"
            description="Unknown, rejected, or restricted devices"
            count={vlan90.length}
            quarantine
          />
        </div>
      </div>
    );
  };

  // ------------------------------------------------------------
  // EVENTS
  // ------------------------------------------------------------

  const EventsPage = () => (
    <div className="page">
      <div className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <div className="page-title" style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <span>Network Events</span>
            <span style={{ fontSize: "11px", background: "#f0fdf4", color: "#166534", border: "1px solid #bbf7d0", padding: "3px 8px", borderRadius: "12px", fontWeight: "700" }}>
              <ShieldCheck size={14} style={{ marginRight: "6px" }} /> Audit Trail Protected (Immutable to Admins)
            </span>
            <span
              onClick={() => { setActivePage("settings"); setActiveTab("notifications"); }}
              style={{
                fontSize: "11px",
                background: notifForm.webhook_enabled ? "#eff6ff" : "#f1f5f9",
                color: notifForm.webhook_enabled ? "#1d4ed8" : "#475569",
                border: `1px solid ${notifForm.webhook_enabled ? "#93c5fd" : "#cbd5e1"}`,
                padding: "3px 8px",
                borderRadius: "12px",
                fontWeight: "700",
                cursor: "pointer",
              }}
              title="Click to manage real-time alert webhooks"
            >
              <Bell size={13} style={{ marginRight: "4px" }} /> {notifForm.webhook_enabled ? `Alerts Active (${(notifForm.webhook_platform || "slack").toUpperCase()})` : "Webhooks: Inactive"}
            </span>
          </div>

          <div className="page-description">
            Forensic audit trail of all device approvals, VLAN changes, quarantine enforcements, and user administrative activity.
          </div>
        </div>

        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          {isSuperAdmin && (
            <button
              type="button"
              className="secondary-button"
              style={{ borderColor: "#ef4444", color: "#dc2626", background: "#fef2f2", fontWeight: "700" }}
              onClick={async () => {
                if (!window.confirm("PERMANENTLY CLEAR AUDIT LOGS?\n\nThis will purge all historical network events and audit logs from the database. This action is irreversible.\n\nAre you sure you want to proceed?")) return;
                try {
                  const res = await fetch(`${API_URL}/events/clear`, {
                    method: "DELETE",
                    headers: getAuthHeaders(),
                  });
                  if (res.ok) {
                    await loadEvents();
                    alert("Audit event logs cleared successfully.");
                  } else {
                    const err = await res.json().catch(() => ({}));
                    alert(err.detail || "Failed to clear audit logs.");
                  }
                } catch (e) {
                  alert("Error: " + e.message);
                }
              }}
            >
              <Trash2 size={12} style={{ marginRight: "4px" }} /> Purge Audit Logs
            </button>
          )}

          <button
            className="secondary-button"
            onClick={refreshAll}
            disabled={refreshingAll}
            style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontWeight: "700" }}
          >
            <NetOpsLogo size={18} style={{ animation: refreshingAll ? "spin 1s linear infinite" : "none" }} />
            {refreshingAll ? "Syncing..." : "Refresh Events"}
          </button>
        </div>
      </div>


<div className="panel">
  <div className="page-description">
    Filter events and choose how many to display per page.
  </div>

  <div className="form-grid">
    <label>
      Event type
      <select
        value={eventTypeFilter}
        onChange={(event) => {
          setEventTypeFilter(event.target.value);
          setEventOffset(0);
        }}
      >
        <option value="all">All event types</option>
        <option value="endpoint_stale">Endpoint stale</option>
        <option value="endpoint_recovered">Endpoint recovered</option>
        <option value="device_detected">Device detected</option>
        <option value="unrecognized_endpoint">Unrecognized endpoint</option>
        <option value="access_enforcement">Access enforcement</option>
        <option value="vlan_automation">VLAN automation</option>
      </select>
    </label>

    <label>
      Events per page
      <select
        value={eventLimit}
        onChange={(event) => {
          setEventLimit(Number(event.target.value));
          setEventOffset(0);
        }}
      >
        <option value={10}>10</option>
        <option value={25}>25</option>
        <option value={50}>50</option>
        <option value={100}>100</option>
        <option value={200}>200</option>
      </select>
    </label>
  </div>

  <div className="button-row">
    <button
      className="secondary-button"
      disabled={eventOffset === 0}
      onClick={() => setEventOffset(Math.max(0, eventOffset - eventLimit))}
    >
      Previous
    </button>

    <button
      className="secondary-button"
      onClick={() => setEventOffset(eventOffset + eventLimit)}
      disabled={events.length < eventLimit}
    >
      Next
    </button>
  </div>
</div>


      <div className="panel">
        {events.length === 0 ? (
          <div className="empty-state">
            No events found.
          </div>
        ) : (
          <div className="event-list large">
            {events.map(
              (event, index) => (
                <EventRow
                  key={
                    event.id ||
                    `${event.event_type}-${index}`
                  }
                  event={event}
                />
              )
            )}
          </div>
        )}
      </div>
    </div>
  );

  // ------------------------------------------------------------
  // REPORTS
  // ------------------------------------------------------------

  const [reportType, setReportType] = useState("network_activity");
  const [reportPeriod, setReportPeriod] = useState("daily");
  const [reportDate, setReportDate] = useState(
    new Date().toISOString().slice(0, 10)
  );
  const [reportStartDate, setReportStartDate] = useState(
  new Date().toISOString().slice(0, 10)
  );
  const [reportEndDate, setReportEndDate] = useState(
  new Date().toISOString().slice(0, 10)
  );
  const [reportStartTime, setReportStartTime] = useState("00:00:00");
  const [reportEndTime, setReportEndTime] = useState("23:59:59");
  const [reportData, setReportData] = useState(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState("");
  const [selectedIsp, setSelectedIsp] = useState("all");
  const [customIspName, setCustomIspName] = useState("");
  const [auditSearchTerm, setAuditSearchTerm] = useState("");
  const [auditCategoryFilter, setAuditCategoryFilter] = useState("all");

  useEffect(() => {
    if (!isSuperAdmin && (reportType === "user_activity" || reportType === "approvals")) {
      setReportType("network_activity");
      setReportData(null);
    }
  }, [isSuperAdmin, reportType]);

  const ReportsPage = () => {
  const enforcedAllowed = devices.filter(
    (device) =>
      device.enforcement_status === "allowed" ||
      device.access_decision === "allow"
  ).length;

  const enforcedQuarantined = devices.filter(
    (device) =>
      device.enforcement_status === "quarantined" ||
      device.access_decision === "quarantine"
  ).length;

  const getTodayStr = () => new Date().toISOString().slice(0, 10);
  const getCurrentTimeStr = () => {
    const d = new Date();
    return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}:${String(d.getSeconds()).padStart(2, "0")}`;
  };

  const validateReportDates = () => {
    const today = getTodayStr();
    const nowTime = getCurrentTimeStr();

    if (reportPeriod === "custom") {
      if (reportStartDate > today) {
        setReportError("Starting date cannot be in the future. Reports can only be generated for applicable past or current dates.");
        return false;
      }
      if (reportEndDate > today) {
        setReportError("Ending date cannot be in the future. Reports can only be generated for applicable past or current dates.");
        return false;
      }
      if (reportEndDate < reportStartDate) {
        setReportError("Ending date must be on or after starting date.");
        return false;
      }
      if (reportStartDate === today && reportStartTime > nowTime) {
        setReportError("Starting time cannot be in the future. Please select an applicable time up to current time.");
        return false;
      }
      if (reportEndTime > "23:59:59") {
        setReportError("Ending time cannot be beyond 23:59:59. Please select a time up to 23:59:59.");
        return false;
      }
      if (reportStartDate === reportEndDate && reportEndTime <= reportStartTime) {
        setReportError("Ending time must be after starting time.");
        return false;
      }
    } else {
      if (reportDate > today) {
        setReportError("Future dates are not permitted. Reports can only be generated for applicable past or current dates.");
        return false;
      }
    }
    setReportError("");
    return true;
  };

  const generateReport = async () => {
    if (!isAdmin) {
      setReportError("Access Denied: Standard users are not permitted to generate or download reports.");
      return;
    }
    if (!validateReportDates()) {
      return;
    }
    if (!isSuperAdmin && (reportType === "user_activity" || reportType === "approvals")) {
      setReportError("Access denied: Only Super Administrators can view or export User Access & Audit or Approval reports.");
      return;
    }
    setReportLoading(true);
    setReportError("");
    setReportData(null);


    try {
      const params = new URLSearchParams({
    report_type: reportType,
    period: reportPeriod,
  });

if (reportPeriod === "custom") {
  params.append(
    "start_datetime",
    `${reportStartDate}T${reportStartTime}`
  );
  params.append(
    "end_datetime",
    `${reportEndDate}T${reportEndTime}`
  );
} else {
  params.append("date", reportDate);
}

if (reportType === "isp_internet_usage") {
  const ispVal = selectedIsp === "custom" && customIspName.trim() ? customIspName.trim() : selectedIsp;
  params.append("isp", ispVal);
}
      const response = await fetch(
        `${API_URL}/reports/generate?${params.toString()}`,
        { headers: getAuthHeaders() }
      );

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.detail || "Failed to generate report.");
      }

      const data = await response.json();
      setReportData(data);
    } catch (error) {
      setReportError(error.message || "Failed to generate report.");
    } finally {
      setReportLoading(false);
    }
  };

return (
  <div className="page">
      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">
              Enforcement Summary
            </div>

            <div className="panel-subtitle">
              Current simulated enforcement state
            </div>
          </div>
        </div>

        <div className="classification-list">
          <ClassificationRow
            label="Allowed"
            icon="OK"
            type="computer"
            value={enforcedAllowed}
          />

          <ClassificationRow
            label="Quarantined"
            icon="Q"
            type="unknown"
            value={enforcedQuarantined}
          />
          </div>
        </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">
              Historical Reports
            </div>
            <div className="panel-subtitle">
              Generate reports from recorded NETOPS events.
            </div>
          </div>
        </div>

        <div className="settings-grid">
          <div className="settings-row">
            <label>Report Type</label>
            <select
              value={reportType}
              onChange={(event) => setReportType(event.target.value)}
            >
              <option value="isp_internet_usage">
                <Globe size={18} style={{ marginRight: "8px" }} /> ISP Internet Usage & Firewall Bandwidth
              </option>
              {isSuperAdmin && (
                <option value="user_activity">
                  User Access & Audit Report (Super Admin)
                </option>
              )}
              <option value="network_activity">
                Network Activity
              </option>
              <option value="device_inventory">
                Device Inventory
              </option>
              <option value="device_discovery">
                Device Discovery
              </option>
              <option value="network_events">
                Network Events
              </option>
              <option value="access_enforcement">
                Access Enforcement
              </option>
              {isSuperAdmin && (
                <option value="approvals">
                  Approvals (Super Admin)
                </option>
              )}
              <option value="quarantine">
                Quarantine
              </option>
              <option value="device_classification">
                Device Classification
              </option>
              <option value="vlan_automation">
                VLAN Automation
              </option>
              <option value="system_activity">
                System Activity
              </option>
            </select>
          </div>

          <div className="settings-row">
            <label>Period</label>
            <select
              value={reportPeriod}
              onChange={(event) => setReportPeriod(event.target.value)}
            >
              <option value="hourly">Hourly</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
              <option value="annually">Annually</option>
              <option value="custom">Custom Range</option>
            </select>
          </div>

          {reportType === "isp_internet_usage" && (
            <div className="settings-row">
              <label>Select Connected ISP / WAN Link</label>
              <select
                value={selectedIsp}
                onChange={(event) => setSelectedIsp(event.target.value)}
                style={{
                  fontWeight: 600,
                  borderColor: "#2563eb",
                  background: "#eff6ff",
                }}
              >
                <option value="all">All Connected ISPs (Aggregated Multi-WAN)</option>
                <option value="safaricom">Safaricom Business Fiber (WAN1 - 1 Gbps DIA)</option>
                <option value="liquid">Liquid Intelligent Technologies (WAN2 - 500 Mbps Metro-E)</option>
                <option value="airtel">Airtel Business Enterprise (WAN3 - 200 Mbps)</option>
                <option value="starlink">Starlink Business Satellite (WAN4 - Failover)</option>
                <option value="custom">Enter Custom Company ISP...</option>
              </select>
            </div>
          )}

          {reportType === "isp_internet_usage" && selectedIsp === "custom" && (
            <div className="settings-row">
              <label>Custom ISP Provider Name</label>
              <input
                type="text"
                placeholder="e.g. AT&T Business, MTN, Vodacom, Tata, Orange"
                value={customIspName}
                onChange={(event) => setCustomIspName(event.target.value)}
                style={{
                  padding: "8px 12px",
                  borderRadius: "6px",
                  border: "1px solid #2563eb",
                  fontWeight: 600,
                }}
              />
            </div>
          )}

{reportPeriod === "custom" ? (
  <>
    <div className="settings-row">
      <label>Starting</label>
      <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
        <input
          type="date"
          max={reportEndDate || getTodayStr()}
          value={reportStartDate}
          onChange={(event) => {
            const val = event.target.value;
            const today = getTodayStr();
            if (val > today) {
              setReportError("Cannot select future dates. Capped to current date.");
              setReportStartDate(today);
              return;
            }
            setReportError("");
            setReportStartDate(val);
          }}
        />
        <input
          type="time"
          step="1"
          max={reportStartDate === getTodayStr() ? getCurrentTimeStr() : undefined}
          value={reportStartTime}
          onChange={(event) => {
            const val = event.target.value;
            const nowTime = getCurrentTimeStr();
            if (reportStartDate === getTodayStr() && val > nowTime) {
              setReportError("Cannot select future start time. Capped to current time.");
              setReportStartTime(nowTime);
              return;
            }
            setReportError("");
            setReportStartTime(val);
          }}
        />
      </div>
    </div>

    <div className="settings-row">
      <label>Ending</label>
      <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
        <input
          type="date"
          min={reportStartDate}
          max={getTodayStr()}
          value={reportEndDate}
          onChange={(event) => {
            const val = event.target.value;
            const today = getTodayStr();
            if (val > today) {
              setReportError("Cannot select future dates. Capped to current date.");
              setReportEndDate(today);
              return;
            }
            setReportError("");
            setReportEndDate(val);
          }}
        />
        <input
          type="time"
          step="1"
          max="23:59:59"
          value={reportEndTime}
          onChange={(event) => {
            const val = event.target.value;
            if (val > "23:59:59") {
              setReportError("Ending time cannot be beyond 23:59:59. Capped to 23:59:59.");
              setReportEndTime("23:59:59");
              return;
            }
            setReportError("");
            setReportEndTime(val);
          }}
        />
      </div>
    </div>
  </>
) : (
  <div className="settings-row">
    <label>Date</label>
    <input
      type="date"
      max={getTodayStr()}
      value={reportDate}
      onChange={(event) => {
        const val = event.target.value;
        const today = getTodayStr();
        if (val > today) {
          setReportError("Cannot select future dates. Capped to current date.");
          setReportDate(today);
          return;
        }
        setReportError("");
        setReportDate(val);
      }}
    />
  </div>
)}
        </div>

        <div style={{ marginTop: "16px" }}>
          <button
            className="primary-button"
            onClick={generateReport}
            disabled={reportLoading}
          >
            {reportLoading ? "Generating..." : "Generate Report"}
          </button>
        </div>

        {reportError && (
          <div className="panel" style={{ marginTop: "16px" }}>
            <div className="panel-title">
              Report Error
            </div>
            <div className="panel-subtitle">
              {reportError}
            </div>
          </div>
        )}

        {reportData && (
          <div className="panel" style={{ marginTop: "16px" }}>
            <div className="panel-title">
              Report Results
            </div>
            <div className="panel-subtitle">
              {reportData.report_type} · {reportData.period}
            </div>

            {isAdmin && (
             <div
              style={{
                display: "flex",
                gap: "10px",
                marginTop: "16px",
                flexWrap: "wrap",
              }}
            >
              <button
                type="button"
                className="primary-button"
                onClick={() => {
                  if (!isAdmin) return;
                  if (!isSuperAdmin && (reportType === "user_activity" || reportType === "approvals")) {
                    alert("Access denied: Only Super Administrators can export User Access & Audit or Approval reports.");
                    return;
                  }
                  if (!validateReportDates()) return;
                  const params = new URLSearchParams({
                    report_type: reportType,
                    period: reportPeriod,
                  });

                  if (reportType === "isp_internet_usage") {
                    const activeIsp = selectedIsp === "custom" && customIspName.trim() ? customIspName.trim() : selectedIsp;
                    params.append("isp", activeIsp);
                  }

                  if (reportPeriod === "custom") {
  params.append(
    "start_datetime",
    `${reportStartDate}T${reportStartTime}`
  );
  params.append(
    "end_datetime",
    `${reportEndDate}T${reportEndTime}`
  );
} else if (reportDate) {
  params.append("date", reportDate);
}
                  const token = localStorage.getItem("netops_token");
                  if (token) params.append("token", token);

                  window.open(
                    `${API_URL}/reports/export/excel?${params.toString()}`,
                    "_blank"
                  );
                }}
              >
                Download Excel
              </button>

              <button
                type="button"
                className="secondary-button"
                onClick={() => {
                  if (!isAdmin) return;
                  if (!isSuperAdmin && (reportType === "user_activity" || reportType === "approvals")) {
                    alert("Access denied: Only Super Administrators can export User Access & Audit or Approval reports.");
                    return;
                  }
                  if (!validateReportDates()) return;
                  const params = new URLSearchParams({
                    report_type: reportType,
                    period: reportPeriod,
                  });

                  if (reportType === "isp_internet_usage") {
                    const activeIsp = selectedIsp === "custom" && customIspName.trim() ? customIspName.trim() : selectedIsp;
                    params.append("isp", activeIsp);
                  }

                  if (reportPeriod === "custom") {
                   params.append(
    "start_datetime",
    `${reportStartDate}T${reportStartTime}`
  );
  params.append(
    "end_datetime",
    `${reportEndDate}T${reportEndTime}`
  );
                  } else if (reportDate) {
                    params.append("date", reportDate);
                  }
                  const token = localStorage.getItem("netops_token");
                  if (token) params.append("token", token);

                  window.open(
                    `${API_URL}/reports/export/pdf?${params.toString()}`,
                    "_blank"
                  );
                }}
              >
                Download PDF
              </button>

              <button
                type="button"
                className="secondary-button"
                style={{
                  background: "rgba(16, 185, 129, 0.12)",
                  color: "#059669",
                  borderColor: "#10b981",
                  fontWeight: 600,
                }}
                onClick={() => {
                  if (!isAdmin) return;
                  if (!isSuperAdmin && (reportType === "user_activity" || reportType === "approvals")) {
                    alert("Access denied: Only Super Administrators can export User Access & Audit or Approval reports.");
                    return;
                  }
                  if (!validateReportDates()) return;
                  const params = new URLSearchParams({
                    report_type: reportType,
                    period: reportPeriod,
                  });

                  if (reportType === "isp_internet_usage") {
                    const activeIsp = selectedIsp === "custom" && customIspName.trim() ? customIspName.trim() : selectedIsp;
                    params.append("isp", activeIsp);
                  }

                  if (reportPeriod === "custom") {
                    params.append(
                      "start_datetime",
                      `${reportStartDate}T${reportStartTime}`
                    );
                    params.append(
                      "end_datetime",
                      `${reportEndDate}T${reportEndTime}`
                    );
                  } else if (reportDate) {
                    params.append("date", reportDate);
                  }
                  const token = localStorage.getItem("netops_token");
                  if (token) params.append("token", token);

                  window.open(
                    `${API_URL}/reports/export/csv?${params.toString()}`,
                    "_blank"
                  );
                }}
              >
                <Download size={12} style={{ marginRight: "4px" }} /> Download CSV
              </button>
            </div>
            )}
            {reportData.report_type === "isp_internet_usage" ? (
              <div style={{ marginTop: "20px" }}>
                {/* Active Firewall & ISP Uplink Information Banner */}
                <div
                  style={{
                    background: "linear-gradient(135deg, rgba(37, 99, 235, 0.08) 0%, rgba(14, 165, 233, 0.04) 100%)",
                    border: "1px solid rgba(37, 99, 235, 0.25)",
                    borderRadius: "12px",
                    padding: "20px",
                    marginBottom: "24px",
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
                        borderRadius: "10px",
                        background: "#2563eb",
                        color: "#fff",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                        fontSize: "24px",
                        boxShadow: "0 4px 12px rgba(37, 99, 235, 0.25)",
                      }}>
                      <Globe size={24} color="#ffffff" />
                    </div>
                    <div>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                        <h3 style={{ margin: 0, fontSize: "18px", fontWeight: 700, color: "var(--text-color, #0f172a)" }}>
                          {reportData.firewall_info?.vendor_title || "Enterprise Firewall"}
                        </h3>
                        <span
                          style={{
                            background: "#2563eb",
                            color: "#ffffff",
                            padding: "3px 10px",
                            borderRadius: "12px",
                            fontSize: "12px",
                            fontWeight: 700,
                            letterSpacing: "0.5px",
                          }}
                        >
                          ISP: {reportData.firewall_info?.selected_isp_name || reportData.selected_isp?.name || "All Connected ISPs"}
                        </span>
                        <span
                          style={{
                            background: "#10b981",
                            color: "#ffffff",
                            padding: "3px 8px",
                            borderRadius: "12px",
                            fontSize: "11px",
                            fontWeight: 700,
                            letterSpacing: "0.5px",
                            textTransform: "uppercase",
                          }}
                        >
                          ● {reportData.firewall_info?.gateway_status || "ONLINE"}
                        </span>
                      </div>
                      <div style={{ fontSize: "13px", color: "#64748b", marginTop: "6px" }}>
                        <strong>Provider:</strong> {reportData.firewall_info?.isp_provider || "Dedicated Fiber Uplink"} &nbsp;·&nbsp;
                        <strong>WAN Interface:</strong> <code>{reportData.firewall_info?.wan_interface || "wan0"}</code> &nbsp;·&nbsp;
                        <strong>Capacity:</strong> <strong>{reportData.selected_isp?.capacity_mbps || 1000} Mbps</strong> &nbsp;·&nbsp;
                        <strong>Public IP:</strong> <code>{reportData.firewall_info?.public_ip || "197.232.14.88"}</code>
                      </div>
                    </div>
                  </div>

                  <div style={{ textAlign: "right" }}>
                    <div style={{ fontSize: "11px", color: "#64748b", textTransform: "uppercase", fontWeight: 600 }}>
                      Report Timeframe
                    </div>
                    <div style={{ fontSize: "13px", fontWeight: 600, color: "var(--text-color, #0f172a)", marginTop: "2px" }}>
                      {reportData.start ? reportData.start.replace("T", " ").slice(0, 16) : ""} — {reportData.end ? reportData.end.replace("T", " ").slice(0, 16) : ""}
                    </div>
                    <div style={{ fontSize: "11px", color: "#2563eb", marginTop: "2px" }}>
                      Period: <strong style={{ textTransform: "capitalize" }}>{reportData.period}</strong>
                    </div>
                  </div>
                </div>

                {/* 6 Executive Bandwidth KPI Cards */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))",
                    gap: "14px",
                    marginBottom: "24px",
                  }}
                >
                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                      boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Total Internet Consumed
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#2563eb", marginTop: "6px" }}>
                      {reportData.bandwidth_summary?.total_consumed_gb ?? 0} <span style={{ fontSize: "14px", fontWeight: 600 }}>GB</span>
                    </div>
                    <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                      Total traffic through firewall
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                      boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Download Traffic
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#059669", marginTop: "6px" }}>
                      {reportData.bandwidth_summary?.total_download_gb ?? 0} <span style={{ fontSize: "14px", fontWeight: 600 }}>GB</span>
                    </div>
                    <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                      Inbound from ISP
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                      boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Upload Traffic
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#d97706", marginTop: "6px" }}>
                      {reportData.bandwidth_summary?.total_upload_gb ?? 0} <span style={{ fontSize: "14px", fontWeight: 600 }}>GB</span>
                    </div>
                    <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                      Outbound to WAN
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                      boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      ISP Quota Utilization
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#7c3aed", marginTop: "6px" }}>
                      {reportData.bandwidth_summary?.quota_used_pct ?? 0}%
                    </div>
                    <div
                      style={{
                        background: "#f1f5f9",
                        borderRadius: "4px",
                        height: "6px",
                        marginTop: "8px",
                        overflow: "hidden",
                      }}
                    >
                      <div
                        style={{
                          width: `${Math.min(100, reportData.bandwidth_summary?.quota_used_pct ?? 0)}%`,
                          background: (reportData.bandwidth_summary?.quota_used_pct ?? 0) > 85 ? "#dc2626" : "#7c3aed",
                          height: "100%",
                        }}
                      />
                    </div>
                    <div style={{ fontSize: "11px", color: "#64748b", marginTop: "4px" }}>
                      of {reportData.bandwidth_summary?.monthly_quota_gb ?? 1000} GB plan
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                      boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Peak Speed Observed
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#0891b2", marginTop: "6px" }}>
                      {reportData.bandwidth_summary?.peak_bandwidth_mbps ?? 0} <span style={{ fontSize: "14px", fontWeight: 600 }}>Mbps</span>
                    </div>
                    <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                      Firewall WAN burst rate
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                      boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Monitored LAN Hosts
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#334155", marginTop: "6px" }}>
                      {reportData.bandwidth_summary?.total_hosts_monitored ?? 0}
                    </div>
                    <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                      <span style={{ color: "#059669", fontWeight: 700 }}>
                        {reportData.bandwidth_summary?.allowed_hosts_count ?? 0} Allowed
                      </span>
                      {" · "}
                      <span style={{ color: "#dc2626", fontWeight: 700 }}>
                        {reportData.bandwidth_summary?.quarantined_hosts_count ?? 0} Quarantined
                      </span>
                    </div>
                  </div>
                </div>

                {/* Department / VLAN Bandwidth Breakdown */}
                <div style={{ marginBottom: "28px" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
                    <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                      <Building2 size={15} style={{ marginRight: "6px" }} /> Department & VLAN Internet Consumption
                    </div>
                    <span style={{ fontSize: "12px", color: "#64748b" }}>
                      Aggregated across {reportData.departments?.length || 0} network segments
                    </span>
                  </div>

                  <div className="table-container">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>DEPARTMENT / SEGMENT</th>
                          <th>VLAN ID</th>
                          <th>CONNECTED DEVICES</th>
                          <th>DOWNLOAD (GB)</th>
                          <th>UPLOAD (GB)</th>
                          <th>TOTAL (GB)</th>
                          <th>% OF ISP USAGE</th>
                        </tr>
                      </thead>
                      <tbody>
                        {reportData.departments && reportData.departments.length > 0 ? (
                          reportData.departments.map((dept) => (
                            <tr key={dept.department}>
                              <td>
                                <strong style={{ color: "var(--text-color, #0f172a)" }}>{dept.department}</strong>
                              </td>
                              <td>
                                <span
                                  style={{
                                    display: "inline-block",
                                    padding: "2px 8px",
                                    borderRadius: "4px",
                                    fontSize: "12px",
                                    fontWeight: 700,
                                    background: "#e0f2fe",
                                    color: "#0369a1",
                                  }}
                                >
                                  VLAN {dept.vlan_id}
                                </span>
                              </td>
                              <td>{dept.devices_count}</td>
                              <td style={{ color: "#059669", fontWeight: 600 }}>{dept.download_gb} GB</td>
                              <td style={{ color: "#d97706", fontWeight: 600 }}>{dept.upload_gb} GB</td>
                              <td>
                                <strong>{dept.total_gb} GB</strong>
                              </td>
                              <td>
                                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                                  <div
                                    style={{
                                      flex: 1,
                                      background: "#e2e8f0",
                                      height: "8px",
                                      borderRadius: "4px",
                                      overflow: "hidden",
                                      minWidth: "60px",
                                    }}
                                  >
                                    <div
                                      style={{
                                        width: `${Math.min(100, dept.percent_of_total || 0)}%`,
                                        height: "100%",
                                        background: "#2563eb",
                                      }}
                                    />
                                  </div>
                                  <span style={{ fontSize: "12px", fontWeight: 700, minWidth: "40px" }}>
                                    {dept.percent_of_total}%
                                  </span>
                                </div>
                              </td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={7} style={{ textAlign: "center", color: "#64748b" }}>
                              No department usage data available.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Per-User / Device Bandwidth Breakdown Table */}
                <div style={{ marginBottom: "28px" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
                    <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                      <Laptop size={15} style={{ marginRight: "6px" }} /> User Device Internet Usage (Active Firewall Counters)
                    </div>
                    <span style={{ fontSize: "12px", color: "#64748b" }}>
                      {reportData.devices?.length || 0} monitored host{reportData.devices?.length === 1 ? "" : "s"}
                    </span>
                  </div>

                  <div className="table-container">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>HOSTNAME</th>
                          <th>IP ADDRESS</th>
                          <th>MAC ADDRESS</th>
                          <th>DEPARTMENT</th>
                          <th>DOWNLOAD (MB)</th>
                          <th>UPLOAD (MB)</th>
                          <th>TOTAL (MB)</th>
                          <th>% ISP USAGE</th>
                          <th>FIREWALL STATUS</th>
                          <th>SESSIONS</th>
                        </tr>
                      </thead>
                      <tbody>
                        {reportData.devices && reportData.devices.length > 0 ? (
                          reportData.devices.map((dev) => (
                            <tr key={dev.id || dev.mac_address}>
                              <td>
                                <strong style={{ color: "#2563eb" }}>{dev.hostname}</strong>
                              </td>
                              <td>
                                <code>{dev.ip_address}</code>
                              </td>
                              <td style={{ fontSize: "12px", color: "#64748b" }}>
                                <code>{dev.mac_address}</code>
                              </td>
                              <td>
                                <span style={{ fontSize: "12px", color: "#334155" }}>
                                  {dev.department}
                                </span>
                              </td>
                              <td style={{ color: "#059669", fontWeight: 600 }}>{dev.download_mb.toLocaleString()}</td>
                              <td style={{ color: "#d97706", fontWeight: 600 }}>{dev.upload_mb.toLocaleString()}</td>
                              <td>
                                <strong>{dev.total_mb.toLocaleString()} MB</strong>
                                <span style={{ fontSize: "11px", color: "#64748b", marginLeft: "4px" }}>
                                  ({dev.total_gb} GB)
                                </span>
                              </td>
                              <td>
                                <span style={{ fontWeight: 700, color: "#1e293b" }}>{dev.percent_of_total}%</span>
                              </td>
                              <td>
                                <span
                                  style={{
                                    display: "inline-block",
                                    padding: "3px 8px",
                                    borderRadius: "6px",
                                    fontSize: "11px",
                                    fontWeight: 700,
                                    textTransform: "uppercase",
                                    background:
                                      dev.enforcement_status === "quarantined"
                                        ? "rgba(239, 68, 68, 0.15)"
                                        : "rgba(16, 185, 129, 0.15)",
                                    color:
                                      dev.enforcement_status === "quarantined"
                                        ? "#dc2626"
                                        : "#059669",
                                    border: `1px solid ${
                                      dev.enforcement_status === "quarantined"
                                        ? "rgba(239, 68, 68, 0.3)"
                                        : "rgba(16, 185, 129, 0.3)"
                                    }`,
                                  }}
                                >
                                  {dev.enforcement_status === "quarantined" ? "Blocked (Quarantined)" : "Allowed (Passing)"}
                                </span>
                              </td>
                              <td style={{ textAlign: "center" }}>{dev.sessions_count}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={10} style={{ textAlign: "center", color: "#64748b" }}>
                              No device internet usage recorded for this period.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Daily Usage Trends */}
                {reportData.daily_trends && reportData.daily_trends.length > 0 && (
                  <div>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
                      <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                        <TrendingUp size={15} style={{ marginRight: "6px" }} /> Daily Bandwidth & Speed Trend
                      </div>
                      <span style={{ fontSize: "12px", color: "#64748b" }}>
                        {reportData.daily_trends.length} recorded day{reportData.daily_trends.length === 1 ? "" : "s"}
                      </span>
                    </div>

                    <div className="table-container">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>DATE</th>
                            <th>DOWNLOAD (GB)</th>
                            <th>UPLOAD (GB)</th>
                            <th>TOTAL (GB)</th>
                            <th>ACTIVE DEVICES</th>
                            <th>PEAK SPEED (MBPS)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {reportData.daily_trends.map((t) => (
                            <tr key={t.date}>
                              <td>
                                <strong>{t.date}</strong>
                              </td>
                              <td style={{ color: "#059669", fontWeight: 600 }}>{t.download_gb} GB</td>
                              <td style={{ color: "#d97706", fontWeight: 600 }}>{t.upload_gb} GB</td>
                              <td>
                                <strong>{t.total_gb} GB</strong>
                              </td>
                              <td>{t.active_devices}</td>
                              <td style={{ color: "#0891b2", fontWeight: 700 }}>{t.peak_speed_mbps} Mbps</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            ) : reportData.report_type === "user_activity" ? (
              <div style={{ marginTop: "20px" }}>
                {/* 6 Executive Summary Cards */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                    gap: "14px",
                    marginBottom: "24px",
                  }}
                >
                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Total Registered Users
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#2563eb", marginTop: "6px" }}>
                      {reportData.summary?.total_users ?? 0}
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Users Created in Period
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#059669", marginTop: "6px" }}>
                      {reportData.summary?.users_created_in_period ?? 0}
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Total User Logins
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#6d28d9", marginTop: "6px" }}>
                      {reportData.summary?.total_sessions ?? 0}
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Active Sessions Now
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#d97706", marginTop: "6px" }}>
                      {reportData.summary?.active_sessions ?? 0}
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Users Deactivated
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#dc2626", marginTop: "6px" }}>
                      {reportData.summary?.users_deactivated_in_period ?? 0}
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Password Resets
                    </div>
                    <div style={{ fontSize: "24px", fontWeight: 800, color: "#0284c7", marginTop: "6px" }}>
                      {reportData.summary?.password_resets_in_period ?? 0}
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Total Access Duration
                    </div>
                    <div style={{ fontSize: "20px", fontWeight: 800, color: "#0284c7", marginTop: "6px" }}>
                      {reportData.summary?.total_duration_formatted || "0s"}
                    </div>
                  </div>

                  <div
                    style={{
                      background: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "10px",
                      padding: "16px",
                    }}
                  >
                    <div style={{ fontSize: "12px", color: "#475569", textTransform: "uppercase", fontWeight: 600 }}>
                      Average Session Duration
                    </div>
                    <div style={{ fontSize: "20px", fontWeight: 800, color: "#334155", marginTop: "6px" }}>
                      {reportData.summary?.average_duration_formatted || "0s"}
                    </div>
                  </div>
                </div>

                {/* Section 1: Users Created in Period */}
                <div style={{ marginBottom: "28px" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
                    <div>
                      <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                        <Users size={15} style={{ marginRight: "6px" }} /> Users Created in Period
                      </div>
                      <div className="panel-subtitle">
                        Accounts provisioned between {reportData.start.replace("T", " ").slice(0, 19)} and {reportData.end.replace("T", " ").slice(0, 19)}
                      </div>
                    </div>
                    <span style={{ fontSize: "12px", color: "#475569" }}>
                      {reportData.users_created?.length || 0} user{reportData.users_created?.length === 1 ? "" : "s"}
                    </span>
                  </div>

                  {reportData.users_created && reportData.users_created.length > 0 ? (
                    <div className="table-container">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>USER</th>
                            <th>EMAIL</th>
                            <th>PHONE</th>
                            <th>ROLE</th>
                            <th>CREATED AT</th>
                            <th>CREATED BY</th>
                            <th>VERIFIED</th>
                            <th>STATUS</th>
                          </tr>
                        </thead>
                        <tbody>
                          {reportData.users_created.map((u) => (
                            <tr key={u.id}>
                              <td>
                                <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                                  <div
                                    style={{
                                      width: "28px",
                                      height: "28px",
                                      borderRadius: "50%",
                                      background: u.role === "super_admin" ? "#f59e0b" : u.role === "admin" ? "#2563eb" : "#475569",
                                      color: "#fff",
                                      fontSize: "12px",
                                      fontWeight: 700,
                                      display: "flex",
                                      alignItems: "center",
                                      justifyContent: "center",
                                    }}
                                  >
                                    {(u.username || "U").charAt(0).toUpperCase()}
                                  </div>
                                  <strong>{u.username}</strong>
                                </div>
                              </td>
                              <td>{u.email}</td>
                              <td>{u.phone_number || <span style={{ color: "#64748b" }}>N/A</span>}</td>
                              <td>
                                <span
                                  style={{
                                    display: "inline-block",
                                    padding: "3px 8px",
                                    borderRadius: "6px",
                                    fontSize: "11px",
                                    fontWeight: 700,
                                    textTransform: "uppercase",
                                    background:
                                      u.role === "super_admin"
                                        ? "rgba(245, 158, 11, 0.15)"
                                        : u.role === "admin"
                                        ? "rgba(37, 99, 235, 0.15)"
                                        : "rgba(148, 163, 184, 0.15)",
                                    color:
                                      u.role === "super_admin"
                                        ? "#fbbf24"
                                        : u.role === "admin"
                                        ? "#60a5fa"
                                        : "#334155",
                                    border: `1px solid ${
                                      u.role === "super_admin"
                                        ? "rgba(245, 158, 11, 0.4)"
                                        : u.role === "admin"
                                        ? "rgba(37, 99, 235, 0.4)"
                                        : "rgba(148, 163, 184, 0.3)"
                                    }`,
                                  }}
                                >
                                  {u.role === "super_admin" ? "SUPER ADMIN" : u.role.toUpperCase()}
                                </span>
                              </td>
                              <td>{u.created_at ? u.created_at.replace("T", " ").slice(0, 19) : "—"}</td>
                              <td>
                                <span style={{ fontWeight: 600, color: "#2563eb", fontSize: "12px" }}>
                                  {u.created_by || "Administrator"}
                                </span>
                              </td>
                              <td>
                                <span
                                  style={{
                                    color: u.is_verified ? "#34d399" : "#f59e0b",
                                    fontWeight: 600,
                                    fontSize: "12px",
                                  }}
                                >
                                  {u.is_verified ? "Verified" : "Pending"}
                                </span>
                              </td>
                              <td>
                                <span
                                  style={{
                                    color: u.is_active ? "#34d399" : "#dc2626",
                                    fontWeight: 600,
                                    fontSize: "12px",
                                  }}
                                >
                                  {u.is_active ? "Active" : "Inactive"}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div
                      style={{
                        padding: "20px",
                        textAlign: "center",
                        background: "#ffffff",
                        border: "1px dashed #cbd5e1",
                        borderRadius: "10px",
                        color: "#64748b",
                        fontSize: "13px",
                      }}
                    >
                      No new users were created during this selected period.
                    </div>
                  )}
                </div>

                {/* Section 2: When Each User Accessed the System & For How Long */}
                <div>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
                    <div>
                      <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                        <Clock size={15} style={{ marginRight: "6px" }} /> User Access & Session Duration History
                      </div>
                      <div className="panel-subtitle">
                        When each user accessed the system, IP address, and for how long each session lasted
                      </div>
                    </div>
                    <span style={{ fontSize: "12px", color: "#475569" }}>
                      {reportData.sessions?.length || 0} session{reportData.sessions?.length === 1 ? "" : "s"}
                    </span>
                  </div>

                  {reportData.sessions && reportData.sessions.length > 0 ? (
                    <div className="table-container">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>USER</th>
                            <th>ROLE</th>
                            <th>LOGIN TIME</th>
                            <th>LAST ACTIVITY</th>
                            <th>LOGOUT TIME</th>
                            <th>DURATION</th>
                            <th>IP ADDRESS</th>
                            <th>STATUS</th>
                          </tr>
                        </thead>
                        <tbody>
                          {reportData.sessions.map((s) => (
                            <tr key={s.id}>
                              <td>
                                <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                                  <div
                                    style={{
                                      width: "28px",
                                      height: "28px",
                                      borderRadius: "50%",
                                      background: s.role === "super_admin" ? "#f59e0b" : s.role === "admin" ? "#2563eb" : "#475569",
                                      color: "#fff",
                                      fontSize: "12px",
                                      fontWeight: 700,
                                      display: "flex",
                                      alignItems: "center",
                                      justifyContent: "center",
                                    }}
                                  >
                                    {(s.username || "U").charAt(0).toUpperCase()}
                                  </div>
                                  <strong>{s.username}</strong>
                                </div>
                              </td>
                              <td>
                                <span
                                  style={{
                                    display: "inline-block",
                                    padding: "3px 8px",
                                    borderRadius: "6px",
                                    fontSize: "11px",
                                    fontWeight: 700,
                                    textTransform: "uppercase",
                                    background:
                                      s.role === "super_admin"
                                        ? "rgba(245, 158, 11, 0.15)"
                                        : s.role === "admin"
                                        ? "rgba(37, 99, 235, 0.15)"
                                        : "rgba(148, 163, 184, 0.15)",
                                    color:
                                      s.role === "super_admin"
                                        ? "#fbbf24"
                                        : s.role === "admin"
                                        ? "#60a5fa"
                                        : "#334155",
                                    border: `1px solid ${
                                      s.role === "super_admin"
                                        ? "rgba(245, 158, 11, 0.4)"
                                        : s.role === "admin"
                                        ? "rgba(37, 99, 235, 0.4)"
                                        : "rgba(148, 163, 184, 0.3)"
                                    }`,
                                  }}
                                >
                                  {s.role === "super_admin" ? "SUPER ADMIN" : s.role.toUpperCase()}
                                </span>
                              </td>
                              <td>{s.login_at ? s.login_at.replace("T", " ").slice(0, 19) : "—"}</td>
                              <td>{s.last_activity_at ? s.last_activity_at.replace("T", " ").slice(0, 19) : "—"}</td>
                              <td>
                                {s.logout_at ? (
                                  s.logout_at.replace("T", " ").slice(0, 19)
                                ) : s.is_active ? (
                                  <span style={{ color: "#059669", fontWeight: 600 }}>Active Now</span>
                                ) : (
                                  <span style={{ color: "#64748b" }}>Ended</span>
                                )}
                              </td>
                              <td>
                                <strong style={{ color: "#0284c7", fontFamily: "var(--font-mono)", fontSize: "13px" }}>
                                  {s.duration_formatted}
                                </strong>
                              </td>
                              <td>
                                <code style={{ fontSize: "12px", color: "#334155" }}>{s.ip_address || "127.0.0.1"}</code>
                              </td>
                              <td>
                                {s.is_active ? (
                                  <span
                                    style={{
                                      display: "inline-flex",
                                      alignItems: "center",
                                      gap: "5px",
                                      padding: "3px 8px",
                                      borderRadius: "6px",
                                      fontSize: "11px",
                                      fontWeight: 700,
                                      background: "rgba(16, 185, 129, 0.15)",
                                      color: "#059669",
                                      border: "1px solid rgba(16, 185, 129, 0.3)",
                                    }}
                                  >
                                    <span style={{ width: "6px", height: "6px", borderRadius: "50%", background: "#059669" }}></span>
                                    ONLINE
                                  </span>
                                ) : (
                                  <span
                                    style={{
                                      display: "inline-flex",
                                      alignItems: "center",
                                      gap: "5px",
                                      padding: "3px 8px",
                                      borderRadius: "6px",
                                      fontSize: "11px",
                                      fontWeight: 600,
                                      background: "rgba(148, 163, 184, 0.1)",
                                      color: "#475569",
                                      border: "1px solid rgba(148, 163, 184, 0.2)",
                                    }}
                                  >
                                    CLOSED
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div
                      style={{
                        padding: "20px",
                        textAlign: "center",
                        background: "#ffffff",
                        border: "1px dashed #cbd5e1",
                        borderRadius: "10px",
                        color: "#64748b",
                        fontSize: "13px",
                      }}
                    >
                      No user access sessions were recorded during this selected period.
                    </div>
                  )}
                </div>

                {/* Section 3: Administrative & Security Audit Trail (Who Performed What) */}
                <div style={{ marginTop: "28px" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "14px", flexWrap: "wrap", gap: "10px" }}>
                    <div>
                      <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                        <Shield size={15} style={{ marginRight: "6px" }} /> Administrative & Security Audit Trail
                      </div>
                      <div className="panel-subtitle">
                        Comprehensive audit log of who triggered, deleted, added, or modified devices, switches, VLANs, user accounts, and patch updates
                      </div>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <input
                        type="text"
                        placeholder="Filter User ID, Actor, IP, Action, or Details..."
                        value={auditSearchTerm}
                        onChange={(e) => setAuditSearchTerm(e.target.value)}
                        style={{
                          padding: "6px 12px",
                          fontSize: "12px",
                          borderRadius: "6px",
                          border: "1px solid #cbd5e1",
                          width: "280px",
                          outline: "none",
                          background: "#ffffff",
                        }}
                      />
                      <select
                        value={auditCategoryFilter}
                        onChange={(e) => setAuditCategoryFilter(e.target.value)}
                        style={{
                          padding: "6px 10px",
                          fontSize: "12px",
                          borderRadius: "6px",
                          border: "1px solid #cbd5e1",
                          background: "#ffffff",
                          color: "#334155",
                          cursor: "pointer",
                          outline: "none",
                        }}
                      >
                        <option value="all">All Categories</option>
                        <option value="Switch & VLAN Automation">Switch & VLAN Automation</option>
                        <option value="Device Access & Enforcement">Device Access & Enforcement</option>
                        <option value="User Administration & Auth">User Administration & Auth</option>
                        <option value="Patch & Vulnerability Management">Patch Remediation</option>
                        <option value="Access Schedules & Policies">Access Schedules & Policies</option>
                        <option value="Discovery & Asset Tracking">Discovery & Asset Tracking</option>
                        <option value="System Administration">System Administration</option>
                      </select>
                      <span style={{ fontSize: "12px", color: "#475569", fontWeight: 600, background: "#f1f5f9", padding: "4px 8px", borderRadius: "6px" }}>
                        {reportData.audit_events?.length || 0} action{reportData.audit_events?.length === 1 ? "" : "s"}
                      </span>
                    </div>
                  </div>

                  {(() => {
                    const filteredEvents = (reportData.audit_events || []).filter((ev) => {
                      if (auditCategoryFilter !== "all" && ev.category !== auditCategoryFilter) {
                        return false;
                      }
                      if (!auditSearchTerm.trim()) return true;
                      const q = auditSearchTerm.toLowerCase();
                      return (
                        (ev.actor && ev.actor.toLowerCase().includes(q)) ||
                        (ev.role && ev.role.toLowerCase().includes(q)) ||
                        (ev.client_ip && ev.client_ip.toLowerCase().includes(q)) ||
                        (ev.user_id && String(ev.user_id).includes(q)) ||
                        (ev.event_type && ev.event_type.toLowerCase().includes(q)) ||
                        (ev.category && ev.category.toLowerCase().includes(q)) ||
                        (ev.details && ev.details.toLowerCase().includes(q)) ||
                        (ev.message && ev.message.toLowerCase().includes(q))
                      );
                    });

                    return filteredEvents.length > 0 ? (
                      <div className="table-container">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th style={{ width: "70px", textAlign: "center" }}>USER ID</th>
                              <th>PERFORMED BY</th>
                              <th>ROLE</th>
                              <th>CLIENT IP</th>
                              <th>ACTION & CATEGORY</th>
                              <th>WHAT WAS DONE / DETAILS</th>
                              <th style={{ whiteSpace: "nowrap" }}>TIMESTAMP</th>
                            </tr>
                          </thead>
                          <tbody>
                            {filteredEvents.map((ev) => (
                              <tr key={ev.id}>
                                <td style={{ textAlign: "center" }}>
                                  {ev.user_id ? (
                                    <span style={{
                                      display: "inline-block",
                                      padding: "2px 7px",
                                      borderRadius: "4px",
                                      fontSize: "11px",
                                      fontWeight: 700,
                                      background: "#f1f5f9",
                                      color: "#1e293b",
                                      border: "1px solid #cbd5e1",
                                      fontFamily: "var(--font-mono)",
                                    }}>
                                      #{ev.user_id}
                                    </span>
                                  ) : (
                                    <span style={{ color: "#94a3b8", fontSize: "12px" }}>—</span>
                                  )}
                                </td>
                                <td>
                                  <div style={{ display: "flex", alignItems: "center", gap: "7px" }}>
                                    <span style={{ fontSize: "14px" }}>
                                      {(ev.role === "system" || (!ev.user_id && (ev.actor || "").toLowerCase().includes("system"))) ? <Settings size={14} /> : <User size={14} />}
                                    </span>
                                    <strong style={{
                                      color: (ev.role === "super_admin" || ev.role === "admin") ? "#2563eb" : "#0f172a",
                                      fontSize: "13px",
                                    }}>
                                      {ev.actor || "system"}
                                    </strong>
                                  </div>
                                </td>
                                <td>
                                  <span style={{
                                    display: "inline-block",
                                    padding: "2px 8px",
                                    borderRadius: "6px",
                                    fontSize: "10px",
                                    fontWeight: 700,
                                    letterSpacing: "0.5px",
                                    textTransform: "uppercase",
                                    background:
                                      ev.role === "super_admin"
                                        ? "rgba(147, 51, 234, 0.12)"
                                        : ev.role === "admin"
                                        ? "rgba(37, 99, 235, 0.12)"
                                        : ev.role === "user"
                                        ? "rgba(16, 185, 129, 0.12)"
                                        : "rgba(100, 116, 139, 0.12)",
                                    color:
                                      ev.role === "super_admin"
                                        ? "#7c3aed"
                                        : ev.role === "admin"
                                        ? "#1d4ed8"
                                        : ev.role === "user"
                                        ? "#059669"
                                        : "#475569",
                                    border: `1px solid ${
                                      ev.role === "super_admin"
                                        ? "rgba(147, 51, 234, 0.3)"
                                        : ev.role === "admin"
                                        ? "rgba(37, 99, 235, 0.3)"
                                        : ev.role === "user"
                                        ? "rgba(16, 185, 129, 0.3)"
                                        : "rgba(100, 116, 139, 0.3)"
                                    }`,
                                  }}>
                                    {ev.role || "SYSTEM"}
                                  </span>
                                </td>
                                <td>
                                  <code style={{
                                    fontSize: "11px",
                                    color: "#0369a1",
                                    background: "#f0f9ff",
                                    padding: "3px 7px",
                                    borderRadius: "5px",
                                    border: "1px solid #bae6fd",
                                    fontWeight: 600,
                                    whiteSpace: "nowrap",
                                  }}>
                                    {ev.client_ip || "127.0.0.1"}
                                  </code>
                                </td>
                                <td>
                                  <div style={{ display: "flex", flexDirection: "column", gap: "3px" }}>
                                    <span
                                      style={{
                                        display: "inline-block",
                                        padding: "3px 8px",
                                        borderRadius: "6px",
                                        fontSize: "11px",
                                        fontWeight: 700,
                                        textTransform: "uppercase",
                                        width: "fit-content",
                                        background:
                                          (ev.event_type || "").includes("deactivated") || (ev.event_type || "").includes("reject") || (ev.event_type || "").includes("delete") || (ev.event_type || "").includes("lockout") || (ev.event_type || "").includes("disallow")
                                            ? "rgba(239, 68, 68, 0.15)"
                                            : (ev.event_type || "").includes("reset") || (ev.event_type || "").includes("update") || (ev.event_type || "").includes("quarantine") || (ev.event_type || "").includes("unreachable")
                                            ? "rgba(245, 158, 11, 0.15)"
                                            : "rgba(16, 185, 129, 0.15)",
                                        color:
                                          (ev.event_type || "").includes("deactivated") || (ev.event_type || "").includes("reject") || (ev.event_type || "").includes("delete") || (ev.event_type || "").includes("lockout") || (ev.event_type || "").includes("disallow")
                                            ? "#dc2626"
                                            : (ev.event_type || "").includes("reset") || (ev.event_type || "").includes("update") || (ev.event_type || "").includes("quarantine") || (ev.event_type || "").includes("unreachable")
                                            ? "#d97706"
                                            : "#059669",
                                        border: `1px solid ${
                                          (ev.event_type || "").includes("deactivated") || (ev.event_type || "").includes("reject") || (ev.event_type || "").includes("delete") || (ev.event_type || "").includes("lockout") || (ev.event_type || "").includes("disallow")
                                            ? "rgba(239, 68, 68, 0.3)"
                                            : (ev.event_type || "").includes("reset") || (ev.event_type || "").includes("update") || (ev.event_type || "").includes("quarantine") || (ev.event_type || "").includes("unreachable")
                                            ? "rgba(245, 158, 11, 0.3)"
                                            : "rgba(16, 185, 129, 0.3)"
                                        }`,
                                      }}
                                    >
                                      {(ev.action_label || ev.event_type || "").replace(/_/g, " ")}
                                    </span>
                                    {ev.category && (
                                      <span style={{ fontSize: "10px", color: "#64748b", fontWeight: 500 }}>
                                        <Folder size={11} style={{ marginRight: "3px" }} /> {ev.category}
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td style={{ fontSize: "12px", color: "#1e293b", maxWidth: "400px", lineHeight: "1.4" }}>
                                  {ev.details || ev.message}
                                </td>
                                <td style={{ whiteSpace: "nowrap", fontSize: "12px", color: "#475569", fontFamily: "var(--font-mono)" }}>
                                  {ev.created_at ? ev.created_at.replace("T", " ").slice(0, 19) : "—"}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div
                        style={{
                          padding: "20px",
                          textAlign: "center",
                          background: "#ffffff",
                          border: "1px dashed #cbd5e1",
                          borderRadius: "10px",
                          color: "#64748b",
                          fontSize: "13px",
                        }}
                      >
                        {auditSearchTerm || auditCategoryFilter !== "all"
                          ? "No administrative audit actions match the current filter criteria."
                          : "No administrative security actions were recorded during this selected period."}
                      </div>
                    );
                  })()}
                </div>
              </div>
            ) : (
              <>
                <div className="classification-list">
                  <div className="settings-row">
                    <span>Start</span>
                    <code>{reportData.start}</code>
                  </div>

                  <div className="settings-row">
                    <span>End</span>
                    <code>{reportData.end}</code>
                  </div>

                  <div className="settings-row">
                    <span>Total Events</span>
                    <strong>{reportData.summary?.total_events ?? 0}</strong>
                  </div>
                </div>

                {reportData.event_types &&
                  Object.keys(reportData.event_types).length > 0 && (
                    <div style={{ marginTop: "20px" }}>
                      <div className="panel-title">
                        Event Breakdown
                      </div>

                      <div className="classification-list">
                      {Object.entries(reportData.summary?.event_types || {}).map( 
                          ([eventType, count]) => (
                            <div
                              className="settings-row"
                              key={eventType}
                            >
                              <span>{eventType}</span>
                              <strong>{count}</strong>
                            </div>
                          )
                        )}
                      </div>
                    </div>
                  )}

                {reportData.events && reportData.events.length > 0 && (
                  <div style={{ marginTop: "24px" }}>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
                      <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                        <FileText size={15} style={{ marginRight: "6px" }} /> Activity & Event Log ({reportData.events.length} event{reportData.events.length === 1 ? "" : "s"})
                      </div>
                    </div>
                    <div className="table-container">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th style={{ width: "65px", textAlign: "center" }}>UID</th>
                            <th>PERFORMED BY</th>
                            <th>ROLE</th>
                            <th>CLIENT IP</th>
                            <th>ACTION & CATEGORY</th>
                            <th>DETAILS / MESSAGE</th>
                            <th style={{ width: "80px", textAlign: "center" }}>DEVICE</th>
                            <th style={{ whiteSpace: "nowrap" }}>TIMESTAMP</th>
                          </tr>
                        </thead>
                        <tbody>
                          {reportData.events.map((ev) => (
                            <tr key={ev.id}>
                              <td style={{ textAlign: "center" }}>
                                {ev.user_id ? (
                                  <span style={{
                                    display: "inline-block",
                                    padding: "2px 7px",
                                    borderRadius: "4px",
                                    fontSize: "11px",
                                    fontWeight: 700,
                                    background: "#f1f5f9",
                                    color: "#1e293b",
                                    border: "1px solid #cbd5e1",
                                    fontFamily: "var(--font-mono)",
                                  }}>
                                    #{ev.user_id}
                                  </span>
                                ) : (
                                  <span style={{ color: "#94a3b8", fontSize: "12px" }}>—</span>
                                )}
                              </td>
                              <td>
                                <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                                  <span style={{ fontSize: "14px" }}>
                                    {(ev.role === "system" || (!ev.user_id && (ev.actor || "").toLowerCase().includes("system"))) ? <Settings size={14} /> : <User size={14} />}
                                  </span>
                                  <strong style={{
                                    color: (ev.role === "super_admin" || ev.role === "admin") ? "#2563eb" : "#0f172a",
                                    fontSize: "12px",
                                  }}>
                                    {ev.actor || "System"}
                                  </strong>
                                </div>
                              </td>
                              <td>
                                <span style={{
                                  display: "inline-block",
                                  padding: "2px 7px",
                                  borderRadius: "5px",
                                  fontSize: "10px",
                                  fontWeight: 700,
                                  textTransform: "uppercase",
                                  background:
                                    ev.role === "super_admin"
                                      ? "rgba(147, 51, 234, 0.12)"
                                      : ev.role === "admin"
                                      ? "rgba(37, 99, 235, 0.12)"
                                      : ev.role === "user"
                                      ? "rgba(16, 185, 129, 0.12)"
                                      : "rgba(100, 116, 139, 0.12)",
                                  color:
                                    ev.role === "super_admin"
                                      ? "#7c3aed"
                                      : ev.role === "admin"
                                      ? "#1d4ed8"
                                      : ev.role === "user"
                                      ? "#059669"
                                      : "#475569",
                                  border: `1px solid ${
                                    ev.role === "super_admin"
                                      ? "rgba(147, 51, 234, 0.3)"
                                      : ev.role === "admin"
                                      ? "rgba(37, 99, 235, 0.3)"
                                      : ev.role === "user"
                                      ? "rgba(16, 185, 129, 0.3)"
                                      : "rgba(100, 116, 139, 0.3)"
                                  }`,
                                }}>
                                  {ev.role || "SYSTEM"}
                                </span>
                              </td>
                              <td>
                                <code style={{
                                  fontSize: "11px",
                                  color: "#0369a1",
                                  background: "#f0f9ff",
                                  padding: "2px 6px",
                                  borderRadius: "4px",
                                  border: "1px solid #bae6fd",
                                  fontWeight: 600,
                                  whiteSpace: "nowrap",
                                }}>
                                  {ev.client_ip || "127.0.0.1"}
                                </code>
                              </td>
                              <td>
                                <div style={{ display: "flex", flexDirection: "column", gap: "2px" }}>
                                  <span
                                    style={{
                                      display: "inline-block",
                                      padding: "3px 8px",
                                      borderRadius: "6px",
                                      fontSize: "11px",
                                      fontWeight: 700,
                                      textTransform: "uppercase",
                                      width: "fit-content",
                                      background:
                                        (ev.event_type || "").includes("reject") || (ev.event_type || "").includes("quarantine") || (ev.event_type || "").includes("delete")
                                          ? "rgba(239, 68, 68, 0.15)"
                                          : (ev.event_type || "").includes("approve") || (ev.event_type || "").includes("allow")
                                          ? "rgba(16, 185, 129, 0.15)"
                                          : "rgba(148, 163, 184, 0.15)",
                                      color:
                                        (ev.event_type || "").includes("reject") || (ev.event_type || "").includes("quarantine") || (ev.event_type || "").includes("delete")
                                          ? "#dc2626"
                                          : (ev.event_type || "").includes("approve") || (ev.event_type || "").includes("allow")
                                          ? "#059669"
                                          : "#334155",
                                      border: `1px solid ${
                                        (ev.event_type || "").includes("reject") || (ev.event_type || "").includes("quarantine") || (ev.event_type || "").includes("delete")
                                          ? "rgba(239, 68, 68, 0.3)"
                                          : (ev.event_type || "").includes("approve") || (ev.event_type || "").includes("allow")
                                          ? "rgba(16, 185, 129, 0.3)"
                                          : "rgba(148, 163, 184, 0.3)"
                                      }`,
                                    }}
                                  >
                                    {(ev.action_label || ev.event_type || "").replace(/_/g, " ")}
                                  </span>
                                  {ev.category && (
                                    <span style={{ fontSize: "10px", color: "#64748b" }}>
                                      <Folder size={11} style={{ marginRight: "3px" }} /> {ev.category}
                                    </span>
                                  )}
                                </div>
                              </td>
                              <td style={{ fontSize: "12px", color: "#334155", maxWidth: "380px", wordBreak: "break-word" }}>
                                {ev.details || ev.message}
                              </td>
                              <td style={{ textAlign: "center" }}>
                                {ev.device_id ? <code>#{ev.device_id}</code> : <span style={{ color: "#94a3b8" }}>—</span>}
                              </td>
                              <td style={{ whiteSpace: "nowrap", fontSize: "12px", color: "#475569", fontFamily: "var(--font-mono)" }}>
                                {ev.created_at ? ev.created_at.replace("T", " ").slice(0, 19) : "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

  // ------------------------------------------------------------
  // SETTINGS
  // ------------------------------------------------------------

  const [firewallVendors, setFirewallVendors] = useState([]);
  const [activeDriver, setActiveDriver] = useState(null);
  const [savedConfigs, setSavedConfigs] = useState([]);
  const [liveStatus, setLiveStatus] = useState(null);
  const [loadingLiveStatus, setLoadingLiveStatus] = useState(false);
  const [activeTab, setActiveTab] = useState("active"); // "active" | "configure" | "profiles"
  const [selectedVendor, setSelectedVendor] = useState("sophos");
  const [vendorUserPicked, setVendorUserPicked] = useState(false);
  const [testingConnection, setTestingConnection] = useState(false);
  const [testResult, setTestResult] = useState(null);
  const [savingConfig, setSavingConfig] = useState(false);
  const [saveFeedback, setSaveFeedback] = useState(null);
  const [showFirewallPassword, setShowFirewallPassword] = useState(false);
  const [showFirewallApiKey, setShowFirewallApiKey] = useState(false);

  const [form, setForm] = useState({
    id: null,
    vendor: "sophos",
    name: "Sophos XG/XGS Firewall",
    management_url: "https://192.168.0.10:4444",
    api_key: "",
    username: "Admin",
    password: "",
    verify_tls: false,
    quarantine_group: "NETOPS_Quarantine",
    quarantine_rule: "NETOPS_Quarantine_Block",
    is_active: true,
  });

  const loadFirewallData = async (preserveSelection = true) => {
    try {
      const [vRes, cRes] = await Promise.all([
        fetch(`${API_URL}/firewall/vendors`),
        fetch(`${API_URL}/firewall/config`),
      ]);
      if (vRes.ok) {
        const vendors = await vRes.json();
        setFirewallVendors(vendors);
      }
      if (cRes.ok) {
        const configData = await cRes.json();
        setActiveDriver(configData.active_driver);
        setSavedConfigs(configData.saved_configs || []);
        if (!preserveSelection && !vendorUserPicked && configData.active_driver?.vendor) {
          setSelectedVendor(configData.active_driver.vendor);
        }
      }
    } catch (err) {
      console.error("Error loading firewall config:", err);
    }
  };

  const checkLiveStatus = async () => {
    setLoadingLiveStatus(true);
    try {
      const res = await fetch(`${API_URL}/firewall/live-status`);
      if (res.ok) {
        const data = await res.json();
        setLiveStatus(data);
      }
    } catch (err) {
      setLiveStatus({ connected: false, error: err.message });
    } finally {
      setLoadingLiveStatus(false);
    }
  };

  const [notifForm, setNotifForm] = useState({
    smtp_host: "",
    smtp_port: 587,
    smtp_user: "",
    smtp_password: "",
    smtp_from_email: "noreply@netops.local",
    sms_provider: "africastalking",
    sms_api_key: "",
    sms_username: "",
    sms_sender_id: "",
    sms_webhook_url: "",
    webhook_enabled: false,
    webhook_url: "",
    webhook_platform: "slack",
    alert_email: "",
    alert_email_enabled: false,
    triggers: {
      device_quarantined: true,
      rogue_device_detected: true,
      auth_lockout: true,
      switch_unreachable: true,
      unauthorized_cli_change: true,
    },
    last_webhook_status: null,
    last_webhook_sent_at: null,
    last_webhook_error: null,
  });
  const [notifSaving, setNotifSaving] = useState(false);
  const [notifFeedback, setNotifFeedback] = useState(null);
  const [notifTestChannel, setNotifTestChannel] = useState("webhook");
  const [notifTestRecipient, setNotifTestRecipient] = useState("");
  const [notifTestLoading, setNotifTestLoading] = useState(false);

  // 802.1X / RADIUS Dynamic VLAN States
  const [radiusForm, setRadiusForm] = useState({
    enabled: true,
    auth_port: 1812,
    acct_port: 1813,
    shared_secret: "••••••••",
    quarantine_vlan: 90,
    mab_format: "lowercase_nodelim",
    default_unregistered_policy: "quarantine",
    auto_sync_enabled: true,
  });
  const [radiusSaving, setRadiusSaving] = useState(false);
  const [radiusFeedback, setRadiusFeedback] = useState(null);
  const [radiusSimMac, setRadiusSimMac] = useState("");
  const [radiusSimLoading, setRadiusSimLoading] = useState(false);
  const [radiusSimResult, setRadiusSimResult] = useState(null);
  const [radiusUsersConfig, setRadiusUsersConfig] = useState(null);
  const [radiusClientsConfig, setRadiusClientsConfig] = useState(null);
  const [radiusConfigLoading, setRadiusConfigLoading] = useState(false);

  const loadRadiusSettings = async () => {
    if (!isAdmin) return;
    try {
      const res = await fetch(`${API_URL}/radius/settings`, { headers: getAuthHeaders() });
      if (res.ok) {
        const data = await res.json();
        setRadiusForm((prev) => ({ ...prev, ...data }));
      }
    } catch (_) {}
  };

  const loadNotificationSettings = async () => {
    if (!isAdmin) return;
    try {
      const res = await fetch(`${API_URL}/notifications/settings`, {
        headers: getAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setNotifForm((prev) => ({ ...prev, ...data }));
      }
    } catch (_) {}
  };

  useEffect(() => {
    if (!currentUser) return;
    loadFirewallData(false);
    checkLiveStatus();
    loadNotificationSettings();
    loadRadiusSettings();
  }, [currentUser]);

  const SettingsPage = () => {
    const handleSelectVendor = (vendorId) => {
      setVendorUserPicked(true);
      setSelectedVendor(vendorId);
      const v = firewallVendors.find((item) => item.id === vendorId);
      const existing = savedConfigs.find((item) => item.vendor === vendorId);
      if (existing) {
        setForm({
          id: existing.id,
          vendor: existing.vendor,
          name: existing.name || `${v?.name || vendorId} Profile`,
          management_url: existing.management_url || v?.url_placeholder || "",
          api_key: existing.api_key || "",
          username: existing.username || (v?.requires_username ? "Admin" : ""),
          password: existing.password || "",
          verify_tls: existing.verify_tls ?? false,
          quarantine_group: existing.quarantine_group || "NETOPS_Quarantine",
          quarantine_rule: existing.quarantine_rule || "NETOPS_Quarantine_Block",
          is_active: existing.is_active ?? true,
        });
      } else {
        setForm((prev) => ({
          ...prev,
          id: null,
          vendor: vendorId,
          name: `${v?.name || vendorId} Profile`,
          management_url: v?.url_placeholder || "",
          api_key: "",
          username: v?.requires_username ? (prev.username || "Admin") : "",
          password: "",
        }));
      }
      setTestResult(null);
      setSaveFeedback(null);
      setActiveTab("configure");
    };

    const handleTestConnection = async () => {
      setTestingConnection(true);
      setTestResult(null);
      try {
        const res = await fetch(`${API_URL}/firewall/test`, {
          method: "POST",
          headers: getAuthHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            vendor: form.vendor,
            management_url: form.management_url,
            api_key: form.api_key || null,
            username: form.username || null,
            password: form.password || null,
            verify_tls: form.verify_tls,
            quarantine_group: form.quarantine_group,
          }),
        });
        const data = await res.json();
        setTestResult(data);
      } catch (err) {
        setTestResult({ connected: false, error: err.message });
      } finally {
        setTestingConnection(false);
      }
    };

    const handleSaveConfig = async (e) => {
      e.preventDefault();
      setSavingConfig(true);
      setSaveFeedback(null);
      try {
        const res = await fetch(`${API_URL}/firewall/config`, {
          method: "POST",
          headers: getAuthHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify(form),
        });
        const data = await res.json();
        if (res.ok) {
          setSaveFeedback({ type: "success", text: data.message || "Configuration saved." });
          await loadFirewallData();
          await checkLiveStatus();
        } else {
          setSaveFeedback({ type: "error", text: data.detail || "Failed to save configuration." });
        }
      } catch (err) {
        setSaveFeedback({ type: "error", text: err.message });
      } finally {
        setSavingConfig(false);
      }
    };

    const handleActivateProfile = async (id) => {
      try {
        const res = await fetch(`${API_URL}/firewall/activate/${id}`, {
          method: "POST",
          headers: getAuthHeaders(),
        });
        if (res.ok) {
          await loadFirewallData();
          await checkLiveStatus();
        }
      } catch (err) {
        alert("Activation failed: " + err.message);
      }
    };

    const curVendorMeta = firewallVendors.find((v) => v.id === selectedVendor) || {
      id: selectedVendor,
      name: selectedVendor,
      icon: "Shield",
      requires_username: true,
      requires_password: true,
      requires_api_key: false,
    };

    return (
      <div className="page">
        <div className="page-header">
          <div>
            <div className="page-title">
              <Settings size={18} style={{ marginRight: "8px" }} /> Settings & Multi-Vendor Firewall Center
            </div>
            <div className="page-description">
              Universal firewall integration hub supporting {firewallVendors.length || 15} platforms including Sophos, Fortinet FortiGate, Palo Alto PAN-OS, Check Point Quantum, MikroTik, pfSense/OPNsense, Cisco ASA/Firepower, Juniper SRX, SonicWall, WatchGuard, Ubiquiti, Aruba, Huawei USG, and Linux Gateways.
            </div>
          </div>
        </div>

        {/* TAB BUTTONS */}
        <div style={{ display: "flex", gap: "8px", marginBottom: "20px", borderBottom: "1px solid #cbd5e1", paddingBottom: "12px", flexWrap: "wrap" }}>
          <button
            type="button"
            className={activeTab === "active" ? "primary-button small" : "secondary-button small"}
            onClick={() => setActiveTab("active")}
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            <Shield size={14} style={{ marginRight: "6px" }} /> Active Firewall & Status
          </button>
          <button
            type="button"
            className={activeTab === "configure" ? "primary-button small" : "secondary-button small"}
            onClick={() => setActiveTab("configure")}
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            <Plus size={14} style={{ marginRight: "6px" }} /> Configure / Change Firewall {!isSuperAdmin && "(Locked)"}
          </button>
          <button
            type="button"
            className={activeTab === "profiles" ? "primary-button small" : "secondary-button small"}
            onClick={() => setActiveTab("profiles")}
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            <FileText size={14} style={{ marginRight: "6px" }} /> Saved Firewall Profiles ({savedConfigs.length}) {!isSuperAdmin && "(Locked)"}
          </button>
          <button
            type="button"
            className={activeTab === "notifications" ? "primary-button small" : "secondary-button small"}
            onClick={() => setActiveTab("notifications")}
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            <Bell size={14} style={{ marginRight: "6px" }} /> Webhooks & Alert Gateways
          </button>
          <button
            type="button"
            className={activeTab === "radius" ? "primary-button small" : "secondary-button small"}
            onClick={() => {
              setActiveTab("radius");
              loadRadiusSettings();
            }}
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            <Lock size={14} style={{ marginRight: "6px" }} /> 802.1X / RADIUS Dynamic VLANs
          </button>
          <button
            type="button"
            className={activeTab === "faqs" ? "primary-button small" : "secondary-button small"}
            onClick={() => setActiveTab("faqs")}
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            <HelpCircle size={14} style={{ marginRight: "6px" }} /> FAQs & Knowledge Base
          </button>
        </div>

        {/* TAB 1: ACTIVE FIREWALL & STATUS */}
        {activeTab === "active" && (
          <div className="settings-grid">
            <div className="panel" style={{ gridColumn: "span 2", background: "linear-gradient(180deg, #f8fafc 0%, #ffffff 100%)", borderColor: "#3b82f6" }}>
              <div className="panel-header">
                <div>
                  <div className="panel-title" style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "16px" }}>
                    <Shield size={16} />
                    Active Firewall: {liveStatus?.vendor_title || activeDriver?.vendor_title || "Sophos XG/XGS (SFOS)"}
                  </div>
                  <div className="panel-subtitle">
                    Live isolation, dynamic DHCP synchronization &amp; quarantine enforcement engine
                  </div>
                </div>
                <button
                  type="button"
                  className="secondary-button small"
                  onClick={() => {
                    refreshAll();
                    checkLiveStatus();
                  }}
                  disabled={loadingLiveStatus || refreshingAll}
                >
                  {loadingLiveStatus || refreshingAll ? "Checking..." : <><RefreshCw size={13} style={{ marginRight: "4px" }} /> Refresh Status</>}
                </button>
              </div>

              <div className="settings-row">
                <span>Active Vendor Platform</span>
                <span style={{ fontWeight: "700", color: "#2563eb" }}>
                  {liveStatus?.vendor_title || activeDriver?.vendor_title || "Sophos XG/XGS"}
                </span>
              </div>

              <div className="settings-row">
                <span>Management Endpoint</span>
                <code>{activeDriver?.management_url || "192.168.0.10:4444"} {liveStatus?.api_version ? `(${liveStatus.api_version})` : ""}</code>
              </div>

              <div className="settings-row">
                <span>Live Reachability Status</span>
                <span className="settings-status">
                  <span className={`status-dot ${liveStatus?.connected ? "online" : "offline"}`} />
                  {liveStatus?.connected ? "Active & Enforcing (Live Hardware Connected)" : liveStatus?.error ? `Disconnected: ${liveStatus.error}` : "Checking..."}
                </span>
              </div>

              <div className="settings-row">
                <span>Quarantine Policy / Rule</span>
                <span style={{ color: liveStatus?.quarantine_rule_active ? "#22c55e" : "#ef4444", fontWeight: "600" }}>
                  {liveStatus?.quarantine_rule_active ? `${activeDriver?.quarantine_rule || "NETOPS_Quarantine_Block"} (Active)` : "Not Installed / Group Empty"}
                </span>
              </div>

              <div className="settings-row">
                <span>Active Quarantined Devices</span>
                <span style={{ fontWeight: "700", color: "#f59e0b" }}>
                  {liveStatus?.quarantined_hosts_count !== undefined ? `${liveStatus.quarantined_hosts_count} device(s) isolated` : "Querying..."}
                </span>
              </div>

              <div className="settings-row">
                <span>Protected Infrastructure IPs</span>
                <code style={{ fontSize: "11px" }}>192.168.0.1, 192.168.0.10, 192.168.0.13, 192.168.0.101</code>
              </div>

              <div style={{ padding: "12px 16px", marginTop: "12px", background: "rgba(59, 130, 246, 0.08)", borderRadius: "6px", fontSize: "12px", color: "#1d4ed8" }}>
                <Lightbulb size={14} color="#d97706" style={{ marginRight: "4px" }} /> <strong>Multi-Vendor Flexibility:</strong> Click any firewall platform below (Fortinet FortiGate, Palo Alto, Check Point, MikroTik, pfSense, Cisco, Juniper, SonicWall, WatchGuard, Ubiquiti, Aruba, Huawei, etc.) to configure and activate it.
              </div>
            </div>

            {/* QUICK MULTI-VENDOR SELECTOR RIGHT ON TAB 1 */}
            <div className="panel" style={{ gridColumn: "span 2" }}>
              <div className="panel-header">
                <div>
                  <div className="panel-title">
                    <Globe size={15} style={{ marginRight: "6px" }} /> Supported Firewall Platforms ({firewallVendors.length}) — Click Any Vendor to Configure
                  </div>
                  <div className="panel-subtitle">
                    Select any enterprise or open-source firewall below to open its configuration profile
                  </div>
                </div>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(210px, 1fr))", gap: "10px" }}>
                {firewallVendors.map((v) => {
                  const isCurrentActive = (liveStatus?.vendor || activeDriver?.vendor) === v.id;
                  return (
                    <div
                      key={v.id}
                      onClick={() => handleSelectVendor(v.id)}
                      style={{
                        padding: "12px",
                        borderRadius: "8px",
                        border: isCurrentActive ? "2px solid #10b981" : "1px solid #cbd5e1",
                        background: isCurrentActive ? "rgba(16, 185, 129, 0.1)" : "#ffffff",
                        cursor: "pointer",
                        transition: "all 0.15s ease",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "6px", marginBottom: "4px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                          <span style={{ fontSize: "20px" }}>{v.icon}</span>
                          <span style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>{v.name}</span>
                        </div>
                        {isCurrentActive && (
                          <span className="status-badge allowed" style={{ fontSize: "9px", padding: "1px 5px" }}>
                            ACTIVE
                          </span>
                        )}
                      </div>
                      <div style={{ fontSize: "11px", color: "#475569", lineHeight: "1.35" }}>
                        {v.description}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* PLATFORM API PANELS */}
            <div className="panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Backend API Service</div>
                  <div className="panel-subtitle">FastAPI REST engine</div>
                </div>
              </div>
              <div className="settings-row">
                <span>API URL</span>
                <code>{API_URL}</code>
              </div>
              <div className="settings-row">
                <span>WebSocket</span>
                <code>{WS_URL}</code>
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Frontend Status</div>
                  <div className="panel-subtitle">WebSocket telemetry sync</div>
                </div>
              </div>
              <div className="settings-row">
                <span>WebSocket Link</span>
                <span className="settings-status">
                  <span className={`status-dot ${wsConnected ? "online" : "offline"}`} />
                  {wsConnected ? "Real-Time Connected" : "Reconnecting"}
                </span>
              </div>
              <div className="settings-row">
                <span>Scan Subnet</span>
                <code>{detectedSubnet || "Auto"}</code>
              </div>
            </div>

            {/* TECHNICAL SUPPORT & DEVELOPER CONTACT */}
            <div className="panel" style={{ gridColumn: "span 2", background: "linear-gradient(180deg, #f8fafc 0%, #ffffff 100%)", borderColor: "#3b82f6" }}>
              <div className="panel-header">
                <div>
                  <div className="panel-title" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <Phone size={15} style={{ marginRight: "6px" }} /> Technical Support & Developer Inquiries
                  </div>
                  <div className="panel-subtitle">
                    Direct developer assistance, incident escalations, and administrator onboarding
                  </div>
                </div>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: "16px", padding: "8px 0" }}>
                <div style={{ background: "#eff6ff", border: "1px solid #bfdbfe", borderRadius: "8px", padding: "14px 18px" }}>
                  <div style={{ fontSize: "11px", color: "#1e40af", fontWeight: "700", textTransform: "uppercase", marginBottom: "4px" }}>
                    Phone / WhatsApp Hotline
                  </div>
                  <a
                    href="tel:+254704393504"
                    style={{ fontSize: "16px", fontWeight: "800", color: "#1d4ed8", textDecoration: "none", display: "inline-flex", alignItems: "center", gap: "6px" }}
                  >
                    <Phone size={13} style={{ marginRight: "4px" }} /> +254704393504
                  </a>
                  <div style={{ fontSize: "11px", color: "#64748b", marginTop: "4px" }}>
                    Available 24/7 for urgent network operations, enforcement, and quarantine support
                  </div>
                </div>

                <div style={{ background: "#f0fdf4", border: "1px solid #bbf7d0", borderRadius: "8px", padding: "14px 18px" }}>
                  <div style={{ fontSize: "11px", color: "#166534", fontWeight: "700", textTransform: "uppercase", marginBottom: "4px" }}>
                    Email Address
                  </div>
                  <a
                    href="mailto:rogersiru@gmail.com?subject=NETOPS%20Version%202%20Support"
                    style={{ fontSize: "16px", fontWeight: "800", color: "#15803d", textDecoration: "none", display: "inline-flex", alignItems: "center", gap: "6px" }}
                  >
                    <Mail size={13} style={{ marginRight: "4px" }} /> rogersiru@gmail.com
                  </a>
                  <div style={{ fontSize: "11px", color: "#64748b", marginTop: "4px" }}>
                    Official developer email for technical feedback, bug reports &amp; system integrations
                  </div>
                </div>
              </div>

              {/* SERVICES WE OFFER IN SETTINGS */}
              <div style={{ marginTop: "20px", paddingTop: "18px", borderTop: "1px solid #e2e8f0" }}>
                <div style={{ fontSize: "12px", fontWeight: "700", color: "#0f172a", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "12px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <Wrench size={15} style={{ marginRight: "6px" }} /> Services We Offer
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: "12px" }}>
                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 14px", display: "flex", gap: "12px", alignItems: "flex-start" }}>
                    <span style={{ fontSize: "20px", background: "#e0f2fe", padding: "6px", borderRadius: "6px", display: "inline-flex", alignItems: "center" }}><Camera size={20} color="#0284c7" /></span>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>CCTV Installation</div>
                      <div style={{ fontSize: "12px", color: "#64748b", marginTop: "2px" }}>Commercial &amp; residential IP/analog surveillance setups, NVR configuration, and remote live feeds</div>
                    </div>
                  </div>
                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 14px", display: "flex", gap: "12px", alignItems: "flex-start" }}>
                    <span style={{ fontSize: "20px", background: "#ecfdf5", padding: "6px", borderRadius: "6px", display: "inline-flex", alignItems: "center" }}><Cable size={20} color="#059669" /></span>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Structured Cabling</div>
                      <div style={{ fontSize: "12px", color: "#64748b", marginTop: "2px" }}>Cat6/Fiber optic trunking, network rack dressing, patch panel termination &amp; cable testing</div>
                    </div>
                  </div>
                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 14px", display: "flex", gap: "12px", alignItems: "flex-start" }}>
                    <span style={{ fontSize: "20px", background: "#f5f3ff", padding: "6px", borderRadius: "6px", display: "inline-flex", alignItems: "center" }}><Globe size={20} color="#7c3aed" /></span>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Websites Maintenance</div>
                      <div style={{ fontSize: "12px", color: "#64748b", marginTop: "2px" }}>Full-stack site maintenance, uptime monitoring, security hardening, SSL management &amp; backups</div>
                    </div>
                  </div>
                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 14px", display: "flex", gap: "12px", alignItems: "flex-start" }}>
                    <span style={{ fontSize: "20px", background: "#eff6ff", padding: "6px", borderRadius: "6px", display: "inline-flex", alignItems: "center" }}><Laptop size={20} color="#2563eb" /></span>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Software Installations and Updates</div>
                      <div style={{ fontSize: "12px", color: "#64748b", marginTop: "2px" }}>OS deployment, patch baseline rollouts, enterprise software packaging &amp; license setup</div>
                    </div>
                  </div>
                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 14px", display: "flex", gap: "12px", alignItems: "flex-start" }}>
                    <span style={{ fontSize: "20px", background: "#fff7ed", padding: "6px", borderRadius: "6px", display: "inline-flex", alignItems: "center" }}><Settings size={20} color="#d97706" /></span>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Hardware Performance Maintenance</div>
                      <div style={{ fontSize: "12px", color: "#64748b", marginTop: "2px" }}>Component diagnostic testing, thermal servicing, dust cleaning &amp; hardware tuning</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: CONFIGURE / CHANGE FIREWALL */}
        {activeTab === "configure" && (
          <div>
            {!isAdmin && !isSuperAdmin && (
              <div className="panel" style={{ background: "#fff1f2", border: "1px solid #fecdd3", padding: "18px 20px", borderRadius: "10px", marginBottom: "20px" }}>
                <div style={{ display: "flex", alignItems: "center", gap: "10px", color: "#9f1239", fontWeight: "800", fontSize: "16px" }}>
                  <Lock size={14} style={{ marginRight: "6px" }} /> Firewall Secrets & Credentials Locked (Admin Access Required)
                </div>
                <div style={{ fontSize: "13px", color: "#881337", marginTop: "8px", lineHeight: "1.5" }}>
                  Modifying firewall credentials, API tokens, and management URLs requires <strong>Administrator or Super Administrator</strong> privileges. Standard users can monitor active firewall status and enforce device quarantine, but cannot alter core firewall connection secrets.
                </div>
              </div>
            )}

            {/* VENDOR SELECTOR CARDS */}
            <div style={{ marginBottom: "20px" }}>
              <div style={{ fontSize: "13px", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.06em", color: "#475569", marginBottom: "10px" }}>
                1. SELECT FIREWALL APPLIANCE VENDOR
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: "12px" }}>
                {firewallVendors.map((v) => {
                  const isSelected = selectedVendor === v.id;
                  return (
                    <div
                      key={v.id}
                      onClick={() => handleSelectVendor(v.id)}
                      style={{
                        padding: "14px",
                        borderRadius: "8px",
                        border: isSelected ? "2px solid #3b82f6" : "1px solid #cbd5e1",
                        background: isSelected ? "rgba(59, 130, 246, 0.15)" : "#ffffff",
                        cursor: "pointer",
                        transition: "all 0.15s ease",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "6px" }}>
                        <span style={{ fontSize: "22px" }}>{v.icon}</span>
                        <div style={{ fontWeight: "700", fontSize: "14px", color: isSelected ? "#60a5fa" : "#0f172a" }}>
                          {v.name}
                        </div>
                      </div>
                      <div style={{ fontSize: "11px", color: "#475569", lineHeight: "1.4" }}>
                        {v.description}
                      </div>
                      <div style={{ marginTop: "8px", fontSize: "10px", color: "#64748b" }}>
                        Default Port: <strong>{v.default_port ? v.default_port : "Local"}</strong>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* CONFIGURATION FORM */}
            <div className="panel" style={{ maxWidth: "800px" }}>
              <div className="panel-header">
                <div>
                  <div className="panel-title" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <span>{curVendorMeta.icon}</span> Configure {curVendorMeta.name}
                  </div>
                  <div className="panel-subtitle">
                    Enter the management address and credentials for this appliance.
                  </div>
                </div>
              </div>

              {saveFeedback && (
                <div
                  style={{
                    padding: "10px 14px",
                    borderRadius: "6px",
                    marginBottom: "16px",
                    background: saveFeedback.type === "success" ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                    border: `1px solid ${saveFeedback.type === "success" ? "#10b981" : "#ef4444"}`,
                    color: saveFeedback.type === "success" ? "#34d399" : "#dc2626",
                    fontSize: "13px",
                  }}
                >
                  {saveFeedback.text}
                </div>
              )}

              <form onSubmit={handleSaveConfig}>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "16px" }}>
                  <div>
                    <label style={{ display: "block", marginBottom: "6px", fontSize: "12px", fontWeight: "700", color: "#1e293b" }}>
                      Profile Name
                    </label>
                    <input
                      type="text"
                      value={form.name}
                      onChange={(e) => setForm({ ...form, name: e.target.value })}
                      placeholder="e.g. Primary Edge Firewall"
                      required
                      style={{ width: "100%", padding: "10px 12px", background: "#ffffff", border: "1.5px solid #94a3b8", borderRadius: "6px", color: "#0f172a", fontSize: "13px", fontWeight: "500", outline: "none", boxSizing: "border-box" }}
                    />
                  </div>

                  <div>
                    <label style={{ display: "block", marginBottom: "6px", fontSize: "12px", fontWeight: "700", color: "#1e293b" }}>
                      Management URL / IP
                    </label>
                    <input
                      type="text"
                      value={form.management_url}
                      onChange={(e) => setForm({ ...form, management_url: e.target.value })}
                      placeholder={curVendorMeta.url_placeholder || "https://192.168.0.1"}
                      style={{ width: "100%", padding: "10px 12px", background: "#ffffff", border: "1.5px solid #94a3b8", borderRadius: "6px", color: "#0f172a", fontSize: "13px", fontFamily: "var(--font-mono)", fontWeight: "600", outline: "none", boxSizing: "border-box" }}
                    />
                  </div>
                </div>

                {curVendorMeta.requires_api_key && (
                  <div style={{ marginBottom: "16px" }}>
                    <label style={{ display: "block", marginBottom: "6px", fontSize: "12px", fontWeight: "700", color: "#1e293b" }}>
                      API Token / Secret Key
                    </label>
                    <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                      <input
                        type={showFirewallApiKey ? "text" : "password"}
                        value={form.api_key}
                        onChange={(e) => setForm({ ...form, api_key: e.target.value })}
                        placeholder="Enter API token (e.g. FortiOS REST token or pfSense key)"
                        style={{ width: "100%", padding: "10px 42px 10px 12px", background: "#ffffff", border: "1.5px solid #94a3b8", borderRadius: "6px", color: "#0f172a", fontSize: "13px", fontFamily: "var(--font-mono)", fontWeight: "600", outline: "none", boxSizing: "border-box" }}
                      />
                      <button
                        type="button"
                        onClick={() => setShowFirewallApiKey(!showFirewallApiKey)}
                        style={{ position: "absolute", right: "10px", background: "none", border: "none", cursor: "pointer", fontSize: "16px", padding: "4px" }}
                        title={showFirewallApiKey ? "Hide API Key" : "Show API Key"}
                      >
                        {showFirewallApiKey ? <Eye size={14} /> : <EyeOff size={14} />}
                      </button>
                    </div>
                  </div>
                )}

                {(curVendorMeta.requires_username || curVendorMeta.requires_password) && (
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "16px" }}>
                    {curVendorMeta.requires_username && (
                      <div>
                        <label style={{ display: "block", marginBottom: "6px", fontSize: "12px", fontWeight: "700", color: "#1e293b" }}>
                          Administrator Username
                        </label>
                        <input
                          type="text"
                          value={form.username}
                          onChange={(e) => setForm({ ...form, username: e.target.value })}
                          placeholder="e.g. Admin or admin"
                          style={{ width: "100%", padding: "10px 12px", background: "#ffffff", border: "1.5px solid #94a3b8", borderRadius: "6px", color: "#0f172a", fontSize: "13px", fontWeight: "500", outline: "none", boxSizing: "border-box" }}
                        />
                      </div>
                    )}
                    {curVendorMeta.requires_password && (
                      <div>
                        <label style={{ display: "block", marginBottom: "6px", fontSize: "12px", fontWeight: "700", color: "#1e293b" }}>
                          Administrator Password
                        </label>
                        <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                          <input
                            type={showFirewallPassword ? "text" : "password"}
                            value={form.password}
                            onChange={(e) => setForm({ ...form, password: e.target.value })}
                            placeholder="Enter firewall admin password"
                            style={{ width: "100%", padding: "10px 42px 10px 12px", background: "#ffffff", border: "1.5px solid #94a3b8", borderRadius: "6px", color: "#0f172a", fontSize: "13px", fontWeight: "500", outline: "none", boxSizing: "border-box" }}
                          />
                          <button
                            type="button"
                            onClick={() => setShowFirewallPassword(!showFirewallPassword)}
                            style={{ position: "absolute", right: "10px", background: "none", border: "none", cursor: "pointer", fontSize: "16px", padding: "4px" }}
                            title={showFirewallPassword ? "Hide password" : "Show password"}
                          >
                            {showFirewallPassword ? <Eye size={14} /> : <EyeOff size={14} />}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "16px" }}>
                  <div>
                    <label style={{ display: "block", marginBottom: "6px", fontSize: "12px", fontWeight: "700", color: "#1e293b" }}>
                      Quarantine Group / Address List Name
                    </label>
                    <input
                      type="text"
                      value={form.quarantine_group}
                      onChange={(e) => setForm({ ...form, quarantine_group: e.target.value })}
                      style={{ width: "100%", padding: "10px 12px", background: "#ffffff", border: "1.5px solid #94a3b8", borderRadius: "6px", color: "#0f172a", fontSize: "13px", fontFamily: "var(--font-mono)", fontWeight: "600", outline: "none", boxSizing: "border-box" }}
                    />
                  </div>
                  <div>
                    <label style={{ display: "block", marginBottom: "6px", fontSize: "12px", fontWeight: "700", color: "#1e293b" }}>
                      Top Quarantine Block Rule Name
                    </label>
                    <input
                      type="text"
                      value={form.quarantine_rule}
                      onChange={(e) => setForm({ ...form, quarantine_rule: e.target.value })}
                      style={{ width: "100%", padding: "10px 12px", background: "#ffffff", border: "1.5px solid #94a3b8", borderRadius: "6px", color: "#0f172a", fontSize: "13px", fontFamily: "var(--font-mono)", fontWeight: "600", outline: "none", boxSizing: "border-box" }}
                    />
                  </div>
                </div>

                <div style={{ display: "flex", gap: "24px", alignItems: "center", marginBottom: "20px" }}>
                  <label style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontSize: "13px", cursor: "pointer", color: "#334155" }}>
                    <input
                      type="checkbox"
                      checked={form.verify_tls}
                      onChange={(e) => setForm({ ...form, verify_tls: e.target.checked })}
                    />
                    Verify SSL/TLS Certificate (Recommended False for Self-Signed certs)
                  </label>

                  <label style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontSize: "13px", cursor: "pointer", color: "#2563eb", fontWeight: "600" }}>
                    <input
                      type="checkbox"
                      checked={form.is_active}
                      onChange={(e) => setForm({ ...form, is_active: e.target.checked })}
                    />
                    Set as Currently Active Firewall
                  </label>
                </div>

                {/* TEST RESULT FEEDBACK BANNER */}
                {testResult && (
                  <div
                    style={{
                      padding: "12px 16px",
                      borderRadius: "6px",
                      marginBottom: "16px",
                      background: testResult.connected ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                      border: `1px solid ${testResult.connected ? "#10b981" : "#ef4444"}`,
                    }}
                  >
                    <div style={{ fontWeight: "700", fontSize: "14px", color: testResult.connected ? "#34d399" : "#dc2626", display: "flex", alignItems: "center", gap: "6px" }}>
                      {testResult.connected ? <Check size={14} color="#16a34a" /> : <X size={14} color="#dc2626" />}
                      {testResult.connected ? "Connection Test Successful!" : "Connection Test Failed"}
                    </div>
                    <div style={{ fontSize: "12px", marginTop: "4px", color: "#334155" }}>
                      {testResult.connected ? (
                        <>
                          Connected to <strong>{testResult.vendor_title}</strong> at <code>{testResult.firewall_ip || form.management_url}</code>. Firmware: <code>{testResult.api_version || "OK"}</code>. Quarantine Rule Active: {testResult.quarantine_rule_active ? "Yes" : "No"}.
                          {testResult.message && <div style={{ marginTop: "4px", color: "#047857", fontWeight: "600" }}>ℹ️ {testResult.message}</div>}
                        </>
                      ) : (
                        <>Error: {testResult.error || "Appliance refused connection or credentials invalid."}</>
                      )}
                    </div>
                  </div>
                )}

                {/* ACTION BUTTONS */}
                <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={handleTestConnection}
                    disabled={testingConnection || (!isAdmin && !isSuperAdmin)}
                    title={(!isAdmin && !isSuperAdmin) ? "Administrator privileges required to test firewall credentials" : "Test connection"}
                    style={{ fontWeight: "600", display: "inline-flex", alignItems: "center", gap: "6px" }}
                  >
                    {testingConnection ? "Testing Connection..." : <><Zap size={13} style={{ marginRight: "4px" }} /> Test Connection</>}
                  </button>

                  <button
                    type="submit"
                    className="primary-button"
                    disabled={savingConfig || (!isAdmin && !isSuperAdmin)}
                    title={(!isAdmin && !isSuperAdmin) ? "Administrator privileges required to save firewall credentials" : "Save & Activate Firewall"}
                    style={{ fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "6px", opacity: (!isAdmin && !isSuperAdmin) ? 0.6 : 1 }}
                  >
                    {(isAdmin || isSuperAdmin) ? <Save size={13} style={{ marginRight: "4px" }} /> : <Lock size={13} style={{ marginRight: "4px" }} />} {savingConfig ? "Saving & Enforcing..." : (isAdmin || isSuperAdmin) ? "Save & Activate Firewall" : "Firewall Secrets Locked (Admin Only)"}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* TAB 3: SAVED FIREWALL PROFILES */}
        {activeTab === "profiles" && (
          <div className="panel">
            <div className="panel-header">
              <div>
                <div className="panel-title">Saved Firewall Integration Profiles</div>
                <div className="panel-subtitle">Manage multiple firewalls across headquarters, branches, or data centers.</div>
              </div>
            </div>

            <div className="table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>STATUS</th>
                    <th>PROFILE NAME</th>
                    <th>VENDOR</th>
                    <th>MANAGEMENT URL</th>
                    <th>QUARANTINE RULE</th>
                    <th style={{ textAlign: "right" }}>ACTIONS</th>
                  </tr>
                </thead>
                <tbody>
                  {savedConfigs.length === 0 ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: "center", padding: "24px", color: "#475569" }}>
                        No firewall profiles saved in database yet. Sophos is currently loaded from environment settings. Click <strong>"Configure / Change Firewall"</strong> to add one.
                      </td>
                    </tr>
                  ) : (
                    savedConfigs.map((cfg) => (
                      <tr key={cfg.id} style={cfg.is_active ? { background: "rgba(59, 130, 246, 0.08)" } : {}}>
                        <td>
                          {cfg.is_active ? (
                            <span className="status-badge allowed" style={{ fontSize: "11px", fontWeight: "700" }}>
                              ACTIVE
                            </span>
                          ) : (
                            <span className="status-badge offline" style={{ fontSize: "11px" }}>
                              STANDBY
                            </span>
                          )}
                        </td>
                        <td style={{ fontWeight: "700", color: "#0f172a" }}>{cfg.name}</td>
                        <td>
                          <span style={{ textTransform: "uppercase", fontSize: "11px", padding: "2px 6px", background: "#f8fafc", borderRadius: "4px", color: "#334155" }}>
                            {cfg.vendor}
                          </span>
                        </td>
                        <td><code style={{ fontSize: "12px" }}>{cfg.management_url || "Local"}</code></td>
                        <td><code>{cfg.quarantine_rule}</code></td>
                        <td style={{ textAlign: "right" }}>
                          {isSuperAdmin && (
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{ marginRight: "6px" }}
                              onClick={() => {
                                setSelectedVendor(cfg.vendor);
                                setForm({
                                  id: cfg.id,
                                  vendor: cfg.vendor,
                                  name: cfg.name || "",
                                  management_url: cfg.management_url || "",
                                  api_key: cfg.api_key || "",
                                  username: cfg.username || "",
                                  password: cfg.password || "",
                                  verify_tls: cfg.verify_tls ?? false,
                                  quarantine_group: cfg.quarantine_group || "NETOPS_Quarantine",
                                  quarantine_rule: cfg.quarantine_rule || "NETOPS_Quarantine_Block",
                                  is_active: cfg.is_active ?? false,
                                });
                                setActiveTab("configure");
                              }}
                            >
                              <Pencil size={11} style={{ marginRight: "3px" }} /> Edit
                            </button>
                          )}
                          {!cfg.is_active && isSuperAdmin && (
                            <button
                              type="button"
                              className="primary-button small"
                              onClick={() => handleActivateProfile(cfg.id)}
                            >
                              <Zap size={11} style={{ marginRight: "3px" }} /> Activate
                            </button>
                          )}
                          {!isSuperAdmin && (
                            <span style={{ fontSize: "11px", color: "#94a3b8", display: "inline-flex", alignItems: "center", gap: "3px" }}><Lock size={10} /> Read-Only</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 4: REAL-TIME WEBHOOKS & ALERT GATEWAYS */}
        {activeTab === "notifications" && (
          <div className="panel">
            <div className="panel-header">
              <div>
                <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                  <Bell size={16} style={{ marginRight: "6px" }} /> Real-Time Webhooks & Alert Delivery Gateways
                </div>
                <div className="panel-subtitle">
                  Configure instant Slack, Discord, and Custom Webhook notifications for security breaches, rogue devices, switch CLI drift, and brute-force lockouts, alongside SMTP Email &amp; SMS OTP gateways.
                </div>
              </div>
            </div>

            {notifFeedback && (
              <div
                style={{
                  margin: "0 18px 16px",
                  padding: "12px 16px",
                  borderRadius: "8px",
                  background: notifFeedback.type === "success" ? "rgba(16, 185, 129, 0.14)" : "rgba(239, 68, 68, 0.14)",
                  border: `1px solid ${notifFeedback.type === "success" ? "#10b981" : "#ef4444"}`,
                  color: notifFeedback.type === "success" ? "#10b981" : "#ef4444",
                  fontSize: "13px",
                  fontWeight: "600",
                }}
              >
                {notifFeedback.text}
              </div>
            )}

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", gap: "20px", padding: "0 18px 18px" }}>
              {/* CARD 1: REAL-TIME WEBHOOK ALERTING */}
              <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "10px", padding: "18px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
                  <div style={{ fontWeight: "700", fontSize: "14px", color: "#6366f1", display: "flex", alignItems: "center", gap: "6px" }}>
                    <Zap size={14} style={{ marginRight: "6px" }} /> Real-Time Webhooks (Slack / Discord / JSON)
                  </div>
                  <label style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "12px", cursor: "pointer", fontWeight: "600", color: notifForm.webhook_enabled ? "#10b981" : "#64748b" }}>
                    <input
                      type="checkbox"
                      checked={Boolean(notifForm.webhook_enabled)}
                      onChange={(e) => setNotifForm({ ...notifForm, webhook_enabled: e.target.checked })}
                    />
                    {notifForm.webhook_enabled ? "Enabled" : "Disabled"}
                  </label>
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>
                    Webhook Destination Platform
                  </label>
                  <select
                    value={notifForm.webhook_platform || "slack"}
                    onChange={(e) => setNotifForm({ ...notifForm, webhook_platform: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  >
                    <option value="slack">Slack (Incoming Webhook Block Kit & Attachments)</option>
                    <option value="discord">Discord (Rich Embed Cards with Severity Colors)</option>
                    <option value="generic">Generic JSON (REST API / SIEM / NOC Integration)</option>
                  </select>
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>
                    Webhook URL (Slack / Discord / Custom endpoint)
                  </label>
                  <input
                    type="url"
                    placeholder={
                      notifForm.webhook_platform === "discord"
                        ? "https://discord.com/api/webhooks/..."
                        : notifForm.webhook_platform === "generic"
                        ? "https://siem.internal.company.com/api/alerts"
                        : "https://hooks.slack.com/services/T.../B.../..."
                    }
                    value={notifForm.webhook_url || ""}
                    onChange={(e) => setNotifForm({ ...notifForm, webhook_url: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px", fontFamily: "var(--font-mono)" }}
                  />
                </div>

                <div style={{ marginBottom: "12px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px" }}>
                    <label style={{ fontSize: "11px", color: "#475569" }}>Emergency Alert Email Recipient</label>
                    <label style={{ display: "flex", alignItems: "center", gap: "4px", fontSize: "11px", cursor: "pointer", color: notifForm.alert_email_enabled ? "#10b981" : "#64748b" }}>
                      <input
                        type="checkbox"
                        checked={Boolean(notifForm.alert_email_enabled)}
                        onChange={(e) => setNotifForm({ ...notifForm, alert_email_enabled: e.target.checked })}
                      />
                      Send Email Alerts
                    </label>
                  </div>
                  <input
                    type="email"
                    placeholder="security-noc@netops.local"
                    value={notifForm.alert_email || ""}
                    onChange={(e) => setNotifForm({ ...notifForm, alert_email: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  />
                </div>

                {/* DISPATCH HEALTH BADGE */}
                <div style={{ background: "#ffffff", border: "1px solid #e2e8f0", borderRadius: "6px", padding: "8px 12px", fontSize: "11px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ color: "#64748b" }}>Last Dispatch:</span>
                  <span style={{ fontWeight: "600", color: notifForm.last_webhook_status === "success" ? "#10b981" : notifForm.last_webhook_status === "failed" ? "#ef4444" : "#94a3b8" }}>
                    {notifForm.last_webhook_status === "success" ? "Sent successfully" : notifForm.last_webhook_status === "failed" ? `Error: ${notifForm.last_webhook_error || "Failed"}` : "No dispatches yet"}
                  </span>
                </div>
              </div>

              {/* CARD 2: SECURITY ALERT TRIGGER RULES */}
              <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "10px", padding: "18px" }}>
                <div style={{ fontWeight: "700", fontSize: "14px", color: "#b91c1c", marginBottom: "12px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <ShieldAlert size={14} style={{ marginRight: "6px" }} /> Active Security Alert Triggers
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                  {[
                    {
                      key: "device_quarantined",
                      title: "Device Quarantined / Isolated",
                      desc: "Triggered when endpoint is moved to VLAN 90 quarantine or isolated by admin",
                    },
                    {
                      key: "rogue_device_detected",
                      title: "Rogue / Unknown LAN Device",
                      desc: "Triggered when ARP/DHCP discovery finds unregistered MAC or static conflict",
                    },
                    {
                      key: "auth_lockout",
                      title: "Brute-Force Account Lockout",
                      desc: "Triggered after 3 consecutive failed login attempts on any admin/user account",
                    },
                    {
                      key: "switch_unreachable",
                      title: "Network Switch Unreachable",
                      desc: "Triggered when switch drops offline, fails ping, or rejects SSH credentials",
                    },
                    {
                      key: "unauthorized_cli_change",
                      title: "Switch CLI Drift / Sensitive Discrepancy",
                      desc: "Triggered when backup diff discovers unauthorized secrets, VLANs, or trunk changes",
                    },
                  ].map((trig) => {
                    const isChecked = notifForm.triggers ? notifForm.triggers[trig.key] !== false : true;
                    return (
                      <label
                        key={trig.key}
                        style={{
                          display: "flex",
                          alignItems: "flex-start",
                          gap: "10px",
                          padding: "8px 10px",
                          background: "#ffffff",
                          border: `1px solid ${isChecked ? "#cbd5e1" : "#e2e8f0"}`,
                          borderRadius: "6px",
                          cursor: "pointer",
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={isChecked}
                          onChange={(e) => {
                            const updated = { ...(notifForm.triggers || {}) };
                            updated[trig.key] = e.target.checked;
                            setNotifForm({ ...notifForm, triggers: updated });
                          }}
                          style={{ marginTop: "3px" }}
                        />
                        <div>
                          <div style={{ fontSize: "12px", fontWeight: "700", color: isChecked ? "#0f172a" : "#94a3b8" }}>
                            {trig.title}
                          </div>
                          <div style={{ fontSize: "10px", color: "#64748b" }}>
                            {trig.desc}
                          </div>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              {/* CARD 3: EMAIL SMTP CARD */}
              <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "10px", padding: "18px" }}>
                <div style={{ fontWeight: "700", fontSize: "14px", color: "#2563eb", marginBottom: "12px" }}>
                  <Mail size={14} style={{ marginRight: "6px" }} /> Email Gateway (SMTP / Gmail / Office 365)
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: "10px", marginBottom: "10px" }}>
                  <div>
                    <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>SMTP Host</label>
                    <input
                      type="text"
                      placeholder="smtp.gmail.com"
                      value={notifForm.smtp_host || ""}
                      onChange={(e) => setNotifForm({ ...notifForm, smtp_host: e.target.value })}
                      style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                    />
                  </div>
                  <div>
                    <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>Port (587 or 465)</label>
                    <input
                      type="number"
                      value={notifForm.smtp_port || 587}
                      onChange={(e) => setNotifForm({ ...notifForm, smtp_port: Number(e.target.value) })}
                      style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                    />
                  </div>
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>SMTP Username / Email Address</label>
                  <input
                    type="text"
                    placeholder="your-email@gmail.com"
                    value={notifForm.smtp_user || ""}
                    onChange={(e) => setNotifForm({ ...notifForm, smtp_user: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  />
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>SMTP Password / Gmail App Password</label>
                  <input
                    type="password"
                    placeholder="Enter SMTP or Gmail App Password"
                    value={notifForm.smtp_password || ""}
                    onChange={(e) => setNotifForm({ ...notifForm, smtp_password: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  />
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>From Email Address</label>
                  <input
                    type="text"
                    placeholder="noreply@netops.local"
                    value={notifForm.smtp_from_email || ""}
                    onChange={(e) => setNotifForm({ ...notifForm, smtp_from_email: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  />
                </div>
              </div>

              {/* CARD 4: SMS GATEWAY CARD */}
              <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "10px", padding: "18px" }}>
                <div style={{ fontWeight: "700", fontSize: "14px", color: "#059669", marginBottom: "12px" }}>
                  <Phone size={14} style={{ marginRight: "6px" }} /> SMS Gateway (Africa&apos;s Talking / Twilio / Webhook)
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>SMS Gateway Provider</label>
                  <select
                    value={notifForm.sms_provider || "africastalking"}
                    onChange={(e) => setNotifForm({ ...notifForm, sms_provider: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  >
                    <option value="africastalking">Africa&apos;s Talking SMS API (Kenya / Africa)</option>
                    <option value="twilio">Twilio Programmable SMS</option>
                    <option value="webhook">Custom HTTP / REST SMS Gateway</option>
                  </select>
                </div>

                {notifForm.sms_provider !== "webhook" && (
                  <div style={{ marginBottom: "10px" }}>
                    <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>
                      {notifForm.sms_provider === "twilio" ? "Twilio Account SID" : "Africa's Talking Username (use 'sandbox' for testing)"}
                    </label>
                    <input
                      type="text"
                      placeholder={notifForm.sms_provider === "twilio" ? "ACxxxxxxxxxxxxxxxx" : "sandbox or your AT username"}
                      value={notifForm.sms_username || ""}
                      onChange={(e) => setNotifForm({ ...notifForm, sms_username: e.target.value })}
                      style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                    />
                  </div>
                )}

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>
                    {notifForm.sms_provider === "twilio" ? "Twilio Auth Token" : "SMS API Key / Bearer Token"}
                  </label>
                  <input
                    type="password"
                    placeholder="Enter SMS API Key or Auth Token"
                    value={notifForm.sms_api_key || ""}
                    onChange={(e) => setNotifForm({ ...notifForm, sms_api_key: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  />
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>
                    {notifForm.sms_provider === "twilio" ? "Twilio From Phone Number (+1...)" : "Sender ID / Shortcode (Optional)"}
                  </label>
                  <input
                    type="text"
                    placeholder={notifForm.sms_provider === "twilio" ? "+15005550006" : "NETOPS"}
                    value={notifForm.sms_sender_id || ""}
                    onChange={(e) => setNotifForm({ ...notifForm, sms_sender_id: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  />
                </div>

                {notifForm.sms_provider === "webhook" && (
                  <div style={{ marginBottom: "10px" }}>
                    <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>Custom SMS Webhook URL</label>
                    <input
                      type="text"
                      placeholder="https://sms-gateway.example.com/api/send"
                      value={notifForm.sms_webhook_url || ""}
                      onChange={(e) => setNotifForm({ ...notifForm, sms_webhook_url: e.target.value })}
                      style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                    />
                  </div>
                )}
              </div>
            </div>

            {/* ACTION & TEST BAR */}
            <div style={{ padding: "0 18px 18px", display: "flex", flexWrap: "wrap", gap: "12px", alignItems: "center", justifyContent: "space-between", borderTop: "1px solid #e2e8f0", paddingTop: "16px" }}>
              <button
                type="button"
                className="primary-button"
                disabled={notifSaving}
                onClick={async () => {
                  setNotifSaving(true);
                  setNotifFeedback(null);
                  try {
                    const res = await fetch(`${API_URL}/notifications/settings`, {
                      method: "POST",
                      headers: getAuthHeaders({ "Content-Type": "application/json" }),
                      body: JSON.stringify(notifForm),
                    });
                    const data = await res.json();
                    if (res.ok) {
                      setNotifFeedback({ type: "success", text: data.message });
                      loadNotificationSettings();
                    } else {
                      setNotifFeedback({ type: "error", text: data.detail || "Failed to save notification settings." });
                    }
                  } catch (err) {
                    setNotifFeedback({ type: "error", text: err.message });
                  } finally {
                    setNotifSaving(false);
                  }
                }}
              >
                {notifSaving ? "Saving..." : <><Save size={13} style={{ marginRight: "4px" }} /> Save Webhook & Gateway Settings</>}
              </button>

              <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
                <select
                  value={notifTestChannel}
                  onChange={(e) => setNotifTestChannel(e.target.value)}
                  style={{ padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                >
                  <option value="webhook">Test Webhook ({notifForm.webhook_platform || "slack"})</option>
                  <option value="email">Test Email (SMTP)</option>
                  <option value="sms">Test SMS Gateway</option>
                </select>

                <input
                  type="text"
                  placeholder={
                    notifTestChannel === "webhook"
                      ? "Custom URL or leave blank to test configured"
                      : notifTestChannel === "email"
                      ? "Recipient email address"
                      : "+2547... phone number"
                  }
                  value={notifTestRecipient}
                  onChange={(e) => setNotifTestRecipient(e.target.value)}
                  style={{ padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px", width: "240px" }}
                />

                <button
                  type="button"
                  className="secondary-button"
                  disabled={notifTestLoading}
                  onClick={async () => {
                    setNotifTestLoading(true);
                    setNotifFeedback(null);
                    try {
                      const res = await fetch(`${API_URL}/notifications/test`, {
                        method: "POST",
                        headers: getAuthHeaders({ "Content-Type": "application/json" }),
                        body: JSON.stringify({
                          channel: notifTestChannel,
                          recipient: notifTestRecipient.trim(),
                          webhook_platform: notifForm.webhook_platform || "slack",
                        }),
                      });
                      const data = await res.json();
                      if (res.ok) {
                        setNotifFeedback({
                          type: data.delivered ? "success" : "error",
                          text: data.delivered
                            ? `Live ${data.channel.toUpperCase()} test delivered successfully!`
                            : `Delivery failed: ${data.detail || "Check endpoint credentials."}`,
                        });
                        loadNotificationSettings();
                      } else {
                        setNotifFeedback({ type: "error", text: data.detail || "Test dispatch failed." });
                      }
                    } catch (err) {
                      setNotifFeedback({ type: "error", text: err.message });
                    } finally {
                      setNotifTestLoading(false);
                    }
                  }}
                >
                  {notifTestLoading ? "Sending..." : <><Send size={13} style={{ marginRight: "4px" }} /> Send Live Test</>}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* TAB: 802.1X / FREERADIUS DYNAMIC VLAN STEERING */}
        {activeTab === "radius" && (
          <div className="panel">
            <div className="panel-header">
              <div>
                <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                  <Lock size={16} style={{ marginRight: "6px" }} /> 802.1X / FreeRADIUS AAA & MAC Authentication Bypass (MAB)
                </div>
                <div className="panel-subtitle">
                  Dynamic switch port steering using RFC 2868 / RFC 3580 RADIUS attributes. Steers authorized workstations, VoIP phones, and cameras to their dedicated departmental VLANs while isolating rogue or quarantined devices to VLAN 90.
                </div>
              </div>
            </div>

            {radiusFeedback && (
              <div
                style={{
                  margin: "0 18px 16px",
                  padding: "12px 16px",
                  borderRadius: "8px",
                  background: radiusFeedback.type === "success" ? "rgba(16, 185, 129, 0.14)" : "rgba(239, 68, 68, 0.14)",
                  border: `1px solid ${radiusFeedback.type === "success" ? "#10b981" : "#ef4444"}`,
                  color: radiusFeedback.type === "success" ? "#10b981" : "#ef4444",
                  fontSize: "13px",
                  fontWeight: "600",
                }}
              >
                {radiusFeedback.text}
              </div>
            )}

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", gap: "20px", padding: "0 18px 18px" }}>
              {/* CARD 1: SERVER & MAB SETTINGS */}
              <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "10px", padding: "18px" }}>
                <div style={{ fontWeight: "700", fontSize: "14px", color: "#2563eb", marginBottom: "12px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <Settings size={14} style={{ marginRight: "6px" }} /> FreeRADIUS Server & MAB Format
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px", marginBottom: "10px" }}>
                  <div>
                    <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>Authentication Port</label>
                    <input
                      type="number"
                      value={radiusForm.auth_port || 1812}
                      onChange={(e) => setRadiusForm({ ...radiusForm, auth_port: Number(e.target.value) })}
                      style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                    />
                  </div>
                  <div>
                    <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>Accounting Port</label>
                    <input
                      type="number"
                      value={radiusForm.acct_port || 1813}
                      onChange={(e) => setRadiusForm({ ...radiusForm, acct_port: Number(e.target.value) })}
                      style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                    />
                  </div>
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>RADIUS Shared Secret (NAS Key)</label>
                  <input
                    type="password"
                    placeholder="Enter RADIUS shared secret..."
                    value={radiusForm.shared_secret || ""}
                    onChange={(e) => setRadiusForm({ ...radiusForm, shared_secret: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px", fontFamily: "var(--font-mono)" }}
                  />
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>Switch MAB MAC Address Format</label>
                  <select
                    value={radiusForm.mab_format || "lowercase_nodelim"}
                    onChange={(e) => setRadiusForm({ ...radiusForm, mab_format: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  >
                    <option value="lowercase_nodelim">aabbccddeeff (Lowercase No Delimiter - Cisco standard)</option>
                    <option value="colon">aa:bb:cc:dd:ee:ff (Colon Separated - Linux / Aruba)</option>
                    <option value="hyphen">aa-bb-cc-dd-ee-ff (Hyphen Separated - Windows / HP)</option>
                    <option value="cisco">aabb.ccdd.eeff (Cisco Dotted Decimal)</option>
                    <option value="uppercase_nodelim">AABBCCDDEEFF (Uppercase No Delimiter)</option>
                  </select>
                </div>

                <div style={{ marginBottom: "14px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>Unregistered / Rogue Device Policy</label>
                  <select
                    value={radiusForm.default_unregistered_policy || "quarantine"}
                    onChange={(e) => setRadiusForm({ ...radiusForm, default_unregistered_policy: e.target.value })}
                    style={{ width: "100%", padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px" }}
                  >
                    <option value="quarantine">Auto-Quarantine to Isolation VLAN 90 (Recommended)</option>
                    <option value="reject">Strict Access-Reject (Drop switch port link)</option>
                  </select>
                </div>

                <button
                  type="button"
                  className="primary-button"
                  disabled={radiusSaving}
                  onClick={async () => {
                    setRadiusSaving(true);
                    setRadiusFeedback(null);
                    try {
                      const res = await fetch(`${API_URL}/radius/settings`, {
                        method: "POST",
                        headers: getAuthHeaders({ "Content-Type": "application/json" }),
                        body: JSON.stringify(radiusForm),
                      });
                      const data = await res.json();
                      if (res.ok) {
                        setRadiusFeedback({ type: "success", text: data.message });
                        loadRadiusSettings();
                      } else {
                        setRadiusFeedback({ type: "error", text: data.detail || "Failed to save RADIUS settings." });
                      }
                    } catch (err) {
                      setRadiusFeedback({ type: "error", text: err.message });
                    } finally {
                      setRadiusSaving(false);
                    }
                  }}
                >
                  {radiusSaving ? "Saving..." : <><Save size={13} style={{ marginRight: "4px" }} /> Save FreeRADIUS Settings</>}
                </button>
              </div>

              {/* CARD 2: LIVE MAB SIMULATOR */}
              <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "10px", padding: "18px" }}>
                <div style={{ fontWeight: "700", fontSize: "14px", color: "#059669", marginBottom: "12px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <FlaskConical size={14} style={{ marginRight: "6px" }} /> Live 802.1X / MAB Authentication Simulator
                </div>

                <div style={{ fontSize: "12px", color: "#64748b", marginBottom: "12px" }}>
                  Simulate an incoming 802.1X MAB Access-Request packet from any switch port to inspect dynamic VLAN assignment.
                </div>

                <div style={{ marginBottom: "10px" }}>
                  <label style={{ display: "block", fontSize: "11px", color: "#475569", marginBottom: "4px" }}>
                    Select Endpoint or Enter Custom MAC Address
                  </label>
                  <div style={{ display: "flex", gap: "8px" }}>
                    <input
                      type="text"
                      placeholder="e.g. 00:1A:2B:3C:4D:5E or select below..."
                      value={radiusSimMac}
                      onChange={(e) => setRadiusSimMac(e.target.value)}
                      style={{ flex: 1, padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px", fontFamily: "var(--font-mono)" }}
                    />
                    <select
                      onChange={(e) => { if (e.target.value) setRadiusSimMac(e.target.value); }}
                      style={{ padding: "8px 10px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", color: "#0f172a", fontSize: "12px", width: "160px" }}
                    >
                      <option value="">Pick Device...</option>
                      {devices.slice(0, 15).map((d) => (
                        <option key={d.id} value={d.mac_address}>
                          {d.hostname || d.ip_address} ({d.mac_address})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <button
                  type="button"
                  className="secondary-button"
                  disabled={radiusSimLoading || !radiusSimMac.trim()}
                  onClick={async () => {
                    setRadiusSimLoading(true);
                    setRadiusSimResult(null);
                    try {
                      const res = await fetch(`${API_URL}/radius/authenticate`, {
                        method: "POST",
                        headers: getAuthHeaders({ "Content-Type": "application/json" }),
                        body: JSON.stringify({ mac_address: radiusSimMac.trim() }),
                      });
                      const data = await res.json();
                      if (res.ok) {
                        setRadiusSimResult(data);
                      } else {
                        alert(data.detail || "Authentication simulation failed.");
                      }
                    } catch (err) {
                      alert(err.message);
                    } finally {
                      setRadiusSimLoading(false);
                    }
                  }}
                  style={{ marginBottom: "12px" }}
                >
                  {radiusSimLoading ? "Simulating..." : <><Zap size={13} style={{ marginRight: "4px" }} /> Simulate 802.1X MAB Auth Request</>}
                </button>

                {radiusSimResult && (
                  <div style={{ background: "#ffffff", border: `1.5px solid ${radiusSimResult.decision === "Access-Accept" ? "#10b981" : "#ef4444"}`, borderRadius: "8px", padding: "12px", fontSize: "12px" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
                      <span style={{ fontWeight: "800", color: radiusSimResult.decision === "Access-Accept" ? "#166534" : "#991b1b" }}>
                        DECISION: {radiusSimResult.decision}
                      </span>
                      <span style={{ background: radiusSimResult.assigned_vlan === 90 ? "#fee2e2" : "#eff6ff", color: radiusSimResult.assigned_vlan === 90 ? "#991b1b" : "#1d4ed8", padding: "2px 8px", borderRadius: "12px", fontWeight: "800" }}>
                        Steered to VLAN {radiusSimResult.assigned_vlan || "REJECT"}
                      </span>
                    </div>
                    <div style={{ fontSize: "11px", color: "#64748b", marginBottom: "8px" }}>
                      {radiusSimResult.reason}
                    </div>
                    <div style={{ background: "#0f172a", color: "#38bdf8", padding: "8px 10px", borderRadius: "6px", fontFamily: "var(--font-mono)", fontSize: "11px", lineHeight: "1.4" }}>
                      <div>RADIUS User-Name: {radiusSimResult.radius_username}</div>
                      {Object.entries(radiusSimResult.radius_attributes || {}).map(([k, v]) => (
                        <div key={k} style={{ color: "#a5f3fc" }}>{k} = {v}</div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* CARD 3: FREERADIUS CONFIG EXPORTS */}
              <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "10px", padding: "18px" }}>
                <div style={{ fontWeight: "700", fontSize: "14px", color: "#8b5cf6", marginBottom: "12px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <FileText size={14} style={{ marginRight: "6px" }} /> FreeRADIUS Policy Files & Synchronization
                </div>

                <div style={{ fontSize: "12px", color: "#64748b", marginBottom: "14px" }}>
                  Generate and inspect standard FreeRADIUS production dictionary and NAS configurations containing dynamic VLAN steering rules for all network switches.
                </div>

                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginBottom: "12px" }}>
                  <button
                    type="button"
                    className="secondary-button small"
                    onClick={async () => {
                      setRadiusConfigLoading(true);
                      try {
                        const res = await fetch(`${API_URL}/radius/config/users`, { headers: getAuthHeaders() });
                        const text = await res.text();
                        setRadiusUsersConfig(text);
                        setRadiusClientsConfig(null);
                      } catch (err) {
                        alert(err.message);
                      } finally {
                        setRadiusConfigLoading(false);
                      }
                    }}
                  >
                    <FileText size={12} style={{ marginRight: "4px" }} /> View 'users' Dictionary
                  </button>
                  <button
                    type="button"
                    className="secondary-button small"
                    onClick={async () => {
                      setRadiusConfigLoading(true);
                      try {
                        const res = await fetch(`${API_URL}/radius/config/clients`, { headers: getAuthHeaders() });
                        const text = await res.text();
                        setRadiusClientsConfig(text);
                        setRadiusUsersConfig(null);
                      } catch (err) {
                        alert(err.message);
                      } finally {
                        setRadiusConfigLoading(false);
                      }
                    }}
                  >
                    <FileText size={12} style={{ marginRight: "4px" }} /> View 'clients.conf'
                  </button>
                  <button
                    type="button"
                    className="primary-button small"
                    onClick={async () => {
                      try {
                        const res = await fetch(`${API_URL}/radius/sync`, { method: "POST", headers: getAuthHeaders() });
                        const data = await res.json();
                        setRadiusFeedback({ type: "success", text: data.message });
                        loadRadiusSettings();
                      } catch (err) {
                        alert(err.message);
                      }
                    }}
                  >
                    <RefreshCw size={11} style={{ marginRight: "3px" }} /> Sync Policy
                  </button>
                </div>

                {(radiusUsersConfig || radiusClientsConfig) && (
                  <div style={{ position: "relative" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px", fontSize: "11px", fontWeight: "700", color: "#475569" }}>
                      <span>{radiusUsersConfig ? "FreeRADIUS 'users' File:" : "FreeRADIUS 'clients.conf' File:"}</span>
                      <button
                        type="button"
                        style={{ background: "transparent", border: "none", color: "#2563eb", cursor: "pointer", fontSize: "11px", fontWeight: "700" }}
                        onClick={() => {
                          navigator.clipboard.writeText(radiusUsersConfig || radiusClientsConfig);
                          alert("Copied to clipboard!");
                        }}
                      >
                        <ClipboardList size={12} style={{ marginRight: "4px" }} /> Copy Config
                      </button>
                    </div>
                    <pre style={{ background: "#0f172a", color: "#e2e8f0", padding: "10px", borderRadius: "6px", fontSize: "11px", maxHeight: "200px", overflowY: "auto", fontFamily: "var(--font-mono)" }}>
                      {radiusUsersConfig || radiusClientsConfig}
                    </pre>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === "faqs" && (
          <div className="panel">
            <div className="panel-header">
              <div>
                <div className="panel-title" style={{ fontSize: "16px", display: "flex", alignItems: "center", gap: "8px" }}>
                  <HelpCircle size={16} style={{ marginRight: "6px" }} /> Frequently Asked Questions (FAQ) & Operational Knowledge Base
                </div>
                <div className="panel-subtitle">
                  Operational guidance on zero-trust device admission, quarantine enforcement, schedule cycles, endpoint updates &amp; IT services
                </div>
              </div>
            </div>

            <div style={{ padding: "0 18px 20px" }}>
              {/* Category filter pills */}
              <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginBottom: "16px" }}>
                {FAQ_CATEGORIES.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setFaqSelectedCategory(cat)}
                    style={{
                      padding: "6px 12px",
                      borderRadius: "16px",
                      border: faqSelectedCategory === cat ? "1px solid #2563eb" : "1px solid #cbd5e1",
                      background: faqSelectedCategory === cat ? "#2563eb" : "#f8fafc",
                      color: faqSelectedCategory === cat ? "#ffffff" : "#475569",
                      fontSize: "12px",
                      fontWeight: "700",
                      cursor: "pointer",
                      transition: "all 0.15s ease",
                    }}
                  >
                    {cat}
                  </button>
                ))}
              </div>

              {/* Accordion items */}
              <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                {NETOPS_FAQS.filter((faq) => faqSelectedCategory === "All" || faq.category === faqSelectedCategory).map((faq, idx) => {
                  const isOpen = expandedFaqIndex === idx;
                  return (
                    <div
                      key={faq.id || idx}
                      style={{
                        background: "#ffffff",
                        border: "1px solid #e2e8f0",
                        borderRadius: "8px",
                        boxShadow: "0 1px 3px rgba(0,0,0,0.05)",
                        overflow: "hidden",
                      }}
                    >
                      <button
                        type="button"
                        onClick={() => setExpandedFaqIndex(isOpen ? null : idx)}
                        style={{
                          width: "100%",
                          textAlign: "left",
                          padding: "14px 18px",
                          background: isOpen ? "#f8fafc" : "#ffffff",
                          border: "none",
                          cursor: "pointer",
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: "12px",
                        }}
                      >
                        <div>
                          <span style={{ fontSize: "10px", fontWeight: "700", color: "#64748b", textTransform: "uppercase", letterSpacing: "0.05em", display: "inline-block", marginBottom: "4px" }}>
                            {faq.category}
                          </span>
                          <div style={{ fontSize: "14px", fontWeight: "700", color: "#0f172a" }}>
                            {faq.question}
                          </div>
                        </div>
                        <span style={{ fontSize: "14px", color: "#64748b", fontWeight: "800" }}>
                          {isOpen ? "▲" : "▼"}
                        </span>
                      </button>
                      {isOpen && (
                        <div style={{ padding: "14px 18px", borderTop: "1px solid #e2e8f0", background: "#f8fafc", fontSize: "13px", color: "#334155", lineHeight: "1.6", whiteSpace: "pre-line" }}>
                          {faq.answer}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}
      </div>
    );
  };
// ------------------------------------------------------------
// DASHBOARD PAGE
// ------------------------------------------------------------

  const [dashboardEndpointUpdates, setDashboardEndpointUpdates] =
    useState([]);
  const [dashboardUpdatesLoading, setDashboardUpdatesLoading] =
    useState(true);
  const [dashboardUpdatesError, setDashboardUpdatesError] =
    useState("");
  // Shared with loadEndpointUpdates below to eliminate duplicate /endpoint-updates/ polling.

const Dashboard = () => {

  const parseEndpointDate = (d) => {
    if (!d) return null;
    return new Date(d.endsWith("Z") || d.includes("+") ? d : d + "Z");
  };

  const onlineDashboardUpdates = dashboardEndpointUpdates.filter((endpoint) => {
    return (
      endpoint.device_status === "online" ||
      endpoint.is_online === true ||
      endpoint.status === "online"
    );
  });

  const dashboardUpdatesNeeded = onlineDashboardUpdates.filter(
    (endpoint) =>
      (endpoint.update_status === "updates_available" || (endpoint.pending_updates && endpoint.pending_updates > 0)) &&
      endpoint.pending_updates !== 0
  ).length;

  const dashboardUpToDate = onlineDashboardUpdates.filter(
    (endpoint) => endpoint.update_status === "up_to_date" || endpoint.pending_updates === 0
  ).length;

  const dashboardPendingUpdates = onlineDashboardUpdates.reduce(
    (total, endpoint) => total + (endpoint.pending_updates || 0),
    0
  );
  const totalDevices = siteScopedDevices.length;

  const onlineDevices = siteScopedDevices.filter(
    (device) => isDeviceActuallyOnline(device)
  ).length;

  const offlineDevices = siteScopedDevices.filter(
    (device) => isDeviceOfflineRegistered(device)
  ).length;

  const pendingDevices = siteScopedDevices.filter(
    (device) => device.approval_status === "pending"
  ).length;

  const approvedDevices = siteScopedDevices.filter(
    (device) => device.approval_status === "approved"
  ).length;

  const quarantinedDevices = siteScopedDevices.filter(
    (device) => isDeviceInQuarantine(device)
  ).length;

  const rejectedDevices = siteScopedDevices.filter(
    (device) => device.approval_status === "rejected"
  ).length;

  const ipPhoneDevices = siteScopedDevices.filter(
    (device) => device.device_type === "ip_phone"
  ).length;

  const computerDevices = siteScopedDevices.filter(
    (device) => device.device_type === "computer"
  ).length;

  const cctvDevices = siteScopedDevices.filter(
    (device) => device.device_type === "cctv"
  ).length;

  const printerDevices = siteScopedDevices.filter(
    (device) => device.device_type === "printer"
  ).length;

  const serverDevices = siteScopedDevices.filter(
    (device) => device.device_type === "server"
  ).length;

  const apDevices = siteScopedDevices.filter(
    (device) => device.device_type === "access_point" || device.device_type === "ap" || device.device_type === "wifi_ap"
  ).length;

  const unknownDevices = siteScopedDevices.filter(
    (device) =>
      !device.device_type ||
      device.device_type === "unknown"
  ).length;

  const filteredDashboardDevices = siteScopedDevices.filter((device) => {
    if (dashboardDeviceFilter === "online") return isDeviceActuallyOnline(device);
    if (dashboardDeviceFilter === "offline") return isDeviceOfflineRegistered(device);
    if (dashboardDeviceFilter === "pending") return device.approval_status === "pending";
    if (dashboardDeviceFilter === "quarantined") return isDeviceInQuarantine(device);
    if (dashboardDeviceFilter === "rejected") return device.approval_status === "rejected";
    return true;
  }).slice().sort((a, b) => compareIpAddresses(a.ip_address, b.ip_address));

  return (
    <div className="page">

      <div className="page-header">
        <div>
          <div className="page-title">
            Network Operations Dashboard
          </div>

          <div className="page-description">
            Real-time overview of connected devices,
            access control, VLAN assignment and
            network enforcement.
          </div>
        </div>
      </div>

      {!isAdmin && (
        <div
          style={{
            background: "rgba(59, 130, 246, 0.12)",
            border: "1px solid rgba(59, 130, 246, 0.4)",
            borderRadius: "8px",
            padding: "12px 16px",
            marginBottom: "18px",
            display: "flex",
            alignItems: "center",
            gap: "10px",
            fontSize: "13px",
            color: "#1d4ed8",
          }}
        >
          <Lock size={14} />
          <div>
            <strong>Standard User (Dashboard-Only Mode):</strong> Your account has read-only access to the Network Operations Dashboard. LAN scanning, endpoint updates, report downloads, and administrative settings are restricted to Administrators.
          </div>
        </div>
      )}

      <div className="access-summary">

        <AccessSummary
          title="Total Devices"
          value={totalDevices}
          text="Devices detected on the LAN"
          onClick={() => {
            setDashboardDeviceFilter("all");
            const el = document.getElementById("dashboard-devices-panel");
            if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
          }}
          active={dashboardDeviceFilter === "all"}
        />

        <AccessSummary
          title="Online"
          value={onlineDevices}
          text="Currently connected"
          onClick={() => {
            setDashboardDeviceFilter("online");
            const el = document.getElementById("dashboard-devices-panel");
            if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
          }}
          active={dashboardDeviceFilter === "online"}
        />

        <AccessSummary
          title="Offline"
          value={offlineDevices}
          text="Disconnected from network"
          onClick={() => {
            setDashboardDeviceFilter("offline");
            const el = document.getElementById("dashboard-devices-panel");
            if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
          }}
          active={dashboardDeviceFilter === "offline"}
        />

        <AccessSummary
          title="Pending"
          value={pendingDevices}
          text="Awaiting administrator approval"
          onClick={() => {
            setDashboardDeviceFilter("pending");
            const el = document.getElementById("dashboard-devices-panel");
            if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
          }}
          active={dashboardDeviceFilter === "pending"}
        />

        <AccessSummary
          title="Quarantined"
          value={quarantinedDevices}
          text="Internet access blocked"
          onClick={() => {
            setDashboardDeviceFilter("quarantined");
            const el = document.getElementById("dashboard-devices-panel");
            if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
          }}
          active={dashboardDeviceFilter === "quarantined"}
        />

        <AccessSummary
          title="Rejected"
          value={rejectedDevices}
          text="Devices rejected by administrator"
          onClick={() => {
            setDashboardDeviceFilter("rejected");
            const el = document.getElementById("dashboard-devices-panel");
            if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
          }}
          active={dashboardDeviceFilter === "rejected"}
        />

      </div>

      {/* LIVE CONNECTED NETWORK DEVICES ON THE DASHBOARD */}
      <div id="dashboard-devices-panel" className="panel" style={{ marginTop: "4px", marginBottom: "22px" }}>
        <div
          className="panel-header"
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "12px",
          }}
        >
          <div>
            <div className="panel-title" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Server size={14} />{" "}
              {dashboardDeviceFilter === "offline"
                ? "Offline Devices"
                : dashboardDeviceFilter === "online"
                ? "Online Devices"
                : dashboardDeviceFilter === "quarantined"
                ? "Quarantined Devices"
                : dashboardDeviceFilter === "pending"
                ? "Pending Devices"
                : dashboardDeviceFilter === "rejected"
                ? "Rejected Devices"
                : "Connected Network Devices"}{" "}
              ({filteredDashboardDevices.length})
            </div>
            <div className="panel-subtitle">
              {dashboardDeviceFilter === "offline"
                ? "Registered endpoints currently disconnected from the network"
                : dashboardDeviceFilter === "quarantined"
                ? "Devices placed in security quarantine (pending approval, blocked, or unauthorized)"
                : "Live LAN & Wi-Fi devices detected across your network infrastructure"}
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <div
              style={{
                display: "inline-flex",
                gap: "4px",
                background: "#f1f5f9",
                padding: "3px",
                borderRadius: "8px",
                border: "1px solid #cbd5e1",
              }}
            >
              <button
                type="button"
                className={`secondary-button small ${dashboardDeviceFilter === "all" ? "active" : ""}`}
                style={
                  dashboardDeviceFilter === "all"
                    ? { background: "#2563eb", color: "#ffffff", fontWeight: "700" }
                    : { padding: "4px 9px", fontSize: "11px" }
                }
                onClick={() => setDashboardDeviceFilter("all")}
              >
                All ({totalDevices})
              </button>
              <button
                type="button"
                className={`secondary-button small ${dashboardDeviceFilter === "online" ? "active" : ""}`}
                style={
                  dashboardDeviceFilter === "online"
                    ? { background: "#10b981", color: "#ffffff", fontWeight: "700" }
                    : { padding: "4px 9px", fontSize: "11px" }
                }
                onClick={() => setDashboardDeviceFilter("online")}
              >
                Online ({onlineDevices})
              </button>
              <button
                type="button"
                className={`secondary-button small ${dashboardDeviceFilter === "offline" ? "active" : ""}`}
                style={
                  dashboardDeviceFilter === "offline"
                    ? { background: "#dc2626", color: "#ffffff", fontWeight: "700" }
                    : { padding: "4px 9px", fontSize: "11px", color: "#dc2626", borderColor: "#fca5a5" }
                }
                onClick={() => setDashboardDeviceFilter("offline")}
              >
                Offline ({offlineDevices})
              </button>
              <button
                type="button"
                className={`secondary-button small ${dashboardDeviceFilter === "pending" ? "active" : ""}`}
                style={
                  dashboardDeviceFilter === "pending"
                    ? { background: "#f59e0b", color: "#ffffff", fontWeight: "700" }
                    : { padding: "4px 9px", fontSize: "11px" }
                }
                onClick={() => setDashboardDeviceFilter("pending")}
              >
                Pending ({pendingDevices})
              </button>
              <button
                type="button"
                className={`secondary-button small ${dashboardDeviceFilter === "quarantined" ? "active" : ""}`}
                style={
                  dashboardDeviceFilter === "quarantined"
                    ? { background: "#7c3aed", color: "#ffffff", fontWeight: "700" }
                    : { padding: "4px 9px", fontSize: "11px" }
                }
                onClick={() => setDashboardDeviceFilter("quarantined")}
              >
                Quarantined ({quarantinedDevices})
              </button>
              <button
                type="button"
                className={`secondary-button small ${dashboardDeviceFilter === "rejected" ? "active" : ""}`}
                style={
                  dashboardDeviceFilter === "rejected"
                    ? { background: "#475569", color: "#ffffff", fontWeight: "700" }
                    : { padding: "4px 9px", fontSize: "11px" }
                }
                onClick={() => setDashboardDeviceFilter("rejected")}
              >
                Rejected ({rejectedDevices})
              </button>
            </div>

            {isSuperAdmin && filteredDashboardDevices.length > 0 && dashboardDeviceFilter !== "online" && dashboardDeviceFilter !== "all" && (
              <button
                type="button"
                className="secondary-button small"
                style={{
                  borderColor: "#ef4444",
                  color: "#dc2626",
                  background: "rgba(239, 68, 68, 0.08)",
                  fontWeight: "700",
                  fontSize: "11px",
                  padding: "4px 10px",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "4px",
                }}
                disabled={bulkDeleting}
                onClick={() => deleteBulkDevices(filteredDashboardDevices.map((d) => d.id))}
                title={`Permanently delete all ${filteredDashboardDevices.length} ${dashboardDeviceFilter} devices from database`}
              >
                <Trash2 size={13} /> {bulkDeleting ? "Deleting..." : `Delete All ${dashboardDeviceFilter.charAt(0).toUpperCase() + dashboardDeviceFilter.slice(1)} (${filteredDashboardDevices.length})`}
              </button>
            )}

            <button
              type="button"
              className="secondary-button small"
              onClick={() => {
                setDeviceFilter(dashboardDeviceFilter);
                setActivePage("devices");
              }}
              style={{ display: "inline-flex", alignItems: "center", gap: "6px", fontWeight: "600" }}
              title="Open full Inventory management page"
            >
              <Laptop size={14} /> Full Devices Inventory →
            </button>

            {isAdmin && (
              <div style={{ display: "inline-flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="primary-button small"
                  onClick={() => scanAllLanDevices(detectedSubnet, "all")}
                  disabled={lanDevicesScanning}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "6px",
                    background: "#0284c7",
                    boxShadow: "0 2px 6px rgba(2, 132, 199, 0.25)",
                    padding: "6px 14px",
                    fontWeight: "700",
                  }}
                  title={`Scan all devices connected to ${getConnectedNetworkLabel()}`}
                >
                  {lanDevicesScanning ? <RefreshCw size={14} style={{ animation: "spin 1s linear infinite" }} /> : <Radar size={14} />}
                  {lanDevicesScanning ? "Scanning Network..." : `Scan Network (${detectedSubnet || "Auto"})`}
                </button>
              </div>
            )}
          </div>
        </div>

        {renderBulkActionBar({ margin: "12px 16px" })}

        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                {isAdmin && (
                  <th style={{ width: "36px", textAlign: "center" }}>
                    <input
                      type="checkbox"
                      checked={
                        filteredDashboardDevices.length > 0 &&
                        filteredDashboardDevices.every((d) => selectedDeviceIds.has(d.id))
                      }
                      onChange={() => {
                        const allSelected =
                          filteredDashboardDevices.length > 0 &&
                          filteredDashboardDevices.every((d) => selectedDeviceIds.has(d.id));
                        const next = new Set(selectedDeviceIds);
                        if (allSelected) {
                          filteredDashboardDevices.forEach((d) => next.delete(d.id));
                        } else {
                          filteredDashboardDevices.forEach((d) => next.add(d.id));
                        }
                        setSelectedDeviceIds(next);
                      }}
                      title="Select all visible devices"
                    />
                  </th>
                )}
                <th>DEVICE / HOSTNAME</th>
                <th>IP &amp; MAC ADDRESS</th>
                <th>INTERFACE</th>
                <th>TYPE</th>
                <th>VLAN</th>
                <th>STATUS</th>
                <th>ACCESS DECISION</th>
                <th>ACTION</th>
              </tr>
            </thead>
            <tbody>
              {filteredDashboardDevices.length === 0 ? (
                <tr>
                  <td colSpan={isAdmin ? 9 : 8}>
                    <div className="empty-state" style={{ padding: "28px", textAlign: "center" }}>
                      <div style={{ marginBottom: "6px" }}><Search size={28} color="#94a3b8" /></div>
                      <strong style={{ fontSize: "14px", color: "#0f172a" }}>
                        {devices.length === 0
                          ? "No devices detected on this network yet."
                          : `No devices match current filter: ${dashboardDeviceFilter.toUpperCase()}`}
                      </strong>
                      <div style={{ color: "#64748b", fontSize: "12px", marginTop: "4px" }}>
                        {devices.length === 0
                          ? "Click 'Run Discovery Scan' above or from the LAN Scanner to detect connected machines."
                          : "Click 'All' to view all connected devices."}
                      </div>
                    </div>
                  </td>
                </tr>
              ) : (
                filteredDashboardDevices.map((device) => {
                  const isOnline = isDeviceActuallyOnline(device);
                  return (
                    <tr
                      key={`dash-dev-${device.id}`}
                      style={{
                        background: highlightedDeviceId === device.id ? "rgba(59, 130, 246, 0.08)" : undefined,
                        transition: "background-color 0.2s",
                      }}
                    >
                      {isAdmin && (
                        <td style={{ width: "36px", textAlign: "center" }}>
                          <input
                            type="checkbox"
                            checked={selectedDeviceIds.has(device.id)}
                            onChange={() => {
                              const next = new Set(selectedDeviceIds);
                              if (next.has(device.id)) {
                                next.delete(device.id);
                              } else {
                                next.add(device.id);
                              }
                              setSelectedDeviceIds(next);
                            }}
                          />
                        </td>
                      )}
                      <td>
                        <div className="device-primary" style={{ fontWeight: "700", color: "#0f172a" }}>
                          {device.hostname || "Unknown Device"}
                        </div>
                        <div className="device-secondary" style={{ fontSize: "11px", color: "#64748b" }}>
                          {device.vendor || "Network Host"}
                        </div>
                      </td>

                      <td>
                        <div style={{ fontWeight: "600", fontFamily: "var(--font-mono)", fontSize: "12px", color: "#1e293b" }}>
                          {device.ip_address || "—"}
                        </div>
                        <div style={{ fontSize: "11px", fontFamily: "var(--font-mono)", color: "#64748b" }}>
                          {device.mac_address || "—"}
                        </div>
                      </td>

                      <td>
                        <DeviceInterfaceBadge device={device} compact={true} />
                      </td>

                      <td>
                        <TypeBadge type={device.device_type} />
                      </td>

                      <td>
                        <span className="vlan-badge">
                          VLAN {device.vlan_id || 90}
                        </span>
                      </td>

                      <td>
                        {(() => {
                          const quarantined = isDeviceInQuarantine(device);
                          const isolated = device.enforcement_status === "isolated";
                          const showOnline = isOnline && !quarantined && !isolated;
                          return (
                            <span
                              className={`status-badge ${showOnline ? "allowed" : "blocked"}`}
                              style={{ display: "inline-flex", alignItems: "center", gap: "5px" }}
                            >
                              {showOnline && <span className="status-dot online" />}
                              {!showOnline && !quarantined && !isolated && (
                                <span className="status-dot offline" />
                              )}
                              {isolated
                                ? "ISOLATED"
                                : device.approval_status === "rejected"
                                ? "BLOCKED"
                                : device.approval_status === "pending"
                                ? "NEW (Pending Approval)"
                                : quarantined
                                ? "QUARANTINED"
                                : showOnline
                                ? "ONLINE"
                                : "OFFLINE"}
                            </span>
                          );
                        })()}
                      </td>

                      <td>
                        <StatusBadge
                          value={
                            isDeviceInQuarantine(device)
                              ? (device.enforcement_status === "isolated" ? "isolated" : "quarantine")
                              : !isOnline
                              ? "offline"
                              : device.access_decision || "allowed"
                          }
                        />
                      </td>

                      <td>
                        <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
                          {isAdmin ? (
                            <>
                              {device.approval_status === "pending" && (
                                <>
                                  <button
                                    type="button"
                                    className="approve-button"
                                    style={{ padding: "3px 8px", fontSize: "11px" }}
                                    onClick={() => deviceAction(device.id, "approve")}
                                    disabled={actionLoading === `approve-${device.id}`}
                                  >
                                    {actionLoading === `approve-${device.id}` ? "..." : <><Check size={11} style={{ marginRight: "3px" }} /> Approve</>}
                                  </button>
                                  <button
                                    type="button"
                                    className="secondary-button small"
                                    style={{ padding: "3px 8px", fontSize: "11px", color: "#dc2626", borderColor: "#f87171" }}
                                    onClick={() => deviceAction(device.id, "reject")}
                                    disabled={actionLoading === `reject-${device.id}`}
                                    title="Reject and block device"
                                  >
                                    {actionLoading === `reject-${device.id}` ? "..." : <><Ban size={11} style={{ marginRight: "3px" }} /> Block</>}
                                  </button>
                                </>
                              )}

                              {device.approval_status === "approved" && device.enforcement_status !== "allowed" && (
                                <button
                                  type="button"
                                  className="secondary-button small"
                                  style={{ padding: "3px 8px", fontSize: "11px", color: "#059669", borderColor: "#10b981", fontWeight: "700" }}
                                  onClick={() => deviceAction(device.id, "allow")}
                                  disabled={actionLoading === `allow-${device.id}`}
                                  title="Authorize Internet Access"
                                >
                                  {actionLoading === `allow-${device.id}` ? "..." : <><Check size={11} style={{ marginRight: "3px" }} /> Allow Internet</>}
                                </button>
                              )}

                              {device.enforcement_status === "allowed" && (
                                <button
                                  type="button"
                                  className="secondary-button small"
                                  style={{ padding: "3px 8px", fontSize: "11px", color: "#dc2626", borderColor: "#f87171", fontWeight: "700" }}
                                  onClick={() => deviceAction(device.id, "block")}
                                  disabled={actionLoading === `block-${device.id}` || actionLoading === `quarantine-${device.id}` || actionLoading === `disallow-${device.id}`}
                                  title="Block Internet Access"
                                >
                                  {actionLoading === `block-${device.id}` || actionLoading === `quarantine-${device.id}` || actionLoading === `disallow-${device.id}` ? "..." : <><Ban size={11} style={{ marginRight: "3px" }} /> Block</>}
                                </button>
                              )}

                              <button
                                type="button"
                                className="secondary-button small"
                                style={{ padding: "3px 7px", fontSize: "11px" }}
                                onClick={() => viewDeviceInInventory(device.id)}
                                title="Inspect device in full inventory view"
                              >
                                View →
                              </button>

                              {isSuperAdmin && (
                                <button
                                  type="button"
                                  className="secondary-button small"
                                  style={{
                                    borderColor: "#ef4444",
                                    color: "#dc2626",
                                    background: "rgba(239, 68, 68, 0.1)",
                                    fontWeight: "700",
                                    padding: "3px 8px",
                                    fontSize: "11px",
                                  }}
                                  disabled={actionLoading === `delete-${device.id}`}
                                  onClick={() => deleteDevicePermanently(device)}
                                  title="Permanently delete device, purging all history. If it connects again, it is treated as a brand new machine. (Developer only)"
                                >
                                  {actionLoading === `delete-${device.id}` ? "..." : <><Trash2 size={11} style={{ marginRight: "3px" }} /> Delete</>}
                                </button>
                              )}
                            </>
                          ) : (
                            <span
                              className="status-badge"
                              style={{ background: "#f8fafc", color: "#64748b", fontSize: "11px", border: "1px solid #cbd5e1" }}
                            >
                              Monitored
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {isAdmin && (
      <>
      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">
              Endpoint Update Status
            </div>
            <div className="panel-subtitle">
              Update status of monitored machines
            </div>
          </div>

          <div style={{ display: "flex", gap: "8px" }}>
            <button
              className="primary-button small"
              onClick={async () => {
                await scanLanUpdates();
              }}
              disabled={lanScanLoading}
              style={{ display: "flex", alignItems: "center", gap: "4px" }}
            >
              {lanScanLoading ? "Scanning..." : <><Zap size={12} style={{ marginRight: "4px" }} /> Scan LAN Updates</>}
            </button>
            <button
              className="secondary-button small"
              onClick={() => setActivePage("endpoint-updates")}
            >
              View Details
            </button>
          </div>
        </div>

        {dashboardUpdatesError && (
          <div className="error-message">
            {dashboardUpdatesError}
          </div>
        )}

        <div className="access-summary">
          <div
            className="summary-card"
            style={{ cursor: "pointer" }}
            onClick={() => {
              setDeviceFilter("all");
              setActivePage("devices");
            }}
            title="Click to view all LAN devices"
          >
            <div className="summary-card-title">
              Monitored Machines
            </div>
            <div className="summary-card-value">
              {dashboardUpdatesLoading
                ? "..."
                : dashboardEndpointUpdates.length}
            </div>
          </div>

          <div
            className="summary-card"
            style={{ cursor: "pointer" }}
            onClick={() => {
              setDeviceFilter("needs_updates");
              setActivePage("devices");
            }}
            title="Click to filter machines with pending updates"
          >
            <div className="summary-card-title" style={{ color: "#f59e0b" }}>
              Needs Updates
            </div>
            <div className="summary-card-value" style={{ color: "#f59e0b" }}>
              {dashboardUpdatesLoading
                ? "..."
                : dashboardUpdatesNeeded}
            </div>
          </div>

          <div
            className="summary-card"
            style={{ cursor: "pointer" }}
            onClick={() => {
              setDeviceFilter("up_to_date");
              setActivePage("devices");
            }}
            title="Click to filter up-to-date machines"
          >
            <div className="summary-card-title" style={{ color: "#10b981" }}>
              Up to Date
            </div>
            <div className="summary-card-value" style={{ color: "#10b981" }}>
              {dashboardUpdatesLoading
                ? "..."
                : dashboardUpToDate}
            </div>
          </div>

          <div
            className="summary-card"
            style={{ cursor: "pointer" }}
            onClick={() => {
              setActivePage("endpoint-updates");
            }}
            title="Click to view detailed endpoint telemetry"
          >
            <div className="summary-card-title">
              Pending Updates
            </div>
            <div className="summary-card-value">
              {dashboardUpdatesLoading
                ? "..."
                : dashboardPendingUpdates.toLocaleString()}
            </div>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">
              Machine Update Details
            </div>
            <div className="panel-subtitle">
              Latest update report from each monitored endpoint
            </div>
          </div>
          <div style={{ display: "flex", gap: "8px" }}>
            <button
              type="button"
              className="secondary-button"
              onClick={() => { loadPatchJobs(); setShowJobsModal(true); }}
              style={{ display: "flex", alignItems: "center", gap: "6px" }}
            >
              <ClipboardList size={13} style={{ marginRight: "4px" }} /> Remediation Jobs ({patchJobs.length})
            </button>
            <button
              type="button"
              className="primary-button"
              onClick={scanLanUpdates}
              disabled={lanScanLoading}
              style={{ display: "flex", alignItems: "center", gap: "6px" }}
            >
              {lanScanLoading ? "Scanning..." : <><Zap size={12} style={{ marginRight: "4px" }} /> Scan LAN Updates</>}
            </button>
          </div>
        </div>

        <div className="table-container">
          <table>
            <thead>
              <tr>
                <th>MACHINE</th>
                <th>IP ADDRESS</th>
                <th>OPERATING SYSTEM</th>
                <th>UPDATE STATUS</th>
                <th>PENDING</th>
                <th>LAST CHECKED</th>
                <th>REPORT AGE</th>
                <th>ACTION</th>
              </tr>
            </thead>
            <tbody>
              {dashboardUpdatesLoading ? (
                <tr>
                  <td colSpan="8">Loading endpoint reports...</td>
                </tr>
              ) : onlineDashboardUpdates.length === 0 ? (
                <tr>
                  <td colSpan="8">
                    No endpoint update reports available.
                  </td>
                </tr>
              ) : (
                onlineDashboardUpdates.map((endpoint) => {
                  const checkedAt = parseEndpointDate(endpoint.last_checked);

                  const ageMinutes = checkedAt
                    ? (Date.now() - checkedAt.getTime()) / 60000
                    : Infinity;

                  const isOnline =
                    endpoint.device_status === "online" ||
                    endpoint.is_online === true ||
                    endpoint.status === "online";

                  const isFresh =
                    isOnline || (ageMinutes >= 0 && ageMinutes <= 15);

                  const activeJob = getActiveJobForDevice(endpoint);

                  const isMobileDevice =
                    endpoint.device_type === "phone" ||
                    endpoint.device_type === "mobile" ||
                    endpoint.device_type === "tablet" ||
                    /phone|android|iphone|ipad/i.test(endpoint.hostname || "") ||
                    /android|ios/i.test(endpoint.operating_system || "");

                  return (
                    <tr key={endpoint.id}>
                      <td>{endpoint.hostname}</td>
                      <td>{endpoint.device_ip || endpoint.ip_address || "—"}</td>
                      <td>
                        {endpoint.operating_system}
                        {endpoint.os_version
                          ? ` ${endpoint.os_version}`
                          : ""}
                      </td>
                      <td>
                        <span
                          className={`status-badge ${
                            !isFresh && !isOnline
                              ? "blocked"
                              : endpoint.update_status === "up_to_date" || endpoint.pending_updates === 0
                              ? "allowed"
                              : endpoint.update_status === "updates_available" && (endpoint.pending_updates > 0 || endpoint.pending_updates === null)
                              ? "warning"
                              : "blocked"
                          }`}
                        >
                          {!isFresh && !isOnline
                            ? "STALE / UNKNOWN"
                            : endpoint.update_status === "up_to_date" || endpoint.pending_updates === 0
                            ? "UP TO DATE"
                            : endpoint.update_status === "updates_available" && (endpoint.pending_updates > 0 || endpoint.pending_updates === null)
                            ? "NEEDS UPDATES"
                            : endpoint.update_status || "UNKNOWN"}
                        </span>
                      </td>
                      <td>{endpoint.pending_updates ?? "—"}</td>
                      <td>
                        {checkedAt
                          ? checkedAt.toLocaleString()
                          : "Never"}
                      </td>
                      <td>
                        {!checkedAt
                          ? "Unknown"
                          : ageMinutes < 0
                          ? "Invalid timestamp"
                          : ageMinutes <= 15
                          ? "Recent"
                          : `${Math.floor(ageMinutes)} min ago`}
                      </td>
                      <td>
                        {activeJob ? (
                          <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{
                                fontSize: "11px",
                                padding: "3px 8px",
                                color: activeJob.status === "SCHEDULED" ? "#a5b4fc" : "#f59e0b",
                                borderColor: activeJob.status === "SCHEDULED" ? "#6366f1" : "#f59e0b",
                                fontWeight: "700",
                              }}
                              onClick={() => {
                                setSelectedJobDetails(activeJob);
                                setShowJobsModal(true);
                              }}
                            >
                              {activeJob.status === "SCHEDULED"
                                ? "Scheduled"
                                : activeJob.status === "IN_PROGRESS"
                                ? `${activeJob.progress_percent}%`
                                : "Queued"}
                            </button>
                            {(activeJob.status === "PENDING" || activeJob.status === "SCHEDULED") && isSuperAdmin && (
                              <button
                                type="button"
                                className="primary-button small"
                                style={{
                                  fontSize: "11px",
                                  padding: "3px 8px",
                                  backgroundColor: "#10b981",
                                  borderColor: "#059669",
                                  fontWeight: "600",
                                }}
                                onClick={async () => {
                                  await runJobNow(activeJob.id);
                                  setShowJobsModal(true);
                                }}
                                title="Continue update deployment immediately"
                              >
                                ▶️ Continue
                              </button>
                            )}
                          </div>
                        ) : isPhoneDevice(endpoint) ? (
                          <span
                            className="status-badge"
                            style={{
                              background: "rgba(100, 116, 139, 0.12)",
                              color: "#64748b",
                              fontSize: "11px",
                              border: "1px solid rgba(100, 116, 139, 0.3)",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                              cursor: "not-allowed",
                            }}
                            title="Mobile phones (iOS/Android) cannot receive remote network patch pushes. Updates are frozen and managed directly on the phone."
                          >
                            <><Lock size={11} style={{ marginRight: "3px" }} /> Frozen (Phone OTA)</>
                          </span>
                        ) : (endpoint.device_type === "access_point" || endpoint.device_type === "router" || endpoint.device_type === "switch") ? (
                          <span
                            className="status-badge"
                            style={{
                              background: "rgba(16, 185, 129, 0.12)",
                              color: "#065f46",
                              fontSize: "11px",
                              border: "1px solid rgba(16, 185, 129, 0.3)",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                            title="Access Point running firmware on VLAN 60. Firmware is managed on the AP web console."
                          >
                            <><Radio size={11} style={{ marginRight: "3px" }} /> AP Firmware (VLAN 60)</>
                          </span>
                        ) : isSuperAdmin ? (
                          <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="primary-button small"
                              style={{
                                fontSize: "11px",
                                padding: "3px 8px",
                                background: "#10b981",
                                borderColor: "#059669",
                                fontWeight: "600",
                              }}
                              onClick={() => openDeployModal(endpoint)}
                              title="Centrally deploy updates to this machine"
                            >
                              <Zap size={12} style={{ marginRight: "4px" }} /> Deploy Updates
                            </button>
                          </div>
                        ) : (
                          <span
                            className="status-badge"
                            style={{
                              background: "#f1f5f9",
                              color: "#64748b",
                              fontSize: "11px",
                              border: "1px solid #cbd5e1",
                            }}
                            title="Admins can monitor updates; deployment is restricted to Developer"
                          >
                            View Only
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
      </>
      )}


      <div className="panel">

        <div className="panel-header">

          <div>
            <div className="panel-title">
              Device Classification
            </div>

            <div className="panel-subtitle">
              Current device-to-VLAN distribution
            </div>
          </div>

        </div>

        <div className="access-summary">

          <div
            className="summary-card"
            onClick={isAdmin ? () => {
              setActivePage("vlans");
              setVlanFilter("10");
            } : undefined}
            style={{ cursor: isAdmin ? "pointer" : "default" }}
          >
            <div className="summary-card-title">
              <><Phone size={13} style={{ marginRight: "4px" }} /> IP Phones</>
            </div>

            <div className="summary-card-value">
              {ipPhoneDevices}
            </div>

            <div className="summary-card-text">
              VLAN 10
            </div>
          </div>

          <div
            className="summary-card"
            onClick={isAdmin ? () => {
              setActivePage("vlans");
              setVlanFilter("20");
            } : undefined}
            style={{ cursor: isAdmin ? "pointer" : "default" }}
          >
            <div className="summary-card-title">
              <><Laptop size={13} style={{ marginRight: "4px" }} /> Computers</>
            </div>

            <div className="summary-card-value">
              {computerDevices}
            </div>

            <div className="summary-card-text">
              VLAN 20
            </div>
          </div>

          <div
            className="summary-card"
            onClick={isAdmin ? () => {
              setActivePage("vlans");
              setVlanFilter("30");
            } : undefined}
            style={{ cursor: isAdmin ? "pointer" : "default" }}
          >
            <div className="summary-card-title">
              <><Camera size={13} style={{ marginRight: "4px" }} /> CCTV</>
            </div>

            <div className="summary-card-value">
              {cctvDevices}
            </div>

            <div className="summary-card-text">
              VLAN 30
            </div>
          </div>

          <div
            className="summary-card"
            onClick={isAdmin ? () => {
              setActivePage("vlans");
              setVlanFilter("40");
            } : undefined}
            style={{ cursor: isAdmin ? "pointer" : "default" }}
          >
            <div className="summary-card-title">
              <><Printer size={13} style={{ marginRight: "4px" }} /> Printers</>
            </div>

            <div className="summary-card-value">
              {printerDevices}
            </div>

            <div className="summary-card-text">
              VLAN 40
            </div>
          </div>

          <div
            className="summary-card"
            onClick={isAdmin ? () => {
              setActivePage("vlans");
              setVlanFilter("50");
            } : undefined}
            style={{ cursor: isAdmin ? "pointer" : "default" }}
          >
            <div className="summary-card-title">
              <><Server size={13} style={{ marginRight: "4px" }} /> Servers</>
            </div>

            <div className="summary-card-value">
              {serverDevices}
            </div>

            <div className="summary-card-text">
              VLAN 50
            </div>
          </div>

          <div
            className="summary-card"
            onClick={isAdmin ? () => {
              setActivePage("vlans");
              setVlanFilter("60");
            } : undefined}
            style={{ cursor: isAdmin ? "pointer" : "default" }}
          >
            <div className="summary-card-title">
              <><Radio size={13} style={{ marginRight: "4px" }} /> Access Points</>
            </div>

            <div className="summary-card-value">
              {apDevices}
            </div>

            <div className="summary-card-text">
              VLAN 60
            </div>
          </div>

          <div
            className="summary-card"
            onClick={isAdmin ? () => {
              setActivePage("vlans");
              setVlanFilter("90");
            } : undefined}
            style={{ cursor: isAdmin ? "pointer" : "default" }}
          >
            <div className="summary-card-title">
              <><AlertTriangle size={13} style={{ marginRight: "4px" }} /> Quarantine</>
            </div>

            <div className="summary-card-value">
              {unknownDevices}
            </div>

            <div className="summary-card-text">
              VLAN 90
            </div>
          </div>

        </div>

      </div>

      <div className="panel">

        <div className="panel-header">

          <div>
            <div className="panel-title">
              Access Control Status
            </div>

            <div className="panel-subtitle">
              Approval and Internet access state
            </div>
          </div>

          {isAdmin && (
            <button
              className="secondary-button small"
              onClick={() => setActivePage("access")}
            >
              Manage Access
            </button>
          )}

        </div>

        <div className="table-container">

          <table className="data-table">

            <thead>
              <tr>
                <th>DEVICE</th>
                <th>TYPE</th>
                <th>APPROVAL</th>
                <th>ACCESS</th>
                <th>ENFORCEMENT</th>
                <th>VLAN</th>
              </tr>
            </thead>

            <tbody>

              {devices.length === 0 ? (

                <tr>
                  <td colSpan="6">
                    <div className="empty-state">
                      No devices detected.
                    </div>
                  </td>
                </tr>

              ) : (

                devices.slice(0, 10).map((device) => (

                  <tr key={device.id}>

                    <td>
                      <div className="device-primary">
                        {device.hostname ||
                          "Unknown Device"}
                      </div>

                      <div className="device-secondary">
                        {device.ip_address || "-"}
                      </div>
                    </td>

                    <td>
                      <TypeBadge
                        type={device.device_type}
                      />
                    </td>

                    <td>
                      <StatusBadge
                        value={
                          device.approval_status
                        }
                      />
                    </td>

                    <td>
                      <StatusBadge
                        value={
                          device.access_decision ||
                          "unknown"
                        }
                      />
                    </td>

                    <td>
                      <EnforcementBadge
                        value={
                          device.enforcement_status
                        }
                      />
                    </td>

                    <td>
                      <span className="vlan-badge">
                        VLAN{" "}
                        {device.vlan_id || 90}
                      </span>
                    </td>

                  </tr>

                ))

              )}

            </tbody>

          </table>

        </div>

      </div>

    </div>
  );
};

  const [endpointUpdates, setEndpointUpdates] = useState([]);
  const [endpointUpdatesLoading, setEndpointUpdatesLoading] =
    useState(false);
  const [endpointUpdatesError, setEndpointUpdatesError] =
    useState("");
  const [showPolicySettings, setShowPolicySettings] = useState(false);
  const [policyForm, setPolicyForm] = useState({
    default_working_start: updatePolicy.default_working_start || "08:00",
    default_working_end: updatePolicy.default_working_end || "17:00",
    default_working_days: updatePolicy.default_working_days || "weekdays",
    auto_off_hours_enabled: Boolean(updatePolicy.auto_off_hours_enabled),
    block_working_hours_schedule: updatePolicy.block_working_hours_schedule !== false,
    post_work_delay_minutes: updatePolicy.post_work_delay_minutes ?? 5,
  });

  useEffect(() => {
    setPolicyForm({
      default_working_start: updatePolicy.default_working_start || "08:00",
      default_working_end: updatePolicy.default_working_end || "17:00",
      default_working_days: updatePolicy.default_working_days || "weekdays",
      auto_off_hours_enabled: Boolean(updatePolicy.auto_off_hours_enabled),
      block_working_hours_schedule: updatePolicy.block_working_hours_schedule !== false,
      post_work_delay_minutes: updatePolicy.post_work_delay_minutes ?? 5,
    });
  }, [updatePolicy]);

  const loadEndpointUpdates = async (silent = false, netOverride = undefined) => {
    if (loadingEndpointUpdatesRef.current) return;
    loadingEndpointUpdatesRef.current = true;
    if (!silent) {
      setEndpointUpdatesLoading(true);
    }
    setEndpointUpdatesError("");
    setDashboardUpdatesError("");

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);
    try {
      const net = netOverride !== undefined ? netOverride : selectedNetwork;
      const effectiveSubnet =
        (detectedSubnet && isPrivateLanCidr(detectedSubnet) ? detectedSubnet : null) ||
        (activeNetworkDetails?.default_network && isPrivateLanCidr(activeNetworkDetails.default_network)
          ? activeNetworkDetails.default_network
          : null) ||
        (activeNetworkDetails?.client_network && isPrivateLanCidr(activeNetworkDetails.client_network)
          ? activeNetworkDetails.client_network
          : null);
      const params = new URLSearchParams();
      if (net && net !== "all") {
        params.set("network_name", net);
      }
      if (net !== "all" && effectiveSubnet) {
        params.set("subnet", effectiveSubnet);
      }
      params.set("online_only", "true");

      const response = await fetch(
        `${API_URL}/endpoint-updates/?${params.toString()}`,
        {
          headers: { ...getAuthHeaders() },
          signal: controller.signal,
        }
      );

      if (!response.ok) {
        throw new Error(
          `Failed to load endpoint updates: ${response.status}`
        );
      }

      const data = await response.json();
      const list = Array.isArray(data) ? data : [];
      setEndpointUpdates(list);
      setDashboardEndpointUpdates(list);
    } catch (error) {
      setEndpointUpdatesError(error.message);
      setDashboardUpdatesError(error.message);
    } finally {
      clearTimeout(timeoutId);
      loadingEndpointUpdatesRef.current = false;
      setDashboardUpdatesLoading(false);
      if (!silent) {
        setEndpointUpdatesLoading(false);
      }
    }
  };

  useEffect(() => {
    if (!currentUser) return;
    loadEndpointUpdates(false);

    const refreshInterval = setInterval(() => {
      if (document.hidden || actionLoadingRef.current) return;
      loadEndpointUpdates(true);
    }, 15000);

    const onSyncTrigger = () => {
      loadEndpointUpdates(true);
    };

    window.addEventListener("netops:refresh", onSyncTrigger);
    window.addEventListener("focus", onSyncTrigger);

    return () => {
      clearInterval(refreshInterval);
      window.removeEventListener("netops:refresh", onSyncTrigger);
      window.removeEventListener("focus", onSyncTrigger);
    };
  }, [currentUser, selectedNetwork, detectedSubnet, activeNetworkDetails?.default_network]);

const EndpointUpdatesPage = () => {
  const parseCheckedDate = (d) => {
    if (!d) return null;
    const str = String(d);
    const dateObj = new Date(str.endsWith("Z") || str.includes("+") ? str : `${str}Z`);
    return isNaN(dateObj.getTime()) ? null : dateObj;
  };

  const endpointFreshness = (endpointOrLastChecked, maybeEndpoint) => {
    const endpoint =
      typeof endpointOrLastChecked === "object" && endpointOrLastChecked !== null
        ? endpointOrLastChecked
        : maybeEndpoint || {};
    const lastChecked =
      typeof endpointOrLastChecked === "string"
        ? endpointOrLastChecked
        : endpoint.last_checked;

    const isOnline =
      endpoint.device_status === "online" ||
      endpoint.is_online === true ||
      endpoint.status === "online";

    if (isOnline) {
      return "online";
    }

    if (!lastChecked) {
      return "stale";
    }

    const parsedDate = parseCheckedDate(lastChecked);
    if (!parsedDate) {
      return "stale";
    }

    const ageMinutes = (Date.now() - parsedDate.getTime()) / 60000;
    return ageMinutes >= 0 && ageMinutes <= 15 ? "online" : "stale";
  };

  const freshEndpointUpdates = endpointUpdates.filter((endpoint) => {
    if (endpointFreshness(endpoint) !== "online") return false;
    const epIp = endpoint.ip_address || endpoint.device_ip;
    if (!matchesSelectedNetwork({ ip_address: epIp, network_name: endpoint.network_name })) {
      return false;
    }
    return true;
  });

  const endpointsWithUpdates = freshEndpointUpdates.filter(
    (endpoint) =>
      (endpoint.update_status === "updates_available" || (endpoint.pending_updates && endpoint.pending_updates > 0)) &&
      endpoint.pending_updates !== 0
  ).length;

  const endpointsUpToDate = freshEndpointUpdates.filter(
    (endpoint) =>
      endpoint.update_status === "up_to_date" || endpoint.pending_updates === 0
  ).length;

  const totalPendingUpdates = freshEndpointUpdates.reduce(
    (total, endpoint) =>
      total + (endpoint.pending_updates || 0),
    0
  );

  const inProgressJobs = patchJobs.filter((j) => j.status === "IN_PROGRESS");
  const scheduledJobs = patchJobs.filter((j) => j.status === "SCHEDULED");
  const pendingQueuedJobs = patchJobs.filter((j) => j.status === "PENDING");

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <div className="page-title">
            Endpoint Updates
          </div>

          <div className="page-description">
            Monitor pending software updates and schedule off-working-hours maintenance for managed endpoints.
          </div>
        </div>

        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
          {isSuperAdmin ? (
            <button
              type="button"
              className="primary-button"
              onClick={async () => {
                await scheduleAllPendingOffHours();
                await loadEndpointUpdates();
              }}
              disabled={bulkOffHoursLoading || endpointsWithUpdates === 0}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "6px",
                background: "#6366f1",
                borderColor: "#4f46e5",
              }}
              title="Schedule all machines needing updates for their next non-working-hours window"
            >
              {bulkOffHoursLoading
                ? "Scheduling Off-Hours..."
                : `Schedule All Outside Working Hours (${endpointsWithUpdates})`}
            </button>
          ) : (
            <span
              className="status-badge"
              style={{
                background: "#f8fafc",
                color: "#64748b",
                border: "1px solid #cbd5e1",
                padding: "6px 12px",
                fontSize: "12px",
                fontWeight: "600",
              }}
              title="Deployment is restricted to Developers (Super Admins). Administrators have view-only monitoring rights."
            >
              <Lock size={12} style={{ marginRight: "4px" }} /> Remote Deployment: Developer Only
            </span>
          )}
          <button
            type="button"
            className="secondary-button"
            onClick={() => {
              loadPatchJobs();
              setShowJobsModal(true);
            }}
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            <ClipboardList size={13} style={{ marginRight: "4px" }} /> Update Jobs ({patchJobs.length})
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={async () => {
              await scanLanUpdates();
              await loadEndpointUpdates();
            }}
            disabled={lanScanLoading || endpointUpdatesLoading}
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            {lanScanLoading ? "Scanning LAN..." : <><Zap size={13} style={{ marginRight: "4px" }} /> Scan LAN for Updates (Agentless)</>}
          </button>
          <button
            type="button"
            className="secondary-button"
            onClick={() => setShowClientUpdaterModal(true)}
            style={{ display: "flex", alignItems: "center", gap: "6px", background: "rgba(16, 185, 129, 0.12)", borderColor: "#10b981", color: "#065f46", fontWeight: "700" }}
            title="Download native 1-click update deployment script to physically download and install patches on remote machines"
          >
            <Zap size={13} style={{ marginRight: "4px" }} /> 1-Click Client Updater
          </button>
          <button
            type="button"
            className="secondary-button"
            onClick={() => {
              if (endpointUpdates.length === 0) {
                alert("No endpoint update data available to export.");
                return;
              }
              const headers = ["Hostname", "IP Address", "MAC Address", "OS Version", "Update Status", "Pending Updates Count", "Reboot Required", "Last Checked"];
              const rows = endpointUpdates.map(e => [
                `"${e.hostname || 'Unknown'}"`,
                `"${e.ip_address || 'N/A'}"`,
                `"${e.mac_address || 'N/A'}"`,
                `"${e.os_version || 'Unknown'}"`,
                `"${e.update_status || 'unknown'}"`,
                e.pending_updates || 0,
                e.reboot_required ? "Yes" : "No",
                `"${e.last_checked || 'N/A'}"`,
              ]);
              const csvContent = "data:text/csv;charset=utf-8," + [headers.join(","), ...rows.map(r => r.join(","))].join("\n");
              const encodedUri = encodeURI(csvContent);
              const link = document.createElement("a");
              link.setAttribute("href", encodedUri);
              link.setAttribute("download", `netops_endpoint_patches_${new Date().toISOString().slice(0, 10)}.csv`);
              document.body.appendChild(link);
              link.click();
              document.body.removeChild(link);
            }}
            title="Download CSV audit report of all managed endpoints and pending software updates"
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            <Download size={13} style={{ marginRight: "4px" }} /> Export Patch CSV
          </button>
          <button
            type="button"
            className="secondary-button"
            onClick={() => {
              refreshAll();
              loadEndpointUpdates(false);
            }}
            disabled={endpointUpdatesLoading || lanScanLoading || refreshingAll}
          >
            {endpointUpdatesLoading || refreshingAll ? "Refreshing..." : <><RefreshCw size={13} style={{ marginRight: "4px" }} /> Refresh</>}
          </button>
        </div>
      </div>

      {/* LIVE EXECUTION / SCHEDULE STATUS BANNER */}
      {(inProgressJobs.length > 0 || scheduledJobs.length > 0 || pendingQueuedJobs.length > 0) && (
        <div
          style={{
            marginBottom: "14px",
            padding: "12px 16px",
            borderRadius: "8px",
            background:
              inProgressJobs.length > 0
                ? "rgba(16, 185, 129, 0.12)"
                : "rgba(99, 102, 241, 0.12)",
            border:
              inProgressJobs.length > 0
                ? "1px solid #10b981"
                : "1px solid #6366f1",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "10px",
          }}
        >
          <div style={{ fontSize: "13px", color: "#0f172a" }}>
            {inProgressJobs.length > 0 ? (
              <span>
                <Zap size={14} color="#f59e0b" style={{ marginRight: "4px" }} /> <strong>Actively Installing Updates Now:</strong>{" "}
                {inProgressJobs.map((j) => `${j.hostname} (${j.progress_percent}%)`).join(", ")}
              </span>
            ) : scheduledJobs.length > 0 ? (
              <span>
                <Pause size={14} color="#94a3b8" style={{ marginRight: "4px" }} /> <strong>No updates are installing right now (Working Hours Active):</strong>{" "}
                <strong>{scheduledJobs.length}</strong> machine update job{scheduledJobs.length === 1 ? " is" : "s are"}{" "}
                <strong>SCHEDULED</strong> and waiting for off-working hours (
                {scheduledJobs[0]?.scheduled_at
                  ? new Date(
                      scheduledJobs[0].scheduled_at.endsWith("Z")
                        ? scheduledJobs[0].scheduled_at
                        : scheduledJobs[0].scheduled_at + "Z"
                    ).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
                  : "After Work"}
                ) before installing.
              </span>
            ) : (
              <span>
                <Clock size={14} color="#6366f1" style={{ marginRight: "4px" }} /> <strong>{pendingQueuedJobs.length}</strong> update job{pendingQueuedJobs.length === 1 ? " is" : "s are"} queued waiting for agent check-in.
              </span>
            )}
          </div>
          <button
            type="button"
            className="secondary-button small"
            style={{ fontSize: "11px", padding: "4px 10px", borderColor: "#6366f1", color: "#4338ca" }}
            onClick={() => {
              if (inProgressJobs[0] || scheduledJobs[0] || pendingQueuedJobs[0]) {
                setSelectedJobDetails(inProgressJobs[0] || scheduledJobs[0] || pendingQueuedJobs[0]);
              }
              setShowJobsModal(true);
            }}
          >
            <ClipboardList size={13} style={{ marginRight: "4px" }} /> View Job Details & Logs
          </button>
        </div>
      )}

      {/* OFF-WORKING HOURS POLICY BANNER */}
      <div
        className="card"
        style={{
          marginBottom: "18px",
          background: "linear-gradient(135deg, #ffffff, #eff6ff)",
          border: updatePolicy.auto_off_hours_enabled ? "1px solid #6366f1" : "1px solid #cbd5e1",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <span style={{ fontSize: "15px", fontWeight: "700", color: "#0f172a" }}>
                <Moon size={15} style={{ marginRight: "6px" }} /> Off-Working Hours Update Scheduling Policy
              </span>
              <span
                className={`status-badge ${updatePolicy.auto_off_hours_enabled ? "allowed" : "offline"}`}
                style={
                  updatePolicy.auto_off_hours_enabled
                    ? { background: "rgba(99, 102, 241, 0.25)", color: "#4338ca", border: "1px solid #6366f1" }
                    : {}
                }
              >
                {updatePolicy.auto_off_hours_enabled ? "AUTO OFF-HOURS POLICY: ACTIVE" : "MANUAL / ON-DEMAND SCHEDULING"}
              </span>
              {updatePolicy.block_working_hours_schedule && (
                <span className="status-badge warning" style={{ fontSize: "10px" }}>
                  <ShieldCheck size={13} color="#16a34a" style={{ marginRight: "4px" }} /> Working-Hours Conflict Guard ON
                </span>
              )}
            </div>
            <div style={{ fontSize: "12px", color: "#475569", marginTop: "5px" }}>
              Each machine uses its configured <strong>Device Access Schedule</strong> as its working hours, or falls back to the default working window:{" "}
              <strong style={{ color: "#0f172a" }}>
                {updatePolicy.default_working_start}–{updatePolicy.default_working_end} ({updatePolicy.default_working_days})
              </strong>{" "}
              (+{updatePolicy.post_work_delay_minutes}m post-work buffer).
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <button
              type="button"
              className={updatePolicy.auto_off_hours_enabled ? "secondary-button small" : "primary-button small"}
              disabled={policySaving}
              style={{
                background: updatePolicy.auto_off_hours_enabled ? "#f1f5f9" : "#10b981",
                borderColor: updatePolicy.auto_off_hours_enabled ? "#475569" : "#059669",
                fontWeight: "600",
              }}
              onClick={async () => {
                const updated = await saveUpdatePolicy({
                  ...updatePolicy,
                  auto_off_hours_enabled: !updatePolicy.auto_off_hours_enabled,
                });
                if (updated) {
                  await loadEndpointUpdates();
                }
              }}
            >
              {policySaving
                ? "Saving..."
                : updatePolicy.auto_off_hours_enabled
                ? "Disable Auto Off-Hours Policy"
                : "Enable Auto Off-Hours Updates"}
            </button>
            <button
              type="button"
              className="secondary-button small"
              onClick={() => setShowPolicySettings((prev) => !prev)}
            >
              {showPolicySettings ? "Hide Policy Settings" : <><Settings size={13} style={{ marginRight: "4px" }} /> Configure Working Hours</>}
            </button>
          </div>
        </div>

        {showPolicySettings && (
          <div
            style={{
              marginTop: "14px",
              paddingTop: "14px",
              borderTop: "1px solid #cbd5e1",
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
              gap: "12px",
              alignItems: "end",
            }}
          >
            <div>
              <label style={{ fontSize: "11px", color: "#475569", display: "block", marginBottom: "4px" }}>
                Default Work Start
              </label>
              <input
                type="time"
                value={policyForm.default_working_start}
                onChange={(e) => setPolicyForm({ ...policyForm, default_working_start: e.target.value })}
                style={{
                  width: "100%",
                  padding: "7px 10px",
                  background: "#f8fafc",
                  border: "1px solid #cbd5e1",
                  borderRadius: "6px",
                  color: "#0f172a",
                }}
              />
            </div>

            <div>
              <label style={{ fontSize: "11px", color: "#475569", display: "block", marginBottom: "4px" }}>
                Default Work End
              </label>
              <input
                type="time"
                value={policyForm.default_working_end}
                onChange={(e) => setPolicyForm({ ...policyForm, default_working_end: e.target.value })}
                style={{
                  width: "100%",
                  padding: "7px 10px",
                  background: "#f8fafc",
                  border: "1px solid #cbd5e1",
                  borderRadius: "6px",
                  color: "#0f172a",
                }}
              />
            </div>

            <div>
              <label style={{ fontSize: "11px", color: "#475569", display: "block", marginBottom: "4px" }}>
                Default Working Days
              </label>
              <select
                value={policyForm.default_working_days}
                onChange={(e) => setPolicyForm({ ...policyForm, default_working_days: e.target.value })}
                style={{
                  width: "100%",
                  padding: "7px 10px",
                  background: "#f8fafc",
                  border: "1px solid #cbd5e1",
                  borderRadius: "6px",
                  color: "#0f172a",
                }}
              >
                <option value="weekdays">Weekdays (Mon–Fri)</option>
                <option value="daily">Daily (Mon–Sun)</option>
                <option value="weekends">Weekends (Sat–Sun)</option>
              </select>
            </div>

            <div>
              <label style={{ fontSize: "11px", color: "#475569", display: "block", marginBottom: "4px" }}>
                Post-Work Buffer (Minutes)
              </label>
              <input
                type="number"
                min="0"
                max="180"
                value={policyForm.post_work_delay_minutes}
                onChange={(e) =>
                  setPolicyForm({
                    ...policyForm,
                    post_work_delay_minutes: parseInt(e.target.value || "0", 10),
                  })
                }
                style={{
                  width: "100%",
                  padding: "7px 10px",
                  background: "#f8fafc",
                  border: "1px solid #cbd5e1",
                  borderRadius: "6px",
                  color: "#0f172a",
                }}
              />
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              <label style={{ fontSize: "12px", color: "#334155", display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={policyForm.block_working_hours_schedule}
                  onChange={(e) => setPolicyForm({ ...policyForm, block_working_hours_schedule: e.target.checked })}
                />
                Guard against working-hours schedules
              </label>
              <label style={{ fontSize: "12px", color: "#334155", display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={policyForm.auto_off_hours_enabled}
                  onChange={(e) => setPolicyForm({ ...policyForm, auto_off_hours_enabled: e.target.checked })}
                />
                Auto-schedule pending updates off-hours
              </label>
            </div>

            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="button"
                className="primary-button small"
                disabled={policySaving}
                onClick={async () => {
                  const saved = await saveUpdatePolicy(policyForm);
                  if (saved) {
                    setShowPolicySettings(false);
                    await loadEndpointUpdates();
                  }
                }}
              >
                {policySaving ? "Saving..." : "Save Policy"}
              </button>
            </div>
          </div>
        )}
      </div>

      {endpointUpdatesError && (
        <div className="error-message">
          {endpointUpdatesError}
        </div>
      )}
      <div className="stats-grid">
        <div className="card">
          <div className="card-subtitle">
            KNOWN ENDPOINTS
          </div>

          <div className="stat-value">
            {endpointUpdates.length}
          </div>
        </div>

        <div className="card">
          <div className="card-subtitle">
            REPORTING NOW
          </div>

          <div className="stat-value">
            {freshEndpointUpdates.length}
          </div>
        </div>

        <div className="card">
          <div className="card-subtitle">
            UPDATES NEEDED
          </div>

          <div className="stat-value">
            {endpointsWithUpdates}
          </div>
        </div>

        <div className="card">
          <div className="card-subtitle">
            PENDING UPDATES
          </div>

          <div className="stat-value">
            {totalPendingUpdates.toLocaleString()}
          </div>
        </div>

        <div className="card">
          <div className="card-subtitle">
            UP TO DATE
          </div>

          <div className="stat-value">
            {endpointsUpToDate}
          </div>
        </div>
      </div>


      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              Endpoint Update Status
            </div>

            <div className="card-subtitle">
              {endpointUpdates.length} online machine
              {endpointUpdates.length === 1 ? "" : "s"} on {selectedNetwork === "current" ? (detectedSubnet || "Current Network") : selectedNetwork}
            </div>
          </div>
        </div>

        <div className="table-container">
          <table>
            <thead>
              <tr>
                <th>DEVICE</th>
                <th>IP ADDRESS</th>
                <th>MAC ADDRESS</th>
                <th>OS</th>
                <th>STATUS</th>
                <th>PENDING</th>
                <th>WORKING HOURS / MAINTENANCE WINDOW</th>
                <th>LAST CHECKED</th>
                <th>CONNECTION</th>
                <th>ACCESS</th>
                <th>ACTION</th>
              </tr>
            </thead>

            <tbody>
              {endpointUpdates.length === 0 ? (
                <tr>
                  <td colSpan="11">
                    No endpoint update information available.
                  </td>
                </tr>
              ) : (
                endpointUpdates.map((endpoint) => {
                  const activeJob = getActiveJobForDevice(endpoint);
                  const completedJob = patchJobs.find(
                    (j) =>
                      j.status === "COMPLETED" &&
                      ((endpoint.hostname && j.hostname?.toLowerCase() === endpoint.hostname.toLowerCase()) ||
                       (endpoint.device_ip && j.ip_address === endpoint.device_ip) ||
                       (endpoint.ip_address && j.ip_address === endpoint.ip_address) ||
                       (endpoint.mac_address && j.mac_address === endpoint.mac_address))
                  );
                  const wh = endpoint.working_hours;
                  return (
                    <tr key={endpoint.id}>
                      <td>
                        <div style={{ fontWeight: "600" }}>{endpoint.hostname}</div>
                        <div style={{ fontSize: "11px", color: "#64748b" }}>{endpoint.architecture}</div>
                      </td>

                      <td>
                        {endpoint.device_ip || endpoint.ip_address || "—"}
                      </td>

                      <td>
                        {endpoint.mac_address || "—"}
                      </td>

                      <td>
                        <div>{endpoint.operating_system}</div>
                        <div style={{ fontSize: "11px", color: "#475569" }}>{endpoint.os_version}</div>
                      </td>

                      <td>
                        <span
                          className={`status-badge ${
                            endpointFreshness(endpoint) !== "online"
                              ? "blocked"
                              : endpoint.update_status === "up_to_date" || endpoint.pending_updates === 0
                              ? "allowed"
                              : endpoint.update_status === "updates_available" && (endpoint.pending_updates > 0 || endpoint.pending_updates === null)
                              ? "warning"
                              : "blocked"
                          }`}
                        >
                          {endpointFreshness(endpoint) !== "online"
                            ? "STALE / UNKNOWN"
                            : endpoint.update_status === "up_to_date" || endpoint.pending_updates === 0
                            ? "Up to Date"
                            : endpoint.update_status === "updates_available" && (endpoint.pending_updates > 0 || endpoint.pending_updates === null)
                            ? "Updates Available"
                            : endpoint.update_status || "Unknown"}
                        </span>
                      </td>

                      <td>
                        <strong>
                          {endpoint.pending_updates}
                        </strong>
                        {endpoint.security_updates ? (
                          <div style={{ fontSize: "10px", color: "#dc2626" }}>
                            {endpoint.security_updates} security
                          </div>
                        ) : null}
                      </td>

                      <td>
                        {wh ? (
                          <div>
                            <span
                              className={`status-badge ${wh.is_working_hours_now ? "warning" : "allowed"}`}
                              style={
                                !wh.is_working_hours_now
                                  ? { background: "rgba(99, 102, 241, 0.2)", color: "#4338ca", border: "1px solid rgba(99, 102, 241, 0.5)" }
                                  : {}
                              }
                            >
                              {wh.is_working_hours_now ? "IN WORKING HOURS" : "OFF-WORKING HOURS"}
                            </span>
                            <div style={{ fontSize: "11px", color: "#334155", marginTop: "3px" }}>
                              Work: <strong>{wh.start_time}–{wh.end_time}</strong> ({wh.days})
                            </div>
                            <div style={{ fontSize: "10px", color: "#475569" }}>
                              {wh.source === "device_access_schedule" ? "Device Access Schedule" : "Default Policy"} • Next Off-Hours: <strong style={{ color: "#4338ca" }}>{wh.next_off_hours_display}</strong>
                            </div>
                          </div>
                        ) : (
                          <span style={{ color: "#64748b", fontSize: "12px" }}>Default (08:00–17:00)</span>
                        )}
                      </td>

                      <td>
                        {parseCheckedDate(endpoint.last_checked)
                          ? parseCheckedDate(endpoint.last_checked).toLocaleString()
                          : endpoint.last_checked || "Never"}
                      </td>

                      <td>
                        <span
                          className={`status-badge ${
                            endpointFreshness(endpoint) === "online"
                              ? "allowed"
                              : "blocked"
                          }`}
                        >
                          {endpointFreshness(endpoint) === "online"
                            ? "ONLINE"
                            : "STALE"}
                        </span>
                      </td>

                      <td>
                        {!endpoint.device_id ? (
                          <span className="status-badge blocked">
                            UNRECOGNIZED
                          </span>
                        ) : endpoint.approval_status === "pending" ? (
                          <span className="status-badge blocked">
                            PENDING
                          </span>
                        ) : endpoint.approval_status === "rejected" ? (
                          <span className="status-badge blocked">
                            REJECTED
                          </span>
                        ) : endpoint.enforcement_status === "allowed" &&
                          endpoint.internet_access_authorized ? (
                          <span className="status-badge allowed">
                            INTERNET ALLOWED
                          </span>
                        ) : (
                          <span className="status-badge blocked">
                            QUARANTINED
                          </span>
                        )}
                      </td>

                      <td>
                        {activeJob ? (
                          <div style={{ display: "flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" }}>
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{
                                fontSize: "11px",
                                padding: "3px 8px",
                                color: activeJob.status === "SCHEDULED" ? "#c7d2fe" : "#f59e0b",
                                borderColor: activeJob.status === "SCHEDULED" ? "#6366f1" : "#f59e0b",
                                fontWeight: "700",
                              }}
                              onClick={() => {
                                setSelectedJobDetails(activeJob);
                                setShowJobsModal(true);
                              }}
                            >
                              {activeJob.status === "SCHEDULED"
                                ? `Scheduled (${activeJob.scheduled_at ? new Date(activeJob.scheduled_at.endsWith("Z") ? activeJob.scheduled_at : activeJob.scheduled_at + "Z").toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "Off-Hours"})`
                                : activeJob.status === "IN_PROGRESS"
                                ? `Updating ${activeJob.progress_percent}%`
                                : "Queued"}
                            </button>
                            {(activeJob.status === "PENDING" || activeJob.status === "SCHEDULED") && isSuperAdmin && (
                              <div style={{ display: "flex", gap: "4px" }}>
                                <button
                                  type="button"
                                  className="primary-button small"
                                  style={{
                                    fontSize: "10px",
                                    padding: "2px 6px",
                                    backgroundColor: "#10b981",
                                    borderColor: "#059669",
                                  }}
                                  onClick={async () => {
                                    await runJobNow(activeJob.id);
                                    setShowJobsModal(true);
                                  }}
                                  title="Execute update immediately"
                                >
                                  ▶️ Run Now
                                </button>
                                <button
                                  type="button"
                                  className="secondary-button small"
                                  style={{
                                    fontSize: "10px",
                                    padding: "2px 6px",
                                  }}
                                  onClick={() => openDeployModal(endpoint, "off_hours")}
                                  title="Change scheduled time"
                                >
                                  <Clock size={11} style={{ marginRight: "3px" }} /> Reschedule
                                </button>
                              </div>
                            )}
                          </div>
                        ) : isPhoneDevice(endpoint) ? (
                          <span
                            className="status-badge"
                            style={{
                              background: "rgba(100, 116, 139, 0.12)",
                              color: "#64748b",
                              fontSize: "11px",
                              border: "1px solid rgba(100, 116, 139, 0.3)",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                              cursor: "not-allowed",
                            }}
                            title="Mobile phones (iOS/Android) cannot receive remote network patch pushes. Updates are frozen and managed directly on the phone."
                          >
                            <><Lock size={11} style={{ marginRight: "3px" }} /> Frozen (Phone OTA)</>
                          </span>
                        ) : (endpoint.device_type === "access_point" || endpoint.device_type === "router" || endpoint.device_type === "switch") ? (
                          <span
                            className="status-badge"
                            style={{
                              background: "rgba(16, 185, 129, 0.12)",
                              color: "#065f46",
                              fontSize: "11px",
                              border: "1px solid rgba(16, 185, 129, 0.3)",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                            title="Access Point running firmware on VLAN 60. Firmware is managed on the AP web console."
                          >
                            <><Radio size={11} style={{ marginRight: "3px" }} /> AP Firmware (VLAN 60)</>
                          </span>
                        ) : isSuperAdmin ? (
                          <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="primary-button small"
                              style={{
                                fontSize: "11px",
                                padding: "4px 8px",
                                background: "#6366f1",
                                borderColor: "#4f46e5",
                                fontWeight: "600",
                              }}
                              onClick={() => openDeployModal(endpoint, "off_hours")}
                              title="Schedule updates when this machine is outside working hours"
                            >
                              <Moon size={11} style={{ marginRight: "3px" }} /> Schedule Off-Hours
                            </button>
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{
                                fontSize: "11px",
                                padding: "4px 8px",
                                color: "#059669",
                                borderColor: "#059669",
                                fontWeight: "600",
                              }}
                              onClick={() => openDeployModal(endpoint, "now")}
                              title="Open deployment options"
                            >
                              <Zap size={11} style={{ marginRight: "3px" }} /> Deploy
                            </button>
                            {completedJob && completedJob.installed_updates && completedJob.installed_updates.length > 0 && (
                              <button
                                type="button"
                                className="secondary-button small"
                                style={{
                                  fontSize: "11px",
                                  padding: "3px 8px",
                                  color: "#047857",
                                  borderColor: "#10b981",
                                  background: "rgba(16, 185, 129, 0.08)",
                                  fontWeight: "700",
                                }}
                                onClick={() => {
                                  setSelectedJobDetails(completedJob);
                                  setShowJobsModal(true);
                                }}
                                title="View updates and patches applied to this computer"
                              >
                                <Package size={11} style={{ marginRight: "3px" }} /> Applied Updates ({completedJob.installed_updates.length})
                              </button>
                            )}
                          </div>
                        ) : (
                          <span
                            className="status-badge"
                            style={{
                              background: "#f1f5f9",
                              color: "#64748b",
                              border: "1px solid #cbd5e1",
                              fontSize: "11px",
                              padding: "4px 8px",
                            }}
                            title="Admins have view-only monitoring access. Remote deployment is restricted to Developer (Super Admin)."
                          >
                            View Only (Deploy Restricted)
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

  // ------------------------------------------------------------
  // PAGE ROUTER
  // ------------------------------------------------------------

  const renderPage = () => {
    if (!isAdmin) {
      if (activePage === "devices") {
        return DevicesPage();
      }
      return Dashboard();
    }
    switch (activePage) {
      case "lan-scanner":
        return LanScannerPage();
      case "devices":
        return DevicesPage();
      case "events":
        return EventsPage();

      case "access":
        return AccessPage();
      
      case "endpoint-updates":
        return EndpointUpdatesPage();

      case "vlans":
        return <SwitchVlanPage API_URL={API_URL} currentUser={currentUser} getAuthHeaders={getAuthHeaders} devices={devices} />;

      case "topology":
        return (
          <NetworkTopologyMap
            API_URL={API_URL}
            currentUser={currentUser}
            devices={devices}
            getAuthHeaders={getAuthHeaders}
            handleOpenCveModal={handleOpenCveModal}
            handleRunTroubleshoot={handleRunTroubleshoot}
            refreshAll={refreshAll}
          />
        );

      case "reports":
        return ReportsPage();

      case "users":
        return <UsersPage API_URL={API_URL} currentUser={currentUser} getAuthHeaders={getAuthHeaders} />;

      case "monitoring":
        if (!isDeveloper) {
          return Dashboard();
        }
        return <UserMonitoringPage API_URL={API_URL} currentUser={currentUser} getAuthHeaders={getAuthHeaders} setActivePage={setActivePage} />;

      case "web_activity":
        return <WebActivityPage API_URL={API_URL} currentUser={currentUser} getAuthHeaders={getAuthHeaders} setActivePage={setActivePage} />;

      case "firewall":
        return <FirewallConsolePage API_URL={API_URL} currentUser={currentUser} getAuthHeaders={getAuthHeaders} />;

      case "settings":
        return SettingsPage();

      default:
        return Dashboard();
    }
  };

  // ------------------------------------------------------------
  // PATCH REMEDIATION MODALS
  // ------------------------------------------------------------

  const renderPatchModals = () => {
    return (
      <>
        {deployModalDevice && (
          <div
            className="modal-overlay"
            onClick={() => {
              if (deployingStatus !== "dispatching") {
                setDeployModalDevice(null);
                setDeployingStatus(null);
              }
            }}
          >
            <div
              className="automation-modal"
              onClick={(e) => e.stopPropagation()}
              style={{ maxWidth: "580px" }}
            >
              <div className="automation-modal-header">
                <div>
                  <div className="automation-label">CENTRAL PATCH REMEDIATION</div>
                  <div className="automation-title">Deploy Updates</div>
                </div>
                <button
                  type="button"
                  style={{
                    background: "transparent",
                    border: "none",
                    color: "#475569",
                    fontSize: "20px",
                    cursor: "pointer",
                  }}
                  onClick={() => {
                    setDeployModalDevice(null);
                    setDeployingStatus(null);
                  }}
                >
                  <X size={18} />
                </button>
              </div>

              <div style={{ marginTop: "16px" }}>
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1fr 1fr",
                    gap: "12px",
                    background: "#f8fafc",
                    border: "1px solid #cbd5e1",
                    borderRadius: "8px",
                    padding: "16px",
                  }}
                >
                  <div>
                    <span style={{ fontSize: "11px", color: "#64748b", textTransform: "uppercase" }}>Target Machine</span>
                    <div style={{ fontWeight: "700", color: "#0f172a", fontSize: "15px", marginTop: "2px" }}>
                      {deployModalDevice.hostname || "Unknown Host"}
                    </div>
                  </div>
                  <div>
                    <span style={{ fontSize: "11px", color: "#64748b", textTransform: "uppercase" }}>IP Address</span>
                    <div style={{ fontWeight: "600", color: "#0f172a", fontSize: "15px", marginTop: "2px" }}>
                      {deployModalDevice.ip_address || deployModalDevice.device_ip || "LAN Interface"}
                    </div>
                  </div>
                  <div>
                    <span style={{ fontSize: "11px", color: "#64748b", textTransform: "uppercase" }}>Operating System</span>
                    <div style={{ color: "#334155", fontSize: "13px", marginTop: "2px" }}>
                      {deployModalDevice.operating_system || "Linux / Windows"} {deployModalDevice.os_version || ""}
                    </div>
                  </div>
                  <div>
                    <span style={{ fontSize: "11px", color: "#64748b", textTransform: "uppercase" }}>Pending Patches</span>
                    <div style={{ color: "#f59e0b", fontWeight: "700", fontSize: "13px", marginTop: "2px" }}>
                      <AlertTriangle size={15} color="#d97706" style={{ marginRight: "6px" }} /> {deployModalDevice.pending_updates ?? "Available"} Updates Pending
                    </div>
                  </div>
                </div>

                {modalWorkingHours && (
                  <div
                    style={{
                      marginTop: "12px",
                      padding: "10px 14px",
                      background: modalWorkingHours.is_working_hours_now
                        ? "rgba(245, 158, 11, 0.1)"
                        : "rgba(99, 102, 241, 0.1)",
                      border: modalWorkingHours.is_working_hours_now
                        ? "1px solid rgba(245, 158, 11, 0.4)"
                        : "1px solid rgba(99, 102, 241, 0.4)",
                      borderRadius: "8px",
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: "8px",
                    }}
                  >
                    <div>
                      <div style={{ fontSize: "12px", fontWeight: "700", color: modalWorkingHours.is_working_hours_now ? "#fbbf24" : "#a5b4fc" }}>
                        {modalWorkingHours.is_working_hours_now
                          ? "Machine is Currently in Working Hours"
                          : "Machine is Currently Outside Working Hours"}
                      </div>
                      <div style={{ fontSize: "11px", color: "#334155", marginTop: "2px" }}>
                        Working Hours: <strong>{modalWorkingHours.start_time}–{modalWorkingHours.end_time}</strong> ({modalWorkingHours.days}) •{" "}
                        <span style={{ color: "#475569" }}>{modalWorkingHours.source_label}</span>
                      </div>
                    </div>
                    <div style={{ textAlign: "right" }}>
                      <div style={{ fontSize: "10px", color: "#475569", textTransform: "uppercase" }}>Next Off-Hours Slot</div>
                      <div style={{ fontSize: "12px", fontWeight: "700", color: "#4338ca" }}>
                        {modalWorkingHours.next_off_hours_display}
                      </div>
                    </div>
                  </div>
                )}

                <div style={{ marginTop: "16px", marginBottom: "16px" }}>
                  <label style={{ fontSize: "11px", fontWeight: "700", color: "#475569", display: "block", marginBottom: "8px", textTransform: "uppercase" }}>
                    Deployment Timing
                  </label>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "8px" }}>
                    <div
                      onClick={() => {
                        setScheduleMode("off_hours");
                        setForceWorkingHours(false);
                        setModalScheduleCheck(null);
                        if (modalWorkingHours?.next_off_hours_local) {
                          setScheduledDateTime(modalWorkingHours.next_off_hours_local);
                        }
                      }}
                      style={{
                        padding: "10px 10px",
                        borderRadius: "6px",
                        cursor: "pointer",
                        background: scheduleMode === "off_hours" ? "rgba(99, 102, 241, 0.16)" : "#f8fafc",
                        border: scheduleMode === "off_hours" ? "1px solid #6366f1" : "1px solid #cbd5e1",
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                      }}
                    >
                      <input
                        type="radio"
                        name="scheduleMode"
                        checked={scheduleMode === "off_hours"}
                        onChange={() => {
                          setScheduleMode("off_hours");
                          if (modalWorkingHours?.next_off_hours_local) {
                            setScheduledDateTime(modalWorkingHours.next_off_hours_local);
                          }
                        }}
                        style={{ cursor: "pointer" }}
                      />
                      <div>
                        <div style={{ fontSize: "12px", fontWeight: "700", color: scheduleMode === "off_hours" ? "#c7d2fe" : "#f1f5f9" }}>
                          <Moon size={12} style={{ marginRight: "4px" }} /> Outside Work Hours
                        </div>
                        <div style={{ fontSize: "10px", color: "#475569" }}>
                          Auto after-work window
                        </div>
                      </div>
                    </div>

                    <div
                      onClick={async () => {
                        setScheduleMode("scheduled");
                        let nextVal = scheduledDateTime;
                        if (!nextVal) {
                          nextVal = modalWorkingHours?.next_off_hours_local;
                          if (!nextVal) {
                            const d = new Date(Date.now() + 3600 * 1000);
                            nextVal = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                          }
                          setScheduledDateTime(nextVal);
                        }
                        if (nextVal) {
                          await checkDeviceWorkingHours(deployModalDevice, nextVal);
                        }
                      }}
                      style={{
                        padding: "10px 10px",
                        borderRadius: "6px",
                        cursor: "pointer",
                        background: scheduleMode === "scheduled" ? "rgba(59, 130, 246, 0.14)" : "#f8fafc",
                        border: scheduleMode === "scheduled" ? "1px solid #3b82f6" : "1px solid #cbd5e1",
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                      }}
                    >
                      <input
                        type="radio"
                        name="scheduleMode"
                        checked={scheduleMode === "scheduled"}
                        onChange={() => setScheduleMode("scheduled")}
                        style={{ cursor: "pointer" }}
                      />
                      <div>
                        <div style={{ fontSize: "12px", fontWeight: "700", color: scheduleMode === "scheduled" ? "#93c5fd" : "#f1f5f9" }}>
                          <Calendar size={12} style={{ marginRight: "4px" }} /> Custom Time
                        </div>
                        <div style={{ fontSize: "10px", color: "#475569" }}>
                          Pick date & time
                        </div>
                      </div>
                    </div>

                    <div
                      onClick={() => {
                        setScheduleMode("now");
                        setModalScheduleCheck(null);
                      }}
                      style={{
                        padding: "10px 10px",
                        borderRadius: "6px",
                        cursor: "pointer",
                        background: scheduleMode === "now" ? "rgba(16, 185, 129, 0.12)" : "#f8fafc",
                        border: scheduleMode === "now" ? "1px solid #10b981" : "1px solid #cbd5e1",
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                      }}
                    >
                      <input
                        type="radio"
                        name="scheduleMode"
                        checked={scheduleMode === "now"}
                        onChange={() => setScheduleMode("now")}
                        style={{ cursor: "pointer" }}
                      />
                      <div>
                        <div style={{ fontSize: "12px", fontWeight: "700", color: scheduleMode === "now" ? "#34d399" : "#f1f5f9" }}>
                          <Zap size={11} style={{ marginRight: "3px" }} /> Deploy Now
                        </div>
                        <div style={{ fontSize: "10px", color: "#475569" }}>
                          Run immediately
                        </div>
                      </div>
                    </div>
                  </div>

                  {scheduleMode === "off_hours" && (
                    <div style={{ marginTop: "12px", background: "#f8fafc", border: "1px solid #c7d2fe", borderRadius: "6px", padding: "12px" }}>
                      <div style={{ fontSize: "11px", color: "#4338ca", marginBottom: "6px", fontWeight: "700", textTransform: "uppercase" }}>
                        <Moon size={14} style={{ marginRight: "6px" }} /> Scheduled Non-Working Hours Maintenance Window
                      </div>
                      <div style={{ fontSize: "12px", color: "#334155", marginBottom: "10px" }}>
                        Updates will be automatically held during working hours (
                        <strong>{modalWorkingHours ? `${modalWorkingHours.start_time}–${modalWorkingHours.end_time}` : "08:00–17:00"}</strong>) and executed at:
                      </div>
                      <input
                        type="datetime-local"
                        value={scheduledDateTime || modalWorkingHours?.next_off_hours_local || ""}
                        min={new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16)}
                        onChange={async (e) => {
                          const val = e.target.value;
                          setScheduledDateTime(val);
                          if (val) {
                            await checkDeviceWorkingHours(deployModalDevice, val);
                          }
                        }}
                        style={{
                          width: "100%",
                          padding: "8px 10px",
                          background: "#f8fafc",
                          border: "1px solid #4f46e5",
                          borderRadius: "4px",
                          color: "#0f172a",
                          fontSize: "13px",
                          outline: "none",
                          boxSizing: "border-box",
                        }}
                      />
                      <div style={{ marginTop: "10px", display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" }}>
                        <span style={{ fontSize: "11px", color: "#64748b" }}>Off-Hours Presets:</span>
                        {modalWorkingHours?.next_off_hours_local && (
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{ fontSize: "11px", padding: "2px 8px", borderColor: "#4f46e5", color: "#4338ca" }}
                            onClick={() => {
                              setScheduledDateTime(modalWorkingHours.next_off_hours_local);
                              setModalScheduleCheck(null);
                            }}
                          >
                            After Work ({modalWorkingHours.next_off_hours_display})
                          </button>
                        )}
                        <button
                          type="button"
                          className="secondary-button small"
                          style={{ fontSize: "11px", padding: "2px 8px" }}
                          onClick={async () => {
                            const d = new Date();
                            d.setHours(23, 0, 0, 0);
                            if (d <= new Date()) d.setDate(d.getDate() + 1);
                            const v = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                            setScheduledDateTime(v);
                            await checkDeviceWorkingHours(deployModalDevice, v);
                          }}
                        >
                          Tonight 11:00 PM
                        </button>
                        <button
                          type="button"
                          className="secondary-button small"
                          style={{ fontSize: "11px", padding: "2px 8px" }}
                          onClick={async () => {
                            const d = new Date();
                            d.setDate(d.getDate() + 1);
                            d.setHours(2, 0, 0, 0);
                            const v = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                            setScheduledDateTime(v);
                            await checkDeviceWorkingHours(deployModalDevice, v);
                          }}
                        >
                          Tomorrow 2:00 AM
                        </button>
                        <button
                          type="button"
                          className="secondary-button small"
                          style={{ fontSize: "11px", padding: "2px 8px" }}
                          onClick={async () => {
                            const d = new Date();
                            const day = d.getDay();
                            const daysUntilSat = (6 - day + 7) % 7 || 7;
                            d.setDate(d.getDate() + daysUntilSat);
                            d.setHours(3, 0, 0, 0);
                            const v = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                            setScheduledDateTime(v);
                            await checkDeviceWorkingHours(deployModalDevice, v);
                          }}
                        >
                          Weekend (Sat 3:00 AM)
                        </button>
                      </div>
                    </div>
                  )}

                  {scheduleMode === "scheduled" && (
                    <div style={{ marginTop: "12px", background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "6px", padding: "12px" }}>
                      <div style={{ fontSize: "11px", color: "#475569", marginBottom: "6px", fontWeight: "600", textTransform: "uppercase" }}>
                        Select Scheduled Execution Time
                      </div>
                      <input
                        type="datetime-local"
                        value={scheduledDateTime}
                        min={new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16)}
                        onChange={async (e) => {
                          const val = e.target.value;
                          setScheduledDateTime(val);
                          if (val) {
                            await checkDeviceWorkingHours(deployModalDevice, val);
                          }
                        }}
                        style={{
                          width: "100%",
                          padding: "8px 10px",
                          background: "#f8fafc",
                          border: modalScheduleCheck?.is_in_working_hours ? "1px solid #f59e0b" : "1px solid #cbd5e1",
                          borderRadius: "4px",
                          color: "#0f172a",
                          fontSize: "13px",
                          outline: "none",
                          boxSizing: "border-box",
                        }}
                      />

                      {modalScheduleCheck?.is_in_working_hours && (
                        <div
                          style={{
                            marginTop: "10px",
                            padding: "10px 12px",
                            background: "rgba(245, 158, 11, 0.12)",
                            border: "1px solid #f59e0b",
                            borderRadius: "6px",
                            fontSize: "12px",
                            color: "#b45309",
                          }}
                        >
                          <div style={{ fontWeight: "700", marginBottom: "4px" }}>
                            <AlertTriangle size={15} color="#d97706" style={{ marginRight: "6px" }} /> Working Hours Conflict Detected
                          </div>
                          <div>
                            The selected time falls within this machine&apos;s working hours (
                            <strong>
                              {modalScheduleCheck.working_hours?.start_time}–{modalScheduleCheck.working_hours?.end_time}
                            </strong>
                            ). Deploying updates during working hours may interrupt active users.
                          </div>
                          <div style={{ marginTop: "8px", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
                            <button
                              type="button"
                              className="primary-button small"
                              style={{ fontSize: "11px", padding: "3px 10px", background: "#6366f1", borderColor: "#4f46e5" }}
                              onClick={async () => {
                                const suggested = modalScheduleCheck.suggested_off_hours_local;
                                if (suggested) {
                                  setScheduledDateTime(suggested);
                                  await checkDeviceWorkingHours(deployModalDevice, suggested);
                                }
                              }}
                            >
                              <Moon size={12} style={{ marginRight: "4px" }} /> Shift to Next Off-Hours Slot ({modalScheduleCheck.suggested_off_hours_display})
                            </button>
                            <label style={{ fontSize: "11px", color: "#334155", display: "flex", alignItems: "center", gap: "5px", cursor: "pointer" }}>
                              <input
                                type="checkbox"
                                checked={forceWorkingHours}
                                onChange={(e) => setForceWorkingHours(e.target.checked)}
                              />
                              Override & allow during working hours
                            </label>
                          </div>
                        </div>
                      )}

                      <div style={{ marginTop: "10px" }}>
                        <span style={{ fontSize: "11px", color: "#64748b", marginRight: "8px" }}>Quick Presets:</span>
                        <div style={{ display: "inline-flex", gap: "6px", flexWrap: "wrap", marginTop: "4px" }}>
                          {modalWorkingHours?.next_off_hours_local && (
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{ fontSize: "11px", padding: "2px 8px", borderColor: "#4f46e5", color: "#4338ca" }}
                              onClick={async () => {
                                setScheduledDateTime(modalWorkingHours.next_off_hours_local);
                                await checkDeviceWorkingHours(deployModalDevice, modalWorkingHours.next_off_hours_local);
                              }}
                            >
                              After Work ({modalWorkingHours.next_off_hours_display})
                            </button>
                          )}
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{ fontSize: "11px", padding: "2px 8px" }}
                            onClick={async () => {
                              const d = new Date();
                              d.setHours(23, 0, 0, 0);
                              if (d <= new Date()) d.setDate(d.getDate() + 1);
                              const v = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                              setScheduledDateTime(v);
                              await checkDeviceWorkingHours(deployModalDevice, v);
                            }}
                          >
                            Tonight 11:00 PM
                          </button>
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{ fontSize: "11px", padding: "2px 8px" }}
                            onClick={async () => {
                              const d = new Date();
                              d.setDate(d.getDate() + 1);
                              d.setHours(2, 0, 0, 0);
                              const v = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                              setScheduledDateTime(v);
                              await checkDeviceWorkingHours(deployModalDevice, v);
                            }}
                          >
                            Tomorrow 2:00 AM
                          </button>
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{ fontSize: "11px", padding: "2px 8px" }}
                            onClick={async () => {
                              const d = new Date();
                              const day = d.getDay();
                              const daysUntilSat = (6 - day + 7) % 7 || 7;
                              d.setDate(d.getDate() + daysUntilSat);
                              d.setHours(3, 0, 0, 0);
                              const v = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                              setScheduledDateTime(v);
                              await checkDeviceWorkingHours(deployModalDevice, v);
                            }}
                          >
                            Weekend (Sat 3:00 AM)
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {scheduleMode === "now" && modalWorkingHours?.is_working_hours_now && (
                    <div
                      style={{
                        marginTop: "10px",
                        padding: "10px 12px",
                        background: "rgba(245, 158, 11, 0.1)",
                        border: "1px solid rgba(245, 158, 11, 0.35)",
                        borderRadius: "6px",
                        fontSize: "12px",
                        color: "#b45309",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: "8px",
                      }}
                    >
                      <div>
                        This machine is currently in active working hours ({modalWorkingHours.start_time}–{modalWorkingHours.end_time}).
                      </div>
                      <button
                        type="button"
                        className="primary-button small"
                        style={{ fontSize: "11px", padding: "3px 8px", background: "#6366f1", borderColor: "#4f46e5", whiteSpace: "nowrap" }}
                        onClick={() => {
                          setScheduleMode("off_hours");
                          if (modalWorkingHours.next_off_hours_local) {
                            setScheduledDateTime(modalWorkingHours.next_off_hours_local);
                          }
                        }}
                      >
                        <Moon size={12} style={{ marginRight: "4px" }} /> Switch to Off-Hours
                      </button>
                    </div>
                  )}
                </div>

                {!((deployModalDevice.hostname || "").toLowerCase().includes("kali") ||
                  deployModalDevice.hostname === "localhost" ||
                  deployModalDevice.ip_address === "127.0.0.1" ||
                  ["192.168.0.111", "192.168.0.107", "192.168.0.101"].includes(deployModalDevice.ip_address)) && (
                  <div
                    style={{
                      margin: "16px 0",
                      padding: "14px 16px",
                      background: "rgba(15, 23, 42, 0.4)",
                      border: "1px solid rgba(59, 130, 246, 0.3)",
                      borderRadius: "8px",
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <Lock size={16} />
                        <div>
                          <div style={{ fontWeight: "600", fontSize: "13px", color: "#e2e8f0" }}>
                            Direct Network Push Credentials
                          </div>
                          <div style={{ fontSize: "11px", color: "#94a3b8" }}>
                            Connect directly to {deployModalDevice.ip_address || "remote PC"} over LAN to install real updates
                          </div>
                        </div>
                      </div>
                      <label style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "12px", cursor: "pointer", color: "#60a5fa" }}>
                        <input
                          type="checkbox"
                          checked={remotePushEnabled}
                          onChange={(e) => setRemotePushEnabled(e.target.checked)}
                        />
                        Enable Remote Push
                      </label>
                    </div>

                    {remotePushEnabled && (
                      <div style={{ display: "flex", flexDirection: "column", gap: "10px", marginTop: "10px" }}>
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                          <div>
                            <label style={{ display: "block", fontSize: "11px", color: "#94a3b8", marginBottom: "4px" }}>
                              Remote Protocol
                            </label>
                            <select
                              className="form-control"
                              style={{ width: "100%", fontSize: "12px", padding: "6px 8px", background: "#0f172a", color: "#f8fafc", border: "1px solid #334155", borderRadius: "4px" }}
                              value={remotePushProtocol}
                              onChange={(e) => {
                                const proto = e.target.value;
                                setRemotePushProtocol(proto);
                                if (proto === "winrm") {
                                  setRemotePushPort("5985");
                                  if (!remotePushUsername || remotePushUsername === "root") setRemotePushUsername("Administrator");
                                } else if (proto === "ssh") {
                                  setRemotePushPort("22");
                                  if (!remotePushUsername || remotePushUsername === "Administrator") setRemotePushUsername("root");
                                }
                              }}
                            >
                              <option value="winrm">WinRM (Windows 10/11 / Server)</option>
                              <option value="ssh">SSH (Linux / Ubuntu / Debian / macOS)</option>
                              <option value="auto">Auto-Detect</option>
                            </select>
                          </div>

                          <div>
                            <label style={{ display: "block", fontSize: "11px", color: "#94a3b8", marginBottom: "4px" }}>
                              Port
                            </label>
                            <input
                              type="number"
                              className="form-control"
                              style={{ width: "100%", fontSize: "12px", padding: "6px 8px", background: "#0f172a", color: "#f8fafc", border: "1px solid #334155", borderRadius: "4px" }}
                              placeholder={remotePushProtocol === "ssh" ? "22" : "5985"}
                              value={remotePushPort}
                              onChange={(e) => setRemotePushPort(e.target.value)}
                            />
                          </div>
                        </div>

                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                          <div>
                            <label style={{ display: "block", fontSize: "11px", color: "#94a3b8", marginBottom: "4px" }}>
                              Username
                            </label>
                            <input
                              type="text"
                              className="form-control"
                              style={{ width: "100%", fontSize: "12px", padding: "6px 8px", background: "#0f172a", color: "#f8fafc", border: "1px solid #334155", borderRadius: "4px" }}
                              placeholder={remotePushProtocol === "winrm" ? "Administrator" : "root"}
                              value={remotePushUsername}
                              onChange={(e) => setRemotePushUsername(e.target.value)}
                            />
                          </div>

                          <div>
                            <label style={{ display: "block", fontSize: "11px", color: "#94a3b8", marginBottom: "4px" }}>
                              Password / Secret
                            </label>
                            <input
                              type="password"
                              className="form-control"
                              style={{ width: "100%", fontSize: "12px", padding: "6px 8px", background: "#0f172a", color: "#f8fafc", border: "1px solid #334155", borderRadius: "4px" }}
                              placeholder="••••••••"
                              value={remotePushPassword}
                              onChange={(e) => setRemotePushPassword(e.target.value)}
                            />
                          </div>
                        </div>

                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "4px" }}>
                          <div style={{ fontSize: "11px", color: "#64748b" }}>
                            {remotePushProtocol === "winrm"
                              ? "Windows PC requires WinRM enabled ('winrm quickconfig')."
                              : "Linux machine requires SSH service running."}
                          </div>
                          <button
                            type="button"
                            className="secondary-button small"
                            style={{ fontSize: "11px", padding: "3px 10px", whiteSpace: "nowrap" }}
                            onClick={handleTestRemoteConnection}
                            disabled={remotePushTesting || !remotePushUsername}
                          >
                            {remotePushTesting ? "Testing..." : <><Cable size={12} style={{ marginRight: "4px" }} /> Test Connection</>}
                          </button>
                        </div>

                        {remotePushTestResult && (
                          <div
                            style={{
                              padding: "8px 12px",
                              borderRadius: "4px",
                              fontSize: "11px",
                              marginTop: "6px",
                              background: remotePushTestResult.connected ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                              border: remotePushTestResult.connected ? "1px solid rgba(16, 185, 129, 0.4)" : "1px solid rgba(239, 68, 68, 0.4)",
                              color: remotePushTestResult.connected ? "#34d399" : "#f87171",
                            }}
                          >
                            {remotePushTestResult.connected ? "Connected " : "Failed "}
                            {remotePushTestResult.message}
                            {remotePushTestResult.os_info && ` (${remotePushTestResult.os_info})`}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                <div
                  style={{
                    margin: "16px 0",
                    padding: "12px 14px",
                    background: scheduleMode !== "now" ? "rgba(99, 102, 241, 0.08)" : "rgba(59, 130, 246, 0.08)",
                    border: scheduleMode !== "now" ? "1px solid rgba(99, 102, 241, 0.25)" : "1px solid rgba(59, 130, 246, 0.25)",
                    borderRadius: "6px",
                    fontSize: "13px",
                    color: scheduleMode !== "now" ? "#c7d2fe" : "#93c5fd",
                    lineHeight: "1.5",
                  }}
                >
                  {((deployModalDevice.hostname || "").toLowerCase().includes("kali") ||
                    deployModalDevice.hostname === "localhost" ||
                    deployModalDevice.ip_address === "127.0.0.1" ||
                    ["192.168.0.111", "192.168.0.107", "192.168.0.101"].includes(deployModalDevice.ip_address)) ? (
                    <div>
                      <Laptop size={14} style={{ marginRight: "4px" }} /> <strong>Local Machine Remediation:</strong> {scheduleMode !== "now" ? "Updates will be queued and automatically triggered using the native package manager (apt-get upgrade -y) during the non-working hours maintenance window." : "Updates will be applied immediately using the native package manager (apt-get upgrade -y)."}
                    </div>
                  ) : (
                    <div>
                      <Radio size={14} style={{ marginRight: "4px" }} /> <strong>LAN Remote Remediation:</strong> {remotePushEnabled ? "NetOps will connect directly over the network via " + (remotePushProtocol === "winrm" ? "WinRM (Windows Update engine)" : remotePushProtocol === "ssh" ? "SSH (native package manager)" : "WinRM/SSH") + " to download and install updates directly on the target machine." : (scheduleMode !== "now" ? "An update job will be queued in SCHEDULED state for the non-working hours window. Once the off-hours window arrives, it will activate for the endpoint." : "An update installation job will be dispatched. You can also run the 1-click NetOps Update Agent on the target machine to install updates natively.")}
                    </div>
                  )}
                </div>

                {/* Alternative: 1-Click Client Updater */}
                <div
                  style={{
                    margin: "14px 0",
                    padding: "12px 14px",
                    background: "rgba(16, 185, 129, 0.08)",
                    border: "1px solid rgba(16, 185, 129, 0.3)",
                    borderRadius: "6px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "12px",
                    flexWrap: "wrap",
                  }}
                >
                  <div>
                    <div style={{ fontSize: "12px", fontWeight: "600", color: "#34d399", marginBottom: "2px" }}>
                      <Zap size={14} style={{ marginRight: "4px" }} /> Alternative: 1-Click Client Updater (No WinRM / Firewall Setup)
                    </div>
                    <div style={{ fontSize: "11px", color: "#94a3b8" }}>
                      Works across the cloud or local LAN by running directly on the machine.
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                    <a
                      href={`${API_URL}/endpoint-updates/launcher/${(deployModalDevice?.os_type || "").toLowerCase().includes("win") ? "windows" : "linux"}?token=${encodeURIComponent(localStorage.getItem("netops_token") || "")}`}
                      className="secondary-button"
                      style={{
                        textDecoration: "none",
                        fontSize: "12px",
                        padding: "6px 12px",
                        background: "#064e3b",
                        border: "1px solid #10b981",
                        color: "#a7f3d0",
                        borderRadius: "5px",
                        fontWeight: "600",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "6px",
                      }}
                      download={(deployModalDevice?.os_type || "").toLowerCase().includes("win") ? "install_windows_updates.bat" : "install_linux_updates.sh"}
                    >
                      <Download size={13} style={{ marginRight: "4px" }} /> Download {(deployModalDevice?.os_type || "").toLowerCase().includes("win") ? "install_windows_updates.bat" : "install_linux_updates.sh"}
                    </a>
                    <button
                      type="button"
                      className="secondary-button"
                      style={{
                        fontSize: "11px",
                        padding: "6px 10px",
                        background: "#1e293b",
                        border: "1px solid #475569",
                        color: "#cbd5e1",
                        borderRadius: "5px",
                      }}
                      onClick={() => setShowClientUpdaterModal(true)}
                    >
                      <ClipboardList size={13} style={{ marginRight: "4px" }} /> PowerShell / Bash Commands
                    </button>
                  </div>
                </div>

                <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "20px" }}>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() => {
                      setDeployModalDevice(null);
                      setDeployingStatus(null);
                    }}
                    disabled={deployingStatus === "dispatching"}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="primary-button"
                    style={{
                      background: isPhoneDevice(deployModalDevice) ? "#475569" : (scheduleMode !== "now" ? "#6366f1" : "#10b981"),
                      borderColor: isPhoneDevice(deployModalDevice) ? "#334155" : (scheduleMode !== "now" ? "#4f46e5" : "#059669"),
                      cursor: isPhoneDevice(deployModalDevice) ? "not-allowed" : "pointer",
                    }}
                    disabled={
                      isPhoneDevice(deployModalDevice) ||
                      deployingStatus === "dispatching" ||
                      (scheduleMode === "scheduled" && (!scheduledDateTime || new Date(scheduledDateTime) <= new Date())) ||
                      (scheduleMode === "scheduled" && modalScheduleCheck?.is_in_working_hours && updatePolicy.block_working_hours_schedule && !forceWorkingHours)
                    }
                    onClick={async () => {
                      if (isPhoneDevice(deployModalDevice)) return;
                      const target = deployModalDevice;
                      const targetTime =
                        scheduleMode === "off_hours"
                          ? (scheduledDateTime || modalWorkingHours?.next_off_hours_local || null)
                          : scheduleMode === "scheduled"
                          ? scheduledDateTime
                          : null;
                      const remoteCreds = {
                        enabled: remotePushEnabled,
                        protocol: remotePushProtocol,
                        username: remotePushUsername,
                        password: remotePushPassword,
                        port: remotePushPort,
                      };
                      const job = await deployUpdates(target, targetTime, scheduleMode, forceWorkingHours, remoteCreds);
                      if (job) {
                        setDeployModalDevice(null);
                        setDeployingStatus(null);
                        setSelectedJobDetails(job);
                        setShowJobsModal(true);
                      }
                    }}
                  >
                    {isPhoneDevice(deployModalDevice)
                      ? "Updates Frozen for Phones (Mobile OTA Only)"
                      : deployingStatus === "dispatching"
                      ? (scheduleMode !== "now" ? "Scheduling Off-Hours Job..." : "Queueing Update Job...")
                      : scheduleMode === "off_hours"
                      ? "Confirm & Schedule Outside Working Hours"
                      : scheduleMode === "scheduled"
                      ? "Confirm & Schedule Updates"
                      : "Confirm & Deploy Updates"}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {showJobsModal && (
          <div
            className="modal-overlay"
            onClick={() => setShowJobsModal(false)}
          >
            <div
              className="automation-modal"
              onClick={(e) => e.stopPropagation()}
              style={{ width: "min(850px, 95%)" }}
            >
              <div className="automation-modal-header">
                <div>
                  <div className="automation-label">NETOPS REMEDIATION</div>
                  <div className="automation-title">Central Update Jobs & Logs</div>
                </div>
                <button
                  type="button"
                  style={{
                    background: "transparent",
                    border: "none",
                    color: "#475569",
                    fontSize: "20px",
                    cursor: "pointer",
                  }}
                  onClick={() => setShowJobsModal(false)}
                >
                  <X size={18} />
                </button>
              </div>

              <div style={{ marginTop: "16px" }}>
                {patchJobs.length === 0 ? (
                  <div style={{ textAlign: "center", padding: "30px", color: "#64748b" }}>
                    No update deployment jobs have been triggered yet.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "10px", maxHeight: "260px", overflowY: "auto", marginBottom: "16px" }}>
                    {patchJobs.map((job) => (
                      <div
                        key={job.id}
                        onClick={() => setSelectedJobDetails(job)}
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          padding: "10px 14px",
                          borderRadius: "6px",
                          cursor: "pointer",
                          background: selectedJobDetails?.id === job.id ? "#f1f5f9" : "#ffffff",
                          border: selectedJobDetails?.id === job.id ? "1px solid #3b82f6" : "1px solid #cbd5e1",
                        }}
                      >
                        <div>
                          <div style={{ fontWeight: "700", color: "#0f172a", fontSize: "14px" }}>
                            Job #{job.id} — {job.hostname} ({job.ip_address || "LAN"})
                          </div>
                          <div style={{ fontSize: "12px", color: "#475569", marginTop: "2px" }}>
                            {job.is_local ? "Local Host Execution" : "Remote Agent Queue"} • {job.created_at ? new Date(job.created_at.endsWith("Z") ? job.created_at : job.created_at + "Z").toLocaleTimeString() : ""}
                            {job.scheduled_at && (
                              <span style={{ color: "#4338ca", marginLeft: "6px" }}>
                                • Scheduled: {new Date(job.scheduled_at.endsWith("Z") ? job.scheduled_at : job.scheduled_at + "Z").toLocaleString()}
                              </span>
                            )}
                            {job.installed_updates && job.installed_updates.length > 0 && (
                              <span style={{ color: "#059669", fontWeight: "700", marginLeft: "6px" }}>
                                • {job.installed_updates.length} Patches Applied
                              </span>
                            )}
                          </div>
                        </div>

                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <span
                            className={`status-badge ${
                              job.status === "COMPLETED"
                                ? "allowed"
                                : job.status === "IN_PROGRESS"
                                ? "warning"
                                : job.status === "FAILED"
                                ? "blocked"
                                : "offline"
                            }`}
                            style={
                              job.status === "SCHEDULED"
                                ? { background: "rgba(99, 102, 241, 0.2)", color: "#4338ca", border: "1px solid rgba(99, 102, 241, 0.5)" }
                                : {}
                            }
                          >
                            {job.status === "IN_PROGRESS"
                              ? `UPDATING ${job.progress_percent}%`
                              : job.status === "SCHEDULED"
                              ? "SCHEDULED"
                              : job.status}
                          </span>

                          {(job.status === "PENDING" || job.status === "SCHEDULED") && isSuperAdmin && (
                            <>
                              <button
                                type="button"
                                className="primary-button small"
                                style={{ fontSize: "11px", padding: "2px 8px", background: "#10b981", borderColor: "#059669", fontWeight: "600" }}
                                onClick={async (e) => {
                                  e.stopPropagation();
                                  await runJobNow(job.id);
                                }}
                                title="Continue and execute update immediately"
                              >
                                ▶️ Continue Update
                              </button>
                              <button
                                type="button"
                                className="secondary-button small"
                                style={{ fontSize: "11px", padding: "2px 8px", color: "#dc2626", borderColor: "#7f1d1d" }}
                                onClick={async (e) => {
                                  e.stopPropagation();
                                  const label = job.status === "SCHEDULED" ? "scheduled update" : "pending update";
                                  if (window.confirm(`Cancel ${label} job #${job.id} for ${job.hostname}?`)) {
                                    try {
                                      await fetch(`${API_URL}/endpoint-updates/jobs/${job.id}/cancel`, {
                                        method: "POST",
                                        headers: { ...getAuthHeaders() },
                                      });
                                      await loadPatchJobs();
                                    } catch (err) {
                                      alert("Failed to cancel job: " + err.message);
                                    }
                                  }
                                }}
                                title={job.status === "SCHEDULED" ? "Cancel scheduled maintenance job" : "Cancel this pending job from queue"}
                              >
                                Cancel
                              </button>
                            </>
                          )}
                          {(job.status === "CANCELLED" || job.status === "FAILED") && isSuperAdmin && (
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{ fontSize: "11px", padding: "2px 8px", color: "#2563eb", borderColor: "#2563eb", fontWeight: "600" }}
                              onClick={async (e) => {
                                e.stopPropagation();
                                await runJobNow(job.id);
                              }}
                              title="Restart or retry this update job"
                            >
                              <RefreshCw size={12} style={{ marginRight: "4px" }} /> Retry Update
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {selectedJobDetails && (
                  <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "8px", padding: "14px" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "8px" }}>
                      <span style={{ fontSize: "12px", fontWeight: "700", color: "#475569" }}>
                        LIVE EXECUTION LOGS (JOB #{selectedJobDetails.id} - {selectedJobDetails.hostname})
                      </span>
                      <span style={{ fontSize: "12px", color: "#64748b" }}>
                        Progress: {selectedJobDetails.progress_percent}%
                      </span>
                    </div>

                    {selectedJobDetails.status === "SCHEDULED" && (
                      <div style={{ background: "rgba(99, 102, 241, 0.1)", border: "1px solid #4f46e5", borderRadius: "6px", padding: "10px 12px", marginBottom: "12px", fontSize: "12px", color: "#4338ca", display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px" }}>
                        <div>
                          <strong>Scheduled Maintenance Window:</strong> Updates for <strong>{selectedJobDetails.hostname}</strong> are scheduled to run at <strong>{selectedJobDetails.scheduled_at ? new Date(selectedJobDetails.scheduled_at.endsWith("Z") ? selectedJobDetails.scheduled_at : selectedJobDetails.scheduled_at + "Z").toLocaleString() : "the scheduled time"}</strong>.
                        </div>
                        {isSuperAdmin ? (
                          <div style={{ display: "flex", gap: "8px", flexShrink: 0 }}>
                            <button
                              type="button"
                              className="primary-button small"
                              style={{ fontSize: "11px", padding: "2px 8px", background: "#10b981", borderColor: "#059669", fontWeight: "600", whiteSpace: "nowrap" }}
                              onClick={async () => {
                                await runJobNow(selectedJobDetails.id);
                              }}
                              title="Execute updates immediately without waiting for scheduled time"
                            >
                              ▶️ Run Now
                            </button>
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{ fontSize: "11px", padding: "2px 8px", color: "#dc2626", borderColor: "#7f1d1d", whiteSpace: "nowrap" }}
                              onClick={async () => {
                                if (window.confirm(`Cancel scheduled update job #${selectedJobDetails.id}?`)) {
                                  try {
                                    await fetch(`${API_URL}/endpoint-updates/jobs/${selectedJobDetails.id}/cancel`, {
                                      method: "POST",
                                      headers: { ...getAuthHeaders() },
                                    });
                                    await loadPatchJobs();
                                    setSelectedJobDetails((prev) => prev ? { ...prev, status: "CANCELLED" } : null);
                                  } catch (err) {
                                    alert("Failed to cancel job: " + err.message);
                                  }
                                }
                              }}
                            >
                              Cancel Schedule
                            </button>
                          </div>
                        ) : (
                          <div style={{ fontSize: "11px", color: "#64748b", fontStyle: "italic" }}>Execution controls restricted to Developer</div>
                        )}
                      </div>
                    )}

                    {selectedJobDetails.status === "PENDING" && (
                      <div style={{ background: "rgba(59, 130, 246, 0.1)", border: "1px solid #1d4ed8", borderRadius: "6px", padding: "10px 12px", marginBottom: "12px", fontSize: "12px", color: "#1d4ed8", display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px" }}>
                        <div>
                          <strong>Queued for Updates:</strong> This command is waiting in queue for <strong>{selectedJobDetails.hostname}</strong> ({selectedJobDetails.ip_address || "LAN"}).
                        </div>
                        {isSuperAdmin ? (
                          <div style={{ display: "flex", gap: "8px", flexShrink: 0 }}>
                            <button
                              type="button"
                              className="primary-button small"
                              style={{ fontSize: "11px", padding: "3px 10px", background: "#10b981", borderColor: "#059669", fontWeight: "600", whiteSpace: "nowrap" }}
                              onClick={async () => {
                                await runJobNow(selectedJobDetails.id);
                              }}
                              title="Continue update deployment immediately"
                            >
                              ▶️ Continue to Update Now
                            </button>
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{ fontSize: "11px", padding: "2px 8px", color: "#dc2626", borderColor: "#7f1d1d", whiteSpace: "nowrap" }}
                              onClick={async () => {
                                if (window.confirm(`Cancel pending update job #${selectedJobDetails.id}?`)) {
                                  try {
                                    await fetch(`${API_URL}/endpoint-updates/jobs/${selectedJobDetails.id}/cancel`, {
                                      method: "POST",
                                      headers: { ...getAuthHeaders() },
                                    });
                                    await loadPatchJobs();
                                    setSelectedJobDetails((prev) => prev ? { ...prev, status: "CANCELLED" } : null);
                                  } catch (err) {
                                    alert("Failed to cancel job: " + err.message);
                                  }
                                }
                              }}
                            >
                              Cancel Job
                            </button>
                          </div>
                        ) : (
                          <div style={{ fontSize: "11px", color: "#64748b", fontStyle: "italic" }}>Execution controls restricted to Developer</div>
                        )}
                      </div>
                    )}

                    {(selectedJobDetails.status === "CANCELLED" || selectedJobDetails.status === "FAILED") && (
                      <div style={{ background: "rgba(239, 68, 68, 0.1)", border: "1px solid #b91c1c", borderRadius: "6px", padding: "10px 12px", marginBottom: "12px", fontSize: "12px", color: "#b91c1c", display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px" }}>
                        <div>
                          <strong>{selectedJobDetails.status === "CANCELLED" ? "Update Job Cancelled:" : "Update Job Failed:"}</strong> You can restart and continue update deployment anytime.
                        </div>
                        <button
                          type="button"
                          className="primary-button small"
                          style={{ fontSize: "11px", padding: "3px 10px", background: "#3b82f6", borderColor: "#2563eb", fontWeight: "600", whiteSpace: "nowrap" }}
                          onClick={async () => {
                            await runJobNow(selectedJobDetails.id);
                          }}
                        >
                          <RefreshCw size={12} style={{ marginRight: "4px" }} /> Restart / Retry Update
                        </button>
                      </div>
                    )}

                    {selectedJobDetails.status === "IN_PROGRESS" && (
                      <div style={{ fontSize: "12px", color: "#d97706", fontWeight: "600", marginBottom: "8px", display: "flex", alignItems: "center", gap: "8px", background: "rgba(245, 158, 11, 0.08)", padding: "6px 10px", borderRadius: "6px", border: "1px solid rgba(245, 158, 11, 0.25)" }}>
                        <span style={{ display: "inline-block", width: "8px", height: "8px", borderRadius: "50%", background: "#f59e0b", animation: "pulse 1.5s infinite" }} />
                        <span>
                          {selectedJobDetails.progress_percent >= 97
                            ? "Running post-installation triggers & finalizing system configuration..."
                            : selectedJobDetails.progress_percent >= 88
                            ? "Configuring and setting up packages on system..."
                            : selectedJobDetails.progress_percent >= 78
                            ? "Unpacking packages & preparing dependencies..."
                            : selectedJobDetails.progress_percent >= 70
                            ? "⬇️ Downloading update archives from repositories..."
                            : selectedJobDetails.progress_percent >= 50
                            ? "Evaluating pending updates and dependency tree..."
                            : "Initializing package deployment..."}
                        </span>
                      </div>
                    )}

                    <div style={{ background: "#f1f5f9", height: "8px", borderRadius: "4px", overflow: "hidden", marginBottom: "12px" }}>
                      <div
                        style={{
                          height: "100%",
                          width: `${selectedJobDetails.progress_percent}%`,
                          background: selectedJobDetails.status === "FAILED"
                            ? "#ef4444"
                            : selectedJobDetails.status === "IN_PROGRESS"
                            ? "linear-gradient(90deg, #f59e0b 0%, #10b981 100%)"
                            : "#10b981",
                          transition: "width 0.4s ease",
                        }}
                      />
                    </div>

                    {selectedJobDetails.installed_updates && selectedJobDetails.installed_updates.length > 0 && (
                      <div style={{ marginBottom: "14px", background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "8px", padding: "14px" }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px", paddingBottom: "8px", borderBottom: "1px solid #e2e8f0" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                            <Package size={16} />
                            <span style={{ fontSize: "13px", fontWeight: "700", color: "#0f172a" }}>
                              Updates & Patches Applied to {selectedJobDetails.hostname}
                            </span>
                            <span style={{ fontSize: "11px", fontWeight: "700", background: "#f1f5f9", color: "#334155", padding: "2px 8px", borderRadius: "10px" }}>
                              {selectedJobDetails.installed_updates.length} Packages Installed
                            </span>
                          </div>
                          <span style={{ fontSize: "11px", color: "#059669", fontWeight: "700", background: "rgba(16, 185, 129, 0.1)", padding: "2px 8px", borderRadius: "12px", border: "1px solid rgba(16, 185, 129, 0.3)" }}>
                            <CheckCircle2 size={13} color="#16a34a" style={{ marginRight: "4px" }} /> Verified & Active
                          </span>
                        </div>
                        <div style={{ display: "flex", flexDirection: "column", gap: "8px", maxHeight: "260px", overflowY: "auto" }}>
                          {selectedJobDetails.installed_updates.map((update, idx) => (
                            <div
                              key={idx}
                              style={{
                                background: "#f8fafc",
                                border: "1px solid #e2e8f0",
                                borderRadius: "6px",
                                padding: "8px 12px",
                                fontSize: "12px",
                              }}
                            >
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px" }}>
                                <span style={{ fontWeight: "700", color: "#1e293b", fontFamily: "var(--font-mono)", fontSize: "12px" }}>
                                  {update.package_name || update.name}
                                </span>
                                <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                                  <span style={{ background: "#e2e8f0", padding: "2px 6px", borderRadius: "4px", fontSize: "11px", color: "#334155", fontWeight: "600" }}>
                                    {update.version}
                                  </span>
                                  <span
                                    style={{
                                      background: update.severity === "Critical" ? "rgba(239, 68, 68, 0.15)" : update.severity === "High" ? "rgba(245, 158, 11, 0.15)" : "rgba(59, 130, 246, 0.15)",
                                      color: update.severity === "Critical" ? "#b91c1c" : update.severity === "High" ? "#b45309" : "#1d4ed8",
                                      fontWeight: "700",
                                      fontSize: "10px",
                                      padding: "1px 6px",
                                      borderRadius: "4px",
                                      textTransform: "uppercase",
                                    }}
                                  >
                                    {update.category || update.severity || "Patch"}
                                  </span>
                                </div>
                              </div>
                              <div style={{ color: "#475569", fontSize: "11px", lineHeight: "1.4" }}>
                                {update.summary || update.description || "System security hardening and stability update applied."}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <pre
                      style={{
                        background: "#0f172a",
                        color: "#4ade80",
                        padding: "12px",
                        borderRadius: "6px",
                        fontSize: "12px",
                        fontFamily: "var(--font-mono)",
                        maxHeight: "220px",
                        overflowY: "auto",
                        whiteSpace: "pre-wrap",
                        margin: 0,
                      }}
                    >
                      {selectedJobDetails.log_output || "Awaiting execution..."}
                      {selectedJobDetails.error_message ? `\nError: ${selectedJobDetails.error_message}` : ""}
                    </pre>
                  </div>
                )}

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "16px" }}>
                  <div />
                  <button
                    type="button"
                    className="primary-button small"
                    onClick={() => setShowJobsModal(false)}
                  >
                    Close
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </>
    );
  };

  // ------------------------------------------------------------
  // AUTOMATION MODAL
  // ------------------------------------------------------------

  const renderAutomationResult = () => {
    if (!automationResult) {
      return null;
    }

    const success =
      automationResult.configuration_status ===
        "simulated" &&
      automationResult.verification_status ===
        "verified_simulation";

    return (
      <div
        className="modal-overlay"
        onClick={() =>
          setAutomationResult(null)
        }
      >
        <div
          className="automation-modal"
          onClick={(event) =>
            event.stopPropagation()
          }
        >
          <div className="automation-modal-header">
            <div>
              <div className="automation-label">
                NETOPS AUTOMATION
              </div>

              <div className="automation-title">
                VLAN Automation
              </div>
            </div>

            <div
              className={
                success
                  ? "automation-result success"
                  : "automation-result warning"
              }
            >
              {success
                ? "SUCCESS"
                : "WARNING"}
            </div>
          </div>

          <div className="automation-device">
            <div>
              <span>IP ADDRESS</span>
              <strong>
                {automationResult.ip_address ||
                  "-"}
              </strong>
            </div>

            <div>
              <span>MAC ADDRESS</span>
              <strong>
                {automationResult.mac_address ||
                  "-"}
              </strong>
            </div>
          </div>

          <div className="automation-grid">
            <AutomationField
              label="Device Type"
              value={
                automationResult.device_type
              }
            />

            <AutomationField
              label="Target VLAN"
              value={`VLAN ${
                automationResult.vlan_id ??
                "-"
              }`}
            />

            <AutomationField
              label="Switch"
              value={
                automationResult.switch_name ||
                "Not identified"
              }
            />

            <AutomationField
              label="Port"
              value={
                automationResult.switch_port ||
                "Not identified"
              }
            />

            <AutomationField
              label="Switch Status"
              value={
                automationResult.switch_status ||
                "-"
              }
            />

            <AutomationField
              label="Port Status"
              value={
                automationResult.port_status ||
                "-"
              }
            />
          </div>

          <div className="automation-pipeline">
            <div className="pipeline-title">
              AUTOMATION PIPELINE
            </div>

            <PipelineStep
              number="01"
              title="Classify Device"
              status="Complete"
            />

            <PipelineStep
              number="02"
              title="Apply VLAN Policy"
              status={`VLAN ${
                automationResult.vlan_id ??
                "-"
              }`}
            />

            <PipelineStep
              number="03"
              title="Identify Switch Port"
              status={
                automationResult.switch_port
                  ? "Complete"
                  : "Waiting"
              }
            />

            <PipelineStep
              number="04"
              title="Configure Switch"
              status={
                automationResult.configuration_status ||
                "-"
              }
            />

            <PipelineStep
              number="05"
              title="Verify Configuration"
              status={
                automationResult.verification_status ||
                "-"
              }
            />
          </div>

          <div className="automation-mode">
            <span>MODE</span>

            <strong>
              {automationResult.mode ||
                "simulation"}
            </strong>
          </div>

          <button
            className="primary-button full"
            onClick={() =>
              setAutomationResult(null)
            }
          >
            Done
          </button>
        </div>
      </div>
    );
  };

  // ------------------------------------------------------------
  // MACHINE TROUBLESHOOTING & DIAGNOSTICS MODAL
  // ------------------------------------------------------------

  const renderTroubleshootModal = () => {
    if (!troubleshootModalDevice) return null;

    const dev = troubleshootModalDevice;
    const res = troubleshootResult;

    return (
      <div
        className="modal-overlay"
        onClick={() => {
          if (!troubleshootLoading && !troubleshootFixLoading) {
            setTroubleshootModalDevice(null);
            setTroubleshootResult(null);
            setTroubleshootError(null);
          }
        }}
      >
        <div
          className="automation-modal"
          onClick={(e) => e.stopPropagation()}
          style={{ maxWidth: "780px", width: "95%", maxHeight: "90vh", display: "flex", flexDirection: "column" }}
        >
          {/* Header */}
          <div className="automation-modal-header">
            <div>
              <div className="automation-label" style={{ color: "#ef4444" }}>
                NETWORK DIAGNOSTICS &amp; ROOT CAUSE ANALYSIS
              </div>
              <div className="automation-title" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <Stethoscope size={18} />
                Troubleshoot: {dev.hostname || dev.ip_address || `Device #${dev.id}`}
              </div>
            </div>
            <button
              type="button"
              style={{
                background: "transparent",
                border: "none",
                color: "#475569",
                fontSize: "20px",
                cursor: "pointer",
              }}
              onClick={() => {
                setTroubleshootModalDevice(null);
                setTroubleshootResult(null);
                setTroubleshootError(null);
              }}
            >
              <X size={18} />
            </button>
          </div>

          {/* Device Summary Strip */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))",
              gap: "10px",
              background: "#f8fafc",
              border: "1px solid #cbd5e1",
              borderRadius: "8px",
              padding: "12px",
              margin: "14px 0",
              fontSize: "12px",
            }}
          >
            <div>
              <span style={{ color: "#64748b", fontSize: "11px", textTransform: "uppercase" }}>IP Address</span>
              <div style={{ fontWeight: "700", color: "#0f172a" }}>{dev.ip_address || "—"}</div>
            </div>
            <div>
              <span style={{ color: "#64748b", fontSize: "11px", textTransform: "uppercase" }}>MAC Address</span>
              <div style={{ fontWeight: "700", color: "#0f172a", fontFamily: "var(--font-mono)" }}>{dev.mac_address || "—"}</div>
            </div>
            <div>
              <span style={{ color: "#64748b", fontSize: "11px", textTransform: "uppercase" }}>Interface</span>
              <div style={{ fontWeight: "700", color: "#0f172a" }}>{dev.network_interface || "eth0"}</div>
            </div>
            <div>
              <span style={{ color: "#64748b", fontSize: "11px", textTransform: "uppercase" }}>VLAN / Access</span>
              <div style={{ fontWeight: "700", color: "#0f172a" }}>VLAN {dev.vlan_id || "90"} ({dev.enforcement_status || "—"})</div>
            </div>
            <div>
              <span style={{ color: "#64748b", fontSize: "11px", textTransform: "uppercase" }}>Inventory Status</span>
              <div>
                <span className={`status-badge ${dev.status === "online" ? "allowed" : "blocked"}`} style={{ fontSize: "10px", padding: "1px 6px" }}>
                  {dev.status ? dev.status.toUpperCase() : "UNKNOWN"}
                </span>
              </div>
            </div>
          </div>

          {/* Modal Content Scroll Area */}
          <div style={{ overflowY: "auto", flex: 1, paddingRight: "4px" }}>
            {troubleshootLoading && (
              <div style={{ textAlign: "center", padding: "40px 16px" }}>
                <div style={{ marginBottom: "12px" }}>
                  <Clock size={36} className="spin" color="#6366f1" />
                </div>
                <div style={{ fontWeight: "700", fontSize: "16px", color: "#0f172a" }}>
                  Running Multi-Layer Diagnostic Suite...
                </div>
                <div style={{ fontSize: "13px", color: "#64748b", marginTop: "6px" }}>
                  Probing Layer 2 ARP link, checking DHCP IP drift, pinging eth0/wlan0, scanning management ports &amp; validating access policies...
                </div>
              </div>
            )}

            {troubleshootError && (
              <div style={{ background: "#fef2f2", border: "1px solid #ef4444", borderRadius: "8px", padding: "14px", color: "#991b1b" }}>
                <strong>Diagnostic Error:</strong> {troubleshootError}
              </div>
            )}

            {!troubleshootLoading && res && (
              <>
                {/* Verdict Banner */}
                <div
                  style={{
                    borderRadius: "8px",
                    padding: "14px 16px",
                    marginBottom: "16px",
                    border:
                      res.diagnosed_status === "online_reachable"
                        ? "1px solid #10b981"
                        : res.diagnosed_status === "ip_mismatch"
                        ? "1px solid #6366f1"
                        : res.diagnosed_status === "firewall_icmp_blocked"
                        ? "1px solid #f59e0b"
                        : "1px solid #ef4444",
                    background:
                      res.diagnosed_status === "online_reachable"
                        ? "#ecfdf5"
                        : res.diagnosed_status === "ip_mismatch"
                        ? "#eef2ff"
                        : res.diagnosed_status === "firewall_icmp_blocked"
                        ? "#fffbeb"
                        : "#fef2f2",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", fontWeight: "700", fontSize: "15px", color: "#0f172a" }}>
                    <span style={{ display: "inline-flex", alignItems: "center" }}>
                      {res.diagnosed_status === "online_reachable"
                        ? <CheckCircle2 size={16} color="#16a34a" />
                        : res.diagnosed_status === "ip_mismatch"
                        ? <RefreshCw size={16} color="#3b82f6" />
                        : res.diagnosed_status === "firewall_icmp_blocked"
                        ? <ShieldAlert size={16} color="#ef4444" />
                        : <AlertTriangle size={16} color="#ef4444" />}
                    </span>
                    {res.verdict}
                  </div>
                  <div style={{ fontSize: "13px", color: "#334155", marginTop: "6px", lineHeight: "1.5" }}>
                    {res.summary}
                  </div>
                </div>

                {/* 1-Click Remediation Fix Banner */}
                {res.can_auto_fix && (
                  <div
                    style={{
                      background: "linear-gradient(135deg, #f0fdf4 0%, #e0f2fe 100%)",
                      border: "1px solid #3b82f6",
                      borderRadius: "8px",
                      padding: "14px 16px",
                      marginBottom: "16px",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      flexWrap: "wrap",
                      gap: "10px",
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: "700", color: "#1e3a8a", fontSize: "13px" }}>
                        <Zap size={14} color="#f59e0b" style={{ marginRight: "4px" }} /> Recommended Automated Fix Available
                      </div>
                      <div style={{ fontSize: "12px", color: "#334155", marginTop: "2px" }}>
                        {res.suggested_fix_action}
                      </div>
                    </div>
                    {res.detected_ip && (
                      <button
                        type="button"
                        className="primary-button small"
                        style={{ background: "#2563eb", borderColor: "#1d4ed8" }}
                        disabled={troubleshootFixLoading}
                        onClick={() => handleApplyTroubleshootFix("update_ip", res.detected_ip)}
                      >
                        {troubleshootFixLoading ? "Applying Fix..." : `Apply Detected IP (${res.detected_ip})`}
                      </button>
                    )}
                    {!res.detected_ip && (
                      <button
                        type="button"
                        className="primary-button small"
                        style={{ background: "#059669", borderColor: "#047857" }}
                        disabled={troubleshootFixLoading}
                        onClick={() => handleApplyTroubleshootFix("mark_online")}
                      >
                        {troubleshootFixLoading ? "Synchronizing..." : "Mark ONLINE in Inventory"}
                      </button>
                    )}
                  </div>
                )}

                {/* Probable Causes */}
                {res.probable_causes && res.probable_causes.length > 0 && (
                  <div style={{ marginBottom: "16px" }}>
                    <div style={{ fontWeight: "700", fontSize: "13px", color: "#991b1b", marginBottom: "6px", display: "flex", alignItems: "center", gap: "6px" }}>
                      <AlertTriangle size={15} color="#d97706" style={{ marginRight: "6px" }} /> Probable Causes Identified:
                    </div>
                    <ul style={{ margin: 0, paddingLeft: "20px", fontSize: "12px", color: "#334155", lineHeight: "1.6" }}>
                      {res.probable_causes.map((c, i) => (
                        <li key={i}>{c}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Recommendations */}
                {res.recommendations && res.recommendations.length > 0 && (
                  <div style={{ marginBottom: "16px" }}>
                    <div style={{ fontWeight: "700", fontSize: "13px", color: "#1e40af", marginBottom: "6px", display: "flex", alignItems: "center", gap: "6px" }}>
                      <Lightbulb size={15} color="#d97706" style={{ marginRight: "6px" }} /> Recommended Action Steps:
                    </div>
                    <ol style={{ margin: 0, paddingLeft: "20px", fontSize: "12px", color: "#334155", lineHeight: "1.6" }}>
                      {res.recommendations.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ol>
                  </div>
                )}

                {/* Detailed Diagnostic Checks Matrix */}
                <div>
                  <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a", marginBottom: "8px" }}>
                    <ClipboardList size={15} style={{ marginRight: "6px" }} /> Diagnostic Test Results (Multi-Layer Verification):
                  </div>
                  <table className="data-table" style={{ fontSize: "12px" }}>
                    <thead>
                      <tr>
                        <th style={{ width: "240px" }}>DIAGNOSTIC TEST</th>
                        <th style={{ width: "100px", textAlign: "center" }}>STATUS</th>
                        <th>OBSERVATION &amp; DETAILS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {res.checks.map((check, idx) => (
                        <tr key={idx}>
                          <td style={{ fontWeight: "600", color: "#1e293b" }}>{check.name}</td>
                          <td style={{ textAlign: "center" }}>
                            <span
                              className={`status-badge ${
                                check.status === "passed"
                                  ? "allowed"
                                  : check.status === "failed"
                                  ? "blocked"
                                  : check.status === "warning"
                                  ? "warning"
                                  : "offline"
                              }`}
                              style={{ fontSize: "10px", padding: "1px 6px" }}
                            >
                              {check.status.toUpperCase()}
                            </span>
                          </td>
                          <td style={{ color: "#475569", whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                            {check.details}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>

          {/* Modal Footer */}
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginTop: "16px",
              paddingTop: "12px",
              borderTop: "1px solid #e2e8f0",
            }}
          >
            <button
              type="button"
              className="secondary-button"
              disabled={troubleshootLoading || troubleshootFixLoading}
              onClick={() => handleRunTroubleshoot(dev)}
            >
              <RefreshCw size={13} style={{ marginRight: "4px" }} /> Re-run Diagnostics
            </button>
            <button
              type="button"
              className="primary-button"
              onClick={() => {
                setTroubleshootModalDevice(null);
                setTroubleshootResult(null);
                setTroubleshootError(null);
              }}
            >
              Close
            </button>
          </div>
        </div>
      </div>
    );
  };

  // ------------------------------------------------------------
  // CVE VULNERABILITY & FIRMWARE SECURITY MODAL
  // ------------------------------------------------------------

  const renderCveModal = () => {
    if (!cveModalDevice) return null;

    const dev = cveModalDevice;
    const res = cveResult;

    const getRiskColor = (risk) => {
      switch (risk) {
        case "CRITICAL": return { bg: "#fef2f2", text: "#991b1b", border: "#f87171", badge: "#dc2626" };
        case "HIGH": return { bg: "#fff7ed", text: "#9a3412", border: "#fdba74", badge: "#ea580c" };
        case "MEDIUM": return { bg: "#fefce8", text: "#854d0e", border: "#fde047", badge: "#ca8a04" };
        case "LOW": return { bg: "#eff6ff", text: "#1e40af", border: "#93c5fd", badge: "#3b82f6" };
        default: return { bg: "#f0fdf4", text: "#166534", border: "#86efac", badge: "#16a34a" };
      }
    };

    const riskTheme = res ? getRiskColor(res.overall_risk) : { bg: "#f8fafc", text: "#0f172a", border: "#cbd5e1", badge: "#64748b" };

    return (
      <div
        className="modal-overlay"
        onClick={() => {
          if (!cveLoading) {
            setCveModalDevice(null);
            setCveResult(null);
            setCveError(null);
          }
        }}
      >
        <div
          className="automation-modal"
          onClick={(e) => e.stopPropagation()}
          style={{ maxWidth: "840px", width: "95%", maxHeight: "90vh", display: "flex", flexDirection: "column" }}
        >
          {/* Header */}
          <div className="automation-modal-header" style={{ borderBottom: "1px solid #e2e8f0", paddingBottom: "12px" }}>
            <div>
              <div className="automation-label" style={{ color: "#dc2626", fontWeight: "800", fontSize: "11px", letterSpacing: "0.5px" }}>
                <ShieldAlert size={18} style={{ marginRight: "8px" }} /> ZERO-TRUST FIRMWARE & OS VULNERABILITY AUDIT
              </div>
              <div className="automation-title" style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "18px" }}>
                <Search size={14} />
                CVE Security Scan: {dev.hostname || dev.ip_address || `Device #${dev.id}`}
              </div>
            </div>
            <button
              type="button"
              style={{ background: "transparent", border: "none", color: "#64748b", fontSize: "22px", cursor: "pointer" }}
              onClick={() => {
                setCveModalDevice(null);
                setCveResult(null);
                setCveError(null);
              }}
            >
              ×
            </button>
          </div>

          {/* Modal Content */}
          <div style={{ overflowY: "auto", padding: "16px 0", flex: 1 }}>
            {/* Device Context Card */}
            <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 16px", marginBottom: "16px", display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: "10px", fontSize: "12px" }}>
              <div><span style={{ color: "#64748b" }}>MAC Address:</span> <br/><strong style={{ fontFamily: "var(--font-mono)" }}>{dev.mac_address}</strong></div>
              <div><span style={{ color: "#64748b" }}>IP Address:</span> <br/><strong>{dev.ip_address || "None"}</strong></div>
              <div><span style={{ color: "#64748b" }}>Vendor / Hardware:</span> <br/><strong>{dev.vendor || "Generic Endpoint"}</strong></div>
              <div><span style={{ color: "#64748b" }}>Device Type / VLAN:</span> <br/><strong>{dev.device_type?.toUpperCase() || "UNKNOWN"} • VLAN {dev.vlan_id || 90}</strong></div>
            </div>

            {cveLoading && (
              <div style={{ textAlign: "center", padding: "36px 16px", color: "#64748b" }}>
                <div style={{ marginBottom: "8px" }}><Clock size={28} className="spin" color="#6366f1" /></div>
                <div style={{ fontWeight: "600", fontSize: "14px" }}>Correlating device firmware, services &amp; OS against CVE knowledge base...</div>
              </div>
            )}

            {cveError && (
              <div style={{ padding: "12px 16px", borderRadius: "8px", background: "#fef2f2", border: "1px solid #fecaca", color: "#991b1b", fontSize: "13px" }}>
                <AlertTriangle size={14} color="#ef4444" style={{ marginRight: "4px" }} /> {cveError}
              </div>
            )}

            {!cveLoading && res && (
              <>
                {/* Risk Posture Banner */}
                <div style={{ background: riskTheme.bg, border: `1.5px solid ${riskTheme.border}`, borderRadius: "10px", padding: "16px", marginBottom: "20px", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
                  <div>
                    <div style={{ fontSize: "11px", fontWeight: "800", color: riskTheme.text, textTransform: "uppercase" }}>
                      Overall Device Threat Level
                    </div>
                    <div style={{ fontSize: "22px", fontWeight: "900", color: riskTheme.text, display: "flex", alignItems: "center", gap: "8px" }}>
                      {res.overall_risk === "CLEAN" ? <CheckCircle2 size={16} color="#16a34a" /> : <AlertTriangle size={16} color="#ef4444" />}
                      {res.overall_risk} RISK
                    </div>
                    <div style={{ fontSize: "12px", color: riskTheme.text, marginTop: "2px" }}>
                      {res.vulnerabilities_count === 0 ? "No known critical CVEs matched for this device profile." : `${res.vulnerabilities_count} known security vulnerability/ies detected across running stack.`}
                    </div>
                  </div>
                  <div style={{ textAlign: "right" }}>
                    <div style={{ fontSize: "11px", color: riskTheme.text, fontWeight: "700" }}>MAX CVSS v3.1 SCORE</div>
                    <div style={{ fontSize: "28px", fontWeight: "900", color: riskTheme.text }}>
                      {res.max_cvss_score?.toFixed(1) || "0.0"} <span style={{ fontSize: "14px", fontWeight: "600" }}>/ 10.0</span>
                    </div>
                  </div>
                </div>

                {/* Findings List */}
                <div style={{ fontSize: "14px", fontWeight: "800", color: "#0f172a", marginBottom: "12px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <ClipboardList size={15} style={{ marginRight: "6px" }} /> Vulnerability Disclosures & Patch Remediations ({res.vulnerabilities?.length || 0})
                </div>

                {res.vulnerabilities?.length === 0 ? (
                  <div style={{ padding: "24px", background: "#f8fafc", borderRadius: "8px", border: "1px solid #e2e8f0", textAlign: "center", color: "#64748b" }}>
                    <CheckCircle2 size={16} color="#16a34a" style={{ marginRight: "6px" }} /> No active CVE advisories matched this hardware/firmware profile.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
                    {res.vulnerabilities.map((v) => {
                      const vColor = getRiskColor(v.severity);
                      return (
                        <div key={v.cve_id} style={{ background: "#ffffff", border: `1px solid ${vColor.border}`, borderRadius: "8px", padding: "14px", boxShadow: "0 1px 3px rgba(0,0,0,0.04)" }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "8px", marginBottom: "6px" }}>
                            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                              <span style={{ background: vColor.badge || "#dc2626", color: "#fff", padding: "2px 8px", borderRadius: "4px", fontSize: "11px", fontWeight: "800", fontFamily: "var(--font-mono)" }}>
                                {v.cve_id}
                              </span>
                              <span style={{ fontSize: "12px", fontWeight: "700", color: "#475569" }}>
                                {v.affected_component || "System"}
                              </span>
                              {v.exploit_available && (
                                <span style={{ background: "#fee2e2", color: "#991b1b", border: "1px solid #fecaca", padding: "2px 6px", borderRadius: "4px", fontSize: "10px", fontWeight: "800" }}>
                                  <Zap size={12} color="#ef4444" style={{ marginRight: "4px" }} /> Public Exploit Known
                                </span>
                              )}
                            </div>
                            <div style={{ fontWeight: "800", fontSize: "12px", color: vColor.text }}>
                              CVSS {v.cvss_score} ({v.severity})
                            </div>
                          </div>

                          <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a", marginBottom: "6px" }}>
                            {v.title}
                          </div>

                          <div style={{ fontSize: "12px", color: "#475569", lineHeight: "1.5", marginBottom: "10px" }}>
                            {v.description}
                          </div>

                          {v.remediation && (
                            <div style={{ background: "#f0fdf4", border: "1px solid #bbf7d0", borderRadius: "6px", padding: "8px 12px", fontSize: "11px", color: "#166534" }}>
                              <Wrench size={14} style={{ marginRight: "4px" }} /> <strong>Recommended Remediation:</strong> {v.remediation}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )}
          </div>

          {/* Footer */}
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "16px", paddingTop: "12px", borderTop: "1px solid #e2e8f0" }}>
            <button
              type="button"
              className="secondary-button"
              disabled={cveLoading}
              onClick={() => handleRescanCve(dev)}
            >
              <RefreshCw size={13} style={{ marginRight: "4px" }} /> Re-Scan Firmware & OS
            </button>
            <button
              type="button"
              className="primary-button"
              onClick={() => {
                setCveModalDevice(null);
                setCveResult(null);
                setCveError(null);
              }}
            >
              Close
            </button>
          </div>
        </div>
      </div>
    );
  };

  // ------------------------------------------------------------
  // CONNECT THIS MACHINE / REMOTE LAN & WLAN CONNECTOR MODAL
  // ------------------------------------------------------------
  const renderProbeModal = () => {
    if (!showProbeModal) return null;

    const token = localStorage.getItem("netops_token") || "";
    const siteName = (selectedNetwork && selectedNetwork !== "all" && selectedNetwork !== "current") ? selectedNetwork : "auto";
    // Never pass public ISP IPs or stale hardcoded subnets — let the connector auto-detect the machine's real private LAN/WLAN!
    const ifaceParam = selectedInterface && selectedInterface !== "all" ? ` --interface "${selectedInterface}"` : "";
    const siteParam = siteName !== "auto" ? ` --network-name "${siteName}"` : "";
    const curlCmd = `curl -sSL "${API_URL}/discovery/probe-script" | sudo python3 - --watch --server "${API_URL}" --token "${token}"${siteParam}${ifaceParam}`;
    const winCmd = `powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-RestMethod -Uri '${API_URL}/discovery/probe-script' | python - --watch --server '${API_URL}' --token '${token}'${siteParam}${ifaceParam}"`;
    const isAgentConnected = Boolean(activeNetworkDetails?.agent_connected);
    const agentInfo = activeNetworkDetails?.agent_info || null;
    const l2Ready = agentInfo?.l2_enforcer_ready;
    const l2ActiveCount = Number(agentInfo?.l2_active_targets || 0);
    const l2MethodLabel =
      agentInfo?.l2_enforcer_method === "windows_npcap_scapy"
        ? "Windows Npcap + Scapy L2 ARP"
        : agentInfo?.l2_enforcer_method === "linux_raw_arp_iptables"
        ? "Linux Raw ARP + iptables"
        : agentInfo?.l2_enforcer_method === "macos_bpf_scapy"
        ? "macOS BPF + Scapy L2 ARP"
        : agentInfo?.l2_enforcer_method || "L2 ARP Enforcer";

    return (
      <div
        className="modal-overlay"
        onClick={() => setShowProbeModal(false)}
        style={{
          position: "fixed",
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: "rgba(15, 23, 42, 0.75)",
          backdropFilter: "blur(4px)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          zIndex: 99999,
          padding: "16px",
        }}
      >
        <div
          className="automation-modal"
          onClick={(e) => e.stopPropagation()}
          style={{
            maxWidth: "740px",
            width: "95%",
            maxHeight: "90vh",
            overflowY: "auto",
            display: "flex",
            flexDirection: "column",
            background: "#0f172a",
            color: "#f8fafc",
            border: "1px solid #334155",
            borderRadius: "12px",
            boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.5)",
          }}
        >
          {/* Header */}
          <div
            style={{
              padding: "16px 20px",
              borderBottom: "1px solid #1e293b",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <div>
              <div style={{ color: "#38bdf8", fontSize: "11px", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                LIVE LOCAL LAN &amp; WLAN CONNECTOR
              </div>
              <div style={{ fontSize: "18px", fontWeight: "700", display: "flex", alignItems: "center", gap: "8px", marginTop: "4px" }}>
                <Radio size={18} style={{ marginRight: "8px" }} /> Connect This Machine to NETOPS
              </div>
            </div>
            <button
              type="button"
              onClick={() => setShowProbeModal(false)}
              style={{
                background: "transparent",
                border: "none",
                color: "#94a3b8",
                fontSize: "20px",
                cursor: "pointer",
              }}
            >
              <X size={18} />
            </button>
          </div>

          {/* Body */}
          <div style={{ padding: "20px", display: "flex", flexDirection: "column", gap: "16px" }}>
            {/* Live Connection Status */}
            <div
              style={{
                background: isAgentConnected ? "rgba(16, 185, 129, 0.14)" : "rgba(56, 189, 248, 0.08)",
                border: isAgentConnected ? "1.5px solid #10b981" : "1px solid rgba(56, 189, 248, 0.25)",
                borderRadius: "8px",
                padding: "12px 16px",
              }}
            >
              {isAgentConnected ? (
                <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
                    <div>
                      <div style={{ fontWeight: "700", color: "#34d399", marginBottom: "3px", fontSize: "13px", display: "flex", alignItems: "center", gap: "6px" }}>
                        <CheckCircle2 size={15} /> Machine Connected Live: {agentInfo?.hostname || "Local Agent"}
                      </div>
                      <div style={{ fontSize: "12px", color: "#d1fae5", lineHeight: "1.45" }}>
                        Auto-detected private LAN/WLAN: <strong>{agentInfo?.default_network || activeNetworkDetails?.default_network}</strong>
                        {agentInfo?.active_ssid ? <> (Wi-Fi: <strong>{agentInfo.active_ssid}</strong>)</> : null}. Clicking <strong>Scan</strong> will immediately discover all devices on this network so you can approve, block, reject, schedule, or control internet access.
                      </div>
                    </div>
                    <button
                      type="button"
                      className="primary-button small"
                      style={{ background: "#10b981", borderColor: "#059669", color: "#ffffff", fontWeight: "700", padding: "7px 14px", fontSize: "12px" }}
                      onClick={() => scanAllLanDevices(agentInfo?.default_network || activeNetworkDetails?.default_network, "all")}
                    >
                      <Radar size={13} style={{ marginRight: "5px" }} /> Scan All Devices Now
                    </button>
                  </div>
                  {l2Ready === true ? (
                    <div style={{ background: "rgba(16, 185, 129, 0.12)", border: "1px solid rgba(52, 211, 153, 0.45)", borderRadius: "6px", padding: "8px 12px", fontSize: "12px", color: "#a7f3d0", display: "flex", alignItems: "center", gap: "8px" }}>
                      <ShieldCheck size={15} style={{ flexShrink: 0, color: "#34d399" }} />
                      <span>
                        <strong>LAN Quarantine Enforcer Active</strong> ({l2MethodLabel})
                        {l2ActiveCount > 0 ? <> — actively blocking <strong>{l2ActiveCount}</strong> quarantined device{l2ActiveCount === 1 ? "" : "s"} on this Wi-Fi/LAN.</> : " — ready to cut off any quarantined phones, laptops, or devices on this Wi-Fi/LAN."}
                      </span>
                    </div>
                  ) : l2Ready === false ? (
                    <div style={{ background: "rgba(245, 158, 11, 0.14)", border: "1px solid rgba(245, 158, 11, 0.55)", borderRadius: "6px", padding: "10px 12px", fontSize: "12px", color: "#fde68a", display: "flex", flexDirection: "column", gap: "6px" }}>
                      <div style={{ fontWeight: "700", color: "#fbbf24", display: "flex", alignItems: "center", gap: "6px" }}>
                        <ShieldAlert size={15} /> Scan-Only Mode: Remote LAN Quarantine Blocking Is Disabled
                      </div>
                      <div style={{ lineHeight: "1.45" }}>
                        <strong>Reason:</strong> {agentInfo?.l2_enforcer_error || "L2 packet injection prerequisites are missing on the connected machine."}
                      </div>
                      <div style={{ lineHeight: "1.45", color: "#fef3c7" }}>
                        <strong>How to enable blocking on Windows:</strong> Download &amp; re-run the latest <strong>Windows Connector (.bat)</strong> below (it auto-installs Scapy &amp; launches Npcap setup), or install{" "}
                        <a href="https://npcap.com/#download" target="_blank" rel="noreferrer" style={{ color: "#38bdf8", textDecoration: "underline", fontWeight: "600" }}>
                          Npcap (check &ldquo;WinPcap API-compatible Mode&rdquo;)
                        </a>{" "}
                        and run as Administrator. On Linux/macOS, run with <code>sudo</code>.
                      </div>
                    </div>
                  ) : null}
                </div>
              ) : (
                <>
                  <div style={{ fontWeight: "600", color: "#38bdf8", marginBottom: "4px", fontSize: "13px" }}>
                    Why connect your machine?
                  </div>
                  <div style={{ fontSize: "12px", color: "#cbd5e1", lineHeight: "1.5" }}>
                    From the browser, websites only see your ISP&apos;s public WAN IP (not private LAN addresses like <code>192.168.50.0/24</code>) and cannot send Layer-2 ARP discovery packets. Running this lightweight connector on your laptop or PC auto-detects your site&apos;s real private LAN/WLAN subnet, streams all devices live whenever you click <strong>Scan</strong>, and syncs Approve, Block, Reject, Schedule, and Allow/Deny Internet actions.
                  </div>
                </>
              )}
            </div>

            {/* Quick 1-Liner Linux / macOS */}
            <div>
              <div style={{ fontSize: "13px", fontWeight: "600", color: "#f1f5f9", marginBottom: "6px" }}>
                <Terminal size={14} style={{ marginRight: "6px" }} /> Linux / macOS / WSL (Live 1-Liner)
              </div>
              <div style={{ background: "#020617", border: "1px solid #1e293b", borderRadius: "6px", padding: "10px 14px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "10px" }}>
                <code style={{ fontSize: "12px", color: "#a5f3fc", wordBreak: "break-all", fontFamily: "var(--font-mono)" }}>
                  {curlCmd}
                </code>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => {
                    navigator.clipboard?.writeText(curlCmd);
                    setProbeCopied(true);
                    setTimeout(() => setProbeCopied(false), 2000);
                  }}
                  style={{ whiteSpace: "nowrap", padding: "5px 12px", fontSize: "12px", cursor: "pointer", flexShrink: 0 }}
                >
                  {probeCopied ? <><Check size={12} style={{ marginRight: "4px" }} /> Copied</> : <><ClipboardList size={12} style={{ marginRight: "4px" }} /> Copy</>}
                </button>
              </div>
            </div>

            {/* Quick 1-Liner Windows */}
            <div>
              <div style={{ fontSize: "13px", fontWeight: "600", color: "#f1f5f9", marginBottom: "6px" }}>
                <Laptop size={14} style={{ marginRight: "6px" }} /> Windows PowerShell (Live 1-Liner)
              </div>
              <div style={{ background: "#020617", border: "1px solid #1e293b", borderRadius: "6px", padding: "10px 14px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "10px" }}>
                <code style={{ fontSize: "12px", color: "#a5f3fc", wordBreak: "break-all", fontFamily: "var(--font-mono)" }}>
                  {winCmd}
                </code>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => {
                    navigator.clipboard?.writeText(winCmd);
                    setProbeCopied(true);
                    setTimeout(() => setProbeCopied(false), 2000);
                  }}
                  style={{ whiteSpace: "nowrap", padding: "5px 12px", fontSize: "12px", cursor: "pointer", flexShrink: 0 }}
                >
                  {probeCopied ? <><Check size={12} style={{ marginRight: "4px" }} /> Copied</> : <><ClipboardList size={12} style={{ marginRight: "4px" }} /> Copy</>}
                </button>
              </div>
            </div>

            {/* 1-Click Launchers */}
            <div>
              <div style={{ fontSize: "13px", fontWeight: "600", color: "#f1f5f9", marginBottom: "6px" }}>
                <Download size={15} style={{ marginRight: "6px" }} /> 1-Click Live Connector Scripts
              </div>
              <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
                <a
                  href={`${API_URL}/discovery/launcher/windows?token=${encodeURIComponent(token)}&network_name=${encodeURIComponent(siteName)}`}
                  className="secondary-button"
                  style={{ textDecoration: "none", display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "12px", padding: "8px 14px", color: "#f8fafc", background: "#1e293b", border: "1px solid #334155", borderRadius: "6px" }}
                  download="connect_netops_windows.bat"
                >
                  <Download size={13} style={{ marginRight: "4px" }} /> Download Windows Connector (.bat)
                </a>
                <a
                  href={`${API_URL}/discovery/launcher/linux-mac?token=${encodeURIComponent(token)}&network_name=${encodeURIComponent(siteName)}`}
                  className="secondary-button"
                  style={{ textDecoration: "none", display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "12px", padding: "8px 14px", color: "#f8fafc", background: "#1e293b", border: "1px solid #334155", borderRadius: "6px" }}
                  download="connect_netops_linux_mac.sh"
                >
                  <Download size={13} style={{ marginRight: "4px" }} /> Download Linux/macOS Connector (.sh)
                </a>
                <a
                  href={`${API_URL}/discovery/probe-script`}
                  className="secondary-button"
                  style={{ textDecoration: "none", display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "12px", padding: "8px 14px", color: "#38bdf8", background: "#0f172a", border: "1px solid #0284c7", borderRadius: "6px" }}
                  download="netops_probe.py"
                >
                  <Download size={13} style={{ marginRight: "4px" }} /> Download netops_probe.py
                </a>
              </div>
              <div style={{ fontSize: "11px", color: "#94a3b8", marginTop: "8px", lineHeight: "1.45" }}>
                <strong>Full Remote Blocking:</strong> The Windows <code>.bat</code> launcher requests Administrator rights and automatically sets up <strong>Scapy + Npcap</strong> so quarantined phones &amp; laptops on your remote Wi-Fi lose internet immediately. The Linux/macOS <code>.sh</code> launcher auto-elevates with <code>sudo</code>. Keep the connector window open while enforcing policies.
              </div>
            </div>
          </div>

          {/* Footer */}
          <div style={{ padding: "12px 20px", borderTop: "1px solid #1e293b", display: "flex", justifyContent: "flex-end" }}>
            <button
              type="button"
              className="primary-button"
              onClick={() => setShowProbeModal(false)}
              style={{ padding: "7px 18px", fontSize: "13px" }}
            >
              Close
            </button>
          </div>
        </div>
      </div>
    );
  };

  // ------------------------------------------------------------
  // REAL CLIENT UPDATE DEPLOYMENT MODAL
  // ------------------------------------------------------------
  const renderClientUpdaterModal = () => {
    if (!showClientUpdaterModal) return null;

    const token = localStorage.getItem("netops_token") || "";
    const winPowershellCmd = `powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-RestMethod -Uri '${API_URL}/endpoint-updates/launcher/windows?token=${encodeURIComponent(token)}' -OutFile 'install_updates.bat'; .\\install_updates.bat"`;
    const linuxCurlCmd = `curl -sSL "${API_URL}/endpoint-updates/launcher/linux?token=${encodeURIComponent(token)}" | sudo bash`;

    return (
      <div
        className="modal-overlay"
        onClick={() => setShowClientUpdaterModal(false)}
        style={{
          position: "fixed",
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: "rgba(15, 23, 42, 0.75)",
          backdropFilter: "blur(4px)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          zIndex: 99999,
          padding: "16px",
        }}
      >
        <div
          className="automation-modal"
          onClick={(e) => e.stopPropagation()}
          style={{
            maxWidth: "760px",
            width: "95%",
            maxHeight: "90vh",
            overflowY: "auto",
            display: "flex",
            flexDirection: "column",
            background: "#0f172a",
            color: "#f8fafc",
            border: "1px solid #334155",
            borderRadius: "12px",
            boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.5)",
          }}
        >
          {/* Header */}
          <div
            style={{
              padding: "16px 20px",
              borderBottom: "1px solid #1e293b",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "16px", fontWeight: "700" }}>
              <Zap size={18} style={{ marginRight: "8px" }} /> Real Physical Update Deployment Agent
            </div>
            <button
              type="button"
              onClick={() => setShowClientUpdaterModal(false)}
              style={{ background: "transparent", border: "none", color: "#94a3b8", fontSize: "18px", cursor: "pointer", padding: "4px" }}
            >
              <X size={18} />
            </button>
          </div>

          {/* Body */}
          <div style={{ padding: "20px", display: "flex", flexDirection: "column", gap: "18px" }}>
            <div
              style={{
                background: "rgba(37, 99, 235, 0.12)",
                border: "1px solid rgba(59, 130, 246, 0.3)",
                borderRadius: "8px",
                padding: "12px 16px",
                fontSize: "13px",
                color: "#93c5fd",
                lineHeight: "1.6",
              }}
            >
              <div style={{ fontWeight: "700", marginBottom: "4px", color: "#bfdbfe" }}>
                ℹ️ Why is the local client script required for real updates?
              </div>
              Operating systems (Windows 10/11, macOS, and Linux) strictly prohibit remote websites from silently installing binary files across Wi-Fi without local Administrator credentials (to protect against malware and Remote Code Execution). Running this 1-click script allows the machine's native package manager (<strong>Microsoft Update Agent</strong> or <strong>APT/DNF</strong>) to physically download genuine security patches from vendor servers and install them.
            </div>

            {/* Windows 1-Liner */}
            <div>
              <div style={{ fontSize: "13px", fontWeight: "600", color: "#f1f5f9", marginBottom: "6px" }}>
                <Laptop size={14} style={{ marginRight: "6px" }} /> Windows PowerShell (1-Click Run as Administrator)
              </div>
              <div style={{ background: "#020617", border: "1px solid #1e293b", borderRadius: "6px", padding: "10px 14px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "10px" }}>
                <code style={{ fontSize: "12px", color: "#a5f3fc", wordBreak: "break-all", fontFamily: "var(--font-mono)" }}>
                  {winPowershellCmd}
                </code>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => {
                    navigator.clipboard?.writeText(winPowershellCmd);
                    setUpdaterCopied(true);
                    setTimeout(() => setUpdaterCopied(false), 2000);
                  }}
                  style={{ whiteSpace: "nowrap", padding: "5px 12px", fontSize: "12px", cursor: "pointer", flexShrink: 0 }}
                >
                  {updaterCopied ? <><Check size={12} style={{ marginRight: "4px" }} /> Copied</> : <><ClipboardList size={12} style={{ marginRight: "4px" }} /> Copy</>}
                </button>
              </div>
            </div>

            {/* Linux 1-Liner */}
            <div>
              <div style={{ fontSize: "13px", fontWeight: "600", color: "#f1f5f9", marginBottom: "6px" }}>
                <Terminal size={14} style={{ marginRight: "6px" }} /> Linux Terminal (Debian / Ubuntu / Kali / Fedora)
              </div>
              <div style={{ background: "#020617", border: "1px solid #1e293b", borderRadius: "6px", padding: "10px 14px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "10px" }}>
                <code style={{ fontSize: "12px", color: "#a5f3fc", wordBreak: "break-all", fontFamily: "var(--font-mono)" }}>
                  {linuxCurlCmd}
                </code>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => {
                    navigator.clipboard?.writeText(linuxCurlCmd);
                    setUpdaterCopied(true);
                    setTimeout(() => setUpdaterCopied(false), 2000);
                  }}
                  style={{ whiteSpace: "nowrap", padding: "5px 12px", fontSize: "12px", cursor: "pointer", flexShrink: 0 }}
                >
                  {updaterCopied ? <><Check size={12} style={{ marginRight: "4px" }} /> Copied</> : <><ClipboardList size={12} style={{ marginRight: "4px" }} /> Copy</>}
                </button>
              </div>
            </div>

            {/* Direct Downloads */}
            <div>
              <div style={{ fontSize: "13px", fontWeight: "600", color: "#f1f5f9", marginBottom: "6px" }}>
                <Download size={15} style={{ marginRight: "6px" }} /> Direct 1-Click Batch & Shell Files
              </div>
              <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
                <a
                  href={`${API_URL}/endpoint-updates/launcher/windows?token=${encodeURIComponent(token)}`}
                  className="secondary-button"
                  style={{ textDecoration: "none", display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "12px", padding: "8px 14px", color: "#f8fafc", background: "#1e293b", border: "1px solid #334155", borderRadius: "6px" }}
                  download="install_windows_updates.bat"
                >
                  <Download size={13} style={{ marginRight: "4px" }} /> Download install_windows_updates.bat
                </a>
                <a
                  href={`${API_URL}/endpoint-updates/launcher/linux?token=${encodeURIComponent(token)}`}
                  className="secondary-button"
                  style={{ textDecoration: "none", display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "12px", padding: "8px 14px", color: "#f8fafc", background: "#1e293b", border: "1px solid #334155", borderRadius: "6px" }}
                  download="install_linux_updates.sh"
                >
                  <Download size={13} style={{ marginRight: "4px" }} /> Download install_linux_updates.sh
                </a>
              </div>
            </div>
          </div>

          {/* Footer */}
          <div style={{ padding: "12px 20px", borderTop: "1px solid #1e293b", display: "flex", justifyContent: "flex-end" }}>
            <button
              type="button"
              className="primary-button"
              onClick={() => setShowClientUpdaterModal(false)}
              style={{ padding: "7px 18px", fontSize: "13px" }}
            >
              Close
            </button>
          </div>
        </div>
      </div>
    );
  };


  // ------------------------------------------------------------
  // MAIN UI
  // ------------------------------------------------------------

  if (!currentUser) {
    return (
      <LoginPage
        API_URL={API_URL}
        onLoginSuccess={handleLoginSuccess}
        inactivityNotice={inactivityNotice}
        onClearInactivityNotice={() => setInactivityNotice("")}
      />
    );
  }

  return (
    <>
      <style>{`
        @keyframes spin {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }

        @keyframes modalFadeIn {
          from { opacity: 0; transform: translateY(8px) scale(0.985); }
          to { opacity: 1; transform: translateY(0) scale(1); }
        }

        * {
          box-sizing: border-box;
        }

        html,
        body,
        #root {
          margin: 0;
          padding: 0;
          width: 100%;
          min-height: 100%;
        }

        body {
          min-height: 100vh;
          background-color: var(--bg-app);
          background-image: var(--bg-app-gradient);
          background-attachment: fixed;
          color: var(--text-primary);
          font-family: var(--font-sans);
        }

        button,
        input,
        select,
        textarea {
          font-family: inherit;
        }

        button {
          transition:
            background 0.16s ease,
            border-color 0.16s ease,
            color 0.16s ease,
            box-shadow 0.16s ease,
            transform 0.16s ease;
        }

        .app {
          min-height: 100vh;
          display: flex;
          background: transparent;
          color: var(--text-primary);
        }

        .mobile-nav-backdrop {
          display: none;
        }

        .sidebar {
          width: 244px;
          min-height: 100vh;
          background: var(--bg-sidebar);
          border-right: 1px solid var(--border);
          display: flex;
          flex-direction: column;
          position: fixed;
          left: 0;
          top: 0;
          bottom: 0;
          z-index: 40;
          box-shadow: var(--shadow-sm);
          transition: width 0.2s ease, transform 0.22s ease, background-color 0.2s ease;
        }

        .sidebar.collapsed {
          width: 72px;
        }

        .brand {
          height: 66px;
          padding: 0 14px 0 18px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
          border-bottom: 1px solid var(--border);
          flex-shrink: 0;
        }

        .brand-left {
          display: flex;
          align-items: center;
          min-width: 0;
        }

        .brand-mark {
          width: 36px;
          height: 36px;
          display: flex;
          align-items: center;
          justify-content: center;
          margin-right: 10px;
          flex-shrink: 0;
          filter: drop-shadow(0 3px 10px var(--accent-glow));
        }

        .brand-name {
          font-family: var(--font-display);
          font-size: 16.5px;
          font-weight: 800;
          letter-spacing: 0.04em;
          background: var(--brand-gradient);
          -webkit-background-clip: text;
          -webkit-text-fill-color: transparent;
          background-clip: text;
          line-height: 1.1;
        }

        .brand-subtitle {
          font-family: var(--font-mono);
          font-size: 9.5px;
          font-weight: 600;
          color: var(--text-muted);
          margin-top: 3px;
          letter-spacing: 0.09em;
          text-transform: uppercase;
          white-space: nowrap;
        }

        .sidebar-collapse-btn {
          border: 1px solid var(--border);
          background: var(--bg-subtle);
          color: var(--text-muted);
          width: 28px;
          height: 28px;
          border-radius: 7px;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          cursor: pointer;
          flex-shrink: 0;
        }

        .sidebar-collapse-btn:hover {
          background: var(--bg-hover);
          color: var(--text-primary);
          border-color: var(--border-strong);
        }

        .sidebar.collapsed .brand {
          padding: 0 8px;
          justify-content: center;
          flex-direction: column;
          height: 82px;
          gap: 4px;
        }

        .sidebar.collapsed .brand-mark {
          margin-right: 0;
        }

        .sidebar.collapsed .brand-text,
        .sidebar.collapsed .nav-section-title,
        .sidebar.collapsed .nav-label,
        .sidebar.collapsed .nav-badge,
        .sidebar.collapsed .sidebar-footer {
          display: none;
        }

        .nav {
          padding: 14px 10px;
          flex: 1;
          overflow-y: auto;
          overflow-x: hidden;
        }

        .nav-section-title {
          color: var(--text-muted);
          font-size: 10px;
          font-weight: 800;
          letter-spacing: 1px;
          padding: 12px 10px 6px;
        }

        .nav-section-title:first-child {
          padding-top: 2px;
        }

        .nav-item {
          width: 100%;
          border: 0;
          background: transparent;
          color: var(--text-secondary);
          padding: 9px 11px;
          margin-bottom: 3px;
          border-radius: 8px;
          display: flex;
          align-items: center;
          gap: 10px;
          text-align: left;
          cursor: pointer;
          font-size: 13px;
          font-weight: 600;
          position: relative;
        }

        .nav-item:hover {
          background: var(--bg-hover);
          color: var(--text-primary);
        }

        .nav-item.active {
          background: var(--accent-soft);
          color: var(--accent-text);
          font-weight: 700;
          box-shadow: inset 0 0 0 1px var(--accent-border);
        }

        .nav-item.active::before {
          content: "";
          position: absolute;
          left: 0;
          top: 6px;
          bottom: 6px;
          width: 3.5px;
          border-radius: 0 4px 4px 0;
          background: var(--brand-gradient);
          box-shadow: 0 0 8px var(--accent-glow);
        }

        .sidebar.collapsed .nav-item {
          justify-content: center;
          padding: 10px 0;
        }

        .nav-icon {
          width: 20px;
          height: 20px;
          color: inherit;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          flex-shrink: 0;
        }

        .nav-label {
          flex: 1;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }

        .nav-badge {
          font-size: 10px;
          font-weight: 800;
          padding: 2px 7px;
          border-radius: 999px;
          background: var(--bg-muted);
          color: var(--text-secondary);
          line-height: 1.2;
        }

        .nav-badge.warning {
          background: #fef3c7;
          color: #b45309;
        }

        [data-theme="dark"] .nav-badge.warning {
          background: rgba(245, 158, 11, 0.22);
          color: #fbbf24;
        }

        .sidebar-footer {
          border-top: 1px solid var(--border);
          padding: 12px 16px;
          flex-shrink: 0;
          background: var(--bg-subtle);
        }

        .sidebar-footer-version {
          margin-top: 5px;
          font-size: 11px;
          color: var(--text-muted);
          font-weight: 600;
        }

        .sidebar-footer-support {
          margin-top: 8px;
          padding-top: 8px;
          border-top: 1px solid var(--border);
          font-size: 11px;
          display: flex;
          flex-direction: column;
          gap: 4px;
        }

        .sidebar-footer-support-title {
          font-size: 10px;
          color: var(--text-muted);
          font-weight: 700;
          text-transform: uppercase;
          letter-spacing: 0.04em;
        }

        .sidebar-footer-link {
          color: var(--accent-text);
          text-decoration: none;
          font-size: 11.5px;
          font-weight: 600;
          display: inline-flex;
          align-items: center;
          gap: 6px;
        }

        .sidebar-footer-link:hover {
          text-decoration: underline;
        }

        .system-status {
          display: flex;
          align-items: center;
          gap: 8px;
          color: var(--text-secondary);
          font-size: 11.5px;
          font-weight: 600;
        }

        .status-dot {
          width: 8px;
          height: 8px;
          border-radius: 50%;
          display: inline-block;
        }

        .status-dot.online {
          background: #16a34a;
          box-shadow: 0 0 8px rgba(22, 163, 74, 0.5);
        }

        .status-dot.offline {
          background: #ef4444;
        }

        .main {
          margin-left: 244px;
          width: calc(100% - 244px);
          min-height: 100vh;
          display: flex;
          flex-direction: column;
          transition: margin-left 0.2s ease, width 0.2s ease;
        }

        .main.sidebar-collapsed {
          margin-left: 72px;
          width: calc(100% - 72px);
        }

        .main-content-wrapper {
          flex: 1;
        }

        .netops-footer {
          margin-top: auto;
          border-top: 1px solid var(--border);
          background: var(--bg-surface);
          padding: 14px 28px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          color: var(--text-muted);
          font-size: 12px;
          font-weight: 500;
          flex-wrap: wrap;
          gap: 12px;
        }

        .netops-footer-left {
          display: flex;
          align-items: center;
          gap: 8px;
          flex-wrap: wrap;
        }

        .netops-footer-brand {
          font-weight: 700;
          color: var(--text-primary);
        }

        .netops-footer-dot {
          color: var(--border-strong);
        }

        .netops-footer-copy {
          color: var(--text-muted);
        }

        .netops-footer-contact-link {
          color: var(--accent-text);
          text-decoration: none;
          font-weight: 600;
          display: inline-flex;
          align-items: center;
          transition: color 0.15s ease;
        }

        .netops-footer-contact-link:hover {
          color: var(--accent-hover);
          text-decoration: underline;
        }

        .netops-footer-right {
          font-size: 11px;
          color: var(--text-muted);
          font-weight: 500;
        }

        .topbar {
          min-height: 66px;
          border-bottom: 1px solid var(--border);
          background: var(--bg-topbar);
          backdrop-filter: blur(14px);
          -webkit-backdrop-filter: blur(14px);
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 14px;
          padding: 10px 26px;
          position: sticky;
          top: 0;
          z-index: 20;
          box-shadow: var(--shadow-sm);
          flex-wrap: wrap;
        }

        .accent-switcher-pill {
          display: inline-flex;
          align-items: center;
          gap: 5px;
          padding: 4px 9px;
          border-radius: 999px;
          border: 1px solid var(--border-strong);
          background: var(--bg-subtle);
          color: var(--text-muted);
        }

        .accent-swatch-btn {
          width: 14px;
          height: 14px;
          border-radius: 50%;
          border: 2px solid transparent;
          padding: 0;
          cursor: pointer;
          transition: transform 0.16s ease, box-shadow 0.16s ease, border-color 0.16s ease;
        }

        .accent-swatch-btn:hover {
          transform: scale(1.2);
        }

        .accent-swatch-btn.selected {
          border-color: var(--text-primary);
          transform: scale(1.18);
          box-shadow: 0 0 0 2px var(--bg-surface), 0 0 8px var(--accent-glow);
        }

        .topbar-left {
          display: flex;
          align-items: center;
          gap: 10px;
          min-width: 0;
        }

        .mobile-menu-btn {
          display: none;
          border: 1px solid var(--border-strong);
          background: var(--bg-subtle);
          color: var(--text-primary);
          width: 36px;
          height: 36px;
          border-radius: 8px;
          align-items: center;
          justify-content: center;
          cursor: pointer;
          flex-shrink: 0;
        }

        .topbar-title {
          font-family: var(--font-display);
          color: var(--text-primary);
          font-size: 16.5px;
          font-weight: 800;
          letter-spacing: -0.02em;
          white-space: nowrap;
        }

        .topbar-right {
          display: flex;
          align-items: center;
          gap: 8px;
          flex-wrap: wrap;
        }

        .topbar-pill-btn {
          display: inline-flex;
          align-items: center;
          gap: 6px;
          padding: 6px 11px;
          border-radius: 999px;
          border: 1px solid var(--border-strong);
          background: var(--bg-subtle);
          color: var(--text-secondary);
          font-size: 12px;
          font-weight: 700;
          cursor: pointer;
          user-select: none;
          white-space: nowrap;
        }

        .topbar-pill-btn:hover {
          background: var(--bg-hover);
          color: var(--text-primary);
          border-color: var(--accent);
        }

        .topbar-pill-btn.active-green {
          border-color: #10b981;
          background: #ecfdf5;
          color: #047857;
        }

        [data-theme="dark"] .topbar-pill-btn.active-green {
          border-color: rgba(16, 185, 129, 0.5);
          background: rgba(16, 185, 129, 0.14);
          color: #34d399;
        }

        .topbar-pill-btn.ring-btn {
          border-color: #7dd3fc;
          background: #e0f2fe;
          color: #0369a1;
          padding: 5px 9px;
          font-size: 11px;
        }

        [data-theme="dark"] .topbar-pill-btn.ring-btn {
          border-color: rgba(56, 189, 248, 0.45);
          background: rgba(56, 189, 248, 0.14);
          color: #38bdf8;
        }

        .topbar-site-pill {
          display: inline-flex;
          align-items: center;
          gap: 6px;
          background: var(--bg-subtle);
          border: 1px solid var(--border-strong);
          border-radius: 999px;
          padding: 5px 11px;
          box-shadow: var(--shadow-sm);
        }

        .topbar-site-pill.scope-current {
          background: var(--accent-soft);
          border-color: var(--accent-border);
        }

        .topbar-site-label {
          font-size: 10.5px;
          font-weight: 800;
          color: var(--text-muted);
          text-transform: uppercase;
        }

        .topbar-site-select {
          background: transparent;
          border: none;
          font-size: 12px;
          font-weight: 700;
          color: var(--text-primary);
          cursor: pointer;
          outline: none;
          max-width: 210px;
        }

        .topbar-site-select option {
          background: var(--bg-surface);
          color: var(--text-primary);
        }

        .topbar-user-chip {
          display: flex;
          align-items: center;
          gap: 9px;
          background: var(--bg-subtle);
          border: 1px solid var(--border-strong);
          padding: 4px 10px 4px 6px;
          border-radius: 999px;
        }

        .topbar-user-name {
          font-size: 12px;
          font-weight: 700;
          color: var(--text-primary);
          line-height: 1.2;
        }

        .topbar-user-role {
          font-size: 10.5px;
          font-weight: 700;
          display: flex;
          align-items: center;
          gap: 3px;
        }

        .topbar-user-role.role-superadmin {
          color: var(--role-superadmin);
        }

        .topbar-user-role.role-admin {
          color: var(--role-admin);
        }

        .topbar-user-role.role-user {
          color: var(--role-user);
        }

        .topbar-user-action {
          background: transparent;
          border: none;
          color: var(--text-muted);
          font-size: 11.5px;
          font-weight: 600;
          cursor: pointer;
          padding: 4px 7px;
          border-radius: 6px;
          display: inline-flex;
          align-items: center;
          gap: 4px;
        }

        .topbar-user-action:hover {
          background: var(--bg-hover);
          color: var(--accent-text);
        }

        .topbar-user-action.logout:hover {
          color: #ef4444;
        }

        .live-indicator {
          display: inline-flex;
          align-items: center;
          gap: 7px;
          font-size: 11.5px;
          color: var(--text-secondary);
          font-weight: 700;
          cursor: pointer;
          padding: 5px 11px;
          border-radius: 999px;
          border: 1px solid var(--border);
          background: var(--bg-subtle);
        }

        .live-indicator:hover {
          border-color: var(--accent);
          color: var(--text-primary);
        }

        .live-indicator.refreshing {
          background: var(--accent-soft);
          border-color: var(--accent);
          color: var(--accent-text);
        }

        .live-dot {
          width: 7px;
          height: 7px;
          border-radius: 50%;
          background: #16a34a;
          box-shadow: 0 0 6px rgba(22, 163, 74, 0.55);
        }

        .page {
          padding: 26px 28px;
          max-width: 1700px;
          margin: 0 auto;
        }

        .page-header {
          display: flex;
          justify-content: space-between;
          align-items: flex-start;
          gap: 20px;
          margin-bottom: 22px;
        }

        .page-title {
          font-family: var(--font-display);
          color: var(--text-primary);
          font-size: 25px;
          font-weight: 800;
          letter-spacing: -0.025em;
          line-height: 1.18;
        }

        .page-description {
          margin-top: 5px;
          color: var(--text-muted);
          font-size: 13.5px;
          line-height: 1.5;
        }

        .connection-indicator {
          display: flex;
          align-items: center;
          gap: 7px;
          font-size: 11.5px;
          color: var(--text-secondary);
          font-weight: 600;
          padding: 7px 12px;
          background: var(--bg-surface);
          border: 1px solid var(--border-strong);
          border-radius: 999px;
          box-shadow: var(--shadow-sm);
        }

        .connection-dot {
          width: 8px;
          height: 8px;
          border-radius: 50%;
        }

        .connection-dot.online {
          background: #16a34a;
          box-shadow: 0 0 7px rgba(22, 163, 74, 0.5);
        }

        .connection-dot.offline {
          background: #ef4444;
        }

        .stats-grid {
          display: grid;
          grid-template-columns: repeat(5, 1fr);
          gap: 14px;
          margin-bottom: 20px;
        }

        .stat-card {
          position: relative;
          overflow: hidden;
          background: var(--bg-surface);
          border: 1px solid var(--border);
          border-radius: 14px;
          padding: 18px 20px;
          min-height: 128px;
          box-shadow: var(--shadow-sm);
          transition: transform 0.18s ease, box-shadow 0.18s ease, border-color 0.18s ease;
        }

        .stat-card::before {
          content: "";
          position: absolute;
          top: 0;
          left: 0;
          right: 0;
          height: 3px;
          background: var(--brand-gradient);
          opacity: 0.78;
          transition: opacity 0.18s ease;
        }

        .stat-card:hover::before {
          opacity: 1;
        }

        .stat-card-clickable {
          cursor: pointer;
        }

        .stat-card-clickable:hover {
          border-color: var(--accent-border);
          transform: translateY(-2px);
          box-shadow: var(--shadow-md);
        }

        .stat-title {
          color: var(--text-muted);
          font-size: 11px;
          font-weight: 700;
          letter-spacing: 0.08em;
          text-transform: uppercase;
        }

        .stat-value {
          font-family: var(--font-display);
          font-variant-numeric: tabular-nums;
          color: var(--text-primary);
          font-size: 31px;
          line-height: 1.05;
          font-weight: 800;
          margin-top: 10px;
          letter-spacing: -0.03em;
        }

        .stat-subtitle {
          color: var(--text-muted);
          font-size: 12px;
          margin-top: 7px;
        }

        .stat-card-action {
          margin-top: 10px;
          color: var(--accent-text);
          font-size: 11.5px;
          font-weight: 700;
        }

        .dashboard-grid {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 18px;
          margin-bottom: 18px;
        }

        .panel {
          background: var(--bg-surface);
          border: 1px solid var(--border);
          border-radius: 14px;
          overflow: hidden;
          margin-bottom: 20px;
          box-shadow: var(--shadow-sm);
        }

        .panel-header {
          min-height: 62px;
          padding: 16px 20px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 15px;
          border-bottom: 1px solid var(--border);
          background: var(--bg-subtle);
        }

        .panel-title {
          font-family: var(--font-display);
          color: var(--text-primary);
          font-size: 15px;
          font-weight: 800;
          letter-spacing: -0.015em;
        }

        .panel-subtitle {
          color: var(--text-muted);
          font-size: 12px;
          margin-top: 3px;
        }

        .classification-list {
          padding: 6px 20px;
        }

        .classification-row {
          min-height: 52px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          border-bottom: 1px solid var(--border);
        }

        .classification-row:last-child {
          border-bottom: 0;
        }

        .classification-name {
          display: flex;
          align-items: center;
          gap: 10px;
          color: var(--text-secondary);
          font-size: 13px;
          font-weight: 600;
        }

        .classification-value {
          color: var(--text-primary);
          font-weight: 800;
          font-size: 15px;
        }

        .device-icon {
          width: 34px;
          height: 26px;
          border-radius: 6px;
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 10px;
          font-weight: 800;
        }

        .device-icon.computer {
          background: #dbeafe;
          color: #1d4ed8;
        }

        .device-icon.camera {
          background: #ede9fe;
          color: #6d28d9;
        }

        .device-icon.printer {
          background: #cffafe;
          color: #0e7490;
        }

        .device-icon.unknown {
          background: #fef3c7;
          color: #b45309;
        }

        .vlan-mini-grid {
          padding: 16px 20px;
          display: grid;
          grid-template-columns: repeat(4, 1fr);
          gap: 12px;
        }

        .vlan-mini {
          background: var(--bg-subtle);
          border: 1px solid var(--border);
          border-radius: 10px;
          padding: 14px;
        }

        .vlan-mini.quarantine {
          border-color: #f59e0b;
          background: #fffbeb;
        }

        [data-theme="dark"] .vlan-mini.quarantine {
          border-color: rgba(245, 158, 11, 0.55);
          background: rgba(245, 158, 11, 0.12);
        }

        .vlan-mini-id {
          font-family: var(--font-mono);
          color: var(--accent-text);
          font-size: 11px;
          font-weight: 700;
        }

        .vlan-mini-name {
          color: var(--text-primary);
          font-size: 13px;
          font-weight: 700;
          margin-top: 6px;
        }

        .vlan-mini-count {
          color: var(--text-muted);
          font-size: 11.5px;
          margin-top: 4px;
        }

        .event-list {
          padding: 0 20px;
        }

        .event-list.large {
          padding: 0;
        }

        .event-row {
          display: flex;
          align-items: flex-start;
          gap: 12px;
          padding: 14px 0;
          border-bottom: 1px solid var(--border);
        }

        .event-list.large .event-row {
          padding: 15px 20px;
        }

        .event-row:last-child {
          border-bottom: 0;
        }

        .event-dot {
          width: 8px;
          height: 8px;
          border-radius: 50%;
          background: var(--accent);
          margin-top: 6px;
          flex-shrink: 0;
        }

        .event-dot.warning {
          background: #f59e0b;
        }

        .event-dot.success {
          background: #16a34a;
        }

        .event-content {
          min-width: 0;
          flex: 1;
        }

        .event-message {
          color: var(--text-primary);
          font-size: 13px;
          line-height: 1.5;
          font-weight: 500;
        }

        .event-meta {
          display: flex;
          gap: 10px;
          margin-top: 4px;
          color: var(--text-muted);
          font-size: 11px;
        }

        .primary-button,
        .secondary-button,
        .approve-button,
        .reject-button {
          border-radius: 8px;
          padding: 8px 13px;
          font-size: 12px;
          font-weight: 700;
          cursor: pointer;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          gap: 5px;
        }

        .primary-button {
          border: 1px solid transparent;
          background: var(--brand-gradient);
          color: #ffffff;
          box-shadow: 0 2px 8px var(--accent-glow);
        }

        .primary-button:hover:not(:disabled) {
          background: var(--brand-gradient-hover);
          transform: translateY(-1px);
          box-shadow: 0 5px 14px var(--accent-glow);
        }

        .secondary-button {
          border: 1px solid var(--border-strong);
          background: var(--bg-subtle);
          color: var(--text-primary);
        }

        .secondary-button:hover:not(:disabled) {
          background: var(--bg-hover);
          border-color: var(--accent);
        }

        .approve-button {
          border: 1px solid #16a34a;
          background: #dcfce7;
          color: #15803d;
        }

        .approve-button:hover:not(:disabled) {
          background: #bbf7d0;
        }

        [data-theme="dark"] .approve-button {
          border-color: rgba(34, 197, 94, 0.55);
          background: rgba(22, 163, 74, 0.18);
          color: #4ade80;
        }

        .reject-button {
          border: 1px solid #ef4444;
          background: #fee2e2;
          color: #b91c1c;
        }

        .reject-button:hover:not(:disabled) {
          background: #fecaca;
        }

        [data-theme="dark"] .reject-button {
          border-color: rgba(239, 68, 68, 0.55);
          background: rgba(239, 68, 68, 0.18);
          color: #f87171;
        }

        button:disabled {
          opacity: 0.5;
          cursor: not-allowed;
        }

        .small {
          padding: 5px 10px;
          font-size: 11px;
        }

        .full {
          width: 100%;
        }

        .table-container {
          width: 100%;
          overflow-x: auto;
          overflow-y: auto;
          max-height: 560px;
          border: 1px solid var(--border);
          border-radius: 10px;
          background: var(--bg-surface);
          position: relative;
        }

        .data-table {
          width: 100%;
          border-collapse: separate;
          border-spacing: 0;
          min-width: 1150px;
        }

        .data-table th {
          position: sticky;
          top: 0;
          z-index: 10;
          background: var(--table-header-bg);
          color: var(--table-header-text);
          font-family: var(--font-display);
          text-align: left;
          padding: 12px 14px;
          font-size: 11px;
          font-weight: 700;
          letter-spacing: 0.06em;
          text-transform: uppercase;
          border-bottom: 2px solid var(--accent);
          white-space: nowrap;
        }

        .data-table td {
          padding: 12px 14px;
          border-bottom: 1px solid var(--border);
          color: var(--text-secondary);
          font-size: 12.5px;
          font-variant-numeric: tabular-nums;
          vertical-align: middle;
        }

        .data-table tbody tr {
          transition: background-color 0.12s ease;
        }

        .data-table tbody tr:hover {
          background: var(--table-row-hover);
        }

        .data-table tbody tr.highlighted {
          background: var(--table-row-highlight);
        }

        .device-primary {
          color: var(--text-primary);
          font-size: 13px;
          font-weight: 700;
        }

        .device-secondary {
          font-family: var(--font-mono);
          color: var(--text-muted);
          font-size: 11px;
          margin-top: 2px;
        }

        .action-group {
          display: flex;
          flex-wrap: wrap;
          gap: 6px;
        }

        .type-badge,
        .status-badge,
        .vlan-badge,
        .enforcement-badge {
          display: inline-flex;
          align-items: center;
          border-radius: 999px;
          padding: 3px 9px;
          font-size: 10px;
          font-weight: 800;
          letter-spacing: 0.03em;
          text-transform: uppercase;
          white-space: nowrap;
        }

        .type-badge.ip_phone,
        .type-badge.phone,
        .type-badge.voip {
          color: #047857;
          background: #d1fae5;
          border: 1px solid #6ee7b7;
        }

        .type-badge.computer {
          color: #1d4ed8;
          background: #dbeafe;
          border: 1px solid #93c5fd;
        }

        .type-badge.cctv {
          color: #6d28d9;
          background: #ede9fe;
          border: 1px solid #c4b5fd;
        }

        .type-badge.printer {
          color: #0e7490;
          background: #cffafe;
          border: 1px solid #67e8f9;
        }

        .type-badge.server {
          color: #4338ca;
          background: #e0e7ff;
          border: 1px solid #a5b4fc;
        }

        .type-badge.access_point,
        .type-badge.ap,
        .type-badge.wifi_ap {
          color: #0f766e;
          background: #ccfbf1;
          border: 1px solid #5eead4;
        }

        .type-badge.unknown {
          color: #b45309;
          background: #fef3c7;
          border: 1px solid #fde68a;
        }

        .status-badge.online,
        .status-badge.allowed,
        .status-badge.approved {
          color: #15803d;
          background: #dcfce7;
          border: 1px solid #86efac;
        }

        .status-badge.offline,
        .status-badge.rejected,
        .status-badge.quarantine {
          color: #b91c1c;
          background: #fee2e2;
          border: 1px solid #fca5a5;
        }

        .status-badge.pending {
          color: #b45309;
          background: #fef3c7;
          border: 1px solid #fde68a;
        }

        .enforcement-badge.allowed {
          color: #15803d;
          background: #dcfce7;
          border: 1px solid #86efac;
        }

        .enforcement-badge.quarantined {
          color: #b91c1c;
          background: #fee2e2;
          border: 1px solid #fca5a5;
        }

        .enforcement-badge.unknown {
          color: #b45309;
          background: #fef3c7;
          border: 1px solid #fde68a;
        }

        .vlan-badge {
          color: #1d4ed8;
          background: #dbeafe;
          border: 1px solid #93c5fd;
        }

        [data-theme="dark"] .status-badge.online,
        [data-theme="dark"] .status-badge.allowed,
        [data-theme="dark"] .status-badge.approved,
        [data-theme="dark"] .enforcement-badge.allowed {
          color: #4ade80;
          background: rgba(22, 163, 74, 0.18);
          border-color: rgba(34, 197, 94, 0.45);
        }

        [data-theme="dark"] .status-badge.offline,
        [data-theme="dark"] .status-badge.rejected,
        [data-theme="dark"] .status-badge.quarantine,
        [data-theme="dark"] .enforcement-badge.quarantined {
          color: #f87171;
          background: rgba(239, 68, 68, 0.18);
          border-color: rgba(248, 113, 113, 0.45);
        }

        [data-theme="dark"] .status-badge.pending,
        [data-theme="dark"] .enforcement-badge.unknown,
        [data-theme="dark"] .type-badge.unknown {
          color: #fbbf24;
          background: rgba(245, 158, 11, 0.18);
          border-color: rgba(251, 191, 36, 0.45);
        }

        [data-theme="dark"] .vlan-badge,
        [data-theme="dark"] .type-badge.computer {
          color: #93c5fd;
          background: rgba(59, 130, 246, 0.18);
          border-color: rgba(96, 165, 250, 0.45);
        }

        [data-theme="dark"] .type-badge.ip_phone,
        [data-theme="dark"] .type-badge.phone,
        [data-theme="dark"] .type-badge.voip {
          color: #34d399;
          background: rgba(16, 185, 129, 0.18);
          border-color: rgba(52, 211, 153, 0.45);
        }

        [data-theme="dark"] .type-badge.cctv {
          color: #c4b5fd;
          background: rgba(139, 92, 246, 0.18);
          border-color: rgba(167, 139, 250, 0.45);
        }

        [data-theme="dark"] .type-badge.printer {
          color: #67e8f9;
          background: rgba(6, 182, 212, 0.18);
          border-color: rgba(34, 211, 238, 0.45);
        }

        [data-theme="dark"] .type-badge.server {
          color: #a5b4fc;
          background: rgba(99, 102, 241, 0.18);
          border-color: rgba(129, 140, 248, 0.45);
        }

        [data-theme="dark"] .type-badge.access_point,
        [data-theme="dark"] .type-badge.ap,
        [data-theme="dark"] .type-badge.wifi_ap {
          color: #5eead4;
          background: rgba(20, 184, 166, 0.18);
          border-color: rgba(45, 212, 191, 0.45);
        }

        [data-theme="dark"] .device-icon.computer {
          background: rgba(59, 130, 246, 0.2);
          color: #93c5fd;
        }

        [data-theme="dark"] .device-icon.camera {
          background: rgba(139, 92, 246, 0.2);
          color: #c4b5fd;
        }

        [data-theme="dark"] .device-icon.printer {
          background: rgba(6, 182, 212, 0.2);
          color: #67e8f9;
        }

        [data-theme="dark"] .device-icon.unknown {
          background: rgba(245, 158, 11, 0.2);
          color: #fbbf24;
        }

        .device-filter-bar {
          margin-bottom: 14px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 12px;
          padding: 11px 14px;
          background: var(--bg-surface);
          border: 1px solid var(--border);
          border-radius: 10px;
          color: var(--text-secondary);
          font-size: 12.5px;
        }

        .device-filter-bar strong {
          color: var(--accent-text);
        }

        .clear-filter-button {
          border: 1px solid var(--border-strong);
          background: var(--bg-subtle);
          color: var(--text-primary);
          border-radius: 7px;
          padding: 6px 11px;
          font-size: 11.5px;
          cursor: pointer;
          font-weight: 600;
        }

        .clear-filter-button:hover {
          border-color: var(--accent);
        }

        .access-summary {
          display: grid;
          grid-template-columns: repeat(3, 1fr);
          gap: 14px;
          margin-bottom: 20px;
        }

        .access-summary-card {
          background: var(--bg-surface);
          border: 1px solid var(--border);
          border-radius: 12px;
          padding: 18px 20px;
          cursor: pointer;
          box-shadow: var(--shadow-sm);
          transition: transform 0.18s ease, box-shadow 0.18s ease, border-color 0.18s ease;
        }

        .access-summary-card:hover {
          border-color: var(--accent);
          transform: translateY(-2px);
          box-shadow: var(--shadow-md);
        }

        .access-summary-card span {
          display: block;
          color: var(--text-muted);
          font-size: 11px;
          text-transform: uppercase;
          font-weight: 800;
          letter-spacing: 0.04em;
        }

        .access-summary-card strong {
          display: block;
          color: var(--text-primary);
          font-size: 28px;
          margin-top: 8px;
        }

        .access-summary-card small {
          display: block;
          color: var(--accent-text);
          font-size: 11.5px;
          margin-top: 8px;
          font-weight: 600;
        }

        .vlan-card-grid {
          display: grid;
          grid-template-columns: repeat(4, 1fr);
          gap: 14px;
          margin-bottom: 20px;
        }

        .vlan-card {
          background: var(--bg-surface);
          border: 1px solid var(--border);
          border-radius: 12px;
          padding: 18px;
          cursor: pointer;
          box-shadow: var(--shadow-sm);
          transition: transform 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease;
        }

        .vlan-card:hover,
        .vlan-card-selected {
          border-color: var(--accent);
          background: var(--accent-soft);
          transform: translateY(-2px);
          box-shadow: var(--shadow-md);
        }

        .vlan-card.quarantine {
          border-color: #f59e0b;
          background: #fffbeb;
        }

        [data-theme="dark"] .vlan-card.quarantine {
          border-color: rgba(245, 158, 11, 0.55);
          background: rgba(245, 158, 11, 0.12);
        }

        .vlan-card-top {
          display: flex;
          justify-content: space-between;
        }

        .vlan-number {
          font-family: var(--font-mono);
          color: var(--accent-text);
          font-size: 11.5px;
          font-weight: 700;
        }

        .vlan-name {
          color: var(--text-primary);
          font-size: 14px;
          font-weight: 800;
          margin-top: 10px;
        }

        .vlan-description {
          color: var(--text-muted);
          font-size: 12px;
          margin-top: 5px;
        }

        .vlan-count {
          color: var(--text-primary);
          font-size: 14px;
          font-weight: 800;
          margin-top: 12px;
        }

        .vlan-device-list {
          margin-top: 12px;
        }

        .vlan-device {
          display: flex;
          justify-content: space-between;
          gap: 8px;
          padding: 6px 0;
          color: var(--text-secondary);
          font-size: 11px;
          border-top: 1px solid var(--border);
        }

        .vlan-card-action {
          margin-top: 14px;
          padding-top: 10px;
          border-top: 1px solid var(--border);
          color: var(--accent-text);
          font-size: 11.5px;
          font-weight: 700;
        }

        .vlan-policy-row {
          min-height: 68px;
          padding: 12px 20px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          border-bottom: 1px solid var(--border);
        }

        .vlan-policy-row:last-child {
          border-bottom: 0;
        }

        .vlan-policy-left {
          display: flex;
          align-items: center;
          gap: 12px;
        }

        .vlan-policy-number {
          width: 42px;
          height: 32px;
          display: flex;
          align-items: center;
          justify-content: center;
          border-radius: 7px;
          background: var(--accent-soft);
          color: var(--accent-text);
          font-family: var(--font-mono);
          font-size: 11px;
          font-weight: 700;
        }

        .vlan-policy-name {
          color: var(--text-primary);
          font-size: 13px;
          font-weight: 800;
        }

        .vlan-policy-description {
          color: var(--text-muted);
          font-size: 11.5px;
          margin-top: 3px;
        }

        .vlan-policy-count {
          color: var(--text-primary);
          font-size: 16px;
          font-weight: 800;
        }

        .report-grid {
          display: grid;
          grid-template-columns: repeat(4, 1fr);
          gap: 14px;
        }

        .report-card {
          background: var(--bg-surface);
          border: 1px solid var(--border);
          border-radius: 12px;
          padding: 18px 20px;
          box-shadow: var(--shadow-sm);
        }

        .report-card-title {
          color: var(--text-secondary);
          font-size: 12.5px;
          font-weight: 800;
        }

        .report-card-value {
          color: var(--text-primary);
          font-size: 28px;
          font-weight: 800;
          margin-top: 10px;
        }

        .report-card-description {
          color: var(--text-muted);
          font-size: 12px;
          line-height: 1.5;
          margin-top: 6px;
        }

        .settings-grid {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 18px;
        }

        .settings-row {
          min-height: 52px;
          padding: 12px 20px;
          border-bottom: 1px solid var(--border);
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 15px;
          color: var(--text-secondary);
          font-size: 12.5px;
        }

        .report-date-row {
          min-height: 52px;
          padding: 12px 20px;
          border-bottom: 1px solid var(--border);
          display: flex;
          align-items: center;
          gap: 15px;
          color: var(--text-secondary);
          font-size: 12.5px;
        }

        .report-date-row > label {
          min-width: 70px;
          font-weight: 600;
        }

        .report-date-fields {
          display: flex;
          align-items: center;
          gap: 10px;
          flex: 1;
        }

        .report-date-fields input {
          flex: 1;
          min-width: 0;
        }

        .settings-row code {
          font-family: var(--font-mono);
          color: var(--accent-text);
          font-size: 11.5px;
          word-break: break-all;
          text-align: right;
        }

        .settings-status {
          display: flex;
          align-items: center;
          gap: 7px;
          color: var(--text-primary);
          font-weight: 600;
        }

        .new-device-alert {
          position: fixed;
          top: 82px;
          right: 24px;
          width: 360px;
          background: var(--bg-surface);
          border: 1px solid var(--accent);
          border-radius: 12px;
          box-shadow: var(--shadow-lg);
          z-index: 100;
          overflow: hidden;
          animation: modalFadeIn 0.2s ease-out;
        }

        .alert-top {
          height: 3px;
          background: var(--accent);
        }

        .alert-body {
          padding: 16px;
        }

        .alert-label {
          color: var(--accent-text);
          font-size: 10.5px;
          font-weight: 800;
          letter-spacing: 0.04em;
        }

        .alert-title {
          color: var(--text-primary);
          font-size: 14px;
          font-weight: 800;
          margin-top: 5px;
        }

        .alert-message {
          color: var(--text-secondary);
          font-size: 12px;
          line-height: 1.5;
          margin-top: 7px;
        }

        .modal-overlay {
          position: fixed;
          inset: 0;
          background: rgba(15, 23, 42, 0.52);
          backdrop-filter: blur(5px);
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 20px;
          z-index: 200;
        }

        .automation-modal {
          width: min(720px, 100%);
          max-height: 90vh;
          overflow-y: auto;
          background: var(--bg-surface);
          border: 1px solid var(--border-strong);
          border-radius: 14px;
          padding: 24px;
          box-shadow: var(--shadow-lg);
          animation: modalFadeIn 0.18s ease-out;
        }

        .automation-modal-header {
          display: flex;
          justify-content: space-between;
          gap: 20px;
          align-items: flex-start;
          padding-bottom: 16px;
          border-bottom: 1px solid var(--border);
        }

        .automation-label {
          color: var(--accent-text);
          font-size: 10.5px;
          font-weight: 800;
          letter-spacing: 0.04em;
        }

        .automation-title {
          color: var(--text-primary);
          font-size: 20px;
          font-weight: 800;
          margin-top: 4px;
        }

        .automation-result {
          padding: 5px 10px;
          border-radius: 999px;
          font-size: 10px;
          font-weight: 800;
        }

        .automation-result.success {
          color: #15803d;
          background: #dcfce7;
          border: 1px solid #86efac;
        }

        .automation-result.warning {
          color: #b45309;
          background: #fef3c7;
          border: 1px solid #fde68a;
        }

        .automation-device {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 12px;
          padding: 16px 0;
          border-bottom: 1px solid var(--border);
        }

        .automation-device span,
        .automation-grid span {
          display: block;
          color: var(--text-muted);
          font-size: 10px;
          font-weight: 800;
          letter-spacing: 0.04em;
        }

        .automation-device strong {
          display: block;
          color: var(--text-primary);
          font-size: 13px;
          margin-top: 4px;
        }

        .automation-grid {
          display: grid;
          grid-template-columns: repeat(3, 1fr);
          gap: 10px;
          padding: 16px 0;
        }

        .automation-field {
          background: var(--bg-subtle);
          border: 1px solid var(--border);
          border-radius: 8px;
          padding: 11px;
        }

        .automation-field strong {
          display: block;
          color: var(--text-primary);
          font-size: 12px;
          margin-top: 5px;
        }

        .automation-pipeline {
          border: 1px solid var(--border);
          border-radius: 10px;
          background: var(--bg-subtle);
          padding: 14px;
          margin-bottom: 14px;
        }

        .pipeline-title {
          color: var(--text-muted);
          font-size: 10.5px;
          font-weight: 800;
          margin-bottom: 6px;
        }

        .pipeline-step {
          display: flex;
          align-items: center;
          gap: 10px;
          min-height: 38px;
          border-bottom: 1px solid var(--border);
        }

        .pipeline-number {
          color: var(--accent-text);
          font-size: 10.5px;
          font-weight: 800;
          width: 24px;
        }

        .pipeline-title-text {
          flex: 1;
          color: var(--text-secondary);
          font-size: 12px;
        }

        .pipeline-status {
          color: #15803d;
          font-size: 10px;
          font-weight: 800;
          text-transform: uppercase;
        }

        .automation-mode {
          display: flex;
          justify-content: space-between;
          padding: 11px 14px;
          background: var(--bg-subtle);
          border: 1px solid var(--border);
          border-radius: 8px;
          margin-bottom: 14px;
          font-size: 12px;
        }

        .automation-mode strong {
          color: #b45309;
          font-size: 11px;
          text-transform: uppercase;
        }

        .loading-state,
        .empty-state {
          padding: 36px 20px;
          text-align: center;
          color: var(--text-muted);
          font-size: 13px;
        }

        @media (max-width: 1200px) {
          .stats-grid {
            grid-template-columns: repeat(3, 1fr);
          }

          .vlan-card-grid,
          .report-grid {
            grid-template-columns: repeat(2, 1fr);
          }
        }

        @media (max-width: 850px) {
          .mobile-menu-btn {
            display: inline-flex;
          }

          .sidebar-collapse-btn {
            display: none;
          }

          .mobile-nav-backdrop {
            display: block;
            position: fixed;
            inset: 0;
            background: rgba(15, 23, 42, 0.5);
            backdrop-filter: blur(2px);
            z-index: 35;
          }

          .sidebar {
            width: 264px;
            transform: translateX(-100%);
            box-shadow: var(--shadow-lg);
          }

          .sidebar.collapsed {
            width: 264px;
          }

          .sidebar.collapsed .brand {
            flex-direction: row;
            justify-content: space-between;
            height: 66px;
            padding: 0 16px;
          }

          .sidebar.collapsed .brand-mark {
            margin-right: 10px;
          }

          .sidebar.collapsed .brand-text,
          .sidebar.collapsed .nav-section-title,
          .sidebar.collapsed .nav-label,
          .sidebar.collapsed .nav-badge,
          .sidebar.collapsed .sidebar-footer {
            display: block;
          }

          .sidebar.collapsed .nav-item {
            justify-content: flex-start;
            padding: 9px 11px;
          }

          .sidebar.mobile-open {
            transform: translateX(0);
          }

          .main,
          .main.sidebar-collapsed {
            margin-left: 0;
            width: 100%;
          }

          .dashboard-grid,
          .settings-grid {
            grid-template-columns: 1fr;
          }

          .stats-grid {
            grid-template-columns: repeat(2, 1fr);
          }
        }

        @media (max-width: 600px) {
          .page {
            padding: 16px;
          }

          .topbar {
            padding: 10px 14px;
          }

          .stats-grid,
          .vlan-card-grid,
          .report-grid,
          .access-summary {
            grid-template-columns: 1fr;
          }

          .page-header {
            flex-direction: column;
          }

          .automation-grid {
            grid-template-columns: 1fr 1fr;
          }

          .automation-device {
            grid-template-columns: 1fr;
          }

          .new-device-alert {
            left: 14px;
            right: 14px;
            width: auto;
          }
        }

        @keyframes netopsLogoPulse {
          0% { transform: scale(1); filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.4)); }
          50% { transform: scale(1.08); filter: drop-shadow(0 0 24px rgba(56, 189, 248, 0.9)) drop-shadow(0 0 32px rgba(37, 99, 235, 0.6)); }
          100% { transform: scale(1); filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.4)); }
        }

        @keyframes netopsGlowBar {
          0% { background-position: 0% 50%; }
          50% { background-position: 100% 50%; }
          100% { background-position: 0% 50%; }
        }
      `}</style>

      <div className="app">
        {/* REFRESH OVERLAY WITH NETOPS LOGO */}
        {refreshingAll && (
          <div
            style={{
              position: "fixed",
              top: 0,
              left: 0,
              right: 0,
              bottom: 0,
              backgroundColor: "rgba(11, 19, 41, 0.7)",
              backdropFilter: "blur(6px)",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              zIndex: 9999998,
              animation: "fadeIn 0.2s ease-out",
            }}
          >
            <div
              style={{
                background: "linear-gradient(145deg, #1e293b 0%, #0f172a 100%)",
                border: "1.5px solid rgba(56, 189, 248, 0.4)",
                boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.65), 0 0 35px rgba(56, 189, 248, 0.25)",
                borderRadius: "16px",
                padding: "36px 44px",
                textAlign: "center",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                gap: "16px",
                maxWidth: "380px",
                width: "90%",
              }}
            >
              <div
                style={{
                  animation: "netopsLogoPulse 1.8s infinite ease-in-out",
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                }}
              >
                <NetOpsLogo size={72} />
              </div>

              <div>
                <div style={{ color: "#ffffff", fontSize: "17px", fontWeight: "800", letterSpacing: "0.02em" }}>
                  Refreshing NETOPS Telemetry
                </div>
                <div style={{ color: "#94a3b8", fontSize: "12.5px", marginTop: "5px", lineHeight: "1.4" }}>
                  Synchronizing live network endpoints, active VLANs &amp; firewall policies...
                </div>
              </div>

              <div
                style={{
                  width: "100%",
                  height: "4px",
                  background: "rgba(255, 255, 255, 0.1)",
                  borderRadius: "2px",
                  overflow: "hidden",
                  marginTop: "6px",
                }}
              >
                <div
                  style={{
                    height: "100%",
                    background: "linear-gradient(90deg, #38bdf8, #2563eb, #06b6d4, #38bdf8)",
                    backgroundSize: "200% 100%",
                    animation: "netopsGlowBar 1.2s infinite linear",
                    borderRadius: "2px",
                  }}
                />
              </div>
            </div>
          </div>
        )}
        {inactivitySecondsLeft !== null && (
          <div
            style={{
              position: "fixed",
              top: "20px",
              right: "20px",
              zIndex: 999999,
              background: "#ffffff",
              border: "2px solid #f59e0b",
              borderRadius: "12px",
              padding: "16px 20px",
              boxShadow: "0 20px 25px -5px rgba(0, 0, 0, 0.2), 0 10px 10px -5px rgba(0, 0, 0, 0.1)",
              maxWidth: "380px",
              animation: "fadeIn 0.2s ease-in-out",
            }}
          >
            <div style={{ display: "flex", alignItems: "flex-start", gap: "12px" }}>
              <Clock size={24} color="#6366f1" />
              <div>
                <div style={{ fontWeight: "700", color: "#b45309", fontSize: "14px", marginBottom: "4px" }}>
                  Inactivity Warning
                </div>
                <div style={{ fontSize: "13px", color: "#475569", lineHeight: "1.4" }}>
                  You will be automatically logged out in <strong style={{ color: "#dc2626" }}>{inactivitySecondsLeft}s</strong> due to inactivity.
                </div>
                <div style={{ marginTop: "12px", display: "flex", gap: "8px" }}>
                  <button
                    type="button"
                    className="primary-button small"
                    style={{ background: "#d97706", borderColor: "#b45309", color: "#ffffff", fontWeight: "700" }}
                    onClick={() => {
                      localStorage.setItem("netops_last_activity", Date.now().toString());
                      setInactivitySecondsLeft(null);
                    }}
                  >
                    Stay Logged In
                  </button>
                  <button
                    type="button"
                    className="secondary-button small"
                    onClick={() => handleLogout("You have logged out.")}
                  >
                    Log Out Now
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
        {mobileNavOpen && (
          <div
            className="mobile-nav-backdrop"
            onClick={() => setMobileNavOpen(false)}
          />
        )}
        <aside className={`sidebar${sidebarCollapsed ? " collapsed" : ""}${mobileNavOpen ? " mobile-open" : ""}`}>
          <div className="brand">
            <div className="brand-left">
              <div className="brand-mark">
                <NetOpsLogo size={34} />
              </div>

              <div className="brand-text">
                <div className="brand-name">
                  NETOPS
                </div>

                <div className="brand-subtitle">
                  Network Operations
                </div>
              </div>
            </div>

            <button
              type="button"
              className="sidebar-collapse-btn"
              onClick={toggleSidebar}
              title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
              aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {sidebarCollapsed ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}
            </button>
          </div>

          <nav className="nav">
            <div className="nav-section-title">
              OPERATIONS
            </div>

            <NavItem
              icon={<LayoutDashboard size={18} />}
              label="Dashboard"
              active={
                activePage === "dashboard"
              }
              onClick={() =>
                navigateToPage("dashboard")
              }
            />

            <NavItem
              icon={<Flame size={18} />}
              label="Firewall"
              active={
                activePage === "firewall"
              }
              onClick={() =>
                navigateToPage("firewall")
              }
            />

            {!isAdmin && (
              <NavItem
                icon={<Laptop size={18} />}
                label="Devices (Read-Only)"
                badge={onlineDevices > 0 ? onlineDevices : null}
                active={
                  activePage === "devices"
                }
                onClick={() =>
                  navigateToPage("devices", () => setDeviceFilter("all"))
                }
              />
            )}

            {isAdmin && (
              <>
                <NavItem
                  icon={<Radar size={18} />}
                  label="LAN Scanner"
                  active={
                    activePage === "lan-scanner"
                  }
                  onClick={() =>
                    navigateToPage("lan-scanner")
                  }
                />

                <NavItem
                  icon={<Laptop size={18} />}
                  label="Devices"
                  badge={onlineDevices > 0 ? onlineDevices : null}
                  active={
                    activePage === "devices"
                  }
                  onClick={() =>
                    navigateToPage("devices", () => setDeviceFilter("all"))
                  }
                />

                <NavItem
                  icon={<AlertTriangle size={18} />}
                  label="Events"
                  active={
                    activePage === "events"
                  }
                  onClick={() =>
                    navigateToPage("events")
                  }
                />

                <NavItem
                  icon={<ShieldCheck size={18} />}
                  label="Access Control"
                  badge={pendingDevices > 0 ? pendingDevices : null}
                  badgeVariant={pendingDevices > 0 ? "warning" : undefined}
                  active={
                    activePage === "access"
                  }
                  onClick={() =>
                    navigateToPage("access", () => setDeviceFilter("all"))
                  }
                />

                <NavItem
                  icon={<PackageCheck size={18} />}
                  label="Endpoint Updates"
                  active={
                    activePage === "endpoint-updates"
                  }
                  onClick={() =>
                    navigateToPage("endpoint-updates")
                  }
                />

                <div className="nav-section-title">
                  AUTOMATION
                </div>

                <NavItem
                  icon={<Network size={18} />}
                  label="VLANs & Switches"
                  active={
                    activePage === "vlans"
                  }
                  onClick={() =>
                    navigateToPage("vlans", () => setVlanFilter("all"))
                  }
                />

                <NavItem
                  icon={<MapIcon size={18} />}
                  label="Topology Map"
                  active={
                    activePage === "topology"
                  }
                  onClick={() =>
                    navigateToPage("topology")
                  }
                />

                <NavItem
                  icon={<FileText size={18} />}
                  label="Reports"
                  active={
                    activePage === "reports"
                  }
                  onClick={() =>
                    navigateToPage("reports")
                  }
                />

                <div className="nav-section-title">
                  MANAGEMENT
                </div>

                <NavItem
                  icon={<Users size={18} />}
                  label="Users"
                  active={
                    activePage === "users"
                  }
                  onClick={() =>
                    navigateToPage("users")
                  }
                />

                {isDeveloper && (
                  <NavItem
                    icon={<Activity size={18} />}
                    label="User Activity"
                    active={
                      activePage === "monitoring"
                    }
                    onClick={() =>
                      navigateToPage("monitoring")
                    }
                  />
                )}

                <NavItem
                  icon={<Globe size={18} />}
                  label="Web & App Activity"
                  active={
                    activePage === "web_activity"
                  }
                  onClick={() =>
                    navigateToPage("web_activity")
                  }
                />

                <div className="nav-section-title">
                  SYSTEM
                </div>

                <NavItem
                  icon={<Settings size={18} />}
                  label="Settings"
                  active={
                    activePage === "settings"
                  }
                  onClick={() =>
                    navigateToPage("settings")
                  }
                />
              </>
            )}
          </nav>

          <div className="sidebar-footer">
            <div className="system-status">
              <span className="status-dot online" />
              NETOPS online
            </div>
            <div className="sidebar-footer-version">
              NETOPS Version 2 © 2026
            </div>
            <div className="sidebar-footer-support">
              <div className="sidebar-footer-support-title">Support &amp; Inquiries</div>
              <a href="tel:+254704393504" className="sidebar-footer-link">
                <Phone size={12} /> +254704393504
              </a>
              <a href="mailto:rogersiru@gmail.com" className="sidebar-footer-link">
                <Mail size={12} /> rogersiru@gmail.com
              </a>
            </div>
          </div>
        </aside>

        <main className={`main${sidebarCollapsed ? " sidebar-collapsed" : ""}`}>
          <header className="topbar">
            <div className="topbar-left">
              <button
                type="button"
                className="mobile-menu-btn"
                onClick={() => setMobileNavOpen((prev) => !prev)}
                aria-label="Toggle navigation menu"
                title="Open navigation menu"
              >
                <Menu size={18} />
              </button>
              <div className="topbar-title">
                {getPageTitle(activePage)}
              </div>
            </div>

            <div className="topbar-right">
              <div
                className={`live-indicator${refreshingAll ? " refreshing" : ""}`}
                onClick={refreshAll}
                title="System synchronizes live via WebSocket & background refresh. Click to trigger instant refresh."
              >
                <NetOpsLogo size={16} style={{ animation: refreshingAll ? "spin 1s linear infinite" : "none" }} />
                <span className="live-dot" />
                <span>{refreshingAll ? "Refreshing..." : "Live Sync"}</span>
              </div>

              {/* Site Scope Selector Pill */}
              <div
                className={`topbar-site-pill${selectedNetwork === "current" ? " scope-current" : ""}`}
                title="Active Site / Network Scope: Filter devices to the current connected network or switch between sites"
              >
                <span style={{ display: "inline-flex", alignItems: "center" }}>
                  {selectedNetwork === "current" ? <Radar size={14} color="#0284c7" /> : selectedNetwork === "Remote Network" ? <Globe size={14} color="#2563eb" /> : selectedNetwork === "Home Network" ? <Network size={14} color="#16a34a" /> : <Globe size={14} />}
                </span>
                <span className="topbar-site-label">Site:</span>
                <select
                  value={selectedNetwork}
                  onChange={(e) => handleSelectNetwork(e.target.value)}
                  className="topbar-site-select"
                >
                  <option value="current">Current Connected ({detectedSubnet || "Local Subnet"})</option>
                  <option value="Home Network">Home Network (192.168.0.0/24)</option>
                  <option value="Remote Network">Remote Network (Remote Probe)</option>
                  <option value="all">All Networks (Global View)</option>
                </select>
              </div>

              <button
                type="button"
                onClick={toggleTheme}
                className="topbar-pill-btn"
                title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
                aria-label={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
              >
                {theme === "dark" ? <Sun size={13} color="#fbbf24" /> : <Moon size={13} />}
                {theme === "dark" ? "Light" : "Dark"}
              </button>

              <div
                className="accent-switcher-pill"
                role="group"
                aria-label="Accent color theme"
                title="Choose NetOps accent color palette"
              >
                <Palette size={13} />
                {ACCENT_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setAccentTheme(opt.id)}
                    className={`accent-swatch-btn${accentTheme === opt.id ? " selected" : ""}`}
                    style={{ background: opt.swatch }}
                    title={`Accent theme: ${opt.label}`}
                    aria-label={`Set accent color to ${opt.label}`}
                    aria-pressed={accentTheme === opt.id}
                  />
                ))}
              </div>

              <button
                type="button"
                onClick={() => setShowContactModal(true)}
                className="topbar-pill-btn"
                title="View Support & Developer Contact Information (+254704393504 • rogersiru@gmail.com)"
              >
                <Phone size={13} /> Contact
              </button>

              <button
                type="button"
                onClick={() => setShowFaqModal(true)}
                className="topbar-pill-btn"
                title="View Frequently Asked Questions & Operational Knowledge Base"
              >
                <HelpCircle size={13} /> FAQs
              </button>

              <div style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
                <button
                  type="button"
                  onClick={toggleAlertSound}
                  className={`topbar-pill-btn${alertSoundEnabled ? " active-green" : ""}`}
                  title={
                    alertSoundEnabled
                      ? "Alert bell is ON. Click to mute bell sound (visual popups still appear normally)."
                      : "Alert bell is MUTED. Click to turn bell sound ON (visual popups still appear silently)."
                  }
                >
                  {alertSoundEnabled ? <Bell size={13} /> : <BellOff size={13} />}
                  {alertSoundEnabled ? "Bell ON" : "Muted"}
                </button>
                {alertSoundEnabled && (
                  <button
                    type="button"
                    onClick={() => playLanNotificationChime(true)}
                    className="topbar-pill-btn ring-btn"
                    title="Test bell ring sound"
                  >
                    <Play size={10} /> Ring
                  </button>
                )}
              </div>

              {currentUser && (
                <div className="topbar-user-chip">
                  <div style={{ width: "26px", height: "26px", borderRadius: "50%", background: isSuperAdmin ? "linear-gradient(135deg, #d97706, #b45309)" : isAdmin ? "linear-gradient(135deg, #2563eb, #1d4ed8)" : "linear-gradient(135deg, #475569, #334155)", color: "#fff", display: "flex", alignItems: "center", justifyContent: "center", fontSize: "11px", fontWeight: "800", textTransform: "uppercase", flexShrink: 0 }}>
                    {(currentUser.username || "U").slice(0, 2).toUpperCase()}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column" }}>
                    <div className="topbar-user-name">
                      {currentUser.username}
                    </div>
                    <div className={`topbar-user-role ${isSuperAdmin ? "role-superadmin" : isAdmin ? "role-admin" : "role-user"}`}>
                      {isSuperAdmin ? <CrownIcon size={10} /> : isAdmin ? <Shield size={10} /> : <User size={10} />}
                      {isSuperAdmin ? "Developer (Super Admin)" : isAdmin ? "Administrator" : "Standard User"}
                    </div>
                  </div>
                  {currentUser?.password_expiry?.days_remaining !== null && currentUser?.password_expiry?.days_remaining !== undefined && currentUser?.password_expiry?.days_remaining <= 14 && !isSuperAdmin && (
                    <span
                      style={{
                        fontSize: "10px",
                        background: "#fef3c7",
                        color: "#b45309",
                        border: "1px solid #fde68a",
                        padding: "2px 6px",
                        borderRadius: "999px",
                        fontWeight: "700",
                        marginLeft: "4px",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "3px",
                      }}
                      title="Password expires every 3 months. Please change your password before it expires."
                    >
                      <Clock size={10} /> {currentUser.password_expiry.days_remaining}d left
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      setShowChangePasswordModal(true);
                      setPwChangeError("");
                      setPwChangeSuccess("");
                      setCurrentPw("");
                      setNewPw("");
                      setConfirmPw("");
                    }}
                    className="topbar-user-action"
                    title="Change Account Password"
                  >
                    <KeyRound size={12} /> Password
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLogout()}
                    className="topbar-user-action logout"
                    title="Sign Out of NETOPS"
                  >
                    <LogOut size={12} /> Sign Out
                  </button>
                </div>
              )}
            </div>
          </header>

          <div className="main-content-wrapper">
            <PageErrorBoundary>
              {renderPage()}
            </PageErrorBoundary>
          </div>

          <footer className="netops-footer">
            <div className="netops-footer-left">
              <span className="netops-footer-brand">NETOPS Version 2</span>
              <span className="netops-footer-dot">•</span>
              <span className="netops-footer-copy">© 2026</span>
              <span className="netops-footer-dot">•</span>
              <span style={{ color: "var(--text-secondary)", fontWeight: 600 }}>Support &amp; Inquiries:</span>
              <a href="tel:+254704393504" className="netops-footer-contact-link" title="Call or WhatsApp Developer">
                <Phone size={13} style={{ marginRight: "4px" }} /> +254704393504
              </a>
              <span className="netops-footer-dot">•</span>
              <a href="mailto:rogersiru@gmail.com" className="netops-footer-contact-link" title="Email Developer">
                <Mail size={13} style={{ marginRight: "4px" }} /> rogersiru@gmail.com
              </a>
              <span className="netops-footer-dot">•</span>
              {/* Site Scope Selector Pill */}
              <div
                className={`topbar-site-pill${selectedNetwork === "current" ? " scope-current" : ""}`}
                title="Active Site / Network Scope: Filter devices to the current connected network or switch between sites"
              >
                <span style={{ display: "inline-flex", alignItems: "center" }}>
                  {selectedNetwork === "current" ? <Radar size={14} color="#0284c7" /> : selectedNetwork === "Remote Network" ? <Globe size={14} color="#2563eb" /> : selectedNetwork === "Home Network" ? <Network size={14} color="#16a34a" /> : <Globe size={14} />}
                </span>
                <span className="topbar-site-label">Site:</span>
                <select
                  value={selectedNetwork}
                  onChange={(e) => handleSelectNetwork(e.target.value)}
                  className="topbar-site-select"
                >
                  <option value="current">Current Connected ({detectedSubnet || "Local Subnet"})</option>
                  <option value="Home Network">Home Network (192.168.0.0/24)</option>
                  <option value="Remote Network">Remote Network (Remote Probe)</option>
                  <option value="all">All Networks (Global View)</option>
                </select>
              </div>

              <button
                type="button"
                onClick={() => setShowContactModal(true)}
                className="netops-footer-contact-link"
                style={{
                  background: "transparent",
                  border: "none",
                  padding: 0,
                  cursor: "pointer",
                  fontSize: "12px",
                  gap: "4px",
                }}
                title="View Services We Offer & Contact Information"
              >
                <Settings size={12} /> Services We Offer
              </button>
              <span className="netops-footer-dot">•</span>
              <button
                type="button"
                onClick={() => setShowFaqModal(true)}
                style={{
                  background: "transparent",
                  border: "none",
                  padding: 0,
                  cursor: "pointer",
                  color: "#2563eb",
                  fontWeight: 600,
                  fontSize: "11px",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "4px"
                }}
                title="View Frequently Asked Questions & Troubleshooting Guides"
              >
                <HelpCircle size={12} /> FAQs
              </button>
            </div>
            <div className="netops-footer-right">
              Network Operations &amp; Security Console
            </div>
          </footer>
        </main>

        {newDeviceAlert && (
          <div className="new-device-alert" style={{ maxWidth: "440px", zIndex: 9999 }}>
            <div className="alert-top" />

            <div className="alert-body">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div className="alert-label" style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                  <Bell size={13} color="#2563eb" />
                  <span>
                    {(newDeviceAlert.message || "").toLowerCase().includes("changed its ip from")
                      ? "DEVICE IP CHANGED — TREATED AS NEW DEVICE"
                      : newDeviceAlert.event_type === "device_online"
                      ? "MACHINE CONNECTED TO LAN"
                      : "NEW MACHINE DETECTED ON LAN"}
                  </span>
                  {!alertSoundEnabled && (
                    <span
                      style={{
                        fontSize: "10px",
                        fontWeight: "700",
                        color: "#94a3b8",
                        background: "#1e293b",
                        border: "1px solid #334155",
                        borderRadius: "8px",
                        padding: "1px 6px",
                        letterSpacing: "0.5px",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "3px",
                      }}
                      title="Silent Mode: Popup appears visually, audio chime is muted"
                    >
                      <BellOff size={10} /> Silent
                    </span>
                  )}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <button
                    type="button"
                    onClick={toggleAlertSound}
                    style={{
                      background: alertSoundEnabled ? "#ecfdf5" : "#f8fafc",
                      border: alertSoundEnabled ? "1px solid #a7f3d0" : "1px solid #cbd5e1",
                      color: alertSoundEnabled ? "#065f46" : "#475569",
                      padding: "2px 8px",
                      borderRadius: "12px",
                      fontSize: "11px",
                      fontWeight: "700",
                      cursor: "pointer",
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "3px",
                    }}
                    title={
                      alertSoundEnabled
                        ? "Turn bell sound off (visual popup will still appear)"
                        : "Turn bell sound back on"
                    }
                  >
                    {alertSoundEnabled ? <Bell size={11} /> : <BellOff size={11} />}
                    {alertSoundEnabled ? "Bell ON" : "Bell Muted"}
                  </button>
                  <button
                    type="button"
                    onClick={() => setNewDeviceAlert(null)}
                    style={{ background: "none", border: "none", color: "#64748b", cursor: "pointer", display: "inline-flex", alignItems: "center", padding: 0 }}
                    title="Dismiss notification"
                  >
                    <X size={16} />
                  </button>
                </div>
              </div>

              <div className="alert-title">
                {newDeviceAlert.event_type === "device_online"
                  ? "Machine is active on your LAN"
                  : "Network device requires administrator review"}
              </div>

              <div
                className="alert-message"
                style={{ marginBottom: "10px", cursor: "pointer", textDecoration: "underline dotted" }}
                onClick={() => goToDevice(newDeviceAlert, "devices")}
                title="Click to go to this machine"
              >
                {newDeviceAlert.message ||
                  "A machine just connected to the same LAN."}
              </div>

              <div
                style={{
                  background: "#f8fafc",
                  border: "1px solid #cbd5e1",
                  borderRadius: "8px",
                  padding: "8px 10px",
                  fontSize: "11px",
                  color: "#334155",
                  marginBottom: "10px",
                  lineHeight: "1.5",
                }}
              >
                <div style={{ fontWeight: "700", color: "#0f172a", marginBottom: "3px" }}>
                  Next Experimental Steps:
                </div>
                <div>1️⃣ <strong>Review & Approve</strong>: Classify type & assign VLAN (VLAN 10/20/30/40/50/60)</div>
                <div>2️⃣ <strong>Firewall Control</strong>: Allow Internet, Disconnect, or Quarantine</div>
                <div>3️⃣ <strong>Schedule</strong>: Set inline working-hours Access Schedule</div>
                <div>4️⃣ <strong>Updates</strong>: Scan & deploy OS patches in Endpoint Updates</div>
              </div>

              <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                <button
                  className="primary-button small"
                  onClick={() => goToDevice(newDeviceAlert, "devices")}
                >
                  1️⃣ Go to this Machine & Approve
                </button>
                <button
                  className="secondary-button small"
                  onClick={() => goToDevice(newDeviceAlert, "lan-scanner")}
                >
                  2️⃣ Open in LAN / WLAN0 Control
                </button>
              </div>
            </div>
          </div>
        )}

        {renderAutomationResult()}
        {renderPatchModals()}
        {renderTroubleshootModal()}
        {renderCveModal()}
        {renderProbeModal()}
        {renderClientUpdaterModal()}


        {showChangePasswordModal && (
          <div
            style={{
              position: "fixed",
              top: 0,
              left: 0,
              right: 0,
              bottom: 0,
              backgroundColor: "rgba(15, 23, 42, 0.6)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              zIndex: 99999,
              padding: "16px",
            }}
          >
            <div
              style={{
                backgroundColor: "#ffffff",
                borderRadius: "12px",
                width: "100%",
                maxWidth: "420px",
                padding: "24px",
                boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.25)",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
                <div style={{ fontSize: "16px", fontWeight: "800", color: "#0f172a", display: "flex", alignItems: "center", gap: "8px" }}>
                  <KeyRound size={18} color="#2563eb" />
                  <span>Change Password</span>
                </div>
                <button
                  type="button"
                  onClick={() => setShowChangePasswordModal(false)}
                  style={{ background: "transparent", border: "none", fontSize: "18px", color: "#64748b", cursor: "pointer", display: "flex", alignItems: "center", padding: 0 }}
                >
                  <X size={18} />
                </button>
              </div>

              <div style={{ fontSize: "12px", color: "#64748b", marginBottom: "16px", lineHeight: "1.5" }}>
                {isSuperAdmin
                  ? "Developer passwords do not expire, but you can change your password anytime."
                  : "Passwords expire every 3 months. Enter your current password and a new strong password."}
              </div>

              {pwChangeError && (
                <div style={{ background: "#fef2f2", border: "1px solid #fecaca", color: "#dc2626", padding: "10px 12px", borderRadius: "8px", fontSize: "12px", marginBottom: "14px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <AlertTriangle size={14} />
                  <span>{pwChangeError}</span>
                </div>
              )}

              {pwChangeSuccess && (
                <div style={{ background: "#ecfdf5", border: "1px solid #a7f3d0", color: "#059669", padding: "10px 12px", borderRadius: "8px", fontSize: "12px", marginBottom: "14px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <CheckCircle2 size={14} />
                  <span>{pwChangeSuccess}</span>
                </div>
              )}

              <form onSubmit={handleChangePassword}>
                <div style={{ marginBottom: "12px" }}>
                  <label style={{ display: "block", fontSize: "12px", fontWeight: "600", color: "#334155", marginBottom: "4px" }}>
                    Current Password *
                  </label>
                  <input
                    type="password"
                    style={{ width: "100%", padding: "8px 12px", borderRadius: "6px", border: "1px solid #cbd5e1", fontSize: "13px" }}
                    placeholder="Enter current password"
                    value={currentPw}
                    onChange={(e) => setCurrentPw(e.target.value)}
                    disabled={pwChangeLoading}
                    required
                  />
                </div>

                <div style={{ marginBottom: "12px" }}>
                  <label style={{ display: "block", fontSize: "12px", fontWeight: "600", color: "#334155", marginBottom: "4px" }}>
                    New Password *
                  </label>
                  <input
                    type="password"
                    style={{ width: "100%", padding: "8px 12px", borderRadius: "6px", border: "1px solid #cbd5e1", fontSize: "13px" }}
                    placeholder="Min 8 chars, uppercase, lowercase, special"
                    value={newPw}
                    onChange={(e) => setNewPw(e.target.value)}
                    disabled={pwChangeLoading}
                    required
                  />
                </div>

                <div style={{ marginBottom: "16px" }}>
                  <label style={{ display: "block", fontSize: "12px", fontWeight: "600", color: "#334155", marginBottom: "4px" }}>
                    Confirm New Password *
                  </label>
                  <input
                    type="password"
                    style={{ width: "100%", padding: "8px 12px", borderRadius: "6px", border: "1px solid #cbd5e1", fontSize: "13px" }}
                    placeholder="Re-enter new password"
                    value={confirmPw}
                    onChange={(e) => setConfirmPw(e.target.value)}
                    disabled={pwChangeLoading}
                    required
                  />
                </div>

                <div style={{ display: "flex", justifyContent: "flex-end", gap: "8px" }}>
                  <button
                    type="button"
                    className="secondary-button small"
                    onClick={() => setShowChangePasswordModal(false)}
                    disabled={pwChangeLoading}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="primary-button small"
                    disabled={pwChangeLoading}
                  >
                    {pwChangeLoading ? "Updating..." : "Update Password"}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {showContactModal && (
          <div
            style={{
              position: "fixed",
              top: 0,
              left: 0,
              right: 0,
              bottom: 0,
              backgroundColor: "rgba(15, 23, 42, 0.6)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              zIndex: 99999,
              padding: "16px",
            }}
            onClick={() => setShowContactModal(false)}
          >
            <div
              style={{
                backgroundColor: "#ffffff",
                borderRadius: "12px",
                width: "100%",
                maxWidth: "560px",
                padding: "24px",
                boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.25)",
                border: "1px solid #cbd5e1",
                maxHeight: "90vh",
                overflowY: "auto",
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "14px" }}>
                <div>
                  <div style={{ fontSize: "17px", fontWeight: "800", color: "#0f172a", display: "flex", alignItems: "center", gap: "8px" }}>
                    <Phone size={18} color="#2563eb" />
                    <span>Contact Support &amp; Developer</span>
                  </div>
                  <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                    NETOPS Version 2 • Technical Support, Services &amp; Inquiries
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setShowContactModal(false)}
                  style={{ background: "transparent", border: "none", fontSize: "18px", color: "#64748b", cursor: "pointer", padding: "4px", display: "flex", alignItems: "center" }}
                >
                  <X size={18} />
                </button>
              </div>

              <div style={{ background: "#eff6ff", border: "1px solid #bfdbfe", borderRadius: "8px", padding: "10px 14px", marginBottom: "16px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ fontSize: "12px", color: "#1e40af" }}>
                  <strong>Have operational questions?</strong> Answers to device admission, schedules &amp; update FAQs are ready.
                </div>
                <button
                  type="button"
                  className="secondary-button small"
                  onClick={() => {
                    setShowContactModal(false);
                    setShowFaqModal(true);
                  }}
                  style={{ whiteSpace: "nowrap", marginLeft: "10px", borderColor: "#3b82f6", color: "#2563eb", fontWeight: "700" }}
                >
                  View FAQs →
                </button>
              </div>

              <div style={{ fontSize: "13px", color: "#334155", lineHeight: "1.5", marginBottom: "16px" }}>
                Need technical assistance, want to report an issue, or require professional networking and IT services? Reach out directly to us:
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: "10px", marginBottom: "20px" }}>
                <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 16px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div>
                    <div style={{ fontSize: "11px", fontWeight: "700", color: "#64748b", textTransform: "uppercase" }}>Phone / WhatsApp</div>
                    <a href="tel:+254704393504" style={{ fontSize: "15px", fontWeight: "800", color: "#2563eb", textDecoration: "none" }}>
                      +254704393504
                    </a>
                  </div>
                  <div style={{ display: "flex", gap: "6px" }}>
                    <a
                      href="tel:+254704393504"
                      className="primary-button small"
                      style={{ textDecoration: "none", padding: "4px 10px", fontSize: "11px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                    >
                      <Phone size={12} /> Call
                    </a>
                    <a
                      href="https://wa.me/254704393504"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="secondary-button small"
                      style={{ textDecoration: "none", padding: "4px 10px", fontSize: "11px", borderColor: "#10b981", color: "#059669", display: "inline-flex", alignItems: "center", gap: "4px" }}
                    >
                      <MessageCircle size={12} /> WhatsApp
                    </a>
                  </div>
                </div>

                <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px 16px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div>
                    <div style={{ fontSize: "11px", fontWeight: "700", color: "#64748b", textTransform: "uppercase" }}>Email Address</div>
                    <a href="mailto:rogersiru@gmail.com?subject=NETOPS%20Support%20Inquiry" style={{ fontSize: "14px", fontWeight: "800", color: "#2563eb", textDecoration: "none" }}>
                      rogersiru@gmail.com
                    </a>
                  </div>
                  <a
                    href="mailto:rogersiru@gmail.com?subject=NETOPS%20Support%20Inquiry"
                    className="primary-button small"
                    style={{ textDecoration: "none", padding: "4px 10px", fontSize: "11px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                  >
                    <Mail size={12} /> Email
                  </a>
                </div>
              </div>

              {/* SERVICES WE OFFER SECTION */}
              <div style={{ marginBottom: "20px" }}>
                <div style={{ fontSize: "12px", fontWeight: "700", color: "#0f172a", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "10px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <Settings size={14} color="#2563eb" /> Services We Offer
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "10px 14px", display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ width: "34px", height: "34px", borderRadius: "8px", background: "#e0f2fe", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                      <Camera size={18} color="#0284c7" />
                    </div>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>CCTV Installation</div>
                      <div style={{ fontSize: "12px", color: "#64748b" }}>Commercial &amp; residential IP/analog surveillance setup, NVR configuration, and remote monitoring</div>
                    </div>
                  </div>

                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "10px 14px", display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ width: "34px", height: "34px", borderRadius: "8px", background: "#ecfdf5", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                      <Cable size={18} color="#059669" />
                    </div>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Structured Cabling</div>
                      <div style={{ fontSize: "12px", color: "#64748b" }}>Cat6/Cat6A/Fiber optic termination, server rack dressing, patch panel routing &amp; cable certification</div>
                    </div>
                  </div>

                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "10px 14px", display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ width: "34px", height: "34px", borderRadius: "8px", background: "#f5f3ff", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                      <Globe size={18} color="#7c3aed" />
                    </div>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Websites Maintenance</div>
                      <div style={{ fontSize: "12px", color: "#64748b" }}>Full-stack web application support, uptime monitoring, security patching, SSL management &amp; backups</div>
                    </div>
                  </div>

                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "10px 14px", display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ width: "34px", height: "34px", borderRadius: "8px", background: "#eff6ff", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                      <Laptop size={18} color="#2563eb" />
                    </div>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Software Installations and Updates</div>
                      <div style={{ fontSize: "12px", color: "#64748b" }}>Operating system deployment, enterprise application packaging, scheduled patch rollouts &amp; license management</div>
                    </div>
                  </div>

                  <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "10px 14px", display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ width: "34px", height: "34px", borderRadius: "8px", background: "#fff7ed", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                      <Cpu size={18} color="#ea580c" />
                    </div>
                    <div>
                      <div style={{ fontWeight: "700", fontSize: "13px", color: "#0f172a" }}>Hardware Performance Maintenance</div>
                      <div style={{ fontSize: "12px", color: "#64748b" }}>Component diagnostics, thermal paste replenishment, dust cleaning, hardware upgrades &amp; preventative tuning</div>
                    </div>
                  </div>
                </div>
              </div>

              <div style={{ textAlign: "right" }}>
                <button
                  type="button"
                  className="secondary-button small"
                  onClick={() => setShowContactModal(false)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        )}

        {showFaqModal && (
          <div
            style={{
              position: "fixed",
              top: 0,
              left: 0,
              right: 0,
              bottom: 0,
              backgroundColor: "rgba(15, 23, 42, 0.65)",
              backdropFilter: "blur(4px)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              zIndex: 100000,
              padding: "16px",
            }}
            onClick={() => setShowFaqModal(false)}
          >
            <div
              style={{
                backgroundColor: "#ffffff",
                borderRadius: "12px",
                width: "100%",
                maxWidth: "680px",
                maxHeight: "90vh",
                overflowY: "auto",
                padding: "24px",
                boxShadow: "0 25px 50px -12px rgba(0, 0, 0, 0.25)",
                border: "1px solid #cbd5e1",
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "16px" }}>
                <div>
                  <div style={{ fontSize: "18px", fontWeight: "800", color: "#0f172a", display: "flex", alignItems: "center", gap: "8px" }}>
                    <HelpCircle size={20} color="#2563eb" />
                    <span>Frequently Asked Questions (FAQ)</span>
                  </div>
                  <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                    NETOPS Version 2 • Zero-Trust Access, Quarantine &amp; Operations Guide
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setShowFaqModal(false)}
                  style={{ background: "transparent", border: "none", fontSize: "18px", color: "#64748b", cursor: "pointer", padding: "4px", display: "flex", alignItems: "center" }}
                >
                  <X size={18} />
                </button>
              </div>

              {/* Search Bar */}
              <div style={{ marginBottom: "14px" }}>
                <input
                  type="text"
                  placeholder="Search questions, keywords (e.g. quarantine, offline, schedule)..."
                  value={faqSearchQuery}
                  onChange={(e) => setFaqSearchQuery(e.target.value)}
                  style={{
                    width: "100%",
                    padding: "9px 14px",
                    borderRadius: "8px",
                    border: "1px solid #cbd5e1",
                    fontSize: "13px",
                    outline: "none",
                    boxSizing: "border-box",
                  }}
                />
              </div>

              {/* Category Pills */}
              <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", marginBottom: "16px" }}>
                {FAQ_CATEGORIES.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setFaqSelectedCategory(cat)}
                    style={{
                      padding: "4px 10px",
                      borderRadius: "14px",
                      border: faqSelectedCategory === cat ? "1px solid #2563eb" : "1px solid #cbd5e1",
                      background: faqSelectedCategory === cat ? "#2563eb" : "#f8fafc",
                      color: faqSelectedCategory === cat ? "#ffffff" : "#475569",
                      fontSize: "11px",
                      fontWeight: "700",
                      cursor: "pointer",
                      transition: "all 0.15s ease",
                    }}
                  >
                    {cat}
                  </button>
                ))}
              </div>

              {/* Accordion List */}
              <div style={{ display: "flex", flexDirection: "column", gap: "8px", marginBottom: "20px" }}>
                {NETOPS_FAQS
                  .filter((faq) => {
                    const matchesCategory = faqSelectedCategory === "All" || faq.category === faqSelectedCategory;
                    const matchesQuery = !faqSearchQuery ||
                      faq.question.toLowerCase().includes(faqSearchQuery.toLowerCase()) ||
                      faq.answer.toLowerCase().includes(faqSearchQuery.toLowerCase());
                    return matchesCategory && matchesQuery;
                  })
                  .map((faq, index) => {
                    const isOpen = expandedFaqIndex === index;
                    return (
                      <div
                        key={faq.id || index}
                        style={{
                          background: "#f8fafc",
                          border: "1px solid #e2e8f0",
                          borderRadius: "8px",
                          overflow: "hidden",
                        }}
                      >
                        <button
                          type="button"
                          onClick={() => setExpandedFaqIndex(isOpen ? null : index)}
                          style={{
                            width: "100%",
                            textAlign: "left",
                            padding: "12px 16px",
                            background: isOpen ? "#f1f5f9" : "transparent",
                            border: "none",
                            cursor: "pointer",
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            gap: "10px",
                          }}
                        >
                          <div>
                            <span style={{ fontSize: "10px", fontWeight: "700", color: "#64748b", textTransform: "uppercase", letterSpacing: "0.05em", display: "inline-block", marginBottom: "2px" }}>
                              {faq.category}
                            </span>
                            <div style={{ fontSize: "13px", fontWeight: "700", color: "#0f172a" }}>
                              {faq.question}
                            </div>
                          </div>
                          <span style={{ fontSize: "12px", color: "#64748b", fontWeight: "700" }}>
                            {isOpen ? "▲" : "▼"}
                          </span>
                        </button>
                        {isOpen && (
                          <div style={{ padding: "12px 16px", borderTop: "1px solid #e2e8f0", background: "#ffffff", fontSize: "13px", color: "#334155", lineHeight: "1.6", whiteSpace: "pre-line" }}>
                            {faq.answer}
                          </div>
                        )}
                      </div>
                    );
                  })}
              </div>

              {/* Modal Footer with Support Contact */}
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", paddingTop: "14px", borderTop: "1px solid #e2e8f0" }}>
                <div style={{ fontSize: "12px", color: "#64748b" }}>
                  Need more help?{" "}
                  <button
                    type="button"
                    onClick={() => {
                      setShowFaqModal(false);
                      setShowContactModal(true);
                    }}
                    style={{ background: "transparent", border: "none", padding: 0, color: "#2563eb", fontWeight: "700", cursor: "pointer", textDecoration: "underline" }}
                  >
                    Contact Developer (+254704393504)
                  </button>
                </div>
                <button
                  type="button"
                  className="secondary-button small"
                  onClick={() => setShowFaqModal(false)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </>
  );
}

// ============================================================
// COMPONENTS
// ============================================================

class PageErrorBoundary extends React.Component {
  constructor(props) {
    super(props);

    this.state = {
      hasError: false,
      error: null,
    };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      error,
    };
  }

  componentDidCatch(error, errorInfo) {
    console.error(
      "NETOPS PAGE RENDER ERROR:",
      error,
      errorInfo
    );
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="page">
          <div className="panel">
            <div className="panel-title">
              NETOPS Page Error
            </div>

            <div className="panel-subtitle">
              The selected module encountered a rendering error.
            </div>

            <pre
              style={{
                marginTop: "20px",
                whiteSpace: "pre-wrap",
                color: "#ff6b6b",
                background: "#f1f5f9",
                padding: "16px",
                borderRadius: "8px",
              }}
            >
              {this.state.error?.message ||
                "Unknown React rendering error"}
            </pre>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
function NavItem({
  icon,
  label,
  active,
  onClick,
  badge = null,
  badgeVariant = "",
}) {
  return (
    <button
      type="button"
      className={
        active
          ? "nav-item active"
          : "nav-item"
      }
      onClick={onClick}
      title={label}
    >
      <span className="nav-icon">
        {icon}
      </span>

      <span className="nav-label">
        {label}
      </span>

      {badge !== null && badge !== undefined && (
        <span className={`nav-badge${badgeVariant ? ` ${badgeVariant}` : ""}`}>
          {badge}
        </span>
      )}
    </button>
  );
}

function getPageTitle(page) {
  const titles = {
    dashboard:
      "Network Operations Dashboard",
    "lan-scanner": "LAN Device Scanner & Discovery",
    devices: "Device Management",
    events: "Network Events",
    access: "Access Control",
    "endpoint-updates": "Endpoint Updates",
    vlans: "VLAN Automation",
    topology: "Interactive Network Topology Map",
    reports: "Network Reports",
    users: "User Management & RBAC Access",
    monitoring: "Developer User Monitor & Live Activity",
    settings: "System Settings",
  };

  return titles[page] || "NETOPS";
}

function TypeBadge({ type }) {
  const normalized =
    type || "unknown";

  return (
    <span
      className={`type-badge ${normalized}`}
    >
      {normalized}
    </span>
  );
}

function StatusBadge({ value }) {
  const normalized =
    value || "unknown";

  return (
    <span
      className={`status-badge ${normalized}`}
    >
      {normalized}
    </span>
  );
}

function EnforcementBadge({ value }) {
  const normalized =
    value || "unknown";

  return (
    <span
      className={`enforcement-badge ${normalized}`}
    >
      {normalized}
    </span>
  );
}

function ClassificationRow({
  label,
  icon,
  type,
  value,
}) {
  return (
    <div className="classification-row">
      <div className="classification-name">
        <span
          className={`device-icon ${type}`}
        >
          {icon}
        </span>

        {label}
      </div>

      <div className="classification-value">
        {value}
      </div>
    </div>
  );
}

function VLANMini({
  vlan,
  name,
  count,
  quarantine = false,
}) {
  return (
    <div
      className={
        quarantine
          ? "vlan-mini quarantine"
          : "vlan-mini"
      }
    >
      <div className="vlan-mini-id">
        VLAN {vlan}
      </div>

      <div className="vlan-mini-name">
        {name}
      </div>

      <div className="vlan-mini-count">
        {count} device
        {count === 1 ? "" : "s"}
      </div>
    </div>
  );
}

function FilterBar({
  label,
  count,
  active,
  clear,
}) {
  return (
    <div className="device-filter-bar">
      <span>
        Showing:{" "}
        <strong>{label}</strong>{" "}
        <span>
          ({count})
        </span>
      </span>

      {active && (
        <button
          className="clear-filter-button"
          onClick={clear}
        >
          Show All
        </button>
      )}
    </div>
  );
}

function AccessSummary({
  title,
  value,
  text,
  onClick,
  active,
}) {
  return (
    <div
      className={`access-summary-card ${active ? "active" : ""}`}
      role={onClick ? "button" : undefined}
      tabIndex={onClick ? 0 : undefined}
      onClick={onClick}
      style={{
        cursor: onClick ? "pointer" : "default",
        border: active ? "2px solid #2563eb" : undefined,
        background: active ? "rgba(37, 99, 235, 0.08)" : undefined,
        transform: active ? "translateY(-2px)" : undefined,
        boxShadow: active ? "0 4px 12px rgba(37, 99, 235, 0.15)" : undefined,
        transition: "all 0.15s ease",
      }}
      onKeyDown={(event) => {
        if (
          onClick &&
          (event.key === "Enter" ||
          event.key === " ")
        ) {
          event.preventDefault();
          onClick();
        }
      }}
    >
      <span>{title}</span>

      <strong>{value}</strong>

      <small>
        {text}{onClick ? " →" : ""}
      </small>
    </div>
  );
}

function DeviceRow({
  device,
  actionLoading,
  highlighted,
  onAction,
}) {
  return (
    <tr
      className={
        highlighted ? "highlighted" : ""
      }
    >
      <td>
        <div className="device-primary">
          {device.hostname ||
            "Unknown Device"}
        </div>

        <div className="device-secondary">
          {device.mac_address}
        </div>
      </td>

      <td>
        {device.ip_address || "-"}
      </td>

      <td>
        <TypeBadge
          type={device.device_type}
        />
      </td>

      <td>
        <StatusBadge
          value={device.status}
        />
      </td>

      <td>
        <StatusBadge
          value={device.approval_status}
        />
      </td>

      <td>
        <StatusBadge
          value={
            device.access_decision ||
            "unknown"
          }
        />
      </td>

      <td>
        <EnforcementBadge
          value={
            device.enforcement_status
          }
        />
      </td>

      <td>
        <span className="vlan-badge">
          VLAN {device.vlan_id || "-"}
        </span>
      </td>

      <td>
        <div className="action-group">
          {device.approval_status ===
            "pending" && (
            <>
              <button
                className="approve-button"
                disabled={
                  actionLoading ===
                  `approve-${device.id}`
                }
                onClick={() =>
                  onAction(
                    device.id,
                    "approve"
                  )
                }
              >
                {actionLoading ===
                `approve-${device.id}`
                  ? "Approving..."
                  : "Approve"}
              </button>

              <button
                className="reject-button"
                disabled={
                  actionLoading ===
                  `reject-${device.id}`
                }
                onClick={() =>
                  onAction(
                    device.id,
                    "reject"
                  )
                }
              >
                {actionLoading ===
                `reject-${device.id}`
                  ? "Rejecting..."
                  : "Reject"}
              </button>
            </>
          )}

          <button
            className="secondary-button small"
            disabled={
              actionLoading ===
              `enforce-${device.id}`
            }
            onClick={() =>
              onAction(
                device.id,
                "enforce"
              )
            }
          >
            {actionLoading ===
            `enforce-${device.id}`
              ? "Enforcing..."
              : "Enforce"}
          </button>

          <button
            className="primary-button small"
            disabled={
              actionLoading ===
              `automate-vlan-${device.id}`
            }
            onClick={() =>
              onAction(
                device.id,
                "automate-vlan"
              )
            }
          >
            {actionLoading ===
            `automate-vlan-${device.id}`
              ? "Running..."
              : "Auto VLAN"}
          </button>
        </div>
      </td>
    </tr>
  );
}

function VLANCard({
  vlan,
  name,
  description,
  devices,
  selected,
  quarantine,
  onClick,
}) {
  return (
    <div
      className={[
        "vlan-card",
        selected
          ? "vlan-card-selected"
          : "",
        quarantine
          ? "quarantine"
          : "",
      ].join(" ")}
      onClick={onClick}
      role="button"
      tabIndex={0}
      onKeyDown={(event) => {
        if (
          event.key === "Enter" ||
          event.key === " "
        ) {
          event.preventDefault();
          onClick();
        }
      }}
    >
      <div className="vlan-card-top">
        <div className="vlan-number">
          VLAN {vlan}
        </div>

        <div>VIEW →</div>
      </div>

      <div className="vlan-name">
        {name}
      </div>

      <div className="vlan-description">
        {description}
      </div>

      <div className="vlan-count">
        {devices.length} device
        {devices.length === 1 ? "" : "s"}
      </div>

      {devices
        .slice(0, 4)
        .map((device) => (
          <div
            className="vlan-device"
            key={device.id}
          >
            <span>
              {device.hostname ||
                "Unknown"}
            </span>

            <span>
              {device.ip_address || "-"}
            </span>
          </div>
        ))}

      <div className="vlan-card-action">
        Show VLAN {vlan} devices →
      </div>
    </div>
  );
}

function PolicyRow({
  vlan,
  name,
  description,
  count,
  quarantine,
}) {
  return (
    <div
      className="vlan-policy-row"
      style={
        quarantine
          ? {
              borderBottomColor:
                "#422006",
            }
          : undefined
      }
    >
      <div className="vlan-policy-left">
        <div className="vlan-policy-number">
          {vlan}
        </div>

        <div>
          <div className="vlan-policy-name">
            {name}
          </div>

          <div className="vlan-policy-description">
            {description}
          </div>
        </div>
      </div>

      <div className="vlan-policy-count">
        {count}
      </div>
    </div>
  );
}

function ReportCard({
  title,
  value,
  description,
onClick,
}) {
  return (

   <div
  className="report-card"
  onClick={onClick}
  style={{
    cursor: onClick ? "pointer" : "default",
  }}
>  
 <div className="report-card-title">
        {title}
      </div>

      <div className="report-card-value">
        {value}
      </div>

      <div className="report-card-description">
        {description}
      </div>
    </div>
  );
}

function EventRow({ event }) {
  const type =
    event.event_type || "event";

  let dotClass = "event-dot";


if (
  type.includes("reject") ||
  type.includes("quarantine") ||
  type.includes("unrecognized")
) {
  dotClass += " warning";
}

  if (
    type.includes("approve") ||
    type.includes("allow")
  ) {
    dotClass += " success";
  }

  return (
    <div className="event-row">
      <span className={dotClass} />

      <div className="event-content">
        <div className="event-message">
          {event.message ||
            type}
        </div>

        <div className="event-meta">
          <span>{type}</span>

          {event.device_id && (
            <span>
              Device #{event.device_id}
            </span>
          )}

          {event.created_at && (
            <span>
              {event.created_at}
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

function AutomationField({
  label,
  value,
}) {
  return (
    <div className="automation-field">
      <span>{label}</span>

      <strong>
        {value || "-"}
      </strong>
    </div>
  );
}

function PipelineStep({
  number,
  title,
  status,
}) {
  return (
    <div className="pipeline-step">
      <div className="pipeline-number">
        {number}
      </div>

      <div className="pipeline-title-text">
        {title}
      </div>

      <div className="pipeline-status">
        {status}
      </div>
    </div>
  );
}

export default App;
