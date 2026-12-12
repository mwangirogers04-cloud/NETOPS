import React, { useEffect, useState } from "react";
import {
  Users,
  User,
  Crown,
  ShieldCheck,
  RefreshCw,
  Plus,
  Pencil,
  Trash2,
  KeyRound,
  Mail,
  Phone,
  Eye,
  EyeOff,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  X,
  Clock,
  Sparkles,
} from "lucide-react";

export default function UsersPage({ API_URL, currentUser, getAuthHeaders }) {
  const [usersList, setUsersList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [createdResult, setCreatedResult] = useState(null);
  const [actionNotice, setActionNotice] = useState("");
  const [copiedId, setCopiedId] = useState(null);
  const [actionLoadingId, setActionLoadingId] = useState(null);

  // Edit user state
  const [editingUser, setEditingUser] = useState(null);
  const [showEditModal, setShowEditModal] = useState(false);

  // Direct Admin/Developer Password Reset modal state
  const [resetTargetUser, setResetTargetUser] = useState(null);
  const [showResetModal, setShowResetModal] = useState(false);
  const [resetNewPassword, setResetNewPassword] = useState("");
  const [resetConfirmPassword, setResetConfirmPassword] = useState("");
  const [showResetPasswordText, setShowResetPasswordText] = useState(false);
  const [resetLoading, setResetLoading] = useState(false);
  const [resetError, setResetError] = useState("");
  const [editFormState, setEditFormState] = useState({
    username: "",
    email: "",
    phone_number: "",
    role: "user",
    is_active: true,
    is_verified: true,
  });
  const [editLoading, setEditLoading] = useState(false);
  const [editError, setEditError] = useState("");
  const [editFieldWarnings, setEditFieldWarnings] = useState({
    username: "",
    email: "",
    phone_number: "",
  });

  // Create user form state
  const isSuperAdmin =
    currentUser?.role === "super_admin" ||
    currentUser?.role === "developer" ||
    currentUser?.username?.toLowerCase() === "developer";
  const [formState, setFormState] = useState({
    username: "",
    email: "",
    phone_number: "",
    role: "user",
    password: "",
  });
  const [formLoading, setFormLoading] = useState(false);
  const [formError, setFormError] = useState("");
  const [showCreatePasswordText, setShowCreatePasswordText] = useState(false);
  const [createFieldWarnings, setCreateFieldWarnings] = useState({
    username: "",
    email: "",
    phone_number: "",
  });

  const containsPersonalInfo = (pwd = "", disallowed = []) => {
    if (!pwd) return false;
    const pwdLower = pwd.toLowerCase();
    for (const raw of disallowed) {
      if (!raw) continue;
      const term = String(raw).trim().toLowerCase();
      if (!term) continue;

      const checkTerms = new Set();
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

      for (const t of checkTerms) {
        if (pwdLower.includes(t)) {
          return true;
        }
      }
    }
    return false;
  };

  const validatePasswordComplexity = (pwd, disallowed = []) => {
    if (!pwd || pwd.length < 8) {
      return "Password must be at least 8 characters long and include at least one uppercase letter, one lowercase letter, one number, and one special character.";
    }
    if (!/[A-Z]/.test(pwd)) {
      return "Password must contain at least one uppercase letter (A-Z).";
    }
    if (!/[a-z]/.test(pwd)) {
      return "Password must contain at least one lowercase letter (a-z).";
    }
    if (!/[0-9]/.test(pwd)) {
      return "Password must contain at least one number (0-9).";
    }
    if (!/[^A-Za-z0-9\s]/.test(pwd)) {
      return "Password must contain at least one special character (e.g. @, #, $, %, !, &, *).";
    }
    if (containsPersonalInfo(pwd, disallowed)) {
      return "Password cannot contain your name or email address.";
    }
    return null;
  };

  const renderPasswordChecklist = (pwd, disallowed = []) => {
    const val = pwd || "";
    const hasPersonal = containsPersonalInfo(val, disallowed);
    const rules = [
      { label: "Min 8 characters", met: val.length >= 8 },
      { label: "1 Uppercase (A–Z)", met: /[A-Z]/.test(val) },
      { label: "1 Lowercase (a–z)", met: /[a-z]/.test(val) },
      { label: "1 Number (0–9)", met: /[0-9]/.test(val) },
      { label: "1 Special (@#$%!&*)", met: /[^A-Za-z0-9\s]/.test(val) },
      { label: "No name or email", met: val.length > 0 && !hasPersonal },
    ];
    return (
      <div
        style={{
          background: "#f8fafc",
          border: "1px solid #cbd5e1",
          borderRadius: "8px",
          padding: "8px 10px",
          marginTop: "6px",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "4px 10px",
          fontSize: "11px",
        }}
      >
        {rules.map((r) => (
          <div
            key={r.label}
            style={{
              display: "flex",
              alignItems: "center",
              gap: "5px",
              color: r.met ? "#059669" : "#64748b",
              fontWeight: r.met ? "700" : "500",
            }}
          >
            {r.met ? <Check size={12} color="#059669" /> : <span style={{ width: "6px", height: "6px", borderRadius: "50%", background: "#94a3b8", display: "inline-block" }} />}
            <span>{r.label}</span>
          </div>
        ))}
      </div>
    );
  };

  const recheckFieldAvailability = async (payload, excludeUserId = null) => {
    try {
      const res = await fetch(`${API_URL}/auth/check-availability`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...payload,
          exclude_user_id: excludeUserId,
        }),
      });
      if (!res.ok) return null;
      return await res.json();
    } catch (_) {
      return null;
    }
  };

  const loadUsers = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_URL}/users/`, {
        headers: getAuthHeaders(),
      });
      if (!res.ok) {
        throw new Error(`Failed to load users: ${res.status}`);
      }
      const data = await res.json();
      setUsersList(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error("Failed to load users:", err);
      setActionNotice("Could not load users: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const handleCreateUser = async (e) => {
    e.preventDefault();
    if (!formState.username.trim() || !formState.email.trim() || !formState.phone_number.trim() || !formState.password) {
      setFormError("All fields (Username, Email, Phone Number, Password) are required.");
      return;
    }
    const pwdErr = validatePasswordComplexity(formState.password, [formState.username, formState.email]);
    if (pwdErr) {
      setFormError(pwdErr);
      return;
    }

    setFormLoading(true);
    setFormError("");
    try {
      const checkData = await recheckFieldAvailability({
        username: formState.username.trim(),
        email: formState.email.trim(),
        phone_number: formState.phone_number.trim(),
      });
      if (checkData && !checkData.available) {
        setCreateFieldWarnings({
          username: checkData.conflicts?.username || "",
          email: checkData.conflicts?.email || "",
          phone_number: checkData.conflicts?.phone_number || "",
        });
        throw new Error(
          checkData.conflicts?.email ||
            checkData.conflicts?.phone_number ||
            checkData.conflicts?.username ||
            checkData.message
        );
      }

      const res = await fetch(`${API_URL}/users/`, {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(formState),
      });
      const data = await res.json();
      if (!res.ok) {
        const msg = data.detail || "Failed to create user account.";
        if (msg.toLowerCase().includes("email")) {
          setCreateFieldWarnings((prev) => ({ ...prev, email: msg }));
        } else if (msg.toLowerCase().includes("phone") || msg.toLowerCase().includes("number")) {
          setCreateFieldWarnings((prev) => ({ ...prev, phone_number: msg }));
        } else if (msg.toLowerCase().includes("username")) {
          setCreateFieldWarnings((prev) => ({ ...prev, username: msg }));
        }
        throw new Error(msg);
      }
      setCreatedResult(data);
      setFormState({
        username: "",
        email: "",
        phone_number: "",
        role: "user",
        password: "",
      });
      setCreateFieldWarnings({ username: "", email: "", phone_number: "" });
      await loadUsers();
    } catch (err) {
      setFormError(err.message || "Failed to create user.");
    } finally {
      setFormLoading(false);
    }
  };

  const handleResendActivation = async (user) => {
    setActionLoadingId(`resend-${user.id}`);
    try {
      const res = await fetch(`${API_URL}/users/${user.id}/resend-activation`, {
        method: "POST",
        headers: getAuthHeaders(),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to resend link.");
      setActionNotice(`Activation link dispatched to ${user.email}!`);
      await loadUsers();
      setTimeout(() => setActionNotice(""), 6000);
    } catch (err) {
      alert("Failed to resend activation link: " + err.message);
    } finally {
      setActionLoadingId(null);
    }
  };

  const handleDeleteUser = async (user) => {
    if (!isSuperAdmin) {
      alert("Permission Denied: Only Super Administrators can delete user accounts.");
      return;
    }
    if (user.id === currentUser?.id) {
      alert("You cannot delete your own logged-in account.");
      return;
    }
    if (user.role === "super_admin") {
      alert("Super Administrator accounts cannot be deleted.");
      return;
    }
    if (!window.confirm(`Are you sure you want to permanently delete user account '${user.username}'?`)) {
      return;
    }

    setActionLoadingId(`delete-${user.id}`);
    try {
      const res = await fetch(`${API_URL}/users/${user.id}`, {
        method: "DELETE",
        headers: getAuthHeaders(),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to delete user.");
      setActionNotice(`User '${user.username}' has been deleted.`);
      await loadUsers();
      setTimeout(() => setActionNotice(""), 6000);
    } catch (err) {
      alert("Failed to delete user: " + err.message);
    } finally {
      setActionLoadingId(null);
    }
  };

  const handleOpenEdit = (user) => {
    if (user.role === "super_admin" && !isSuperAdmin) {
      alert("Permission Denied: Only Developers (Super Administrators) can edit Developer accounts. Administrators cannot modify Developer accounts.");
      return;
    }
    setEditingUser(user);
    setEditFormState({
      username: user.username || "",
      email: user.email || "",
      phone_number: user.phone_number || "",
      role: user.role || "user",
      is_active: user.is_active ?? true,
      is_verified: user.is_verified ?? false,
    });
    setEditError("");
    setEditFieldWarnings({ username: "", email: "", phone_number: "" });
    setShowEditModal(true);
  };

  const handleUpdateUser = async (e) => {
    e.preventDefault();
    if (!editingUser) return;
    if (!editFormState.username.trim() || !editFormState.email.trim() || !editFormState.phone_number.trim()) {
      setEditError("Username, Email, and Phone Number cannot be blank.");
      return;
    }

    setEditLoading(true);
    setEditError("");

    const payload = {
      username: editFormState.username.trim(),
      email: editFormState.email.trim(),
      phone_number: editFormState.phone_number.trim(),
      role: editFormState.role,
      is_active: editFormState.is_active,
      is_verified: editFormState.is_verified,
    };

    try {
      const checkData = await recheckFieldAvailability(
        {
          username: payload.username,
          email: payload.email,
          phone_number: payload.phone_number,
        },
        editingUser.id
      );
      if (checkData && !checkData.available) {
        setEditFieldWarnings({
          username: checkData.conflicts?.username || "",
          email: checkData.conflicts?.email || "",
          phone_number: checkData.conflicts?.phone_number || "",
        });
        throw new Error(
          checkData.conflicts?.email ||
            checkData.conflicts?.phone_number ||
            checkData.conflicts?.username ||
            checkData.message
        );
      }

      const res = await fetch(`${API_URL}/users/${editingUser.id}`, {
        method: "PATCH",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        const msg = data.detail || "Failed to update user.";
        if (msg.toLowerCase().includes("email")) {
          setEditFieldWarnings((prev) => ({ ...prev, email: msg }));
        } else if (msg.toLowerCase().includes("phone") || msg.toLowerCase().includes("number")) {
          setEditFieldWarnings((prev) => ({ ...prev, phone_number: msg }));
        } else if (msg.toLowerCase().includes("username")) {
          setEditFieldWarnings((prev) => ({ ...prev, username: msg }));
        }
        throw new Error(msg);
      }
      setShowEditModal(false);
      setEditingUser(null);
      setActionNotice(`User '${data.user?.username || editFormState.username}' updated successfully!`);
      await loadUsers();

      if (editingUser.id === currentUser?.id) {
        try {
          const currentStored = JSON.parse(localStorage.getItem("netops_user") || "{}");
          const updatedStored = { ...currentStored, ...data.user };
          localStorage.setItem("netops_user", JSON.stringify(updatedStored));
        } catch (_) {}
      }

      setTimeout(() => setActionNotice(""), 6000);
    } catch (err) {
      setEditError(err.message || "Failed to update user.");
    } finally {
      setEditLoading(false);
    }
  };

  const handleCopyLink = (link, id) => {
    if (!link) return;
    navigator.clipboard.writeText(link).then(() => {
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 3000);
    });
  };

  // User counts
  const totalUsers = usersList.length;
  const superAdmins = usersList.filter((u) => u.role === "super_admin").length;
  const admins = usersList.filter((u) => u.role === "admin").length;
  const normalUsers = usersList.filter((u) => u.role === "user").length;

  return (
    <div className="page users-page-root">
      <style>{`
        .users-page-root {
          padding: 24px;
        }
        .users-stats-grid {
          display: grid;
          grid-template-columns: repeat(4, 1fr);
          gap: 16px;
          margin-bottom: 24px;
        }
        @media (max-width: 900px) {
          .users-stats-grid {
            grid-template-columns: repeat(2, 1fr);
          }
        }
        .user-stat-card {
          position: relative;
          overflow: hidden;
          background: var(--bg-surface);
          border: 1px solid var(--border);
          border-radius: 14px;
          padding: 16px 20px;
          display: flex;
          align-items: center;
          gap: 14px;
          box-shadow: var(--shadow-sm);
          transition: transform 0.16s ease, box-shadow 0.16s ease, border-color 0.16s ease;
        }
        .user-stat-card:hover {
          transform: translateY(-2px);
          box-shadow: var(--shadow-md);
          border-color: var(--accent-border);
        }
        .user-stat-icon {
          width: 44px;
          height: 44px;
          border-radius: 11px;
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 20px;
        }
        .user-stat-icon.blue { background: var(--accent-soft); color: var(--accent-text); }
        .user-stat-icon.gold { background: rgba(245, 158, 11, 0.16); color: #d97706; }
        .user-stat-icon.green { background: rgba(16, 185, 129, 0.16); color: #059669; }
        .user-stat-icon.slate { background: var(--bg-subtle); color: var(--text-secondary); }
        [data-theme="dark"] .user-stat-icon.gold { color: #fbbf24; }
        [data-theme="dark"] .user-stat-icon.green { color: #34d399; }
        .user-stat-val {
          font-family: var(--font-display);
          font-variant-numeric: tabular-nums;
          font-size: 26px;
          font-weight: 800;
          color: var(--text-primary);
          line-height: 1;
        }
        .user-stat-label {
          font-size: 11.5px;
          color: var(--text-muted);
          margin-top: 5px;
          text-transform: uppercase;
          letter-spacing: 0.06em;
          font-weight: 700;
        }
        .user-avatar-circle {
          width: 34px;
          height: 34px;
          border-radius: 50%;
          background: var(--brand-gradient);
          color: #ffffff;
          font-family: var(--font-display);
          font-size: 13px;
          font-weight: 700;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          text-transform: uppercase;
        }
        .user-table-cell-primary {
          font-weight: 700;
          color: var(--text-primary);
          font-size: 14px;
        }
        .user-table-cell-sub {
          font-size: 12px;
          color: var(--text-muted);
        }
        .role-chip {
          display: inline-flex;
          align-items: center;
          gap: 5px;
          padding: 3px 9px;
          border-radius: 999px;
          font-size: 10.5px;
          font-weight: 700;
          text-transform: uppercase;
          letter-spacing: 0.05em;
        }
        .role-chip.super_admin {
          background: rgba(245, 158, 11, 0.16);
          color: var(--role-superadmin);
          border: 1px solid rgba(245, 158, 11, 0.4);
        }
        .role-chip.admin {
          background: var(--accent-soft);
          color: var(--accent-text);
          border: 1px solid var(--accent-border);
        }
        .role-chip.user {
          background: var(--bg-subtle);
          color: var(--text-secondary);
          border: 1px solid var(--border-strong);
        }
        .modal-overlay {
          position: fixed;
          inset: 0;
          background: rgba(15, 23, 42, 0.52);
          backdrop-filter: blur(5px);
          display: flex;
          align-items: center;
          justify-content: center;
          z-index: 9999;
          padding: 20px;
        }
        .user-modal-box {
          background: var(--bg-surface);
          border: 1px solid var(--border-strong);
          border-radius: 16px;
          padding: 28px;
          width: 100%;
          max-width: 520px;
          box-shadow: var(--shadow-lg);
        }
        .login-input {
          width: 100%;
          background: var(--input-bg);
          border: 1px solid var(--border-strong);
          border-radius: 9px;
          padding: 10px 12px;
          color: var(--text-primary);
          font-size: 13px;
          outline: none;
          box-sizing: border-box;
        }
        .login-input:focus {
          border-color: var(--accent);
          background: var(--bg-surface);
          box-shadow: 0 0 0 3px var(--accent-soft);
        }
        .copy-pill-btn {
          background: var(--accent-soft);
          border: 1px solid var(--accent-border);
          color: var(--accent-text);
          padding: 4px 8px;
          border-radius: 6px;
          font-family: var(--font-mono);
          font-size: 11px;
          cursor: pointer;
          transition: all 0.2s;
        }
        .copy-pill-btn:hover {
          background: #2563eb;
          color: #ffffff;
        }
      `}</style>

      {/* HEADER */}
      <div className="page-header" style={{ marginBottom: "20px", display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <div className="page-title" style={{ fontSize: "22px", fontWeight: "800", color: "#0f172a" }}>
            User Management & RBAC Access
          </div>
          <div className="page-description" style={{ color: "#475569", fontSize: "13px", marginTop: "4px" }}>
            Super Administrators and Administrators can manage console users, assign permissions, and grant direct system access.
          </div>
        </div>

        <button
          className="primary-button"
          type="button"
          onClick={() => {
            setShowCreateModal(true);
            setCreatedResult(null);
            setFormError("");
          }}
          style={{ display: "flex", alignItems: "center", gap: "8px", padding: "10px 18px", fontWeight: "700" }}
        >
          <Plus size={16} />
          <span>Create New User</span>
        </button>
      </div>

      {/* ACTION NOTICE */}
      {actionNotice && (
        <div style={{ background: "rgba(16, 185, 129, 0.15)", border: "1px solid rgba(16, 185, 129, 0.4)", color: "#6ee7b7", padding: "10px 16px", borderRadius: "8px", marginBottom: "20px", fontSize: "13px" }}>
          {actionNotice}
        </div>
      )}

      {/* STATS SUMMARY */}
      <div className="users-stats-grid">
        <div className="user-stat-card">
          <div className="user-stat-icon blue" style={{ display: "inline-flex", alignItems: "center", justifyContent: "center" }}><Users size={22} /></div>
          <div>
            <div className="user-stat-val">{totalUsers}</div>
            <div className="user-stat-label">Total Users</div>
          </div>
        </div>

        <div className="user-stat-card">
          <div className="user-stat-icon gold" style={{ display: "inline-flex", alignItems: "center", justifyContent: "center" }}><Crown size={22} /></div>
          <div>
            <div className="user-stat-val">{superAdmins}</div>
            <div className="user-stat-label">Super Admin (Dev)</div>
          </div>
        </div>

        <div className="user-stat-card">
          <div className="user-stat-icon green" style={{ display: "inline-flex", alignItems: "center", justifyContent: "center" }}><ShieldCheck size={22} /></div>
          <div>
            <div className="user-stat-val">{admins}</div>
            <div className="user-stat-label">Administrators</div>
          </div>
        </div>

        <div className="user-stat-card">
          <div className="user-stat-icon slate" style={{ display: "inline-flex", alignItems: "center", justifyContent: "center" }}><User size={22} /></div>
          <div>
            <div className="user-stat-val">{normalUsers}</div>
            <div className="user-stat-label">Standard Users</div>
          </div>
        </div>
      </div>

      {/* USERS TABLE */}
      <div className="panel">
        <div className="panel-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
          <div>
            <div className="panel-title" style={{ fontSize: "16px", fontWeight: "700" }}>Console Accounts</div>
            <div className="panel-subtitle" style={{ fontSize: "12px", color: "#94a3b8" }}>
              Active and pending accounts registered in NETOPS.
            </div>
          </div>
          <button
            className="secondary-button small"
            type="button"
            onClick={loadUsers}
            disabled={loading}
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            {loading ? "Refreshing..." : <><RefreshCw size={13} /> Refresh</>}
          </button>
        </div>

        <div className="table-responsive">
          <table className="data-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Contact Details</th>
                <th>Role & Privileges</th>
                <th>Password Expiry (3 Mo)</th>
                <th>Status</th>
                <th>Created</th>
                <th style={{ textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {usersList.length === 0 ? (
                <tr>
                  <td colSpan="7" style={{ textAlign: "center", padding: "28px", color: "#64748b" }}>
                    {loading ? "Loading users..." : "No users found."}
                  </td>
                </tr>
              ) : (
                usersList.map((u) => {
                  const initials = (u.username || "U").slice(0, 2).toUpperCase();
                  const isCurrent = u.id === currentUser?.id;
                  return (
                    <tr key={u.id}>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <div className="user-avatar-circle">{initials}</div>
                          <div>
                            <div className="user-table-cell-primary">
                              {u.username} {isCurrent && <span style={{ fontSize: "10px", color: "#2563eb" }}>(You)</span>}
                            </div>
                            <div className="user-table-cell-sub">ID: #{u.id}</div>
                          </div>
                        </div>
                      </td>

                      <td>
                        <div style={{ fontSize: "13px", color: "#0f172a", fontWeight: "600", display: "flex", alignItems: "center", gap: "6px" }}>
                          <Mail size={13} style={{ color: "#2563eb", flexShrink: 0 }} /> {u.email}
                        </div>
                        <div style={{ fontSize: "12px", color: "#475569", display: "flex", alignItems: "center", gap: "6px", marginTop: "2px" }}>
                          <Phone size={12} style={{ color: "#64748b", flexShrink: 0 }} /> {u.phone_number || "No phone"}
                        </div>
                      </td>

                      <td>
                        {u.role === "super_admin" && (
                          <span className="role-chip super_admin" style={{ display: "inline-flex", alignItems: "center", gap: "5px" }}>
                            <Crown size={13} /> Developer (Super Admin)
                          </span>
                        )}
                        {u.role === "admin" && (
                          <span className="role-chip admin" style={{ display: "inline-flex", alignItems: "center", gap: "5px" }}>
                            <ShieldCheck size={13} /> Administrator
                          </span>
                        )}
                        {u.role === "user" && (
                          <span className="role-chip user" style={{ display: "inline-flex", alignItems: "center", gap: "5px" }}>
                            <User size={13} /> Standard User
                          </span>
                        )}
                      </td>

                      <td>
                        {u.role === "super_admin" ? (
                          <span
                            style={{
                              background: "#ecfdf5",
                              color: "#065f46",
                              border: "1px solid #a7f3d0",
                              padding: "3px 8px",
                              borderRadius: "6px",
                              fontSize: "11px",
                              fontWeight: "700",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                          >
                            <Crown size={12} /> Never Expires
                          </span>
                        ) : u.password_expiry?.is_expired ? (
                          <span
                            style={{
                              background: "#fef2f2",
                              color: "#991b1b",
                              border: "1px solid #fecaca",
                              padding: "3px 8px",
                              borderRadius: "6px",
                              fontSize: "11px",
                              fontWeight: "700",
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "4px",
                            }}
                          >
                            <AlertTriangle size={12} /> Expired (3 Months)
                          </span>
                        ) : (
                          <div>
                            <span
                              style={{
                                background: "#eff6ff",
                                color: "#1e40af",
                                border: "1px solid #bfdbfe",
                                padding: "3px 8px",
                                borderRadius: "6px",
                                fontSize: "11px",
                                fontWeight: "600",
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "4px",
                              }}
                            >
                              <Clock size={12} /> {u.password_expiry?.days_remaining ?? 90}d remaining
                            </span>
                          </div>
                        )}
                      </td>

                      <td>
                        {u.is_active ? (
                          <span className="status-badge online" style={{ fontSize: "10px", display: "inline-flex", alignItems: "center", gap: "4px" }}>
                            <CheckCircle2 size={11} /> Active
                          </span>
                        ) : (
                          <span className="status-badge offline" style={{ fontSize: "10px", display: "inline-flex", alignItems: "center", gap: "4px" }}>
                            <XCircle size={11} /> Deactivated
                          </span>
                        )}
                      </td>

                      <td>
                        <div style={{ fontSize: "12px", color: "#334155" }}>
                          {u.created_at ? new Date(u.created_at).toLocaleDateString() : "—"}
                        </div>
                        {u.created_by && (
                          <div style={{ fontSize: "11px", color: "#2563eb", fontWeight: 600 }}>
                            by {u.created_by}
                          </div>
                        )}
                      </td>

                      <td style={{ textAlign: "right" }}>
                        <div style={{ display: "flex", justifyContent: "flex-end", gap: "6px", flexWrap: "wrap" }}>
                          {/* EDIT USER */}
                          <button
                            type="button"
                            className="secondary-button small"
                            onClick={() => handleOpenEdit(u)}
                            disabled={!isCurrent && (u.role === "admin" || u.role === "super_admin") && !isSuperAdmin}
                            title={
                              !isCurrent && (u.role === "admin" || u.role === "super_admin") && !isSuperAdmin
                                ? "Only Super Admin can edit Admin accounts"
                                : "Edit user profile, role, status & credentials"
                            }
                            style={{ borderColor: "#3b82f6", color: "#2563eb", display: "inline-flex", alignItems: "center", gap: "4px" }}
                          >
                            <Pencil size={12} /> Edit
                          </button>

                          {/* DIRECT PASSWORD RESET (NO OTP) */}
                          <button
                            type="button"
                            className="secondary-button small"
                            onClick={() => {
                              setResetTargetUser(u);
                              setResetNewPassword("");
                              setResetConfirmPassword("");
                              setResetError("");
                              setShowResetModal(true);
                            }}
                            disabled={(u.role === "admin" || u.role === "super_admin") && !isSuperAdmin}
                            title={
                              (u.role === "admin" || u.role === "super_admin") && !isSuperAdmin
                                ? "Only Developer (Super Admin) can reset an Administrator or Developer password"
                                : "Directly reset this user's password without sending an OTP"
                            }
                            style={{ borderColor: "#6366f1", color: "#4f46e5", fontWeight: "700", display: "inline-flex", alignItems: "center", gap: "4px" }}
                          >
                            <KeyRound size={12} /> Reset Password
                          </button>

                          {/* DELETE USER */}
                          {isSuperAdmin && !isCurrent && u.role !== "super_admin" && (
                            <button
                              type="button"
                              className="secondary-button small"
                              style={{ color: "#f87171", borderColor: "#7f1d1d", display: "inline-flex", alignItems: "center", gap: "4px" }}
                              onClick={() => handleDeleteUser(u)}
                              disabled={actionLoadingId === `delete-${u.id}`}
                              title="Delete user"
                            >
                              {actionLoadingId === `delete-${u.id}` ? "..." : <><Trash2 size={12} /> Delete</>}
                            </button>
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

      {/* CREATE USER MODAL */}
      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div className="user-modal-box" onClick={(e) => e.stopPropagation()}>
            {createdResult ? (
              /* SUCCESS STATE */
              <div>
                <div style={{ textAlign: "center", marginBottom: "16px" }}>
                  <div style={{ marginBottom: "8px", display: "flex", justifyContent: "center" }}><Sparkles size={40} color="#eab308" /></div>
                  <div style={{ fontSize: "18px", fontWeight: "800", color: "#0f172a" }}>
                    User Account Created!
                  </div>
                  <div style={{ fontSize: "13px", color: "#475569", marginTop: "4px" }}>
                    Account for <strong>{createdResult.user?.username || createdResult.user?.email}</strong> is active and ready.
                  </div>
                </div>

                <div style={{ background: "#f8fafc", border: "1px solid #cbd5e1", borderRadius: "8px", padding: "14px", marginBottom: "18px" }}>
                  <div style={{ fontSize: "13px", color: "#0f172a", marginBottom: "6px" }}>
                    <strong>Username:</strong> {createdResult.user?.username}
                  </div>
                  <div style={{ fontSize: "13px", color: "#0f172a", marginBottom: "6px" }}>
                    <strong>Email:</strong> {createdResult.user?.email}
                  </div>
                  <div style={{ fontSize: "13px", color: "#0f172a", marginBottom: "6px" }}>
                    <strong>Role:</strong> {createdResult.user?.role}
                  </div>
                  <div style={{ fontSize: "12px", color: "#059669", fontWeight: "600", marginTop: "8px", display: "flex", alignItems: "center", gap: "5px" }}>
                    <CheckCircle2 size={14} /> Direct access granted. The user can sign in immediately at the login page using the credentials you configured.
                  </div>
                </div>

                <button
                  type="button"
                  className="primary-button"
                  style={{ width: "100%" }}
                  onClick={() => {
                    setShowCreateModal(false);
                    setCreatedResult(null);
                  }}
                >
                  Done
                </button>
              </div>
            ) : (
              /* FORM STATE */
              <form onSubmit={handleCreateUser}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
                  <div>
                    <div style={{ fontSize: "18px", fontWeight: "800", color: "#0f172a" }}>
                      Create New Account
                    </div>
                    <div style={{ fontSize: "12px", color: "#475569", marginTop: "2px" }}>
                      The user will be given direct access to sign in immediately using their credentials.
                    </div>
                  </div>
                  <button
                    type="button"
                    style={{ background: "none", border: "none", color: "#64748b", cursor: "pointer", display: "flex", alignItems: "center" }}
                    onClick={() => setShowCreateModal(false)}
                  >
                    <X size={18} />
                  </button>
                </div>

                {formError && (
                  <div style={{ background: "#fef2f2", border: "1px solid #fca5a5", color: "#991b1b", padding: "10px 12px", borderRadius: "8px", fontSize: "12px", marginBottom: "14px" }}>
                    {formError}
                  </div>
                )}

                <div className="form-group" style={{ marginBottom: "14px" }}>
                  <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                    Username *
                  </label>
                  <input
                    type="text"
                    className="login-input"
                    placeholder="e.g. jdoe"
                    value={formState.username}
                    onChange={(e) => {
                      setFormState({ ...formState, username: e.target.value });
                      if (createFieldWarnings.username) setCreateFieldWarnings((prev) => ({ ...prev, username: "" }));
                    }}
                    onBlur={async () => {
                      if (!formState.username.trim()) return;
                      const data = await recheckFieldAvailability({ username: formState.username.trim() });
                      if (data) setCreateFieldWarnings((prev) => ({ ...prev, username: data.conflicts?.username || "" }));
                    }}
                    disabled={formLoading}
                    required
                  />
                  {createFieldWarnings.username && (
                    <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "600", marginTop: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                      <AlertTriangle size={12} /> {createFieldWarnings.username}
                    </div>
                  )}
                </div>

                <div className="form-group" style={{ marginBottom: "14px" }}>
                  <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                    Email Address *
                  </label>
                  <input
                    type="email"
                    className="login-input"
                    placeholder="e.g. user@domain.com"
                    value={formState.email}
                    onChange={(e) => {
                      setFormState({ ...formState, email: e.target.value });
                      if (createFieldWarnings.email) setCreateFieldWarnings((prev) => ({ ...prev, email: "" }));
                    }}
                    onBlur={async () => {
                      if (!formState.email.trim()) return;
                      const data = await recheckFieldAvailability({ email: formState.email.trim() });
                      if (data) setCreateFieldWarnings((prev) => ({ ...prev, email: data.conflicts?.email || "" }));
                    }}
                    disabled={formLoading}
                    required
                  />
                  {createFieldWarnings.email && (
                    <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "600", marginTop: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                      <AlertTriangle size={12} /> {createFieldWarnings.email}
                    </div>
                  )}
                </div>

                <div className="form-group" style={{ marginBottom: "14px" }}>
                  <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                    Phone Number (For Password Reset OTP) *
                  </label>
                  <input
                    type="tel"
                    className="login-input"
                    placeholder="e.g. +254712345678"
                    value={formState.phone_number}
                    onChange={(e) => {
                      setFormState({ ...formState, phone_number: e.target.value });
                      if (createFieldWarnings.phone_number) setCreateFieldWarnings((prev) => ({ ...prev, phone_number: "" }));
                    }}
                    onBlur={async () => {
                      if (!formState.phone_number.trim()) return;
                      const data = await recheckFieldAvailability({ phone_number: formState.phone_number.trim() });
                      if (data) setCreateFieldWarnings((prev) => ({ ...prev, phone_number: data.conflicts?.phone_number || "" }));
                    }}
                    disabled={formLoading}
                    required
                  />
                  {createFieldWarnings.phone_number && (
                    <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "600", marginTop: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                      <AlertTriangle size={12} /> {createFieldWarnings.phone_number}
                    </div>
                  )}
                </div>

                <div className="form-group" style={{ marginBottom: "14px" }}>
                  <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                    Role & Permissions *
                  </label>
                  <select
                    className="login-input"
                    value={formState.role}
                    onChange={(e) => setFormState({ ...formState, role: e.target.value })}
                    disabled={formLoading}
                  >
                    <option value="user">Standard User (Read-Only Monitoring)</option>
                    <option value="admin">Administrator (LAN Ops & User Management)</option>
                    {isSuperAdmin && (
                      <option value="super_admin">Developer (Super Admin)</option>
                    )}
                  </select>
                </div>

                <div className="form-group" style={{ marginBottom: "20px" }}>
                  <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                    Initial Password (min 8 chars, 1 uppercase, 1 lowercase, 1 special) *
                  </label>
                  <div style={{ position: "relative" }}>
                    <input
                      type={showCreatePasswordText ? "text" : "password"}
                      className="login-input"
                      placeholder="e.g. InitialPass@123"
                      value={formState.password}
                      onChange={(e) => setFormState({ ...formState, password: e.target.value })}
                      disabled={formLoading}
                      required
                    />
                    <button
                      type="button"
                      onClick={() => setShowCreatePasswordText(!showCreatePasswordText)}
                      style={{ position: "absolute", right: "10px", top: "50%", transform: "translateY(-50%)", background: "none", border: "none", cursor: "pointer", display: "flex", alignItems: "center", color: "#64748b" }}
                      title={showCreatePasswordText ? "Hide password" : "Show password"}
                    >
                      {showCreatePasswordText ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                  {renderPasswordChecklist(formState.password, [formState.username, formState.email])}
                </div>

                <div style={{ display: "flex", gap: "10px", justifyContent: "flex-end" }}>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() => setShowCreateModal(false)}
                    disabled={formLoading}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="primary-button"
                    disabled={formLoading}
                  >
                    {formLoading ? "Creating..." : "Create User"}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* EDIT USER MODAL */}
      {showEditModal && editingUser && (
        <div className="modal-overlay" onClick={() => setShowEditModal(false)}>
          <div className="user-modal-box" onClick={(e) => e.stopPropagation()}>
            <form onSubmit={handleUpdateUser}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
                <div>
                  <div style={{ fontSize: "18px", fontWeight: "800", color: "#0f172a" }}>
                    Edit User: {editingUser.username}
                  </div>
                  <div style={{ fontSize: "12px", color: "#475569", marginTop: "2px" }}>
                    Update profile information, roles, and status for account #{editingUser.id}.
                  </div>
                </div>
                <button
                  type="button"
                  style={{ background: "none", border: "none", color: "#64748b", cursor: "pointer", display: "flex", alignItems: "center" }}
                  onClick={() => setShowEditModal(false)}
                >
                  <X size={18} />
                </button>
              </div>

              {editError && (
                <div style={{ background: "#fef2f2", border: "1px solid #fca5a5", color: "#991b1b", padding: "10px 12px", borderRadius: "8px", fontSize: "12px", marginBottom: "14px" }}>
                  {editError}
                </div>
              )}

              <div className="form-group" style={{ marginBottom: "14px" }}>
                <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                  Username *
                </label>
                <input
                  type="text"
                  className="login-input"
                  value={editFormState.username}
                  onChange={(e) => {
                    setEditFormState({ ...editFormState, username: e.target.value });
                    if (editFieldWarnings.username) setEditFieldWarnings((prev) => ({ ...prev, username: "" }));
                  }}
                  onBlur={async () => {
                    if (!editFormState.username.trim()) return;
                    const data = await recheckFieldAvailability({ username: editFormState.username.trim() }, editingUser.id);
                    if (data) setEditFieldWarnings((prev) => ({ ...prev, username: data.conflicts?.username || "" }));
                  }}
                  disabled={editLoading}
                  required
                />
                {editFieldWarnings.username && (
                  <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "600", marginTop: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                    <AlertTriangle size={12} /> {editFieldWarnings.username}
                  </div>
                )}
              </div>

              <div className="form-group" style={{ marginBottom: "14px" }}>
                <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#cbd5e1", display: "block", marginBottom: "4px" }}>
                  Email Address *
                </label>
                <input
                  type="email"
                  className="login-input"
                  value={editFormState.email}
                  onChange={(e) => {
                    setEditFormState({ ...editFormState, email: e.target.value });
                    if (editFieldWarnings.email) setEditFieldWarnings((prev) => ({ ...prev, email: "" }));
                  }}
                  onBlur={async () => {
                    if (!editFormState.email.trim()) return;
                    const data = await recheckFieldAvailability({ email: editFormState.email.trim() }, editingUser.id);
                    if (data) setEditFieldWarnings((prev) => ({ ...prev, email: data.conflicts?.email || "" }));
                  }}
                  disabled={editLoading}
                  required
                />
                {editFieldWarnings.email && (
                  <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "600", marginTop: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                    <AlertTriangle size={12} /> {editFieldWarnings.email}
                  </div>
                )}
              </div>

              <div className="form-group" style={{ marginBottom: "14px" }}>
                <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#cbd5e1", display: "block", marginBottom: "4px" }}>
                  Phone Number *
                </label>
                <input
                  type="tel"
                  className="login-input"
                  value={editFormState.phone_number}
                  onChange={(e) => {
                    setEditFormState({ ...editFormState, phone_number: e.target.value });
                    if (editFieldWarnings.phone_number) setEditFieldWarnings((prev) => ({ ...prev, phone_number: "" }));
                  }}
                  onBlur={async () => {
                    if (!editFormState.phone_number.trim()) return;
                    const data = await recheckFieldAvailability({ phone_number: editFormState.phone_number.trim() }, editingUser.id);
                    if (data) setEditFieldWarnings((prev) => ({ ...prev, phone_number: data.conflicts?.phone_number || "" }));
                  }}
                  disabled={editLoading}
                  required
                />
                {editFieldWarnings.phone_number && (
                  <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "600", marginTop: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                    <AlertTriangle size={12} /> {editFieldWarnings.phone_number}
                  </div>
                )}
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px", marginBottom: "14px" }}>
                <div className="form-group">
                  <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                    Role & Permissions
                  </label>
                  {isSuperAdmin ? (
                    <select
                      className="login-input"
                      value={editFormState.role}
                      onChange={(e) => setEditFormState({ ...editFormState, role: e.target.value })}
                      disabled={editLoading}
                    >
                      <option value="user">Standard User</option>
                      <option value="admin">Administrator</option>
                      <option value="super_admin">Developer (Super Admin)</option>
                    </select>
                  ) : (
                    <select
                      className="login-input"
                      value={editFormState.role}
                      onChange={(e) => setEditFormState({ ...editFormState, role: e.target.value })}
                      disabled={editLoading}
                    >
                      <option value="user">Standard User</option>
                      <option value="admin">Administrator</option>
                    </select>
                  )}
                </div>

                <div className="form-group">
                  <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                    Account Status
                  </label>
                  <select
                    className="login-input"
                    value={editFormState.is_active ? "active" : "inactive"}
                    onChange={(e) => setEditFormState({ ...editFormState, is_active: e.target.value === "active" })}
                    disabled={editLoading}
                  >
                    <option value="active">Active (Enabled)</option>
                    <option value="inactive">Deactivated (Blocked)</option>
                  </select>
                </div>
              </div>

              <div style={{ display: "flex", gap: "10px", justifyContent: "flex-end", marginTop: "20px" }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => setShowEditModal(false)}
                  disabled={editLoading}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="primary-button"
                  disabled={editLoading}
                >
                  {editLoading ? "Saving Changes..." : "Save Changes"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* DIRECT PASSWORD RESET MODAL (NO OTP) */}
      {showResetModal && resetTargetUser && (
        <div className="modal-overlay" onClick={() => setShowResetModal(false)}>
          <div className="user-modal-box" onClick={(e) => e.stopPropagation()}>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setResetError("");
                if (resetTargetUser.role === "super_admin" && !isSuperAdmin) {
                  setResetError("Access denied: An Administrator cannot reset the password for the Developer (Super Administrator) account.");
                  return;
                }
                const pwdErr = validatePasswordComplexity(resetNewPassword, [resetTargetUser.username, resetTargetUser.email]);
                if (pwdErr) {
                  setResetError(pwdErr);
                  return;
                }
                if (resetNewPassword !== resetConfirmPassword) {
                  setResetError("New passwords do not match.");
                  return;
                }
                setResetLoading(true);
                try {
                  const res = await fetch(`${API_URL}/auth/admin-reset-password`, {
                    method: "POST",
                    headers: getAuthHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({
                      target_identifier: resetTargetUser.username,
                      new_password: resetNewPassword,
                    }),
                  });
                  const data = await res.json();
                  if (!res.ok) {
                    const errMsg =
                      typeof data.detail === "string"
                        ? data.detail
                        : Array.isArray(data.detail)
                        ? data.detail.map((d) => d.msg || JSON.stringify(d)).join(", ")
                        : "Failed to reset user password.";
                    throw new Error(errMsg);
                  }
                  setShowResetModal(false);
                  setActionNotice(
                    data.message ||
                      `Password for '${resetTargetUser.username}' directly reset without OTP.`
                  );
                  await loadUsers();
                } catch (err) {
                  setResetError(err.message || "Failed to reset password.");
                } finally {
                  setResetLoading(false);
                }
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
                <div>
                  <div style={{ fontSize: "18px", fontWeight: "800", color: "#0f172a", display: "flex", alignItems: "center", gap: "8px" }}>
                    <KeyRound size={20} color="#2563eb" />
                    <span>Direct Password Reset: {resetTargetUser.username}</span>
                  </div>
                  <div style={{ fontSize: "12px", color: "#475569", marginTop: "2px" }}>
                    Immediately set a new password for <strong>{resetTargetUser.username}</strong> ({resetTargetUser.email}) using your {isSuperAdmin ? "Developer (Super Admin)" : "Administrator"} privileges — no Email or SMS OTP required.
                  </div>
                </div>
                <button
                  type="button"
                  style={{ background: "none", border: "none", color: "#64748b", cursor: "pointer", display: "flex", alignItems: "center" }}
                  onClick={() => setShowResetModal(false)}
                >
                  <X size={18} />
                </button>
              </div>

              {resetError && (
                <div style={{ background: "#fef2f2", border: "1px solid #fca5a5", color: "#991b1b", padding: "10px 12px", borderRadius: "8px", fontSize: "12px", marginBottom: "14px" }}>
                  {resetError}
                </div>
              )}

              <div className="form-group" style={{ marginBottom: "14px" }}>
                <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                  New Password (min 8 chars, 1 uppercase, 1 lowercase, 1 special) *
                </label>
                <div style={{ position: "relative" }}>
                  <input
                    type={showResetPasswordText ? "text" : "password"}
                    className="login-input"
                    placeholder="e.g. SecurePass@123"
                    value={resetNewPassword}
                    onChange={(e) => setResetNewPassword(e.target.value)}
                    disabled={resetLoading}
                    required
                    autoFocus
                  />
                  <button
                    type="button"
                    onClick={() => setShowResetPasswordText(!showResetPasswordText)}
                    style={{ position: "absolute", right: "10px", top: "50%", transform: "translateY(-50%)", background: "none", border: "none", cursor: "pointer", display: "flex", alignItems: "center", color: "#64748b" }}
                  >
                    {showResetPasswordText ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
                {renderPasswordChecklist(resetNewPassword, [resetTargetUser.username, resetTargetUser.email])}
              </div>

              <div className="form-group" style={{ marginBottom: "20px" }}>
                <label className="form-label" style={{ fontSize: "11px", fontWeight: "700", color: "#334155", display: "block", marginBottom: "4px" }}>
                  Confirm New Password *
                </label>
                <input
                  type={showResetPasswordText ? "text" : "password"}
                  className="login-input"
                  placeholder="Re-enter new password"
                  value={resetConfirmPassword}
                  onChange={(e) => setResetConfirmPassword(e.target.value)}
                  disabled={resetLoading}
                  required
                />
              </div>

              <div style={{ display: "flex", gap: "10px", justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => setShowResetModal(false)}
                  disabled={resetLoading}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="primary-button"
                  disabled={resetLoading}
                  style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
                >
                  {resetLoading ? "Resetting Password..." : <><KeyRound size={14} /> Reset Password Now</>}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
