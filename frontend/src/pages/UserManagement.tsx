import { useState, useEffect } from "react";
import { Plus, Trash2, KeyRound, Shield, X, Check, Pencil } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { FEATURE_GROUPS, ALL_FEATURE_KEYS } from "@/lib/permissions";
import { toast } from "sonner";
import { API_BASE } from "@/lib/api";


interface AppUser {
  id: number;
  username: string;
  full_name: string;
  email: string;
  role: string;
  permissions: string[];
  created_at: string;
  last_login: string | null;
}

export default function UserManagement() {
  const { token, user: currentUser } = useAuth();
  const [users, setUsers] = useState<AppUser[]>([]);
  const [loading, setLoading] = useState(true);

  const [showModal, setShowModal] = useState(false);
  const [editingUserId, setEditingUserId] = useState<number | null>(null);
  const [resetPasswordUserId, setResetPasswordUserId] = useState<number | null>(null);

  const [formUsername, setFormUsername] = useState("");
  const [formPassword, setFormPassword] = useState("");
  const [formFullName, setFormFullName] = useState("");
  const [formEmail, setFormEmail] = useState("");
  const [formRole, setFormRole] = useState("OPERATOR");
  const [formPerms, setFormPerms] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);

  const [resetPasswordValue, setResetPasswordValue] = useState("");

  const authHeaders = () => ({
    "Content-Type": "application/json",
    Authorization: `Bearer ${token}`
  });

  const fetchUsers = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/users`, { headers: authHeaders() });
      if (res.ok) {
        setUsers(await res.json());
      } else {
        toast.error("Failed to load users");
      }
    } catch (e) {
      toast.error("Network error loading users");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchUsers();
  }, []);

  const togglePerm = (key: string) => {
    setFormPerms(prev => prev.includes(key) ? prev.filter(p => p !== key) : [...prev, key]);
  };

  const resetForm = () => {
    setFormUsername("");
    setFormPassword("");
    setFormFullName("");
    setFormEmail("");
    setFormRole("OPERATOR");
    setFormPerms([]);
    setEditingUserId(null);
  };

  const openCreateModal = () => {
    resetForm();
    setShowModal(true);
  };

  const openEditModal = (u: AppUser) => {
    setEditingUserId(u.id);
    setFormUsername(u.username);
    setFormPassword("");
    setFormFullName(u.full_name || "");
    setFormEmail(u.email || "");
    setFormRole(u.role);
    setFormPerms(u.permissions || []);
    setShowModal(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    const finalPerms = formRole === "ADMINISTRATOR" ? ALL_FEATURE_KEYS : formPerms;

    try {
      if (editingUserId) {
        const res = await fetch(`${API_BASE}/api/v1/users/${editingUserId}`, {
          method: "PUT",
          headers: authHeaders(),
          body: JSON.stringify({
            username: formUsername,
            full_name: formFullName,
            email: formEmail,
            role: formRole,
            permissions: finalPerms
          })
        });
        const data = await res.json();
        if (res.ok) {
          toast.success("User updated successfully");
          setShowModal(false);
          resetForm();
          fetchUsers();
        } else {
          toast.error(data.detail || "Failed to update user");
        }
      } else {
        const res = await fetch(`${API_BASE}/api/v1/users`, {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            username: formUsername,
            password: formPassword,
            full_name: formFullName,
            email: formEmail,
            role: formRole,
            permissions: finalPerms
          })
        });
        const data = await res.json();
        if (res.ok) {
          toast.success("User created successfully");
          setShowModal(false);
          resetForm();
          fetchUsers();
        } else {
          toast.error(data.detail || "Failed to create user");
        }
      }
    } catch (e) {
      toast.error("Network error");
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteUser = async (userId: number, username: string) => {
    if (!confirm(`Delete user "${username}"? This cannot be undone.`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/v1/users/${userId}`, {
        method: "DELETE",
        headers: authHeaders()
      });
      const data = await res.json();
      if (res.ok) {
        toast.success("User deleted");
        fetchUsers();
      } else {
        toast.error(data.detail || "Failed to delete user");
      }
    } catch (e) {
      toast.error("Network error");
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetPasswordUserId) return;
    try {
      const res = await fetch(`${API_BASE}/api/v1/users/${resetPasswordUserId}/reset-password`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ new_password: resetPasswordValue })
      });
      const data = await res.json();
      if (res.ok) {
        toast.success("Password reset successfully");
        setResetPasswordUserId(null);
        setResetPasswordValue("");
      } else {
        toast.error(data.detail || "Failed to reset password");
      }
    } catch (e) {
      toast.error("Network error");
    }
  };

  return (
    <div className="space-y-8 pb-12 animate-in fade-in duration-500">
      <div className="flex justify-end items-end">
        <button
          onClick={openCreateModal}
          className="flex items-center gap-2 bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest px-5 py-3 rounded-xl transition-all shadow-md"
        >
          <Plus className="h-4 w-4" /> New User
        </button>
      </div>

      <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-white/5 rounded-2xl overflow-hidden shadow-sm dark:shadow-xl">
        <table className="w-full text-left">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/30">
              <th className="px-6 py-4 text-[9px] font-black text-slate-600 uppercase tracking-widest">User</th>
              <th className="px-6 py-4 text-[9px] font-black text-slate-600 uppercase tracking-widest">Role</th>
              <th className="px-6 py-4 text-[9px] font-black text-slate-600 uppercase tracking-widest">Access</th>
              <th className="px-6 py-4 text-[9px] font-black text-slate-600 uppercase tracking-widest">Last Login</th>
              <th className="px-6 py-4 text-[9px] font-black text-slate-600 uppercase tracking-widest text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5} className="px-6 py-8 text-center text-slate-600 dark:text-slate-400 text-xs font-bold uppercase">Loading users...</td></tr>
            ) : users.length === 0 ? (
              <tr><td colSpan={5} className="px-6 py-8 text-center text-slate-600 dark:text-slate-400 text-xs font-bold uppercase">No users found</td></tr>
            ) : users.map((u) => (
              <tr key={u.id} className="border-b border-slate-100 dark:border-slate-800/50 hover:bg-slate-50 dark:hover:bg-slate-900/30 transition-colors">
                <td className="px-6 py-4">
                  <p className="text-sm font-bold text-slate-900 dark:text-white">{u.full_name || u.username}</p>
                  <p className="text-[10px] text-slate-600">{u.email || u.username}</p>
                </td>
                <td className="px-6 py-4">
                  <span className={`px-3 py-1 rounded-full text-[9px] font-black uppercase tracking-widest ${u.role === "ADMINISTRATOR" ? "bg-cyan-50 text-cyan-700 dark:bg-cyan-500/10 dark:text-cyan-400" : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400"}`}>
                    {u.role}
                  </span>
                </td>
                <td className="px-6 py-4">
                  {u.role === "ADMINISTRATOR" ? (
                    <span className="text-[10px] font-bold text-slate-600 flex items-center gap-1"><Shield className="h-3 w-3" /> Full Access</span>
                  ) : (
                    <span className="text-[10px] font-bold text-slate-600">{u.permissions.length} permission{u.permissions.length !== 1 ? "s" : ""}</span>
                  )}
                </td>
                <td className="px-6 py-4 text-[10px] text-slate-600 font-mono">{u.last_login || "Never"}</td>
                <td className="px-6 py-4">
                  <div className="flex justify-end gap-2">
                    <button
                      onClick={() => openEditModal(u)}
                      className="p-2 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 hover:text-cyan-700 dark:hover:text-cyan-600 transition-colors"
                      title="Edit User"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      onClick={() => setResetPasswordUserId(u.id)}
                      className="p-2 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 hover:text-cyan-700 dark:hover:text-cyan-600 transition-colors"
                      title="Reset Password"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                    </button>
                    {currentUser?.id !== u.id && (
                      <button
                        onClick={() => handleDeleteUser(u.id, u.username)}
                        className="p-2 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 hover:text-red-700 dark:hover:text-red-500 transition-colors"
                        title="Delete User"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Create / Edit User Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-[100] flex items-center justify-center p-4">
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 rounded-2xl w-full max-w-lg shadow-2xl max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between p-6 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-widest">
                {editingUserId ? "Edit User" : "Create New User"}
              </h3>
              <button onClick={() => { setShowModal(false); resetForm(); }} className="text-slate-600 hover:text-slate-900 dark:hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSubmit} className="p-6 space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-1.5">Username</label>
                  <input required value={formUsername} onChange={e => setFormUsername(e.target.value)} className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-2.5 px-3 rounded-lg outline-none focus:border-cyan-500/50" />
                </div>
                {!editingUserId && (
                  <div>
                    <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-1.5">Password</label>
                    <input required type="password" placeholder="At least 12 characters" value={formPassword} onChange={e => setFormPassword(e.target.value)} className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-2.5 px-3 rounded-lg outline-none focus:border-cyan-500/50" />
                    <p className="text-[10px] font-bold text-slate-600 mt-1">At least 12 characters. The user signs in with this password.</p>
                  </div>
                )}
              </div>
              <div>
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-1.5">Full Name</label>
                <input required value={formFullName} onChange={e => setFormFullName(e.target.value)} className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-2.5 px-3 rounded-lg outline-none focus:border-cyan-500/50" />
              </div>
              <div>
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-1.5">Email</label>
                <input type="email" value={formEmail} onChange={e => setFormEmail(e.target.value)} className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-2.5 px-3 rounded-lg outline-none focus:border-cyan-500/50" />
              </div>
              <div>
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-1.5">Role</label>
                <select value={formRole} onChange={e => setFormRole(e.target.value)} className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-2.5 px-3 rounded-lg outline-none focus:border-cyan-500/50">
                  <option value="OPERATOR">OPERATOR</option>
                  <option value="VIEWER">VIEWER</option>
                  <option value="ADMINISTRATOR">ADMINISTRATOR</option>
                </select>
              </div>

              {formRole !== "ADMINISTRATOR" && (
                <div className="space-y-4">
                  {FEATURE_GROUPS.map((group) => (
                    <div key={group.label}>
                      <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-2">{group.label}</label>
                      <div className="grid grid-cols-2 gap-2">
                        {group.items.map((item) => (
                          <button
                            type="button"
                            key={item.key}
                            onClick={() => togglePerm(item.key)}
                            className={`flex items-center gap-2 text-left px-3 py-2 rounded-lg text-[10px] font-bold uppercase tracking-wide border transition-colors ${formPerms.includes(item.key) ? "bg-cyan-50 dark:bg-cyan-500/10 border-cyan-300 dark:border-cyan-500/40 text-cyan-700 dark:text-cyan-400" : "bg-slate-50 dark:bg-slate-900/40 border-slate-200 dark:border-slate-800 text-slate-600"}`}
                          >
                            {formPerms.includes(item.key) ? <Check className="h-3 w-3 shrink-0" /> : <div className="h-3 w-3 shrink-0" />}
                            {item.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              <div className="pt-2 flex justify-end gap-3">
                <button type="button" onClick={() => { setShowModal(false); resetForm(); }} className="px-5 py-2.5 rounded-lg text-[10px] font-black uppercase tracking-widest text-slate-600 hover:text-slate-900 dark:hover:text-white transition-colors">
                  Cancel
                </button>
                <button type="submit" disabled={saving} className="bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest px-6 py-2.5 rounded-lg transition-all disabled:opacity-50">
                  {saving ? "Saving..." : editingUserId ? "Save Changes" : "Create User"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Reset Password Modal */}
      {resetPasswordUserId !== null && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-[100] flex items-center justify-center p-4">
          <div className="bg-white dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 rounded-2xl w-full max-w-sm shadow-2xl">
            <div className="flex items-center justify-between p-6 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-widest">Reset Password</h3>
              <button onClick={() => { setResetPasswordUserId(null); setResetPasswordValue(""); }} className="text-slate-600 hover:text-slate-900 dark:hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleResetPassword} className="p-6 space-y-4">
              <div>
                <label className="text-[10px] font-black text-slate-600 uppercase tracking-widest block mb-1.5">New Password</label>
                <input required type="password" placeholder="At least 12 characters" value={resetPasswordValue} onChange={e => setResetPasswordValue(e.target.value)} className="w-full bg-slate-50 dark:bg-[#060B14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-white py-2.5 px-3 rounded-lg outline-none focus:border-cyan-500/50" />
                <p className="text-[10px] font-bold text-slate-600 mt-1">At least 12 characters. The user signs in with this password from the next login.</p>
              </div>
              <div className="pt-2 flex justify-end">
                <button type="submit" className="bg-cyan-700 hover:bg-cyan-800 text-white font-black text-[10px] uppercase tracking-widest px-6 py-2.5 rounded-lg transition-all">
                  Reset Password
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
