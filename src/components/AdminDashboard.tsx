import React, { useState, useEffect } from "react";
import { 
  Lock, 
  Unlock, 
  Copy, 
  Check, 
  Search, 
  FileCode, 
  Trash2, 
  Edit, 
  Plus, 
  RefreshCw, 
  Play, 
  Flame, 
  ShieldCheck, 
  Eye, 
  EyeOff, 
  Settings, 
  ExternalLink, 
  AlertTriangle, 
  Activity, 
  X,
  Info,
  User,
  LogOut,
  ShieldAlert,
  Upload,
  Sparkles,
  Layers
} from "lucide-react";
import { motion, AnimatePresence } from "motion/react";
import GlowBackground from "./GlowBackground";
import { ScriptBrief } from "../types";

interface AdminDashboardProps {
  onLogout: () => void;
}

export default function AdminDashboard({ onLogout }: AdminDashboardProps) {
  // Lists and Search
  const [scripts, setScripts] = useState<ScriptBrief[]>([]);
  const [searchTerm, setSearchTerm] = useState("");
  const [loadingList, setLoadingList] = useState(false);

  // Form State
  const [title, setTitle] = useState("");
  const [placeIdsInput, setPlaceIdsInput] = useState("");
  const [luaCode, setLuaCode] = useState("");
  const [password, setPassword] = useState("");
  const [antiScrape, setAntiScrape] = useState(true);
  const [blockBrowsers, setBlockBrowsers] = useState(true);
  const [customHeader, setCustomHeader] = useState("");
  const [showAdvanceForm, setShowAdvanceForm] = useState(false);

  // Status message
  const [alertMsg, setAlertMsg] = useState<{ type: "success" | "error" | "info"; text: string } | null>(null);

  // Published Action view State
  const [publishedId, setPublishedId] = useState<string | null>(null);
  const [lastPublishedTitle, setLastPublishedTitle] = useState("");
  const [publishPending, setPublishPending] = useState(false);
  const [returnedLoadstring, setReturnedLoadstring] = useState("");

  // Detail Modal State
  const [selectedScriptId, setSelectedScriptId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<"info" | "decrypt" | "edit">("info");
  const [modalScript, setModalScript] = useState<ScriptBrief | null>(null);
  
  // Verification / Edit State
  const [creatorPasswordInput, setCreatorPasswordInput] = useState("");
  const [unlockedCode, setUnlockedCode] = useState<string | null>(null);
  const [isVerifying, setIsVerifying] = useState(false);
  const [isUpdating, setIsUpdating] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);

  // Edited values state
  const [editTitle, setEditTitle] = useState("");
  const [editPlaceIds, setEditPlaceIds] = useState("");
  const [editCode, setEditCode] = useState("");
  const [editAntiScrape, setEditAntiScrape] = useState(true);
  const [editBlockBrowsers, setEditBlockBrowsers] = useState(true);
  const [editCustomHeader, setEditCustomHeader] = useState("");

  // Global Auto Protect Modal & Layer States (Applies to ALL scripts globally)
  const [showAutoProtectModal, setShowAutoProtectModal] = useState(false);
  const [globalL1, setGlobalL1] = useState("");
  const [globalL2, setGlobalL2] = useState("");
  const [globalL3, setGlobalL3] = useState("");
  const [globalL4, setGlobalL4] = useState("");
  const [savingGlobalSettings, setSavingGlobalSettings] = useState(false);
  const [activeProtectTab, setActiveProtectTab] = useState<"L1" | "L2" | "L3" | "L4">("L1");

  // Optional Per-Script Layer Overrides
  const [layer1Code, setLayer1Code] = useState("");
  const [layer2Code, setLayer2Code] = useState("");
  const [layer3Code, setLayer3Code] = useState("");
  const [showSecurityLayers, setShowSecurityLayers] = useState(false);

  const [editLayer1Code, setEditLayer1Code] = useState("");
  const [editLayer2Code, setEditLayer2Code] = useState("");
  const [editLayer3Code, setEditLayer3Code] = useState("");

  const [copiedId, setCopiedId] = useState<string | null>(null);

  const showAlert = (text: string, type: "success" | "error" | "info" = "info") => {
    setAlertMsg({ type, text });
    setTimeout(() => {
      setAlertMsg(null);
    }, 5000);
  };

  const fetchGlobalAutoProtect = async () => {
    try {
      const res = await fetch("/api/settings/auto-protect", {
        credentials: "include"
      });
      if (res.ok) {
        const data = await res.json();
        if (data.settings) {
          setGlobalL1(data.settings.layer1Code || "");
          setGlobalL2(data.settings.layer2Code || "");
          setGlobalL3(data.settings.layer3Code || "");
          setGlobalL4(data.settings.layer4Code || "");
        }
      } else if (res.status === 401 || res.status === 403) {
        onLogout();
      }
    } catch {
      // ignore
    }
  };

  const handleSaveGlobalAutoProtect = async () => {
    setSavingGlobalSettings(true);
    try {
      const res = await fetch("/api/settings/auto-protect", {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          layer1Code: globalL1,
          layer2Code: globalL2,
          layer3Code: globalL3,
          layer4Code: globalL4
        })
      });
      if (res.ok) {
        showAlert("Global Auto Protect settings successfully saved for all scripts!", "success");
        setShowAutoProtectModal(false);
      } else {
        const err = await res.json();
        showAlert(err.error || "Failed to save settings.", "error");
      }
    } catch {
      showAlert("Could not connect to server.", "error");
    } finally {
      setSavingGlobalSettings(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>, setter: (val: string) => void) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (evt) => {
      const content = evt.target?.result as string;
      if (content) {
        setter(content);
        showAlert(`Successfully loaded ${file.name}`, "success");
      }
    };
    reader.readAsText(file);
  };

  const fetchScripts = async () => {
    setLoadingList(true);
    try {
      const res = await fetch("/api/scripts", {
        credentials: "include"
      });
      if (res.ok) {
        const data = await res.json();
        setScripts(data);
      } else if (res.status === 401 || res.status === 403) {
        setScripts([]);
        onLogout();
      }
    } catch {
      // ignore
    } finally {
      setLoadingList(false);
    }
  };

  useEffect(() => {
    fetchScripts();
    fetchGlobalAutoProtect();
  }, []);

  const handlePublish = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !luaCode.trim()) {
      showAlert("Please enter a title and script content.", "error");
      return;
    }

    setPublishPending(true);
    try {
      const res = await fetch("/api/v1/create-secure-script", {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          rawCode: luaCode,
          scriptPassword: "",
          title: title,
          allowedPlaceIds: placeIdsInput,
          layer1Code,
          layer2Code,
          layer3Code
        })
      });

      if (res.ok) {
        const data = await res.json();
        setPublishedId(data.scriptId || "secured");
        setReturnedLoadstring(data.loadstring);
        setLastPublishedTitle(title);
        showAlert("Script secured with 2049Obf 4-layer engine!", "success");
        setTitle("");
        setPlaceIdsInput("");
        setLuaCode("");
        setLayer1Code("");
        setLayer2Code("");
        setLayer3Code("");
        fetchScripts();
      } else {
        const err = await res.json();
        showAlert(err.error || "Secure encryption failed.", "error");
      }
    } catch {
      showAlert("Could not connect to the secure server.", "error");
    } finally {
      setPublishPending(false);
    }
  };

  const handleOpenDetail = async (id: string) => {
    try {
      const res = await fetch(`/api/scripts/${id}`, {
        credentials: "include"
      });
      if (res.ok) {
        const data: ScriptBrief = await res.json();
        setModalScript(data);
        setSelectedScriptId(id);
        setActiveTab("edit");
        setEditTitle(data.title);
        setEditPlaceIds((data.allowedPlaceIds || []).join(", "));

        setIsVerifying(true);
        try {
          const verifyRes = await fetch(`/api/verify/${id}`, {
            method: "POST",
            credentials: "include",
            headers: {
              "Content-Type": "application/json"
            },
            body: JSON.stringify({ password: "" })
          });
          const verifyData = await verifyRes.json();
          if (verifyRes.ok && verifyData.success) {
            setUnlockedCode(verifyData.code);
            setEditCode(verifyData.code);
            if (Array.isArray(verifyData.allowedPlaceIds)) {
              setEditPlaceIds(verifyData.allowedPlaceIds.join(", "));
            }
            setEditLayer1Code(verifyData.layer1Code || "");
            setEditLayer2Code(verifyData.layer2Code || "");
            setEditLayer3Code(verifyData.layer3Code || "");
            setEditCustomHeader(data.customHeaderRequired || "");
            setEditBlockBrowsers(data.blockBrowsers || false);
            setEditAntiScrape(data.antiScrapeEnabled || false);
          }
        } catch {
          // ignore
        } finally {
          setIsVerifying(false);
        }
      } else {
        showAlert("Could not load script details.", "error");
      }
    } catch {
      showAlert("Connection error.", "error");
    }
  };

  const handleSaveEdit = async () => {
    if (!selectedScriptId) return;
    setIsUpdating(true);
    try {
      const res = await fetch(`/api/scripts/${selectedScriptId}`, {
        method: "PUT",
        credentials: "include",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          password: "",
          title: editTitle,
          allowedPlaceIds: editPlaceIds,
          code: editCode,
          layer1Code: editLayer1Code,
          layer2Code: editLayer2Code,
          layer3Code: editLayer3Code,
          antiScrapeEnabled: editAntiScrape,
          blockBrowsers: editBlockBrowsers,
          customHeaderRequired: editCustomHeader
        })
      });

      if (res.ok) {
        showAlert("Changes successfully saved!", "success");
        const parsedEditedIds = Array.from(
          new Set(
            editPlaceIds
              .split(/[\s,;]+/)
              .map((s) => s.trim())
              .filter(Boolean)
          )
        );
        if (modalScript) {
          setModalScript({
            ...modalScript,
            title: editTitle,
            allowedPlaceIds: parsedEditedIds,
            antiScrapeEnabled: editAntiScrape,
            blockBrowsers: editBlockBrowsers,
            customHeaderRequired: editCustomHeader
          });
        }
        fetchScripts();
      } else {
        const err = await res.json();
        showAlert(err.error || "Save error.", "error");
      }
    } catch {
      showAlert("Could not connect to server.", "error");
    } finally {
      setIsUpdating(false);
    }
  };

  const handleDeleteScript = async () => {
    if (!selectedScriptId) return;
    setIsDeleting(true);
    try {
      const res = await fetch(`/api/scripts/${selectedScriptId}`, {
        method: "DELETE",
        credentials: "include",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ password: "" })
      });

      if (res.ok) {
        showAlert("Script successfully deleted.", "success");
        setSelectedScriptId(null);
        setModalScript(null);
        fetchScripts();
      } else {
        const err = await res.json();
        showAlert(err.error || "Deletion error.", "error");
      }
    } catch {
      showAlert("Could not connect to server.", "error");
    } finally {
      setIsDeleting(false);
    }
  };

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => {
      setCopiedId(null);
    }, 2000);
  };

  const appUrl = window.location.origin;

  const getLoadstringText = (id: string) => {
    return `loadstring(game:HttpGet("${appUrl}/raw/${id}"))()`;
  };

  const filteredScripts = scripts.filter(s => {
    return (
      s.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
      s.id.toLowerCase().includes(searchTerm.toLowerCase())
    );
  });

  return (
    <div className="min-h-screen text-white font-sans selection:bg-pink-500 selection:text-white pb-16">
      <GlowBackground />

      {/* GLOW BAR HEADER */}
      <header className="border-b border-white/10 bg-gradient-to-r from-[#1a0b2e] to-[#2d0b3d] sticky top-0 z-40 transition-all">
        <div className="max-w-7xl mx-auto px-4 py-3 sm:px-6 lg:px-8 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-1.5 bg-gradient-to-br from-pink-500 to-purple-600 rounded-lg shadow-md shrink-0">
              <ShieldCheck className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-xs font-bold tracking-wider text-pink-400 font-mono uppercase leading-none">2049Obf</h1>
              <span className="text-[9px] text-gray-500 font-mono uppercase">Admin Control Center</span>
            </div>

            <button
              type="button"
              id="btn-auto-protect-top"
              onClick={() => {
                fetchGlobalAutoProtect();
                setShowAutoProtectModal(true);
              }}
              className="flex items-center gap-2 py-1.5 px-3.5 ml-2 rounded-xl bg-gradient-to-r from-pink-600 via-purple-600 to-indigo-600 hover:from-pink-500 hover:via-purple-500 hover:to-indigo-500 text-white font-mono text-xs font-bold uppercase tracking-wider shadow-lg shadow-pink-500/20 active:scale-95 transition-all cursor-pointer border border-pink-400/40"
              title="Open Global Auto Protect Security Settings"
            >
              <ShieldAlert className="w-4 h-4 text-pink-200" />
              <span>Auto Protect</span>
            </button>
          </div>

          <div className="flex items-center gap-3">
            <div className="hidden md:flex items-center gap-4 text-xs font-mono text-gray-400">
              <span className="flex items-center gap-1.5 py-1 px-3.5 rounded-full bg-black/30 border border-white/5 text-gray-400">
                <span className="w-1.5 h-1.5 rounded-full bg-pink-500"></span>
                SECURE ENGINE ENCRYPTED
              </span>
            </div>

            <button
              onClick={onLogout}
              className="flex items-center gap-1.5 py-1.5 px-3.5 rounded-xl bg-white/5 border border-white/10 hover:border-pink-500/30 text-xs font-semibold hover:bg-white/10 active:scale-95 transition-all text-white cursor-pointer font-mono"
            >
              <LogOut className="w-3.5 h-3.5 text-pink-400" />
              <span>Logout</span>
            </button>
          </div>
        </div>
      </header>

      {/* STATUS ALERT NOTIFICATION */}
      <AnimatePresence>
        {alertMsg && (
          <motion.div
            initial={{ opacity: 0, y: -20, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -20, scale: 0.95 }}
            className={`fixed top-20 right-4 z-50 p-4 rounded-xl border max-w-sm flex gap-3 shadow-2xl backdrop-blur-lg ${
              alertMsg.type === "success" 
                ? "bg-emerald-950/90 border-emerald-500/35 text-emerald-300" 
                : alertMsg.type === "error" 
                ? "bg-rose-950/90 border-rose-500/35 text-rose-300" 
                : "bg-[#181135]/90 border-neon-purple/35 text-purple-300"
            }`}
          >
            {alertMsg.type === "success" && <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />}
            {alertMsg.type === "error" && <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />}
            {alertMsg.type === "info" && <Info className="w-5 h-5 text-purple-400 shrink-0" />}
            <span className="text-xs font-mono">{alertMsg.text}</span>
          </motion.div>
        )}
      </AnimatePresence>

      <main className="max-w-7xl mx-auto px-4 py-8 sm:px-6 lg:px-8 space-y-8">
        {/* SECURE OBFUSCATION ENGINE CARD */}
        <div className="bg-[#130724]/90 rounded-2xl border border-white/10 shadow-2xl overflow-hidden backdrop-blur-md">
          <div className="p-6 sm:p-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-white/10 pb-6">
              <div>
                <h2 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
                  <ShieldCheck className="w-5 h-5 text-pink-400" />
                  Encrypt & Secure New Script
                </h2>
                <p className="text-xs text-gray-400 mt-1 font-mono">
                  Multi-layer memory virtualization and executor anti-skid protection
                </p>
              </div>
            </div>

            <form onSubmit={handlePublish} className="space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-semibold text-gray-300 block font-mono">Script Title</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. Blade Ball Auto Parry"
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl px-4 py-2.5 text-xs text-white outline-none transition-all placeholder:text-gray-600 font-mono"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-semibold text-gray-300 block font-mono">
                    Allowed Place IDs <span className="text-gray-500 font-normal">(Empty = Universal)</span>
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. 13772394625, 987654321"
                    value={placeIdsInput}
                    onChange={(e) => setPlaceIdsInput(e.target.value)}
                    className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl px-4 py-2.5 text-xs text-white outline-none transition-all placeholder:text-gray-600 font-mono"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-semibold text-gray-300 block font-mono">Lua Script Content</label>
                  <label className="text-[11px] font-mono text-pink-400 hover:text-pink-300 cursor-pointer flex items-center gap-1">
                    <Upload className="w-3.5 h-3.5" />
                    <span>Upload .lua</span>
                    <input type="file" accept=".lua,.txt" className="hidden" onChange={(e) => handleFileUpload(e, setLuaCode)} />
                  </label>
                </div>
                <textarea
                  required
                  rows={8}
                  placeholder="-- Paste your raw Lua code here&#10;print('Hello Roblox World!')"
                  value={luaCode}
                  onChange={(e) => setLuaCode(e.target.value)}
                  className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl p-4 text-xs font-mono text-pink-200 outline-none transition-all resize-y placeholder:text-gray-600"
                />
              </div>

              <div className="flex items-center justify-between pt-2">
                <button
                  type="button"
                  onClick={() => setShowSecurityLayers(!showSecurityLayers)}
                  className="text-xs font-mono text-gray-400 hover:text-pink-400 flex items-center gap-1.5 transition-colors cursor-pointer"
                >
                  <Layers className="w-4 h-4 text-pink-500" />
                  <span>{showSecurityLayers ? "Hide Layer Customizations" : "Configure Custom Layer Overrides"}</span>
                </button>

                <button
                  type="submit"
                  disabled={publishPending}
                  className="py-3 px-8 bg-gradient-to-r from-pink-600 via-purple-600 to-indigo-600 rounded-xl text-xs font-bold uppercase tracking-wider text-white shadow-lg shadow-pink-500/25 hover:brightness-110 active:scale-95 transition-all cursor-pointer font-mono disabled:opacity-50 flex items-center gap-2"
                >
                  {publishPending ? (
                    <>
                      <RefreshCw className="w-4 h-4 animate-spin" />
                      <span>Encrypting...</span>
                    </>
                  ) : (
                    <>
                      <ShieldCheck className="w-4 h-4" />
                      <span>Encrypt & Save</span>
                    </>
                  )}
                </button>
              </div>

              {showSecurityLayers && (
                <div className="p-4 rounded-xl bg-black/40 border border-white/10 space-y-4">
                  <span className="text-xs font-mono text-pink-400 font-bold block">Per-Script Layer Code Overrides</span>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    <div>
                      <label className="text-[10px] font-mono text-gray-400 block mb-1">Layer 1 Custom Lua</label>
                      <textarea
                        rows={3}
                        value={layer1Code}
                        onChange={(e) => setLayer1Code(e.target.value)}
                        placeholder="Optional custom Layer 1 Lua code"
                        className="w-full bg-[#0d0214] border border-white/10 rounded-lg p-2 text-[10px] font-mono text-gray-300 outline-none"
                      />
                    </div>
                    <div>
                      <label className="text-[10px] font-mono text-gray-400 block mb-1">Layer 2 Custom Lua</label>
                      <textarea
                        rows={3}
                        value={layer2Code}
                        onChange={(e) => setLayer2Code(e.target.value)}
                        placeholder="Optional custom Layer 2 Lua code"
                        className="w-full bg-[#0d0214] border border-white/10 rounded-lg p-2 text-[10px] font-mono text-gray-300 outline-none"
                      />
                    </div>
                    <div>
                      <label className="text-[10px] font-mono text-gray-400 block mb-1">Layer 3 Custom Lua</label>
                      <textarea
                        rows={3}
                        value={layer3Code}
                        onChange={(e) => setLayer3Code(e.target.value)}
                        placeholder="Optional custom Layer 3 Lua code"
                        className="w-full bg-[#0d0214] border border-white/10 rounded-lg p-2 text-[10px] font-mono text-gray-300 outline-none"
                      />
                    </div>
                  </div>
                </div>
              )}
            </form>

            {publishedId && returnedLoadstring && (
              <div className="p-4 rounded-xl bg-emerald-950/40 border border-emerald-500/30 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono text-emerald-300 font-bold">
                    Successfully Published: {lastPublishedTitle}
                  </span>
                  <button
                    onClick={() => handleCopy(returnedLoadstring, publishedId)}
                    className="flex items-center gap-1.5 py-1 px-3 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-[11px] font-mono font-bold text-white transition-all cursor-pointer"
                  >
                    {copiedId === publishedId ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedId === publishedId ? "Copied!" : "Copy Loadstring"}</span>
                  </button>
                </div>
                <code className="block p-3 rounded-lg bg-black/60 text-emerald-200 text-xs font-mono overflow-x-auto select-all">
                  {returnedLoadstring}
                </code>
              </div>
            )}
          </div>
        </div>

        {/* SCRIPTS MANAGEMENT TABLE */}
        <div className="bg-[#130724]/90 rounded-2xl border border-white/10 shadow-2xl overflow-hidden backdrop-blur-md">
          <div className="p-6 border-b border-white/10 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
                <FileCode className="w-5 h-5 text-pink-400" />
                Protected Scripts Library
              </h2>
              <span className="text-xs text-gray-400 font-mono">
                {scripts.length} script{scripts.length === 1 ? "" : "s"} active in database
              </span>
            </div>

            <div className="flex items-center gap-3">
              <div className="relative">
                <Search className="w-4 h-4 text-gray-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  placeholder="Search scripts..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl pl-9 pr-4 py-2 text-xs text-white outline-none transition-all placeholder:text-gray-600 font-mono w-48 sm:w-64"
                />
              </div>

              <button
                onClick={fetchScripts}
                className="p-2 bg-white/5 hover:bg-white/10 rounded-xl border border-white/10 text-gray-300 hover:text-white transition-all cursor-pointer"
                title="Refresh Scripts"
              >
                <RefreshCw className={`w-4 h-4 ${loadingList ? "animate-spin" : ""}`} />
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-black/30 border-b border-white/10 text-gray-400 uppercase text-[10px]">
                <tr>
                  <th className="px-6 py-3.5 font-semibold">Title</th>
                  <th className="px-6 py-3.5 font-semibold">ID / Slug</th>
                  <th className="px-6 py-3.5 font-semibold">Place ID</th>
                  <th className="px-6 py-3.5 font-semibold">Views</th>
                  <th className="px-6 py-3.5 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5 text-gray-300">
                {filteredScripts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-6 py-8 text-center text-gray-500">
                      {loadingList ? "Loading scripts..." : "No scripts found."}
                    </td>
                  </tr>
                ) : (
                  filteredScripts.map((s) => (
                    <tr key={s.id} className="hover:bg-white/5 transition-colors">
                      <td className="px-6 py-4 font-semibold text-white">{s.title}</td>
                      <td className="px-6 py-4 text-pink-300/80">{s.id}</td>
                      <td className="px-6 py-4">
                        {s.allowedPlaceIds && s.allowedPlaceIds.length > 0 ? (
                          <span className="py-0.5 px-2 rounded-full bg-pink-500/15 border border-pink-500/30 text-pink-300 text-[10px]">
                            {s.allowedPlaceIds.join(", ")}
                          </span>
                        ) : (
                          <span className="text-gray-500">Universal</span>
                        )}
                      </td>
                      <td className="px-6 py-4 text-gray-400">{s.views || 0}</td>
                      <td className="px-6 py-4 text-right">
                        <div className="flex items-center justify-end gap-2">
                          <button
                            onClick={() => handleCopy(getLoadstringText(s.id), s.id)}
                            className="py-1 px-2.5 rounded-lg bg-white/5 hover:bg-white/10 text-gray-300 hover:text-white border border-white/10 flex items-center gap-1 transition-all cursor-pointer text-[11px]"
                            title="Copy Loadstring"
                          >
                            {copiedId === s.id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-pink-400" />}
                            <span>{copiedId === s.id ? "Copied" : "Copy"}</span>
                          </button>

                          <button
                            onClick={() => handleOpenDetail(s.id)}
                            className="p-1.5 rounded-lg bg-pink-600/20 hover:bg-pink-600/30 text-pink-300 border border-pink-500/30 transition-all cursor-pointer"
                            title="Edit Script"
                          >
                            <Edit className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </main>

      {/* DETAIL / EDIT SCRIPT MODAL */}
      <AnimatePresence>
        {selectedScriptId && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-3xl bg-[#140726] border border-white/15 rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
            >
              <div className="p-6 border-b border-white/10 flex items-center justify-between bg-black/20">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-pink-600/20 border border-pink-500/30 text-pink-400">
                    <Edit className="w-4 h-4" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-white font-mono">{editTitle || "Edit Script"}</h3>
                    <span className="text-xs text-gray-500 font-mono">ID: {selectedScriptId}</span>
                  </div>
                </div>

                <button
                  onClick={() => setSelectedScriptId(null)}
                  className="p-1.5 rounded-lg bg-white/5 hover:bg-white/10 text-gray-400 hover:text-white transition-colors cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-6 overflow-y-auto space-y-4 flex-1">
                <div className="space-y-1.5">
                  <label className="text-xs font-semibold text-gray-300 block font-mono">Title</label>
                  <input
                    type="text"
                    value={editTitle}
                    onChange={(e) => setEditTitle(e.target.value)}
                    className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl px-4 py-2.5 text-xs text-white outline-none font-mono"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-semibold text-gray-300 block font-mono">Allowed Place IDs</label>
                  <input
                    type="text"
                    value={editPlaceIds}
                    onChange={(e) => setEditPlaceIds(e.target.value)}
                    className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl px-4 py-2.5 text-xs text-white outline-none font-mono"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-semibold text-gray-300 block font-mono">Lua Script Content</label>
                  <textarea
                    rows={10}
                    value={editCode}
                    onChange={(e) => setEditCode(e.target.value)}
                    className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl p-4 text-xs font-mono text-pink-200 outline-none resize-y"
                  />
                </div>
              </div>

              <div className="p-4 border-t border-white/10 bg-black/40 flex items-center justify-between">
                <button
                  type="button"
                  onClick={handleDeleteScript}
                  disabled={isDeleting}
                  className="py-2.5 px-4 rounded-xl bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border border-rose-500/30 font-mono text-xs font-semibold transition-all active:scale-95 cursor-pointer flex items-center gap-1.5"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>{isDeleting ? "Deleting..." : "Delete Script"}</span>
                </button>

                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => setSelectedScriptId(null)}
                    className="py-2.5 px-4 rounded-xl bg-white/5 hover:bg-white/10 text-gray-300 font-mono text-xs transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={handleSaveEdit}
                    disabled={isUpdating}
                    className="py-2.5 px-6 rounded-xl bg-gradient-to-r from-pink-600 to-purple-600 text-white font-mono text-xs font-bold uppercase tracking-wider shadow-lg shadow-pink-500/25 hover:brightness-110 active:scale-95 transition-all cursor-pointer disabled:opacity-50 flex items-center gap-2"
                  >
                    {isUpdating ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                    <span>Save Changes</span>
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* GLOBAL AUTO PROTECT MODAL */}
      <AnimatePresence>
        {showAutoProtectModal && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="w-full max-w-4xl bg-[#140726] border border-white/15 rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
            >
              <div className="p-6 border-b border-white/10 flex items-center justify-between bg-black/30">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-gradient-to-br from-pink-500 to-purple-600 shadow-md">
                    <ShieldAlert className="w-5 h-5 text-white" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-white font-mono uppercase tracking-wider">
                      Global Auto Protect Settings
                    </h3>
                    <p className="text-xs text-gray-400 font-mono">
                      Injected globally across all 4 defense layers for all scripts
                    </p>
                  </div>
                </div>

                <button
                  onClick={() => setShowAutoProtectModal(false)}
                  className="p-1.5 rounded-lg bg-white/5 hover:bg-white/10 text-gray-400 hover:text-white transition-colors cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-6 overflow-y-auto space-y-4 flex-1">
                <div className="flex items-center gap-2 border-b border-white/10 pb-3">
                  {(["L1", "L2", "L3", "L4"] as const).map((layer) => (
                    <button
                      key={layer}
                      type="button"
                      onClick={() => setActiveProtectTab(layer)}
                      className={`py-1.5 px-4 rounded-xl text-xs font-mono font-bold uppercase tracking-wider transition-all cursor-pointer ${
                        activeProtectTab === layer
                          ? "bg-gradient-to-r from-pink-600 to-purple-600 text-white shadow-lg shadow-pink-500/20"
                          : "bg-white/5 text-gray-400 hover:text-white"
                      }`}
                    >
                      {layer === "L1" ? "Layer 1 (Bootstrap)" : layer === "L2" ? "Layer 2 (Security)" : layer === "L3" ? "Layer 3 (Place Gate)" : "Layer 4 (Payload Load)"}
                    </button>
                  ))}
                </div>

                <textarea
                  rows={14}
                  placeholder={`-- Enter global ${activeProtectTab} defense Lua code`}
                  value={
                    activeProtectTab === "L1"
                      ? globalL1
                      : activeProtectTab === "L2"
                      ? globalL2
                      : activeProtectTab === "L3"
                      ? globalL3
                      : globalL4
                  }
                  onChange={(e) => {
                    if (activeProtectTab === "L1") setGlobalL1(e.target.value);
                    if (activeProtectTab === "L2") setGlobalL2(e.target.value);
                    if (activeProtectTab === "L3") setGlobalL3(e.target.value);
                    if (activeProtectTab === "L4") setGlobalL4(e.target.value);
                  }}
                  className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl p-4 text-xs font-mono text-pink-200 outline-none resize-y leading-relaxed"
                />
              </div>

              <div className="p-4 border-t border-white/10 bg-black/40 flex items-center justify-end">
                <button
                  type="button"
                  onClick={handleSaveGlobalAutoProtect}
                  disabled={savingGlobalSettings}
                  className="py-2.5 px-8 rounded-xl bg-gradient-to-r from-pink-600 via-purple-600 to-indigo-600 hover:from-pink-500 hover:via-purple-500 hover:to-indigo-500 text-white font-mono text-xs font-bold uppercase tracking-wider shadow-lg shadow-pink-500/30 flex items-center gap-2 cursor-pointer transition-all active:scale-95 disabled:opacity-50"
                >
                  {savingGlobalSettings ? <RefreshCw className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
                  <span>Save Global Settings</span>
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
