import React from "react";
import { ShieldCheck, Cpu, Flame, Lock } from "lucide-react";
import { motion } from "motion/react";

export default function InstructionCard() {
  const features = [
    {
      icon: <Flame className="w-5 h-5 text-amber-400" />,
      title: "🍯 Honeypot Trap & Skid Hunter (Bal Küpü)",
      desc: "Actively hunts and disarms bypass tools like UltimateLog, HttpSpy, and fake loggers. Automatically destroys dumper GUIs, poisons clipboard dumps, and traps attackers with decoy payloads."
    },
    {
      icon: <Lock className="w-5 h-5 text-neon-pink" />,
      title: "🛡️ Anti-Namecall & Metamethod Guard",
      desc: "Bypasses __namecall hooks completely via direct table invocation. Validates closure integrity (islclosure/debug.info), restores hooked globals, and stops metamethod tampering."
    },
    {
      icon: <Cpu className="w-5 h-5 text-neon-purple" />,
      title: "⚡ Obfuscated Layer 1-3 Shield",
      desc: "Layers 1, 2, and 3 are dynamically obfuscated with scrambled hex variables, decoy dead code, encrypted string tables, and cryptographic DJB2 challenge nonces."
    },
    {
      icon: <ShieldCheck className="w-5 h-5 text-emerald-400" />,
      title: "💎 100% Clean Raw Layer 4 Delivery",
      desc: "Your target script in Layer 4 is delivered in pure, authentic condition without obfuscation distortion, ensuring 100% executor compatibility with zero syntax or library errors."
    }
  ];

  return (
    <motion.div 
      initial={{ opacity: 0, y: 15 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: 0.1 }}
      className="p-6 rounded-2xl bg-[#1a0b2e]/60 backdrop-blur-md border border-[#2e0b3d] shadow-[0_0_20px_rgba(236,72,153,0.15)] relative overflow-hidden"
    >
      <div className="absolute top-0 right-0 p-3 opacity-10">
        <ShieldCheck className="w-24 h-24 text-pink-500" />
      </div>

      <h3 className="font-display text-lg font-bold text-transparent bg-clip-text bg-gradient-to-r from-pink-400 to-purple-400 mb-4 flex items-center gap-2">
        <ShieldCheck className="w-5 h-5 text-pink-400 animate-pulse" />
        Anti-Hook, Honeypot & 4-Layer Zero-Trust Security Fortress
      </h3>

      <p className="text-gray-300 text-sm leading-relaxed mb-6 font-sans">
        2049 Obf features an unbreakable multi-layered defense with zero readable plain text, active Honeypot traps against Luau reverse engineering, Discord bots, and remote spies:
      </p>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {features.map((f, i) => (
          <div key={i} className="flex gap-3 p-3 rounded-lg bg-[#0d0214]/40 border border-white/10 hover:border-pink-500/30 transition-colors">
            <div className="mt-0.5 shrink-0">{f.icon}</div>
            <div>
              <h4 className="font-sans font-semibold text-white/95 text-xs mb-0.5">{f.title}</h4>
              <p className="text-gray-400 text-[11px] leading-relaxed">{f.desc}</p>
            </div>
          </div>
        ))}
      </div>
    </motion.div>
  );
}
