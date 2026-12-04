import React from "react";

export default function GlowBackground() {
  return (
    <div className="fixed inset-0 -z-50 bg-[radial-gradient(circle_at_center,#0b0813_0%,#05020a_100%)] overflow-hidden">
      {/* 3D Cyber Grid Space */}
      <div className="absolute inset-0 cyber-grid opacity-10 pointer-events-none"></div>

      {/* Cyber Grid Horizon Glow effect */}
      <div className="absolute bottom-0 left-0 right-0 h-96 bg-gradient-to-t from-[#ff0055]/5 via-transparent to-transparent pointer-events-none"></div>

      {/* Cyberpunk Pink Orb */}
      <div
        className="absolute w-[450px] h-[450px] rounded-full bg-[#ff0055]/10 filter blur-[100px] pointer-events-none animate-pulse"
        style={{ top: "15%", left: "10%", animationDuration: "8s" }}
      />

      {/* Cyberpunk Siber Mavi Orb */}
      <div
        className="absolute w-[500px] h-[500px] rounded-full bg-[#00f0ff]/8 filter blur-[110px] pointer-events-none animate-pulse"
        style={{ bottom: "15%", right: "8%", animationDuration: "12s" }}
      />
      
      {/* Scanline overlay */}
      <div className="absolute inset-0 pointer-events-none bg-[linear-gradient(rgba(11,8,19,0)_99%,rgba(0,240,255,0.02)_100%)] bg-[size:100%_4px]"></div>
    </div>
  );
}
