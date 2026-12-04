import React from "react";

const DISCORD_WEB_URL = "https://discord.gg/qgV6v9WcE9";
const DISCORD_APP_URL = "discord://discord.com/invite/qgV6v9WcE9";
const YOUTUBE_WEB_URL = "https://youtube.com/@oxireunn?si=S0wXYpSBX3RAs2MB";

function openAppWithFallback(appUrl: string, fallbackUrl: string) {
  let switched = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const cleanup = () => {
    document.removeEventListener("visibilitychange", onVisibility);
    window.removeEventListener("pagehide", onLeave);
    window.removeEventListener("blur", onLeave);
  };

  const onLeave = () => {
    switched = true;
    if (timer) clearTimeout(timer);
    cleanup();
  };

  const onVisibility = () => {
    if (document.hidden || !document.hasFocus()) {
      onLeave();
    }
  };

  document.addEventListener("visibilitychange", onVisibility);
  window.addEventListener("pagehide", onLeave, { once: true });
  window.addEventListener("blur", onLeave, { once: true });

  timer = setTimeout(() => {
    cleanup();
    if (!switched && !document.hidden) {
      window.location.href = fallbackUrl;
    }
  }, 850);

  window.location.href = appUrl;
}

export default function SocialGateView() {
  const handleDiscordClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    e.preventDefault();
    openAppWithFallback(DISCORD_APP_URL, DISCORD_WEB_URL);
  };

  const handleYouTubeClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    e.preventDefault();
    const ua = navigator.userAgent || "";
    if (/android/i.test(ua)) {
      window.location.href =
        "intent://www.youtube.com/@oxireunn?si=S0wXYpSBX3RAs2MB#Intent;package=com.google.android.youtube;scheme=https;S.browser_fallback_url=" +
        encodeURIComponent(YOUTUBE_WEB_URL) +
        ";end";
      return;
    }
    if (/iphone|ipad|ipod/i.test(ua)) {
      openAppWithFallback("youtube://www.youtube.com/@oxireunn?si=S0wXYpSBX3RAs2MB", YOUTUBE_WEB_URL);
      return;
    }
    window.location.href = YOUTUBE_WEB_URL;
  };

  return (
    <div className="h-dvh max-h-dvh w-full overflow-hidden overscroll-none bg-[#0b0214] text-[#f8effa] flex items-center justify-center p-4 relative select-none">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          backgroundImage:
            "radial-gradient(640px circle at 22% 20%, rgba(168, 85, 247, 0.22), transparent 62%), radial-gradient(600px circle at 78% 80%, rgba(236, 72, 153, 0.20), transparent 60%), linear-gradient(155deg, #0b0214 0%, #160529 52%, #1d0728 100%)"
        }}
      />

      <main className="relative z-10 w-full max-w-[420px] px-8 pt-9 pb-7 rounded-[22px] bg-[#140724]/85 border border-pink-500/25 shadow-[0_24px_64px_rgba(0,0,0,0.55),0_0_48px_rgba(168,85,247,0.14)] backdrop-blur-lg flex flex-col items-center gap-6">
        <div className="w-full grid grid-cols-1 min-[420px]:grid-cols-2 gap-3.5">
          <a
            href={DISCORD_WEB_URL}
            onClick={handleDiscordClick}
            rel="noopener noreferrer"
            className="inline-flex items-center justify-center gap-2.5 min-h-[52px] px-5 py-3.5 rounded-[14px] text-[15px] font-semibold tracking-[0.01em] text-white whitespace-nowrap border border-pink-400/35 bg-gradient-to-br from-violet-500/95 to-pink-500/95 shadow-[0_10px_26px_rgba(168,85,247,0.26)] hover:-translate-y-0.5 hover:brightness-110 active:translate-y-0 active:scale-[0.98] focus-visible:outline-2 focus-visible:outline-pink-400 focus-visible:outline-offset-2 transition-all duration-150 cursor-pointer"
          >
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" className="w-[21px] h-[21px] shrink-0">
              <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028 14.09 14.09 0 0 0 1.226-1.994.076.076 0 0 0-.041-.106 13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.028zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.956 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z" />
            </svg>
            <span>Discord</span>
          </a>

          <a
            href={YOUTUBE_WEB_URL}
            onClick={handleYouTubeClick}
            rel="noopener noreferrer"
            className="inline-flex items-center justify-center gap-2.5 min-h-[52px] px-5 py-3.5 rounded-[14px] text-[15px] font-semibold tracking-[0.01em] text-white whitespace-nowrap border border-fuchsia-400/35 bg-gradient-to-br from-pink-500/95 to-purple-600/95 shadow-[0_10px_26px_rgba(236,72,153,0.26)] hover:-translate-y-0.5 hover:brightness-110 active:translate-y-0 active:scale-[0.98] focus-visible:outline-2 focus-visible:outline-pink-400 focus-visible:outline-offset-2 transition-all duration-150 cursor-pointer"
          >
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" className="w-[21px] h-[21px] shrink-0">
              <path d="M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z" />
            </svg>
            <span>YouTube</span>
          </a>
        </div>

        <p className="text-[13px] font-medium text-fuchsia-100/75 tracking-[0.02em] text-center">
          credit to oxireun
        </p>
      </main>
    </div>
  );
}
