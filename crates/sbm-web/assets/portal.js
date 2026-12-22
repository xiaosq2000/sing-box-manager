(() => {
  const root = document.documentElement;
  const key = "sbm-theme";
  const btns = document.querySelectorAll("[data-set-theme]");

  const applyTheme = (mode) => {
    if (mode === "light" || mode === "dark") {
      root.setAttribute("data-theme", mode);
    } else {
      root.removeAttribute("data-theme");
      mode = "system";
    }
    btns.forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.setTheme === mode)),
    );
  };

  let saved = "system";
  try {
    saved = localStorage.getItem(key) || "system";
  } catch (_) {}
  applyTheme(saved);

  btns.forEach((b) =>
    b.addEventListener("click", () => {
      const next = b.dataset.setTheme || "system";
      try {
        localStorage.setItem(key, next);
      } catch (_) {}
      applyTheme(next);
    }),
  );

  const copyText = async (text) => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  };

  document.querySelectorAll("[data-copy-text]").forEach((btn) => {
    const label = btn.textContent;
    btn.addEventListener("click", async () => {
      try {
        await copyText(btn.dataset.copyText || "");
        btn.textContent = "✓ 已复制";
        window.setTimeout(() => {
          btn.textContent = label;
        }, 1800);
      } catch (_) {
        btn.textContent = "复制失败";
        window.setTimeout(() => {
          btn.textContent = label;
        }, 1800);
      }
    });
  });

  const cred = document.getElementById("cred-display");
  const eye = document.getElementById("cred-eye");
  if (cred && eye) {
    eye.addEventListener("click", () => {
      const shown = eye.getAttribute("aria-pressed") === "true";
      eye.setAttribute("aria-pressed", String(!shown));
      cred.textContent = shown ? cred.dataset.masked : cred.dataset.full;
      eye.textContent = shown ? "显示订阅链接" : "隐藏订阅链接";
    });
  }

  document.querySelectorAll("[data-qr-frame]").forEach((frame) => {
    const setBlur = (blurred) =>
      frame.setAttribute("data-blurred", String(blurred));
    frame.addEventListener("click", () => {
      setBlur(frame.getAttribute("data-blurred") !== "true");
    });
    frame.addEventListener("blur", () => setBlur(true));
  });
})();
