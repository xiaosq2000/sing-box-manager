(() => {
  const get = (id) => document.getElementById(id);
  const root = document.documentElement;
  const theme = get("theme-toggle");
  const darkQuery = window.matchMedia?.("(prefers-color-scheme: dark)");
  const currentTheme = () =>
    root.dataset.theme || (darkQuery?.matches ? "dark" : "light");
  function describe() {
    const label =
      currentTheme() === "dark" ? "切换到浅色模式" : "切换到深色模式";
    theme.title = label;
    theme.setAttribute("aria-label", label);
  }
  describe();
  darkQuery?.addEventListener?.("change", describe);
  theme.onclick = () => {
    const next = currentTheme() === "dark" ? "light" : "dark";
    root.dataset.theme = next;
    describe();
    try {
      localStorage.setItem("sbm-theme", next);
    } catch {}
  };

  async function copy(text) {
    if (navigator.clipboard?.writeText)
      return navigator.clipboard.writeText(text);
    const field = document.createElement("textarea");
    field.value = text;
    field.style.cssText = "position:fixed;opacity:0";
    document.body.append(field);
    try {
      field.select();
      if (!document.execCommand("copy")) throw Error();
    } finally {
      field.remove();
    }
  }
  document.querySelectorAll("[data-copy-text]").forEach((button) => {
    const iconOnly = button.hasAttribute("data-copy-icon");
    const label = iconOnly
      ? button.getAttribute("aria-label")
      : button.textContent;
    let timer;
    button.onclick = async () => {
      clearTimeout(timer);
      const setStatus = (state, msg) => {
        if (state) button.dataset.state = state;
        else delete button.dataset.state;
        if (iconOnly) {
          button.title = msg;
          button.setAttribute("aria-label", msg);
        } else {
          button.textContent = msg;
        }
      };
      try {
        await copy(button.dataset.copyText);
        setStatus("ok", "已复制");
      } catch {
        setStatus("error", "复制失败");
      }
      timer = setTimeout(() => setStatus("", label), 1800);
    };
  });

  const url = get("url");
  const masked = url.textContent;
  const reveal = get("reveal");
  reveal.onclick = () => {
    const show = reveal.getAttribute("aria-pressed") !== "true";
    reveal.setAttribute("aria-pressed", show);
    const label = show ? "隐藏订阅链接" : "显示订阅链接";
    reveal.title = label;
    reveal.setAttribute("aria-label", label);
    url.textContent = show ? get("copy-url").dataset.copyText : masked;
  };

  const qr = document.querySelector("[data-qr-toggle]");
  const hint = qr.getAttribute("aria-label");
  function blurQr(blurred) {
    qr.dataset.blurred = blurred;
    qr.setAttribute("aria-label", blurred ? hint : "点击隐藏二维码");
  }
  qr.onclick = () => {
    qr.focus();
    blurQr(qr.dataset.blurred !== "true");
  };
  qr.onblur = () => blurQr(true);
})();
