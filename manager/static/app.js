// Live job log: poll /jobs/<id>/log until the job finishes.
(function () {
  const pre = document.getElementById("job-log");
  if (!pre) return;
  const jobId = pre.dataset.job;
  const stateEl = document.getElementById("job-state");
  const elapsedEl = document.getElementById("job-elapsed");
  let offset = 0;

  async function poll() {
    let data;
    try {
      const resp = await fetch(`/jobs/${jobId}/log?offset=${offset}`, { credentials: "same-origin" });
      if (!resp.ok) throw new Error(resp.status);
      data = await resp.json();
    } catch (err) {
      setTimeout(poll, 3000);
      return;
    }
    if (data.text) {
      const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
      pre.textContent += data.text;
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
    offset = data.offset;
    stateEl.innerHTML = `<span class="badge ${data.state}">${data.state}</span>`;
    elapsedEl.textContent = `${data.elapsed}s`;
    if (data.state === "queued" || data.state === "running" || data.text) {
      setTimeout(poll, 1000);
    } else if (data.state === "failed" && data.exit_code !== null) {
      pre.textContent += `\n[exit code ${data.exit_code}]`;
    }
  }
  poll();
})();

// Select-all checkbox in tables.
document.querySelectorAll("[data-select-all]").forEach((box) => {
  box.addEventListener("change", () => {
    const name = box.dataset.selectAll || "ids";
    box.closest("table").querySelectorAll(`input[name="${name}"]:not(:disabled)`).forEach((cb) => { cb.checked = box.checked; });
  });
});

// Ask before destructive actions.
document.querySelectorAll("form[data-confirm]").forEach((form) => {
  form.addEventListener("submit", (e) => { if (!confirm(form.dataset.confirm)) e.preventDefault(); });
});
document.querySelectorAll("button[data-confirm]").forEach((btn) => {
  btn.addEventListener("click", (e) => { if (!confirm(btn.dataset.confirm)) e.preventDefault(); });
});

// Chart hover: show the bar's value in the row's readout (the title attribute covers keyboard/screen readers).
document.querySelectorAll("[data-chart]").forEach((chart) => {
  const tip = chart.querySelector("[data-tip]");
  chart.querySelectorAll("[data-bar]").forEach((bar) => {
    const show = () => { tip.textContent = bar.dataset.bar; tip.hidden = false; };
    bar.addEventListener("mouseenter", show);
    bar.addEventListener("focus", show);
    bar.addEventListener("mouseleave", () => { tip.hidden = true; });
    bar.addEventListener("blur", () => { tip.hidden = true; });
  });
});

// Reload while background jobs run, unless the user is selecting or typing.
(function () {
  const el = document.querySelector("[data-autorefresh]");
  if (!el) return;
  const seconds = parseInt(el.dataset.autorefresh, 10) || 5;
  setTimeout(function tick() {
    const active = document.activeElement;
    const typing = active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName) && active.type !== "checkbox";
    const selected = document.querySelector("input[name=ids]:checked");
    if (typing || selected) { setTimeout(tick, seconds * 1000); return; }
    sessionStorage.setItem("scroll:" + location.href, String(window.scrollY));
    location.reload();
  }, seconds * 1000);
})();

// Keep the scroll position across auto-refreshes.
(function () {
  const key = "scroll:" + location.href;
  const y = sessionStorage.getItem(key);
  if (y !== null) { sessionStorage.removeItem(key); window.scrollTo(0, parseInt(y, 10)); }
})();

// Run tests: one-line summary of each test's settings; dim tests that are not ticked.
(function () {
  const form = document.getElementById("run-tests");
  if (!form) return;
  const labels = (box, name) => [...box.querySelectorAll(`input[name="${name}"]:checked`)].map((i) => i.dataset.label || i.value);
  const count = (box, name) => [box.querySelectorAll(`input[name="${name}"]:checked`).length, box.querySelectorAll(`input[name="${name}"]`).length];
  const summaries = {
    webfilter(box) {
      const [g, gAll] = count(box, "groups");
      const src = labels(box, "sources");
      return [labels(box, "mode")[0] || "Quick", src.length ? src.join(" + ") : "no source", g === gAll ? `all ${gAll} groups` : `${g} of ${gAll} groups`].join(" · ");
    },
    antivirus(box) {
      const s = labels(box, "schemes");
      const [f, fAll] = count(box, "formats");
      return [s.length ? s.join(" + ") : "no protocol", f === fAll ? "all formats" : labels(box, "formats").join(", ") || "no format"].join(" · ");
    },
    appcontrol(box) {
      const [a, aAll] = count(box, "apps");
      return a === aAll ? `all ${aAll} applications` : `${a} of ${aAll} applications`;
    },
    ips(box) {
      const [f, fAll] = count(box, "families");
      return f === fAll ? `all ${fAll} families` : `${f} of ${fAll} families`;
    },
    volume(box) {
      const mode = (box.querySelector("input[name=source_mode]:checked") || {}).value;
      const rep = parseInt(box.querySelector("[data-volume=repeat]").value, 10) || 1;
      const par = parseInt(box.querySelector("[data-volume=parallel]").value, 10) || 1;
      const pick = parseInt((box.querySelector("[data-volume=sample]") || {}).value, 10) || 0;
      const src = { rotate: "rotate source IPs", each: "every source IP runs everything", data: "data IP only" }[mode] || "";
      return [src, rep > 1 ? `${rep} rounds` : "1 round", par > 1 ? `${par} in parallel` : "one at a time",
        ...(pick ? [`${pick} random picks per test`] : [])].join(" · ");
    },
  };
  function update() {
    form.querySelectorAll(".test-option").forEach((box) => {
      const tick = box.querySelector("input[name=tests]");
      box.classList.toggle("off", tick ? !tick.checked : false);
      box.querySelector("[data-summary]").textContent = summaries[box.dataset.test](box);
    });
  }
  form.addEventListener("change", update);
  form.addEventListener("input", update);
  update();
})();

// Checkbox that shows/hides a block (data-toggle="#id": shown when unticked).
document.querySelectorAll("input[data-toggle]").forEach((box) => {
  const target = document.querySelector(box.dataset.toggle);
  box.addEventListener("change", () => { target.hidden = box.checked; });
});
