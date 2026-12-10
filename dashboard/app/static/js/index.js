/* Strona listy spraw: upload (drag & drop), skanowanie inbox, usuwanie, klikalne wiersze. */
"use strict";

(function () {
  const { api, toast } = window.FT;
  const dropzone = document.getElementById("dropzone");
  const input = document.getElementById("file-input");
  const status = document.getElementById("upload-status");

  async function upload(files) {
    const list = Array.from(files);
    const zip = list.find((f) => f.name.toLowerCase().endsWith(".zip"));
    const sidecar = list.find((f) => f.name.toLowerCase().endsWith(".sha256"));
    if (!zip) {
      toast("Select a .zip evidence package.", true);
      return;
    }
    const form = new FormData();
    form.append("file", zip);
    if (sidecar) form.append("sidecar", sidecar);

    status.textContent = `Uploading and verifying ${zip.name}…`;
    dropzone.classList.add("pointer-events-none", "opacity-70");
    try {
      const meta = await api("/api/cases", { method: "POST", body: form });
      status.textContent = `${meta.verdict}: ${meta.caseId || meta.id}`;
      window.location.href = `/cases/${meta.id}`;
    } catch (err) {
      status.textContent = "";
      toast(`Upload failed: ${err.message}`, true);
    } finally {
      dropzone.classList.remove("pointer-events-none", "opacity-70");
    }
  }

  input.addEventListener("change", () => input.files.length && upload(input.files));
  ["dragenter", "dragover"].forEach((type) =>
    dropzone.addEventListener(type, (e) => { e.preventDefault(); dropzone.classList.add("is-dragging"); }));
  ["dragleave", "drop"].forEach((type) =>
    dropzone.addEventListener(type, (e) => { e.preventDefault(); dropzone.classList.remove("is-dragging"); }));
  dropzone.addEventListener("drop", (e) => e.dataTransfer.files.length && upload(e.dataTransfer.files));

  document.getElementById("scan-inbox").addEventListener("click", async (e) => {
    const button = e.currentTarget;
    button.disabled = true;
    button.textContent = "Scanning…";
    try {
      const result = await api("/api/inbox/scan", { method: "POST" });
      toast(`Inbox scanned: ${result.imported} package(s).`);
      setTimeout(() => window.location.reload(), 600);
    } catch (err) {
      toast(`Scan failed: ${err.message}`, true);
    } finally {
      button.disabled = false;
      button.textContent = "Scan inbox folder";
    }
  });

  document.querySelectorAll(".js-delete").forEach((button) =>
    button.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!window.confirm(`Delete case "${button.dataset.name}" from the dashboard? The original package file is not affected.`)) return;
      try {
        await api(`/api/cases/${button.dataset.id}`, { method: "DELETE" });
        button.closest("tr").remove();
        toast("Case deleted.");
      } catch (err) {
        toast(`Delete failed: ${err.message}`, true);
      }
    }));

  document.querySelectorAll(".row-link").forEach((row) =>
    row.addEventListener("click", (e) => {
      if (e.target.closest("a, button")) return;
      window.location.href = row.dataset.href;
    }));
})();
