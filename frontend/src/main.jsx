import React from "react";
import { createRoot } from "react-dom/client";

function loadClassicScript(src) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = src;
    script.onload = resolve;
    script.onerror = () => reject(new Error(`Could not load ${src}`));
    document.head.appendChild(script);
  });
}

async function start() {
  await loadClassicScript("/static/js/socket.io.min.js");
  await loadClassicScript("/static/js/crypto.js");
  await loadClassicScript("/static/js/certificates.js");
  const { default: App } = await import("./App.jsx");
  createRoot(document.getElementById("root")).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  );
}

start().catch((error) => {
  const root = document.getElementById("root");
  root.textContent = `CertiChat could not start: ${error.message}`;
});
