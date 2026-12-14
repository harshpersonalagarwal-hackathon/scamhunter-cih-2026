import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./app";
import "./index.css";

const root_el = document.getElementById("root");
if (root_el) {
  createRoot(root_el).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
