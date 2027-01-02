import { createRoot } from "react-dom/client";
import { App } from "./App";
import { CrashBoundary } from "./crash";
import "./styles.css";

createRoot(document.getElementById("root")!).render(
  <CrashBoundary>
    <App />
  </CrashBoundary>,
);
