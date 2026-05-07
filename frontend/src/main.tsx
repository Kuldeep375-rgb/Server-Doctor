import { createRoot } from "react-dom/client";
import App from "./App.tsx";
import "./index.css";

/**
 * Server Doctor - Application Bootstrap
 * This is the root entry point that renders the Server Doctor controller.
 */

const rootElement = document.getElementById("root");

if (!rootElement) {
  throw new Error("Failed to find the root element for Server Doctor. System check required.");
}

createRoot(rootElement).render(<App />);
