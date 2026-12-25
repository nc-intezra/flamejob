import { html } from "./ui.js";
const PATHS = {
  jobs: "M4 6h16M4 12h10M4 18h13",
  results: "M14.5 9.5a4.5 4.5 0 1 0-4 4.5L12 15.5h2V18h2.500v2.500H20V17l-5.600-5.600c.1-.6.1-1.2.1-1.900ZM9.500 8.500h.01",
  files: "M4 6.500C4 5.700 4.700 5 5.500 5H10l2 2.500h6.500c.8 0 1.500.7 1.500 1.500v8.500c0 .8-.7 1.500-1.500 1.500h-13c-.8 0-1.500-.7-1.500-1.500v-11Z",
  fleet: "M4 5h16v6H4zM4 13h16v6H4zM7.500 8h.01M7.500 16h.01M11 8h6M11 16h6",
  settings: "M4 7h9m5 0h2M4 17h2m5 0h9M15.500 4.500v5M8.500 14.500v5",
  plus: "M12 5v14M5 12h14",
  close: "M6 6l12 12M18 6 6 18",
  more: "M5.500 12h.01M12 12h.01M18.500 12h.01",
  check: "M5 12.500l4.500 4.500L19 7.500",
  back: "M14.500 5.500 8 12l6.500 6.500",
};
export const Icon = ({ name, size = 20 }) => html`<svg class="icon" width=${size} height=${size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
  stroke-width=${name === "more" ? 3 : 1.8} stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=${PATHS[name]} /></svg>`;
