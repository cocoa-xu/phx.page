import fs from "node:fs";
import path from "node:path";

export const IDE_BASE_STYLE_FILES = Object.freeze([
  "00a-editor-base.css",
  "00b-dock-base.css",
]);

export const IDE_STYLE_FILES = Object.freeze([
  "01-base-and-chrome.css",
  "02-workbench-dock-editor.css",
  "03-agent-preview-logs.css",
  "04-modals-and-share.css",
  "05-terminal-db-hex-shortcuts.css",
  "06-cluster-and-responsive.css",
]);

export const IDE_ALL_STYLE_FILES = Object.freeze([
  ...IDE_BASE_STYLE_FILES,
  ...IDE_STYLE_FILES,
]);

export function readIdeStyleSlice(repoRoot, fileName) {
  return fs.readFileSync(path.join(repoRoot, "public", "__phx", "styles", fileName), "utf8");
}

export function readIdeStylesCss(repoRoot) {
  return IDE_STYLE_FILES.map((fileName) => readIdeStyleSlice(repoRoot, fileName)).join("");
}
