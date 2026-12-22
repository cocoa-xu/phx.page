// Recursive safe drag-and-drop file & folder collector for phx.page workspace uploads.

import { IGNORED_UPLOAD_DIRS, validateRelativeUploadPath } from "./validators.js";

function readAllDirectoryEntries(dirEntry) {
  return new Promise((resolve, reject) => {
    const reader = dirEntry.createReader();
    const collected = [];
    const readBatch = () => {
      reader.readEntries(
        (batch) => {
          if (!batch || batch.length === 0) {
            resolve(collected);
            return;
          }
          for (const entry of batch) collected.push(entry);
          readBatch();
        },
        (err) => reject(err)
      );
    };
    readBatch();
  });
}

function readEntryFile(fileEntry) {
  return new Promise((resolve, reject) => {
    fileEntry.file(resolve, reject);
  });
}

/**
 * Recursively collects dropped files AND folders from either a raw DragEvent
 * `DataTransfer` OR a pre-captured snapshot `{ rootEntries, fallbackFiles }`
 * extracted synchronously during the `drop` event before any `await`.
 *
 * @param {DataTransfer | { rootEntries?: Array<any>, fallbackFiles?: Array<File> }} input
 * @param {{ maxFiles?: number, maxTotalBytes?: number }} [options]
 * @returns {Promise<{
 *   files: Array<{ relPath: string, bytes: Uint8Array, size: number }>,
 *   skipped: number,
 *   totalBytes: number,
 * }>}
 */
export async function collectDroppedEntries(
  input,
  { maxFiles = 250, maxTotalBytes = 32 * 1024 * 1024 } = {}
) {
  const files = [];
  let skipped = 0;
  let totalBytes = 0;

  if (!input) {
    return { files, skipped, totalBytes };
  }

  const rootEntries = [];
  const fallbackFiles = [];
  const isPreCaptured =
    typeof input === "object" &&
    (Array.isArray(input.rootEntries) || Array.isArray(input.fallbackFiles));

  if (isPreCaptured) {
    if (Array.isArray(input.rootEntries)) {
      for (const entry of input.rootEntries) {
        if (entry) rootEntries.push(entry);
      }
    }
    if (Array.isArray(input.fallbackFiles)) {
      for (const f of input.fallbackFiles) {
        if (f) fallbackFiles.push(f);
      }
    }
  } else if (input.items && input.items.length > 0) {
    for (let i = 0; i < input.items.length; i += 1) {
      const item = input.items[i];
      if (!item || (item.kind && item.kind !== "file")) continue;
      if (typeof item.webkitGetAsEntry === "function") {
        const entry = item.webkitGetAsEntry();
        if (entry) {
          rootEntries.push(entry);
          continue;
        }
      }
      if (typeof item.getAsFile === "function") {
        const f = item.getAsFile();
        if (f) fallbackFiles.push(f);
      }
    }
  } else if (input.files && input.files.length > 0) {
    for (let i = 0; i < input.files.length; i += 1) {
      const f = input.files[i];
      if (f) fallbackFiles.push(f);
    }
  }

  async function addFile(rawRelPath, fileObj) {
    const check = validateRelativeUploadPath(rawRelPath);
    if (!check.ok) {
      skipped += 1;
      return;
    }

    if (files.length + 1 > maxFiles) {
      throw new Error(`Upload limit exceeded (maximum ${maxFiles} files allowed per drop)`);
    }

    const declaredSize = Number(fileObj?.size || 0);
    if (totalBytes + declaredSize > maxTotalBytes) {
      const mb = Math.round((maxTotalBytes / (1024 * 1024)) * 10) / 10;
      throw new Error(`Upload size limit exceeded (maximum ${mb} MiB allowed per drop)`);
    }

    const buf = await fileObj.arrayBuffer();
    const bytes = new Uint8Array(buf);
    if (totalBytes + bytes.byteLength > maxTotalBytes) {
      const mb = Math.round((maxTotalBytes / (1024 * 1024)) * 10) / 10;
      throw new Error(`Upload size limit exceeded (maximum ${mb} MiB allowed per drop)`);
    }

    totalBytes += bytes.byteLength;
    files.push({
      relPath: check.path,
      bytes,
      size: bytes.byteLength,
    });
  }

  async function walkEntry(entry, prefix) {
    if (!entry) return;
    const name = String(entry.name || "");
    if (!name || name === "." || name === "..") {
      skipped += 1;
      return;
    }

    if (entry.isDirectory) {
      if (IGNORED_UPLOAD_DIRS.has(name)) {
        skipped += 1;
        return;
      }
      const nextPrefix = prefix ? `${prefix}/${name}` : name;
      const children = await readAllDirectoryEntries(entry);
      for (const child of children) {
        await walkEntry(child, nextPrefix);
      }
      return;
    }

    if (entry.isFile) {
      const relPath = prefix ? `${prefix}/${name}` : name;
      const lowerName = name.toLowerCase();
      if (
        name === ".DS_Store" ||
        /^demo_dev\.db(?:-(?:wal|shm|journal))?$/.test(lowerName) ||
        /\.(?:db-wal|db-shm|db-journal)$/.test(lowerName)
      ) {
        skipped += 1;
        return;
      }
      const fileObj = await readEntryFile(entry);
      await addFile(relPath, fileObj);
    }
  }

  for (const entry of rootEntries) {
    await walkEntry(entry, "");
  }

  for (const fileObj of fallbackFiles) {
    const rawPath = String(fileObj.webkitRelativePath || fileObj.name || "");
    await addFile(rawPath, fileObj);
  }

  files.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  return { files, skipped, totalBytes };
}
