// Thin top-level facade for Zero-Lock-In Import / Export, PhoenixPlayground
// .exs repro, HexDocs llms.txt fetcher, and GitHub / GitLab tar.gz import.

export {
  createZipBlob,
  triggerDownload,
  GRADUATE_PROD_EXS,
  GRADUATE_RUNTIME_EXS,
  GRADUATE_RELEASE_EX,
  GRADUATE_README,
} from "./__phx/ide/import/archive_zip.js";

export {
  buildPlaygroundExs,
  MAX_REPRO_DECOMPRESSED_BYTES,
  encodeReproHash,
  decodeReproHash,
  fetchHexDocsLlmsTxt,
  isLikelyRepoImportInput,
} from "./__phx/ide/import/repro_and_hexdocs.js";

export {
  MAX_GIT_ARCHIVE_BYTES,
  MAX_TAR_DECOMPRESSED_BYTES,
  MAX_TAR_SINGLE_FILE_BYTES,
  MAX_TAR_FILES,
  parseRepoImportSpec,
  buildGitArchiveUrl,
  fetchGitArchive,
  extractTarGzArchive,
} from "./__phx/ide/import/git_tar_import.js";
