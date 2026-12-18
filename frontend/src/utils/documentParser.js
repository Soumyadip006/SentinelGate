import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

export const MAX_INDIRECT_CONTEXT_CHARS = 16000;
export const MAX_RAW_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB browser guard
export const ACCEPTED_DOC_EXTENSIONS = [".pdf", ".txt", ".md", ".csv", ".json", ".log"];

function getExtension(fileName = "") {
  const idx = fileName.lastIndexOf(".");
  return idx >= 0 ? fileName.slice(idx).toLowerCase() : "";
}

async function extractPdfText(file) {
  const buffer = await file.arrayBuffer();
  const loadingTask = pdfjsLib.getDocument({ data: new Uint8Array(buffer) });
  let pdf = null;
  try {
    pdf = await loadingTask.promise;
    const pageTexts = [];
    for (let pageNum = 1; pageNum <= pdf.numPages; pageNum++) {
      const page = await pdf.getPage(pageNum);
      const content = await page.getTextContent();
      let pageStr = "";
      for (const item of content.items || []) {
        if (!item || typeof item.str !== "string") continue;
        pageStr += item.str;
        pageStr += item.hasEOL ? "\n" : " ";
      }
      const cleanedPage = pageStr.trim();
      if (cleanedPage) {
        pageTexts.push(cleanedPage);
      }
    }
    const text = pageTexts.join("\n\n").trim();
    if (!text) {
      throw new Error(
        "No selectable text found in this PDF (it may be a scanned image-only PDF)."
      );
    }
    return {
      text,
      fileName: file.name,
      fileType: "pdf",
      pageCount: pdf.numPages,
      charCount: text.length,
    };
  } finally {
    if (pdf && typeof pdf.destroy === "function") {
      await pdf.destroy();
    }
  }
}

/**
 * Extract plain UTF-8 text from an uploaded PDF or text-based RAG document in the browser.
 * Preserves hidden Unicode/obfuscation tokens so SentinelGate Stage 1/2 can inspect them.
 */
export async function extractDocumentText(file) {
  if (!file) {
    throw new Error("No file selected.");
  }

  const ext = getExtension(file.name);
  if (!ACCEPTED_DOC_EXTENSIONS.includes(ext)) {
    throw new Error(
      `Unsupported file type '${ext || "unknown"}'. Supported: ${ACCEPTED_DOC_EXTENSIONS.join(", ")}.`
    );
  }

  if (file.size > MAX_RAW_UPLOAD_BYTES) {
    throw new Error("File exceeds the 10 MB client upload limit.");
  }

  if (ext === ".pdf") {
    return extractPdfText(file);
  }

  const rawText = await file.text();
  const text = rawText.trim();
  if (!text) {
    throw new Error("The uploaded document is empty.");
  }

  return {
    text,
    fileName: file.name,
    fileType: ext.slice(1),
    pageCount: null,
    charCount: text.length,
  };
}
