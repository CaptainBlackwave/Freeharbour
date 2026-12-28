// Dataset preview — safe CSV / JSONL sample parsing + table rendering.
// Pure (no DOM). Everything rendered is HTML-escaped and size-capped, so a
// hostile dataset file cannot inject markup or blow up the page.
import { escapeHtml } from './lib.js';

export const PREVIEW_MAX_ROWS = 20;
export const PREVIEW_MAX_COLS = 12;
const MAX_CELL = 200;
const MAX_INPUT = 512 * 1024; // parse at most 512 KiB of sample text

export function isPreviewableFile(path) {
  return /\.(csv|tsv|jsonl|ndjson)$/i.test(String(path ?? ''));
}

export function previewFormat(pathOrFormat) {
  const s = String(pathOrFormat ?? '').toLowerCase();
  if (s.endsWith('.tsv') || s === 'tsv') return 'tsv';
  if (/\.(jsonl|ndjson)$/.test(s) || s === 'jsonl' || s === 'ndjson') return 'jsonl';
  return 'csv';
}

function capCell(v) {
  const s = v === null || v === undefined ? ''
    : typeof v === 'object' ? JSON.stringify(v) : String(v);
  return s.length > MAX_CELL ? `${s.slice(0, MAX_CELL)}…` : s;
}

/** RFC-4180-ish CSV/TSV: quoted fields, "" escapes, embedded newlines/commas. */
export function parseDelimited(text, delimiter = ',', { maxRows = PREVIEW_MAX_ROWS, maxCols = PREVIEW_MAX_COLS } = {}) {
  const src = String(text ?? '').replace(/^﻿/, '').slice(0, MAX_INPUT);
  const rows = [];
  let row = []; let cell = ''; let inQuotes = false;
  const pushCell = () => { row.push(capCell(cell)); cell = ''; };
  const pushRow = () => { pushCell(); if (row.some((c) => c !== '')) rows.push(row); row = []; };
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"' && src[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') inQuotes = false;
      else cell += ch;
    } else if (ch === '"' && cell === '') inQuotes = true;
    else if (ch === delimiter) pushCell();
    else if (ch === '\n') { pushRow(); if (rows.length > maxRows) break; }
    else if (ch !== '\r') cell += ch;
  }
  if (cell !== '' || row.length) pushRow();
  if (!rows.length) return { columns: [], rows: [], truncated: false, errors: 0 };
  const columns = rows[0].slice(0, maxCols).map((c, i) => c || `column_${i + 1}`);
  const body = rows.slice(1, maxRows + 1)
    .map((r) => columns.map((_, i) => r[i] ?? ''));
  return { columns, rows: body, truncated: rows.length - 1 > maxRows, errors: 0 };
}

export function parseCsv(text, opts) { return parseDelimited(text, ',', opts); }

/** JSON Lines: one JSON object per line; columns are the union of keys. */
export function parseJsonl(text, { maxRows = PREVIEW_MAX_ROWS, maxCols = PREVIEW_MAX_COLS } = {}) {
  const src = String(text ?? '').slice(0, MAX_INPUT);
  const columns = []; const objects = []; let errors = 0; let seen = 0;
  for (const line of src.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    seen++;
    let obj;
    try { obj = JSON.parse(t); } catch { errors++; continue; }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) obj = { value: obj };
    for (const k of Object.keys(obj)) if (!columns.includes(k) && columns.length < maxCols) columns.push(k);
    if (objects.length < maxRows) objects.push(obj);
  }
  const rows = objects.map((o) => columns.map((c) => capCell(o[c])));
  return { columns, rows, truncated: seen - errors > maxRows, errors };
}

export function parseDatasetPreview(text, pathOrFormat = 'csv', opts) {
  const format = previewFormat(pathOrFormat);
  const parsed = format === 'jsonl' ? parseJsonl(text, opts)
    : parseDelimited(text, format === 'tsv' ? '\t' : ',', opts);
  return { format, ...parsed };
}

/** Rough per-column type from the sampled rows: number | boolean | text. */
export function columnTypes(preview) {
  return (preview?.columns ?? []).map((_, i) => {
    const vals = (preview.rows ?? []).map((r) => r[i]).filter((v) => v !== '');
    if (!vals.length) return 'text';
    if (vals.every((v) => /^(true|false)$/i.test(v))) return 'boolean';
    if (vals.every((v) => Number.isFinite(Number(v)))) return 'number';
    return 'text';
  });
}

/** Escaped HTML table for a parsed preview (safe for innerHTML). */
export function renderPreviewTable(preview) {
  if (!preview?.columns?.length) return '<p class="muted">No rows could be parsed from this sample.</p>';
  const types = columnTypes(preview);
  const head = preview.columns.map((c, i) =>
    `<th>${escapeHtml(c)}<span class="col-type">${escapeHtml(types[i])}</span></th>`).join('');
  const body = preview.rows.map((r) =>
    `<tr>${r.map((c) => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`).join('');
  const notes = [
    `${preview.rows.length} sample row${preview.rows.length === 1 ? '' : 's'}`,
    `${preview.columns.length} column${preview.columns.length === 1 ? '' : 's'}`,
    preview.truncated ? 'more rows in the full file' : '',
    preview.errors ? `${preview.errors} unparseable line${preview.errors === 1 ? '' : 's'} skipped` : '',
  ].filter(Boolean).join(' · ');
  return `<div class="tablewrap preview-table"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>
<p class="muted preview-note">${escapeHtml(notes)} (${escapeHtml(preview.format.toUpperCase())} preview, cells truncated)</p>`;
}
