#!/usr/bin/env node
// Pulls publishable notes out of the Obsidian vault and into this repo's
// content/ folder, ready to be committed and deployed by Quartz.
//
// A note is published if either:
//   - it lives under the vault's `Public/` folder, or
//   - it has `publish: true` in its YAML frontmatter, anywhere in the vault.
//
// Any attachment (image, pdf, etc.) referenced by a published note is also
// copied in, so embeds resolve once the site is built.
//
// Usage: node scripts/sync-vault-content.mjs [vaultPath]
// Defaults to the VAULT_DIR env var, then ~/notes/main-two.

import fs from "node:fs"
import path from "node:path"
import os from "node:os"
import matter from "gray-matter"

const repoRoot = path.resolve(import.meta.dirname, "..")
const contentDir = path.join(repoRoot, "content")

const vaultDir = path.resolve(
  process.argv[2] || process.env.VAULT_DIR || path.join(os.homedir(), "notes", "main-two"),
)

const PUBLIC_FOLDER = "Public"
const EXCLUDE_DIRS = new Set([
  ".git",
  ".obsidian",
  ".claudian",
  ".trash",
  "node_modules",
])

const ATTACHMENT_EXT = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".bmp",
  ".pdf", ".mp4", ".mov", ".webm", ".mp3", ".wav", ".m4a",
])

if (!fs.existsSync(vaultDir)) {
  console.error(`Vault not found at ${vaultDir}`)
  process.exit(1)
}

/** Recursively list every file under dir, skipping excluded dirs. */
function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (EXCLUDE_DIRS.has(entry.name)) continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walk(full, out)
    else out.push(full)
  }
  return out
}

function copyFile(absSrc, relDest) {
  const dest = path.join(contentDir, relDest)
  fs.mkdirSync(path.dirname(dest), { recursive: true })
  fs.copyFileSync(absSrc, dest)
}

// 1. Reset content/ (but keep it from disappearing entirely).
if (fs.existsSync(contentDir)) {
  for (const entry of fs.readdirSync(contentDir)) {
    fs.rmSync(path.join(contentDir, entry), { recursive: true, force: true })
  }
} else {
  fs.mkdirSync(contentDir, { recursive: true })
}

const allFiles = walk(vaultDir)
const byBasename = new Map() // basename -> absolute path, for attachment lookup
for (const f of allFiles) {
  const base = path.basename(f)
  if (!byBasename.has(base)) byBasename.set(base, f)
}

const publicPrefix = PUBLIC_FOLDER + path.sep
const copiedNotes = []
const attachmentsNeeded = new Set()

for (const absPath of allFiles) {
  if (path.extname(absPath) !== ".md") continue
  const relPath = path.relative(vaultDir, absPath)

  const underPublic = relPath === PUBLIC_FOLDER || relPath.startsWith(publicPrefix)

  const raw = fs.readFileSync(absPath, "utf8")
  let frontmatter = {}
  try {
    ;({ data: frontmatter } = matter(raw))
  } catch {
    // malformed frontmatter; still eligible via folder rule, just skip the flag check
  }
  const optedIn = frontmatter?.publish === true

  if (!underPublic && !optedIn) continue

  const destRel = underPublic ? relPath.slice(publicPrefix.length) || path.basename(relPath) : relPath
  copyFile(absPath, destRel)
  copiedNotes.push({ absPath, raw, destRel })

  // Collect embed/link targets: ![[file]], [[file]], ![alt](file)
  const wikiMatches = raw.matchAll(/!?\[\[([^\]|#]+)/g)
  for (const m of wikiMatches) attachmentsNeeded.add(m[1].trim())
  const mdLinkMatches = raw.matchAll(/!\[[^\]]*\]\(([^)\s]+)\)/g)
  for (const m of mdLinkMatches) attachmentsNeeded.add(decodeURIComponent(m[1].trim()))
}

// 2. Copy referenced attachments, preserving their vault-relative path so
//    Quartz's "shortest path" link resolution can still find them by name.
let copiedAttachments = 0
for (const ref of attachmentsNeeded) {
  const base = path.basename(ref)
  const ext = path.extname(base).toLowerCase()
  if (ext === ".md" || ext === "") continue // note links, not attachments
  if (!ATTACHMENT_EXT.has(ext)) continue
  const absSrc = byBasename.get(base)
  if (!absSrc) continue
  const relSrc = path.relative(vaultDir, absSrc)
  copyFile(absSrc, relSrc)
  copiedAttachments++
}

console.log(`Vault:   ${vaultDir}`)
console.log(`Notes:   ${copiedNotes.length} copied into content/`)
console.log(`Files:   ${copiedAttachments} attachment(s) copied`)

if (copiedNotes.length === 0) {
  console.warn(
    `No notes published. Add notes under "${PUBLIC_FOLDER}/" in the vault, ` +
      `or set "publish: true" in a note's frontmatter.`,
  )
}
