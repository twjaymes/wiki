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
// content/ is committed to this public repo, so a note's Markdown is public on
// GitHub, not only its built page (wiki#5). So the sync refuses a note with a
// `password` in its frontmatter, and one whose frontmatter it can't read, since
// it can't tell whether that one holds a password; and it strips `%%comments%%`.
// It builds the new content/ in a staging folder beside it and swaps it in only
// once every note has passed, so a refusal, an error, or a vault with no
// publishable notes exits 1 and leaves content/ as it was.
//
// Usage: node scripts/sync-vault-content.mjs [vaultPath]
// Defaults to the VAULT_DIR env var, then ~/notes/main-two.

import fs from "node:fs"
import path from "node:path"
import os from "node:os"
import matter from "gray-matter"

const PUBLIC_FOLDER = "Public"
const EXCLUDE_DIRS = new Set([".git", ".obsidian", ".claudian", ".trash", "node_modules"])

const ATTACHMENT_EXT = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".svg",
  ".webp",
  ".bmp",
  ".pdf",
  ".mp4",
  ".mov",
  ".webm",
  ".mp3",
  ".wav",
  ".m4a",
])

// The frontmatter field the encrypted-pages plugin read a page's password from.
// The plugin is off (quartz.config.yaml): its password would sit in content/ in
// plain text (wiki#5).
const PASSWORD_FIELD = "password"

// The staging folder's name starts with this; .gitignore ignores it, so one a
// killed sync leaves behind is never committed.
const STAGING_PREFIX = ".content-sync-"

/** A reason the sync stops without touching content/; the CLI prints it and exits 1. */
export class SyncError extends Error {}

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

/** A markdown link's target, URL-decoded; one that isn't valid percent-encoding (`100%.png`) as written. */
export function decodeRef(ref) {
  try {
    return decodeURIComponent(ref)
  } catch {
    return ref
  }
}

const FRONTMATTER = /^---[ \t]*\r?\n(?:[\s\S]*?\r?\n)?---[ \t]*(?:\r?\n|$)/
const FENCE = /^ {0,3}(`{3,}|~{3,})/
const CLOSING_FENCE = /^ {0,3}(`{3,}|~{3,})[ \t]*\r?\n?$/

/** The index of the next run of exactly `n` backticks in `line` from `from`, or -1. */
function closingRun(line, from, n) {
  for (let i = line.indexOf("`", from); i !== -1; i = line.indexOf("`", i)) {
    let end = i
    while (line[end] === "`") end++
    if (end - i === n) return i
    i = end
  }
  return -1
}

/**
 * A note's text with its Obsidian `%%comments%%` taken out, inline or across lines, so they don't
 * reach the public repo. Frontmatter, fenced code blocks and inline code on one line are kept as
 * written, as Obsidian reads `%%` there as text. A `%%` never closed hides the rest of the note, as in
 * Obsidian. Code this can't see (a fence inside a list or quote, a code span across lines) has its
 * `%%` read as a comment: stripping too much shows on the page, while stripping too little publishes
 * what was hidden.
 */
export function stripComments(text) {
  const frontmatter = text.match(FRONTMATTER)?.[0] ?? ""
  let out = frontmatter
  let fence = null
  let inComment = false
  for (const line of text.slice(frontmatter.length).split(/(?<=\n)/)) {
    if (!inComment && fence) {
      out += line
      const close = line.match(CLOSING_FENCE)
      if (close && close[1][0] === fence[0] && close[1].length >= fence.length) fence = null
      continue
    }
    if (!inComment) {
      const open = line.match(FENCE)
      if (open) {
        fence = open[1]
        out += line
        continue
      }
    }
    let i = 0
    while (i < line.length) {
      if (inComment) {
        const close = line.indexOf("%%", i)
        if (close === -1) break
        inComment = false
        i = close + 2
      } else if (line[i] === "`") {
        let end = i
        while (line[end] === "`") end++
        const close = closingRun(line, end, end - i)
        const stop = close === -1 ? end : close + (end - i)
        out += line.slice(i, stop)
        i = stop
      } else if (line.startsWith("%%", i)) {
        inComment = true
        i += 2
      } else {
        out += line[i]
        i++
      }
    }
  }
  return out
}

/**
 * Sync the vault's publishable notes, and the attachments they embed, into contentDir. -> { notes,
 * attachments }, the counts copied. Throws SyncError, with contentDir untouched, when the vault is
 * missing, has no publishable note, or has one it refuses; any other error leaves contentDir untouched
 * too.
 */
export function sync(vaultDir, contentDir) {
  if (!fs.existsSync(vaultDir)) throw new SyncError(`Vault not found at ${vaultDir}`)

  const allFiles = walk(vaultDir)
  const byBasename = new Map() // basename -> absolute path, for attachment lookup
  for (const f of allFiles) {
    const base = path.basename(f)
    if (!byBasename.has(base)) byBasename.set(base, f)
  }

  const publicPrefix = PUBLIC_FOLDER + path.sep
  const notes = [] // { destRel, text }
  const refused = []
  const attachmentsNeeded = new Set()

  for (const absPath of allFiles) {
    if (path.extname(absPath) !== ".md") continue
    const relPath = path.relative(vaultDir, absPath)

    const underPublic = relPath === PUBLIC_FOLDER || relPath.startsWith(publicPrefix)

    const raw = fs.readFileSync(absPath, "utf8")
    let frontmatter = {}
    let unreadable = false
    try {
      ;({ data: frontmatter } = matter(raw))
    } catch {
      // Malformed frontmatter: still eligible via the folder rule, but it can't be checked for a
      // password, so a note under Public/ is refused below.
      unreadable = true
    }
    const optedIn = frontmatter?.publish === true

    if (!underPublic && !optedIn) continue

    if (unreadable) {
      refused.push(
        `${relPath}: its frontmatter can't be read, so it can't be checked for a password`,
      )
      continue
    }
    if (frontmatter && Object.hasOwn(frontmatter, PASSWORD_FIELD)) {
      refused.push(`${relPath}: its frontmatter has a ${PASSWORD_FIELD}`)
      continue
    }

    const destRel = underPublic
      ? relPath.slice(publicPrefix.length) || path.basename(relPath)
      : relPath
    const text = stripComments(raw)
    notes.push({ destRel, text })

    // Collect embed/link targets: ![[file]], [[file]], ![alt](file). A commented-out one was stripped.
    const wikiMatches = text.matchAll(/!?\[\[([^\]|#]+)/g)
    for (const m of wikiMatches) attachmentsNeeded.add(m[1].trim())
    const mdLinkMatches = text.matchAll(/!\[[^\]]*\]\(([^)\s]+)\)/g)
    for (const m of mdLinkMatches) attachmentsNeeded.add(decodeRef(m[1].trim()))
  }

  if (refused.length > 0) {
    throw new SyncError(
      `Refused, so content/ is left as it was. content/ is committed to a public repo, where a ` +
        `note's frontmatter is public:\n` +
        refused.map((r) => `  ${r}`).join("\n") +
        `\nTake the ${PASSWORD_FIELD} out, fix the frontmatter, or stop publishing the note.`,
    )
  }
  if (notes.length === 0) {
    throw new SyncError(
      `No notes published from ${vaultDir}, so content/ is left as it was. Add notes under ` +
        `"${PUBLIC_FOLDER}/" in the vault, or set "publish: true" in a note's frontmatter.`,
    )
  }

  const staging = fs.mkdtempSync(path.join(path.dirname(contentDir), STAGING_PREFIX))
  try {
    const next = path.join(staging, "content")
    const place = (relDest) => {
      const dest = path.join(next, relDest)
      fs.mkdirSync(path.dirname(dest), { recursive: true })
      return dest
    }

    for (const { destRel, text } of notes) fs.writeFileSync(place(destRel), text)

    // Copy referenced attachments, preserving their vault-relative path so
    // Quartz's "shortest path" link resolution can still find them by name.
    let attachments = 0
    for (const ref of attachmentsNeeded) {
      const base = path.basename(ref)
      const ext = path.extname(base).toLowerCase()
      if (ext === ".md" || ext === "") continue // note links, not attachments
      if (!ATTACHMENT_EXT.has(ext)) continue
      const absSrc = byBasename.get(base)
      if (!absSrc) continue
      fs.copyFileSync(absSrc, place(path.relative(vaultDir, absSrc)))
      attachments++
    }

    // Swap the new content/ in, putting the old one back if the swap fails.
    const old = path.join(staging, "old")
    const hadContent = fs.existsSync(contentDir)
    if (hadContent) fs.renameSync(contentDir, old)
    try {
      fs.renameSync(next, contentDir)
    } catch (err) {
      if (hadContent) fs.renameSync(old, contentDir)
      throw err
    }
    return { notes: notes.length, attachments }
  } finally {
    fs.rmSync(staging, { recursive: true, force: true })
  }
}

function main() {
  const contentDir = path.join(path.resolve(import.meta.dirname, ".."), "content")
  const vaultDir = path.resolve(
    process.argv[2] || process.env.VAULT_DIR || path.join(os.homedir(), "notes", "main-two"),
  )
  try {
    const { notes, attachments } = sync(vaultDir, contentDir)
    console.log(`Vault:   ${vaultDir}`)
    console.log(`Notes:   ${notes} copied into content/`)
    console.log(`Files:   ${attachments} attachment(s) copied`)
  } catch (err) {
    if (!(err instanceof SyncError)) throw err
    console.error(err.message)
    process.exitCode = 1
  }
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === import.meta.filename) main()
