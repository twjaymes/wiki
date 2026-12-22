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
// it can't tell whether that one holds a password; and it strips `%%comments%%`,
// reading the note with the parser the site's build uses.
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
import YAML from "yaml"
import { unified } from "unified"
import remarkParse from "remark-parse"
import { ObsidianFlavoredMarkdown } from "@quartz-community/obsidian-flavored-markdown"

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

// The parser the site's build reads a note with: Obsidian-flavored Markdown, with the options
// quartz.config.yaml gives it and comments on. Only its parse runs, never its transforms, which need a
// build's context; hence the empty one.
const OFM = "@quartz-community/obsidian-flavored-markdown"
const siteConfig = YAML.parse(
  fs.readFileSync(path.join(import.meta.dirname, "..", "quartz.config.yaml"), "utf8"),
)
const ofmOptions = siteConfig.plugins.find((plugin) => plugin.source === OFM)?.options
const markdown = unified()
  .use(remarkParse)
  .use(ObsidianFlavoredMarkdown({ ...ofmOptions, comments: true }).markdownPlugins({}))

// The nodes Obsidian shows as written, `%%` and all.
const AS_WRITTEN = new Set(["yaml", "code", "inlineCode", "math", "inlineMath"])

/**
 * A note's text with its Obsidian `%%comments%%` taken out, so they don't reach the public repo. The
 * site's parser says what is code, math or frontmatter, which is kept as written, and what is a
 * comment, which goes. Outside what it keeps, every `%%` also opens a comment that the next one closes,
 * or that runs to the end of the note: where that reads more as a comment than the parser does, it
 * goes too, since stripping too much shows on the page, while stripping too little publishes what was
 * hidden.
 */
export function stripComments(text) {
  // The parser counts its offsets past a byte order mark.
  const bom = text.startsWith("\uFEFF") ? "\uFEFF" : ""
  const body = text.slice(bom.length)
  const kept = [] // [start, end) offsets of what is kept as written, in order
  const cuts = [] // [start, end) offsets of what goes
  const visit = (node) => {
    const { start, end } = node.position // a node without one throws: the sync stops, content/ as it was
    if (node.type === "comment") cuts.push([start.offset, end.offset])
    else if (AS_WRITTEN.has(node.type)) kept.push([start.offset, end.offset])
    else node.children?.forEach(visit)
  }
  visit(markdown.parse(body))

  const marks = [] // where each `%%` outside what is kept starts
  for (let i = body.indexOf("%%"); i !== -1; i = body.indexOf("%%", i)) {
    const code = kept.find(([start, end]) => start <= i && i < end)
    if (code) {
      i = code[1]
    } else {
      marks.push(i)
      i += 2
    }
  }
  for (let k = 0; k < marks.length; k += 2) {
    cuts.push([marks[k], k + 1 < marks.length ? marks[k + 1] + 2 : body.length])
  }

  let out = bom
  let at = 0
  for (const [start, end] of cuts.sort((a, b) => a[0] - b[0])) {
    if (start > at) out += body.slice(at, start)
    at = Math.max(at, end)
  }
  return out + body.slice(at)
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
