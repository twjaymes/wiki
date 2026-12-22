// The vault sync's rules on crafted vaults in a scratch folder (wiki#5): what it strips and refuses,
// and that it leaves content/ as it was whenever it stops.
import { describe, test } from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { SyncError, decodeRef, stripComments, sync } from "./sync-vault-content.mjs"

/** A scratch folder with a vault holding `files` (vault path -> text) and a content/ holding old.md. */
function scratch(t, files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "wiki-sync-"))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const vault = path.join(root, "vault")
  const content = path.join(root, "content")
  fs.mkdirSync(vault)
  for (const [rel, text] of Object.entries(files)) {
    const file = path.join(vault, rel)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, text)
  }
  fs.mkdirSync(content)
  fs.writeFileSync(path.join(content, "old.md"), "old")
  return { root, vault, content }
}

const listing = (dir) => fs.readdirSync(dir, { recursive: true }).sort()
const staged = (root) => fs.readdirSync(root).filter((name) => name.startsWith(".content-sync-"))

/** Asserts content/ still holds only old.md, and no staging folder is left. */
function untouched({ root, content }) {
  assert.deepEqual(listing(content), ["old.md"])
  assert.deepEqual(staged(root), [])
}

describe("stripComments", () => {
  test("takes out an inline comment", () => {
    assert.equal(stripComments("a %%hidden%% b\n"), "a  b\n")
  })

  test("takes out a comment across lines", () => {
    assert.equal(stripComments("before\n%%\nsecret\n%%\nafter\n"), "before\n\nafter\n")
  })

  test("a comment never closed hides the rest of the note", () => {
    assert.equal(stripComments("kept\n%% secret\nmore secret\n"), "kept\n")
  })

  test("keeps frontmatter as written", () => {
    const text = "---\ntitle: '%%x%%'\n---\nbody %%c%%\n"
    assert.equal(stripComments(text), "---\ntitle: '%%x%%'\n---\nbody \n")
  })

  test("keeps %% in a fenced code block", () => {
    const code = '```c\nprintf("100%%");\n```\n'
    assert.equal(stripComments(code + "%%c%% after\n"), code + " after\n")
  })

  test("a fence closes only on its own character", () => {
    const code = "~~~\n```\n%%x%%\n~~~\n"
    assert.equal(stripComments(code), code)
  })

  test("keeps %% in inline code", () => {
    assert.equal(stripComments("use `%%` or ``a`%%`` %%c%%\n"), "use `%%` or ``a`%%`` \n")
  })

  test("a lone backtick is text, so a comment after it still goes", () => {
    assert.equal(stripComments("a ` b %%c%%\n"), "a ` b \n")
  })

  test("takes out a comment holding a code block whole", () => {
    assert.equal(stripComments("%%\n```\ncode\n```\n%%\nafter\n"), "\nafter\n")
  })

  test("a comment never closed, opened mid-line, hides the rest of the note", () => {
    assert.equal(stripComments("kept %% secret\n\nmore secret\n"), "kept ")
  })

  test("a line opening and closing ``` is inline code, not a fence", () => {
    const text = "# Tips\n```bash``` blocks get highlighting.\n%%draft: ask Dana%%\nMore text.\n"
    assert.equal(stripComments(text), "# Tips\n```bash``` blocks get highlighting.\n\nMore text.\n")
  })

  test("an escaped backtick opens no code span", () => {
    assert.equal(
      stripComments("Type \\` then %%secret%% and `code`\n"),
      "Type \\` then  and `code`\n",
    )
  })

  test("a code span across a line break is code, and a comment after it still goes", () => {
    assert.equal(stripComments("a `b\nc` %%secret%% `d`\n"), "a `b\nc`  `d`\n")
  })

  test("a backtick inside an autolink opens no code span", () => {
    assert.equal(stripComments("<http://x`y> %%secret%% `z`\n"), "<http://x`y>  `z`\n")
  })

  test("keeps %% in code inside a list and in math", () => {
    const text = "- item\n  ```\n  %%x%%\n  ```\n\n$%%$ and `%%`\n"
    assert.equal(stripComments(text), text)
  })

  test("a byte order mark doesn't shift what is taken out", () => {
    assert.equal(stripComments("\uFEFFa %%secret%% b\n"), "\uFEFFa  b\n")
  })
})

describe("decodeRef", () => {
  test("decodes percent-encoding", () => {
    assert.equal(decodeRef("my%20pic.png"), "my pic.png")
  })

  test("keeps a bare % as written", () => {
    assert.equal(decodeRef("100%.png"), "100%.png")
  })
})

describe("sync", () => {
  test("replaces content/ with the publishable notes and the attachments they embed", (t) => {
    const s = scratch(t, {
      "Public/index.md": "# Home\n![[pic.png]]\n",
      "Notes/opted-in.md": "---\npublish: true\n---\nhi\n",
      "Notes/private.md": "not published\n",
      "img/pic.png": "png",
      "img/unused.png": "png",
    })
    assert.deepEqual(sync(s.vault, s.content), { notes: 2, attachments: 1 })
    assert.deepEqual(listing(s.content), [
      "Notes",
      path.join("Notes", "opted-in.md"),
      "img",
      path.join("img", "pic.png"),
      "index.md",
    ])
    assert.deepEqual(staged(s.root), [])
  })

  test("strips comments, and an embed inside one copies no attachment", (t) => {
    const s = scratch(t, {
      "Public/a.md": "shown %%hidden ![[secret.png]]%% end\n",
      "secret.png": "x",
    })
    assert.deepEqual(sync(s.vault, s.content), { notes: 1, attachments: 0 })
    assert.equal(fs.readFileSync(path.join(s.content, "a.md"), "utf8"), "shown  end\n")
    assert.deepEqual(listing(s.content), ["a.md"])
  })

  test("strips a comment after inline code that looks like a fence", (t) => {
    const s = scratch(t, {
      "Public/tips.md":
        "# Tips\n```bash``` blocks get highlighting.\n%%draft: ask Dana for the client list%%\nMore text.\n",
    })
    sync(s.vault, s.content)
    const written = fs.readFileSync(path.join(s.content, "tips.md"), "utf8")
    assert.ok(!written.includes("Dana"), written)
  })

  test("an image path with a bare % is copied as written", (t) => {
    const s = scratch(t, {
      "Public/a.md": "![x](100%.png) ![y](my%20pic.png)\n",
      "100%.png": "x",
      "my pic.png": "y",
    })
    assert.deepEqual(sync(s.vault, s.content), { notes: 1, attachments: 2 })
    assert.deepEqual(listing(s.content), ["100%.png", "a.md", "my pic.png"])
  })

  test("no publishable note: refused, content/ left as it was", (t) => {
    const s = scratch(t, { "Notes/private.md": "not published\n" })
    assert.throws(() => sync(s.vault, s.content), SyncError)
    untouched(s)
  })

  test("a note with a password: refused, naming it, content/ left as it was", (t) => {
    const s = scratch(t, {
      "Public/index.md": "hi\n",
      "Public/locked.md": "---\npassword: hunter2\n---\nlocked\n",
      "Notes/also.md": "---\npublish: true\npassword:\n---\nlocked\n",
    })
    assert.throws(
      () => sync(s.vault, s.content),
      (err) =>
        err instanceof SyncError &&
        err.message.includes("locked.md") &&
        err.message.includes("also.md") &&
        !err.message.includes("hunter2"),
    )
    untouched(s)
  })

  test("a note under Public/ whose frontmatter can't be read: refused", (t) => {
    const s = scratch(t, {
      "Public/index.md": "hi\n",
      "Public/bad.md": "---\ntitle: [unclosed\n---\nbody\n",
    })
    assert.throws(() => sync(s.vault, s.content), /bad\.md: its frontmatter can't be read/)
    untouched(s)
  })

  test("a vault that isn't there: refused", (t) => {
    const s = scratch(t, {})
    assert.throws(() => sync(path.join(s.root, "nope"), s.content), SyncError)
    untouched(s)
  })

  test("an error while copying leaves content/ as it was", (t) => {
    if (process.getuid?.() === 0) return t.skip("root reads a file whatever its mode")
    const s = scratch(t, { "Public/a.md": "![[pic.png]]\n", "pic.png": "png" })
    fs.chmodSync(path.join(s.vault, "pic.png"), 0o000)
    assert.throws(() => sync(s.vault, s.content), { code: "EACCES" })
    untouched(s)
  })
})
