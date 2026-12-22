# wiki

My personal wiki, built with [Quartz](https://quartz.jzhao.xyz) and published to GitHub Pages at <https://twjaymes.github.io/wiki/>.

Content is **not** written here. It's pulled from my Obsidian vault:

- any note under the vault's `Public/` folder, or
- any note anywhere in the vault with `publish: true` in its frontmatter.

## Publishing an update

From this repo:

```sh
npm run vault:sync   # copy the latest publishable notes + attachments from the vault into content/
npx quartz build     # optional: preview the build locally in public/
git add -A
git commit -m "Update content"
git push
```

`content/` is committed to this public repo, so a note's Markdown is public, not only its page. The sync strips Obsidian `%%comments%%`, and refuses a note with a `password` in its frontmatter, or frontmatter it can't read; encrypted pages are off for the same reason. When it refuses a note, or finds none to publish, it exits 1 and leaves `content/` as it was, so stop there rather than commit.

Pushing to `main` triggers the GitHub Actions workflow in `.github/workflows/deploy.yml`, which builds the site and deploys it to GitHub Pages.

To preview locally before pushing:

```sh
npx quartz build --serve
```

## Config

Site settings (title, theme, enabled plugins) live in `quartz.config.yaml`. See `docs/` for the full Quartz reference.
