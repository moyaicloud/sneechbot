# Publishing a version

The install command downloads the **newest release** from GitHub. So a change reaches people only after you publish a release. GitHub builds the downloads by itself; you only click.

Until the first release exists, the install command stops with `error: 404`.

## Step by step

1. Merge what you want to publish into `main`. On the repository's front page, wait until the last commit shows a green check mark: the tests passed.
2. To the right of the list of files, click **Releases**, then **Draft a new release**.
3. Click **Choose a tag** and type the new version, for example `v1.0.0`. Then click **Create new tag**, and check that **Target** says `main`.
4. Write what's new. **Generate release notes** makes a first version from the merged changes.
5. Click **Publish release**.
6. Wait about two minutes. Under **Actions**, the run called **Release** turns green, and your release then shows these files:
   - `sneechbot-linux-amd64` and `sneechbot-linux-arm64`: the program;
   - `SHA256SUMS`: their checksums, which the installer compares;
   - `install.sh`: installs exactly this version.
7. Try it on a server:

   ```bash
   curl -fsSL https://github.com/moyaicloud/sneechbot/releases/latest/download/install.sh | sudo sh
   ```

## Version numbers

`v1.2.3` means: `3` goes up when you only fixed something, `2` when something new came, and `1` when people have to change something before they update. Always start with a `v`.

## How often

Whenever there's something new, and **every two or three months even if there isn't**. sneechbot is written in Go, and parts of Go become part of the program. So Go's security fixes reach your servers only with a new version. GitHub always builds with the newest Go: you just publish the next version, for example `v1.0.1`.

## If something goes wrong

- **The Release run is red:** open it to see why. If GitHub had a hiccup, click **Re-run jobs** → **Re-run all jobs**. The files are added again.
- **The version has a mistake:** fix it and publish a newer version. Until that's done, you can send people the previous one: open **Releases**, click the pencil next to that one, tick **Set as latest release**, and click **Update release**.
- **A version that only some should try:** tick **This is a pre-release** when you publish it. The install command skips it.
- **The files can't be added:** in the repository's **Settings**, under **Releases**, the box **Enable release immutability** must not be ticked. It forbids adding files after publishing.
