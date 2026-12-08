# Automatic root website sync

The `listechhub/TIP` repository is the source of truth for the public website frontend. On every push to `main`, the `Sync TIP website to root domain` GitHub Actions workflow mirrors the frontend into `listechhub/listechhub.github.io`.

It synchronizes:
- All top-level HTML pages
- `config.js`
- The complete `assets/` directory

It leaves root-repository files outside those frontend paths (for example, its README and repository settings) untouched. If the root frontend already matches TIP, the workflow makes no commit.

## One-time setup

GitHub must be allowed to write to the root website repository.

1. Create a **fine-grained personal access token** in GitHub Settings → Developer settings → Personal access tokens → Fine-grained tokens.
2. Set the resource owner to `listechhub` and restrict repository access to `listechhub.github.io`.
3. Grant **Contents: Read and write** permission. No other repository permissions are required.
4. In the `listechhub/TIP` repository, open Settings → Secrets and variables → Actions → New repository secret.
5. Set the secret name to `ROOT_SITE_TOKEN` and paste the token as its value. Never commit the token or share it in chat.
6. Run the `Sync TIP website to root domain` workflow once from the Actions tab using **Run workflow** to verify the setup.

After the secret is configured, future pushes merged into TIP's `main` branch automatically synchronize the root website. GitHub Pages then publishes the root repository's updated `main` branch. No Cloudflare Worker rebuild is needed for frontend-only synchronization.

If the workflow fails, check its run logs in the TIP repository's Actions tab. A missing or expired token, insufficient Contents permission, or root-branch protection that blocks the token's push must be corrected.
