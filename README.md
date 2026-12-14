# Blog API: Break & Catch starter

Starter repository for the Session 12 out-of-class activity of COMP6992031 Software Development
Operations in Cloud Environment (Securing and Testing CI/CD Pipeline).

The app is a tiny Blog API. The pipeline around it uses GitHub Actions
with official `actions/*` actions, GitHub Container Registry (ghcr.io), GitHub Secrets, the GitHub
Advisory Database (through `npm audit`) and GitHub artifact attestations. The non-root runtime uses
a Docker Hardened Image, and Docker Scout checks the release image for HIGH and CRITICAL CVEs.

## What is inside

| Path | What it does |
|---|---|
| `src/` | The Blog API: `GET /health`, `GET /posts`, `GET /posts/:id`, `POST /posts` (needs the admin token) |
| `test/app.test.js` | Unit tests (Node.js built-in test runner, no packages needed) |
| `scripts/integration-test.sh` | Integration test: calls the running container over HTTP |
| `security/scan-secrets.sh` | Secret scanner (git + grep): fails on passwords, tokens and keys in the code |
| `security/check-image.sh` | Image check: unpinned base image, running as root, end-of-life OS or Node.js |
| `security/eol-data.txt` | End-of-life dates used by the image check |
| `scripts/deploy.sh` | Binary authorization: deploys an image only if its attestation verifies |
| `.github/workflows/pipeline.yml` | The pipeline (see below) |
| `.github/workflows/manual-deploy.yml` | Deploy any image by hand, to prove unattested images are refused |
| `.github/CODEOWNERS` | Who must review changes to the pipeline and the security scripts |

## The pipeline

```
pull request to main                     push to main
--------------------                     ------------
secret-scan ─┐                           same gates, then:
unit-test ───┼─> build-scan-test         build-scan-test ─> publish-image
dependency- ─┘   (build, image policy,                    (Scout, GHCR push, attestation)
  audit           HTTP integration)                       ─> deploy-production
                                                            (verify digest, run, smoke test)
```

On `main`, `publish-image` checks the transferred image ID and runs Docker Scout before it pushes
and attests the tested image.

| Job | Question it answers (Session 12) |
|---|---|
| `secret-scan` | Is a secret stored in the code? On pull requests it also scans every commit, so "added then deleted" is caught |
| `unit-test` | Does the code still behave? |
| `dependency-audit` | Does a dependency have a HIGH or CRITICAL advisory? |
| `build-scan-test` | Is the image built on a supported, pinned base, not running as root, and does it work end to end? |
| `publish-image` | Does the tested image pass Scout, and can GitHub attest the digest published to GHCR? |
| `deploy-production` | Is this exactly the image our pipeline built and tested? If not, refuse to deploy |

Pull requests from forks run the gates with a read-only token and **no secrets**, and they never
push, attest or deploy. That is why the integration test makes its own throwaway token.

## Setup (do this once, as a group)

1. **Create your repository.** Click **Use this template → Create a new repository**. Owner: the Group
   Coordinator's account. Visibility: **Public** (artifact attestations are free only for public
   repositories). Add your group members under **Settings → Collaborators**.
2. **Configure secrets.** Restrict both `production` and `release-scan` to protected `main`.
   Set `ADMIN_TOKEN` in `production` and set `DOCKER_USERNAME` and `DOCKER_TOKEN` in `release-scan`
   for Scout. Remove any repository-level copies. Keep secrets out of source code and logs.
3. **Run the pipeline.** Open a pull request to `main` and check the required jobs. After merging,
   review the CVE report and confirm that `deploy-production` prints `DEPLOYED`.
4. **Verify binary authorization.** Run **Actions → Manual deploy** from `main`. The workflow
   accepts a repository GHCR tag or SHA-256 digest and verifies provenance from this repository's
   `pipeline.yml` on `main`. It starts the container by the verified digest. An unrelated image
   such as `nginx:latest` must be refused.
5. **Protect `main` before Phase 2.** **Settings → Rules → Rulesets → New branch ruleset**:
   - Enforcement status: **Active**; Target branches: **Include default branch**;
   - **Require a pull request before merging**;
   - **Require status checks to pass**, add `secret-scan`, `unit-test`, `dependency-audit`, `build-scan-test`;
   - **Block force pushes** and **Restrict deletions**;
   - optional: fill in `.github/CODEOWNERS` and tick **Require review from Code Owners**.

   From now on, your own changes also go through pull requests.
6. **Fork pull requests.** Open the PR from your fork against this repository’s `main` branch.
   Use the PR’s **Checks** tab to see results. If GitHub requests approval, a maintainer reviews
   the PR and selects **Approve and run workflows**. Save the workflow run link with your evidence
   and close exercise PRs without merging.

## Run it on your laptop

Use Node.js 26.15.0 (`nvm use` with `.nvmrc`), Docker with Scout, and Bash (Git Bash or WSL on
Windows). Production is simulated by a temporary container on the Actions runner.

```bash
npm ci
npm test                                         # unit tests
bash security/scan-secrets.sh                     # the scanner reads files git tracks
npm audit --audit-level=high
docker build -t blog-api:local .
bash security/check-image.sh blog-api:local Dockerfile
docker scout cves --only-severity critical,high --exit-code local://blog-api:local
TEST_TOKEN="$(openssl rand -hex 16)"
ADMIN_TOKEN="$TEST_TOKEN" docker run -d --name blog-api -p 3000:3000 -e ADMIN_TOKEN blog-api:local
bash scripts/integration-test.sh http://localhost:3000 "$TEST_TOKEN"
docker rm -f blog-api
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| No workflow runs after a push | Open the **Actions** tab and enable workflows for the repository |
| `denied: permission_denied` when pushing to ghcr.io | **Settings → Actions → General → Workflow permissions**: the job asks for `packages: write`; check the package under your profile's **Packages** is linked to this repository |
| `denied` at the end of `Push image` on the very first run | The step retries by itself; if all attempts fail, press **Re-run failed jobs** |
| Attest step fails about the plan or visibility | The repository must be **public** |
| `ADMIN_TOKEN is empty` in deploy | Add the secret to the `production` environment |
| Fork PR shows "workflow awaiting approval" | A maintainer reviews the PR and approves the run if GitHub requests it. See step 6. |
| `npm ci` complains that the lock file is out of sync | Run `npm install` locally and commit `package-lock.json` |
| Image policy cannot find an end-of-life date | Confirm the OS or Node.js lifecycle and update `security/eol-data.txt` |
