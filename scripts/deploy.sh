#!/usr/bin/env bash
# Binary authorization, GitHub style: an image is deployed only if GitHub can prove (artifact
# attestation, signed with Sigstore) that it was built by this repository's pipeline from main.
# "Production" here is a container on the runner; in a real setup this step would be kubectl or Argo CD.
#
#   bash scripts/deploy.sh <image reference>
# Needs: GH_TOKEN, GITHUB_REPOSITORY, ADMIN_TOKEN, and a docker login to the image's registry.
set -euo pipefail

IMAGE_REF="${1:?usage: deploy.sh <image reference>}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}"

echo "== 1/3 Verifying the attestation of $IMAGE_REF"
if ! gh attestation verify "oci://$IMAGE_REF" \
  --repo "$GITHUB_REPOSITORY" \
  --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/pipeline.yml" \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners; then
  echo "::error::DEPLOY REFUSED: $IMAGE_REF was not built and attested by pipeline.yml on main of $GITHUB_REPOSITORY"
  exit 1
fi

if [ -z "${ADMIN_TOKEN:-}" ]; then
  echo "::error::ADMIN_TOKEN is empty. Add it under Settings > Secrets and variables > Actions."
  exit 1
fi

echo "== 2/3 Starting the verified image (simulated production)"
docker rm -f production >/dev/null 2>&1 || true
docker run -d --name production -p 8080:3000 -e ADMIN_TOKEN="$ADMIN_TOKEN" "$IMAGE_REF"

echo "== 3/3 Smoke test"
for _ in $(seq 1 30); do
  if curl -fsS http://localhost:8080/health; then
    echo
    echo "DEPLOYED: $IMAGE_REF"
    exit 0
  fi
  sleep 1
done
docker logs production
echo "::error::Smoke test failed: /health did not answer"
exit 1
