#!/usr/bin/env bash
set -euo pipefail
umask 077

: "${IAM_SITE:?Set the IAM hostname}"
deployment=/opt/maggot-iam
repository=https://github.com/Xiangrui2026/maggot-iam.git
promoted_image=ghcr.io/xiangrui2026/maggot-iam:production

exec 9>"$deployment/.promotion.lock"
flock -n 9 || exit 0

docker pull --quiet "$promoted_image" >/dev/null
revision=$(docker image inspect "$promoted_image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')
if [[ ! $revision =~ ^[0-9a-f]{40}$ ]]; then
    echo 'The promoted image does not identify a Git commit.' >&2
    exit 1
fi

current=''
if [[ -f $deployment/current ]]; then
    read -r current < "$deployment/current"
    [[ $current =~ ^[0-9a-f]{40}$ ]]
fi
[[ $revision != "$current" ]] || exit 0

git_dir="$deployment/deploy.git"
if [[ ! -d $git_dir ]]; then
    git init --quiet --bare "$git_dir"
fi
git --git-dir="$git_dir" fetch --quiet --no-tags "$repository" '+refs/heads/main:refs/heads/main'
git --git-dir="$git_dir" merge-base --is-ancestor "$revision" refs/heads/main
if [[ -n $current ]] && ! git --git-dir="$git_dir" merge-base --is-ancestor "$current" "$revision"; then
    printf 'Ignoring %s because it does not descend from the deployed release %s.\n' "$revision" "$current"
    exit 0
fi

source_dir=$(mktemp -d "$deployment/.source.XXXXXX")
trap 'rm -rf -- "$source_dir"' EXIT
git --git-dir="$git_dir" archive "$revision" | tar -x -C "$source_dir"
if [[ -f "$deployment/.native-active" ]] && ! grep -Fq '.native-active' "$source_dir/deploy/install-release.sh"; then
    echo 'Refusing an installer that would restart the retired identity provider.' >&2
    exit 1
fi
printf 'Deploying %s\n' "$revision"
IAM_VERIFY_PUBLIC=1 bash "$source_dir/deploy/install-release.sh" "$revision" "$IAM_SITE"
printf 'Deployed %s\n' "$revision"
