#!/usr/bin/env bash
# Runs the spelling check, cargo-shear and the steps of CI's Rust, Core alone and database jobs with the Rust they use,
# .github/rust-version, in Docker, against a Postgres 18, a MySQL 8.4 and a MariaDB 11.8 of their own as CI's services,
# and SQLite. The local toolchain may be another one, and a newer clippy finds what an older one doesn't.
# `scripts/rust-like-ci.sh 1.102.0` tries another version, as before raising .github/rust-version. Run it on a clean
# checkout: `cargo package` refuses uncommitted changes. The Rust comes from rustup on the image rust:1, and the image
# with it is kept: Docker Hub may get the image of a release only days after it.
#
# Downloads and builds are kept in ~/.cache/laravel-rust-oauth-ci/<version>, owned by you; delete the folder to free
# the space. The databases and their network are removed at the end.
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
version=${1:-$(cat "$root/.github/rust-version")}
shear=$(sed -n 's/.*tool: cargo-shear@\([0-9.]*\).*/\1/p' "$root/.github/workflows/ci.yml")
image="laravel-rust-oauth-ci:$version"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/laravel-rust-oauth-ci/$version"
run="laravel-rust-oauth-ci-$$"
mkdir -p "$cache/cargo" "$cache/target"

# The quick checks come first. The spelling needs only Git and Perl, so it runs outside the image.
echo "== scripts/check-spelling.sh"
"$root/scripts/check-spelling.sh"

docker build -q -t "$image" - >/dev/null <<EOF
FROM rust:1
RUN rustup toolchain install $version --profile minimal -c rustfmt,clippy && rustup default $version
RUN cargo install cargo-shear --version $shear --locked --root /usr/local
EOF

cleanup() {
    docker rm -fv "$run-postgres" "$run-mysql" "$run-mariadb" >/dev/null 2>&1 || true
    docker network rm "$run" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create "$run" >/dev/null
# Their data stays in memory, which is faster and leaves the disk alone.
docker run -d --name "$run-postgres" --tmpfs /var/lib/postgresql --network "$run" --network-alias postgres \
    -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=laravel postgres:18-alpine >/dev/null
docker run -d --name "$run-mysql" --tmpfs /var/lib/mysql --network "$run" --network-alias mysql \
    -e MYSQL_ROOT_PASSWORD=root -e MYSQL_DATABASE=laravel mysql:8.4 >/dev/null
docker run -d --name "$run-mariadb" --tmpfs /var/lib/mysql --network "$run" --network-alias mariadb \
    -e MARIADB_ROOT_PASSWORD=root -e MARIADB_DATABASE=laravel mariadb:11.8 >/dev/null
until docker exec "$run-postgres" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1; do sleep 1; done
until docker exec "$run-mysql" mysqladmin ping -h 127.0.0.1 -proot >/dev/null 2>&1; do sleep 1; done
until docker exec "$run-mariadb" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; do sleep 1; done

# As yourself, so nothing in the repository or the cache belongs to root.
docker run --rm --network "$run" --user "$(id -u):$(id -g)" \
    -v "$root:/work" -w /work \
    -v "$cache/cargo:/cache/cargo" -v "$cache/target:/cache/target" \
    -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target -e CARGO_BUILD_BUILD_DIR=/cache/target \
    -e HOME=/tmp -e CARGO_TERM_COLOR=always -e CARGO_INCREMENTAL=0 \
    -e DATABASE_URL=postgres://postgres:postgres@postgres:5432/laravel \
    "$image" bash -euo pipefail -c '
        step() { echo "== $*"; "$@"; }
        rustc --version
        step cargo shear --deny-warnings --locked
        step cargo fmt --all --check
        step cargo clippy --all-targets --all-features --locked -- -D warnings
        step cargo test --all-features --locked
        step cargo clippy --all-targets --no-default-features --locked -- -D warnings
        for features in "" ,typescript ,ui; do
            for targets in --lib --all-targets; do
                step cargo clippy "$targets" --no-default-features \
                    --features "laravel-rust/database-postgres$features" --locked -- -D warnings
            done
        done
        step cargo test --no-default-features --locked
        DATABASE_URL=mysql://root:root@mysql:3306/laravel step cargo test --all-features --locked
        DATABASE_URL=mariadb://root:root@mariadb:3306/laravel step cargo test --all-features --locked
        DATABASE_URL="sqlite:///tmp/oauth.sqlite?mode=rwc" step cargo test --all-features --locked
        RUSTDOCFLAGS="-D warnings" step cargo doc --no-deps --all-features --features laravel-rust/database-postgres --locked
        step cargo package --locked --features laravel-rust/database-postgres
        step cargo package --locked --features laravel-rust/database-postgres,ui
    '
