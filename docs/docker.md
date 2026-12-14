# Production Docker image

`Dockerfile.production` builds directly from source. It builds the Rust extension
and installs the project as a wheel with `uv sync --locked --no-dev --no-editable`.
The runtime includes the external extractors, runs as an unprivileged user, and
does not include the Rust toolchain or C compiler. Python, Rust and uv images are
pinned by digest. Debian packages and downloaded extractor releases still require
network access at build time; retain the resulting image digest for deployment.

```console
docker build --platform linux/arm64 -f Dockerfile.production -t unblob:production-arm64 .
```

For Linux x64, build and load the AMD64 image instead. Docker Desktop on an ARM
Mac uses emulation for this build, which can take longer:

```console
docker buildx build --platform linux/amd64 --load -f Dockerfile.production -t unblob:production-amd64 .
docker image inspect unblob:production-amd64 --format '{{.Os}}/{{.Architecture}}'
```

Export the image for an offline server. These commands use Bash or Zsh and macOS's
checksum utility:

```bash
set -o pipefail
docker save unblob:production-amd64 | gzip > unblob-production-amd64.tar.gz
shasum -a 256 unblob-production-amd64.tar.gz > unblob-production-amd64.tar.gz.sha256
```

Copy both files to the Linux x64 server, then verify and load them:

```console
sha256sum -c unblob-production-amd64.tar.gz.sha256
docker load -i unblob-production-amd64.tar.gz
docker run --rm --platform linux/amd64 unblob:production-amd64 --version
```

The upstream `Dockerfile` is also available. It requires a compatible **Linux**
wheel in `dist/` before `docker build`; a macOS wheel is not compatible. That
Dockerfile installs dependencies using the version ranges in wheel metadata,
whereas the production build uses `uv.lock`.

Check the image before processing inputs:

```console
docker run --rm unblob:production-arm64 --version
docker run --rm unblob:production-arm64 --show-external-dependencies
```

The optional test image uses the same build and locked dependencies. Test tools
and fixtures are excluded from the final runtime image:

```console
docker build --platform linux/arm64 -f Dockerfile.production --target test -t unblob:test-arm64 .
docker run --rm unblob:test-arm64
```

## Extract and package a firmware

The following example mounts the input read-only, disables networking, and limits
the worker to two CPUs and 3 GiB of RAM. Adjust the limits for larger inputs.

```bash
mkdir -p output
docker run --rm --platform linux/arm64 \
  --network none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory 3g --cpus 2 --pids-limit 256 \
  --mount "type=bind,src=$PWD/firmwares,dst=/data/input,readonly" \
  --mount "type=bind,src=$PWD/output,dst=/data/output" \
  unblob:production-arm64 \
  --zip -p 2 --report /data/output/report.json \
  /data/input/firmware.bin
```

On Linux, the output directory must be writable by container UID 1000. You can
instead pass `--user "$(id -u):$(id -g)"` after making the output directory writable
by that user.

The outputs are:

- `firmware.bin_extract/`: the extraction tree.
- `firmware.bin_extract.zip`: a ZIP containing that tree, including its top directory.
- `report.json`: extraction findings, including warnings and errors.
- `unblob.log`: diagnostic logs.

ZIP output is optional; the default CLI behavior remains directory output. The
archive streams file data with ZIP64 support, retains empty directories, Unix mode
bits and symlink targets, and never follows symbolic links. Special files have
mode metadata and an empty payload; device numbers, ownership and hardlink identity
are not preserved. Some ZIP readers do not restore Unix symlinks or mode bits.

The directory is retained. Existing archives require `--force`; writing failures
leave existing archives intact and remove the temporary ZIP. Archive creation
does not turn a partial extraction into a successful one. Unblob's existing exit
status treats extraction warnings as exit code zero, so services must also inspect
`report.json` when complete extraction is required. For concurrent jobs, use a
separate output directory per input.

## Reuse a running container

A workflow can mount input and output directories once, keep the container
running, and invoke the CLI with `docker exec` for each job. The CLI does not
watch the input directory or expose an HTTP API. Start the AMD64 worker from the
directory containing your `firmwares/` input directory:

```bash
mkdir -p firmwares output-worker
docker run -d --name unblob-worker --platform linux/amd64 \
  --restart unless-stopped --init \
  --network none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory 3g --cpus 2 --pids-limit 256 \
  --mount "type=bind,src=$PWD/firmwares,dst=/data/input,readonly" \
  --mount "type=bind,src=$PWD/output-worker,dst=/data/output" \
  --entrypoint /usr/bin/sleep unblob:production-amd64 infinity
```

After writing `firmwares/task-001.bin`, invoke the job synchronously:

```console
docker exec unblob-worker unblob --zip -n 0 -p 2 \
  -e /data/output/task-001 \
  --report /data/output/task-001.json \
  --log /data/output/task-001.log \
  /data/input/task-001.bin
```

The archive appears at
`output-worker/task-001/task-001.bin_extract.zip`. Use a unique task ID for each
output directory, report and log. Finish writing the input before starting the
job; writing to a temporary name and then renaming it avoids processing an
incomplete upload. `docker exec` waits for completion and returns the CLI's exit
code; do not use its detached mode when the workflow needs the result. Inspect
the JSON findings as well. Run jobs sequentially unless the container has enough
resources for their combined worker processes. For ARM64, substitute
`linux/arm64` and `unblob:production-arm64` in these commands.
