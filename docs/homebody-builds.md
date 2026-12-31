# Homebody Builds

**Homebody Builds** is built directly into every Git-backed service so heavy Docker image builds offload cleanly away from small home servers (like Raspberry Pis or $4 VPSes) onto a paired Build Machine, remote BuildKit host, or serverless runner, then pull the finished image for a zero-downtime blue/green deploy.

## Why Use It

Compiling Rust, Next.js, or large Dockerfiles directly on a low-RAM board can saturate CPU and swap. With Homebody Builds enabled:

1. Homebody packages your source context and dispatches the build to your configured builder backend under **Settings -> Builders** or **Node & Security**.
2. Build logs stream back into the service inspector in real time.
3. Once the image finishes building, Homebody pulls the compiled image and performs a zero-downtime swap.

## Quickstart

1. Pair your own Build Machine under **Settings -> Builders** (or configure a remote builder backend under **Node & Security** on self-hosted servers).
2. On **Homebody Cloud** or whenever a Build Machine is online, Git deploys offload automatically with zero extra setup.
3. To control per-service build offloading or runner sizes, open any Git service -> **Settings** -> **Homebody Builds**.

## Concurrent Builds & Multi-Machine Round-Robin

Each paired Build Machine defaults to **2 concurrent builds** and can be tuned from 1 to 16 directly on **Node & Security** (live without restarting the worker) or at startup via `HOMEBODY_BUILD_CONCURRENCY`. When multiple Build Machines are online, Homebody distributes incoming builds across them in round-robin order while skipping any machine that is currently at its concurrency limit, and fails over automatically if a machine goes offline.
