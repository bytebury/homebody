# Homebody Builds

Homebody's **Homebody Builds** plugin (`homebody-builds`) offloads heavy Docker image builds away from small home servers (like Raspberry Pis or $4 VPSes) onto a remote BuildKit/builder worker or serverless GitHub Actions runner, then pulls the finished image for a zero-downtime blue/green deploy.

## Why Use It

Compiling Rust, Next.js, or large Dockerfiles directly on a low-RAM board can saturate CPU and swap. With Homebody Builds attached:

1. Homebody packages your source context and dispatches the build to your configured builder backend under **Node & Security**.
2. Build logs stream back into the service inspector in real time.
3. Once the image finishes building, Homebody pulls the compiled image and performs a zero-downtime swap on your home server.

## Quickstart

1. Configure your remote builder backend (GitHub Actions runner or a paired `homebody builder-worker` machine) under **Node & Security**.
2. On your project canvas, click **+ Add Service** -> **Plugin Hub** -> **Homebody Builds**.
3. Attach any Git-backed services you want to build remotely. Future deploys automatically use the offloaded builder.

## Concurrent Builds & Multi-Machine Round-Robin

Each paired Build Machine defaults to **2 concurrent builds** and can be tuned from 1 to 16 directly on **Node & Security** (live without restarting the worker) or at startup via `HOMEBODY_BUILD_CONCURRENCY`. When multiple Build Machines are online, Homebody distributes incoming builds across them in round-robin order while skipping any machine that is currently at its concurrency limit, and fails over automatically if a machine goes offline.
