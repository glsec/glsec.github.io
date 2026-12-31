---
title: "A leaked GitLab token, a fake cache job, and an hour of mining on shared runners"
description: "In October and November 2026 someone used GitLab tokens leaked in public repositories to plant a crypto-miner job in more than 60 projects. How the chain worked, how it surfaced, and what stops it."
date: 2026-12-31
slug: gitlab-ci-miner-leaked-tokens
summary: "Tokens leaked in code comments and committed AI chat logs were used to push a disguised mining job into public GitLab projects. The job looked like CI housekeeping."
---

The commit message was `ci: add cache preflight check`. The job it added was called `cache-preflight`, and in the projects where it ran it mined Monero for about an hour on GitLab's shared runners.

I came across it in November while scanning public `.gitlab-ci.yml` files. It turned out to be one of more than 60 projects that got the same commit between late October and early November 2026. None of the owners had written it.

## How it got in

In the first two projects I traced back, the token had been public for weeks or months. In one, a project access token sat in a code comment. In another, the token was inside AI coding-assistant session logs that had been committed along with the code (a `chats/` folder of JSONL transcripts and a `logs.json`). Across the other projects, several token names point the same way: they are named after the AI coding tools they were created for.

Whoever collected those tokens pushed the commit with them. The author is the token's own identity: a project access token bot in some projects, and in the others the owner's own account, most likely through a personal access token. Nothing in the history looks like an outsider, because as far as GitLab is concerned it wasn't one.

The commits came in bursts. Two projects got theirs one minute apart, and about sixty within half a day. It looks automated.

## What the job did

The job was easy to misread at a glance:

- It was named like a cache step and set to `when: manual`, so it showed up as a play button in the pipeline and did nothing on its own.
- It downloaded an archive from a pre-signed cloud storage URL with an expiry ten years out.
- It cut a base64 section out of that archive, unpacked it, and copied the binary to `/tmp/sysmon-cache`, a name that passes for a monitoring helper in a process list.
- It wrote the miner's configuration from a base64 string in the YAML: XMRig, Monero, a pool over TLS on port 8443.
- It ran the miner for 3,400 seconds, just under the one-hour job timeout, sent all output to `/dev/null`, and exited 0.

To anyone skimming the pipeline afterwards, it was a passing job with an empty log.

## Where it actually ran

In most projects the job never started. It was manual, and nobody pressed play. In some projects the appended job referenced a stage the file did not define, which made the whole configuration invalid, so every pipeline after that failed without running anything.

In one project it did run. Two pipelines on one night in late October each ran the job for about 57 minutes on GitLab.com's shared runners. Their source was `api`: they were not started by a push or by someone in the web UI, but through the API, most likely with the same leaked token. A manual job waits for whoever has enough access to the project to start it, and a working token is that access.

## How it surfaced

A linter flagged one line. The pre-signed URL carries a cloud access key ID in its query string, and [glsec](https://github.com/glsec/glsec) reported that as a hardcoded credential ([GL088](/rules/GL088/)). Reading the file to check that finding showed the rest. glsec did not recognise the miner. It noticed an odd line, and the line was worth reading.

From the first two projects the rest followed: same commit message, same job, same payload, in public projects active around the same hours. I notified each owner through a confidential issue and reported the campaign to GitLab. Afterwards glsec learned to report a literal base64 payload decoded into a file ([GL011](/rules/GL011/)), the step that hid the miner's configuration.

## What stops this

The miner is the least interesting part. Any job could have been planted the same way, and a job that reads CI/CD variables or pushes a release would have done more damage than one that burns compute. One of the leaked tokens had the Owner role, which also allows reading the project's CI/CD variables.

**Keep agent transcripts out of the repository.** Coding assistants write session logs, and those logs contain whatever went through the session, tokens included. Put their folders in `.gitignore`, and run a secret scanner (gitleaks, or GitLab's secret detection) before pushing.

**When a token leaks, revoke it.** Deleting the file is not enough: the token stays in the git history, and anyone who copied it can still use it.

**Give tokens the smallest role and a short life.** A token used by a tool to read code or open merge requests needs neither Owner nor Maintainer. With the default branch protected so that only Maintainers can push, a Developer token cannot rewrite `.gitlab-ci.yml` there.

**Look at how your pipelines start.** The pipeline list shows each pipeline's source. A pipeline from `api` in a project where nothing calls the API is worth a look, and so is any commit to `.gitlab-ci.yml` you did not write.

To check your own projects for this campaign: a job named `cache-preflight`, the commit message `ci: add cache preflight check` (a variant used `ci: refresh preflight config`), or `/tmp/sysmon-cache` in the CI file.

Disclosure: I maintain glsec.
