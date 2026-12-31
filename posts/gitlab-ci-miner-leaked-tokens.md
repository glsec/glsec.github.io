---
title: "How I found a Monero mining campaign in more than 60 GitLab projects"
description: "Between late October and early November 2026, someone added a Monero miner to more than 60 public GitLab projects under the name cache-preflight."
date: 2026-12-31
slug: gitlab-ci-miner-leaked-tokens
summary: "I traced two of the commits to exposed GitLab tokens. One was in a code comment, the other in a coding assistant's session logs."
---

The commit message was `ci: add cache preflight check`. The job it added was called `cache-preflight`, and in the one project where it ran, it mined Monero for about an hour on GitLab's shared runners.

I first saw the job in November while scanning public `.gitlab-ci.yml` files. I eventually found the same job in more than 60 projects. The commits dated from late October to early November 2026.

## How it got in

In the first two projects I traced back, the token had been public for weeks or months. In one, a project access token sat in a code comment. In another, the token was inside AI coding-assistant session logs that had been committed along with the code (a `chats/` folder of JSONL transcripts and a `logs.json`). Several tokens in other projects were named after AI coding tools, but I couldn't verify how those tokens leaked.

In some projects, GitLab listed a project access token bot as the commit author. In others, it listed the project owner, suggesting someone may have used a personal access token.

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

On one night in late October, the job ran twice in one project. Each run lasted about 57 minutes on GitLab.com's shared runners. GitLab listed `api` as the source for both pipelines. Whoever started them may have used the project's leaked token.

## How it surfaced

[glsec](https://github.com/glsec/glsec) flagged the cloud access key ID in the pre-signed URL as a hardcoded credential ([GL088](/rules/GL088/)). I spotted the miner when I opened the file to check the finding.

To link the projects, I compared commit messages, job definitions and payloads. I notified each owner through a confidential issue and reported the campaign to GitLab. I later updated glsec to flag literal base64 payloads decoded into files ([GL011](/rules/GL011/)), the step the job used to write the miner's configuration.

## What stops this

One of the leaked tokens had the Owner role, which also allows reading the project's CI/CD variables. Whoever pushed the miner could just as easily have read those variables, or added a job that publishes a release.

**Keep agent transcripts out of the repository.** Coding assistants write session logs, and those logs contain whatever went through the session, tokens included. Put their folders in `.gitignore`, and run a secret scanner (gitleaks, or GitLab's secret detection) before pushing.

**When a token leaks, revoke it.** Deleting the file is not enough: the token stays in the git history, and anyone who copied it can still use it.

**Limit token permissions and set a short expiry date.** A token used by a tool to read code or open merge requests needs neither Owner nor Maintainer. With the default branch protected so that only Maintainers can push, a Developer token cannot rewrite `.gitlab-ci.yml` there.

**Look at how your pipelines start.** The pipeline list shows each pipeline's source. A pipeline from `api` in a project where nothing calls the API is worth a look, and so is any commit to `.gitlab-ci.yml` you did not write.

To check your own projects for this campaign: a job named `cache-preflight`, the commit message `ci: add cache preflight check` (a variant used `ci: refresh preflight config`), or `/tmp/sysmon-cache` in the CI file.

Disclosure: I maintain glsec.
