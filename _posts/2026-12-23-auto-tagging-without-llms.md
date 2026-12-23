---
layout: post
title: AutoTagging - Operating with 1,000 beacons.
subtitle: Never send an LLM to do a math job.
gh-repo: spellshift/realm
gh-badge: [star, fork, follow]
tags: [tavern, infra]
comments: true
mathjax: true
author: Hulto
---

## Realm scales but humans don't

Operating with over 1,000 beacons is a good problem to have, but still a problem.
How do you task that many beacons in a coherent way? "All Linux" is rarely the scope you want to task at.
How do you review output for that many beacons? I'm terminally online, but even I don't want to scroll that much.

The approach I've found that works best is logical groupings of similar systems. This lets you task one beacon per grouping, all beacons within the same grouping, or review output by grouping.

You might be asking how you build those groupings at scale.
Rarely will you have 1,000 unique systems. There may be workstations, servers in the same cluster, and pods running the same container. We could manually create these groupings, but it's hard to keep up.

To solve this problem we turned to "AI". We could have an LLM review every host, beacon, and task, but that would be slow and expensive and would require re-benchmarking efficacy on every model update. LLMs are neat, but they don't solve every problem. Instead, we turned to more traditional ML solutions like [eyeballer](https://github.com/BishopFox/eyeballer) from BishopFox or my [buckets](https://github.com/hulto/buckets) project, where groupings are created from a structured feature set—whether that's a CNN analyzing an image or vectorizing discrete host attributes.

## Feature Engineering

In Realm, auto-tagging sorts hosts into "services" using each host's **earliest-created** `"Process list"` task. This keeps the snapshot close to its initial state and reduces post-exploitation drift.

From each host snapshot, we extract five feature blocks:

1. **Running processes:** Each running process's full path.
    - Full path is used since /bin/my-app and ~/dev/bin/my-app indicate a strong difference between a production workload and a dev workstation.
    - Before counting, we strip common OS baseline noise using an embedded per-platform list of processes seen on `>=90%` of hosts in historical engagements, plus a pattern filter for pathless Linux kernel threads (`kworker`, `ksoftirqd`, `irq`, etc.).
2. **Beacon principal:** The identity the beacon authenticated as.
3. **Hostname:** Alphanumeric tokens (`[a-zA-Z0-9]+`) extracted from the hostname.
    - Drops generic placeholders like `localhost`, `ubuntu`, or `windows`.
4. **Primary IP octets:** Only the **3rd and 4th octets** of the host's primary IP.
    - Ignores loopback/unset addresses (`127.0.0.1`, `0.0.0.0`).
    - Deliberately excludes the raw full IP. This is designed to pull signal on services using specific IPs like `.53` for DNS servers.
5. **Platform:** The host's OS.
    - Strong signal, since generally Windows and Linux won't be running the same service.

Optionally, external IP can be added in the event that a service's egress route is an important distinguisher, but note that in some environments it may change if NAT IPs rotate.

Rather than flattening everything into a single unweighted one-hot array, Realm vectorizes each block independently and concatenates them:

- Running processes, Beacon principal, and Hostname use a Term Frequency × Inverse Document Frequency vectorizer.
    - Term Frequency measures how many instances of a process are running on a host.
    - Inverse Document Frequency measures how unique a process is across all hosts.
    - Combined, these help show which processes are meaningfully unique to our current host.
    - We cap the processes analyzed this way to the top 400 to prevent hosts with lots of processes from drawing more weight.
- Primary IP octets use unweighted binary presence.
    - This gives all hosts with the same 3rd or 4th octet the same weight.
- Platform uses a one-hot vectorizer.

This approach tries to balance finding meaningfully unique features while preventing noisy data from dominating the clustering space.

## Evaluation

To evaluate our solution, we took hand-labeled data from past red vs. blue events (`ists`, `rmccdc`, and `seccdc`) and checked the efficacy of our clustering against known-good labels.

![Auto tagging efficacy](/assets/img/autotagefficacy.png)

With an oracle `k`, KMeans hits **99.6%–100%** grouping accuracy across all three datasets; fully unsupervised auto-`k` achieves **92.7%–98.3%**, where the small gap largely comes from the incorrect auto-`k` (e.g., auto-picking `18` vs. `15` true groups on `ists`, or `24` vs. `23` on `seccdc`). To ensure our Go implementation was efficient, we benchmarked each run against a similar implementation in Python using the [scikit-learn](https://scikit-learn.org/) library.

## Best Practices

- **Collect "Process list" data early and for everything:** Set a scheduled task for new hosts to automatically pull process data from hosts.
- **Wait for a large sample set:** Today we don't have a robust mechanism to add things to existing groupings, so wait until all the data is collected from most hosts, then tag them.
- **Specify k when you know your target count:** Passing an explicit `k` is the single biggest accuracy lever (closing the gap toward `oracle-k`) and lets you choose odd counts or fewer than `4` groups outside the `4..40` even-step grid search.
- **Pair service clustering with subnet grouping and review tags:** Use subnet auto-tagging for network boundaries and process clustering for host roles. Since each clustering run creates fresh `KindService` tags with generated names and leaves existing tags intact, review and rename the resulting clusters—or remove them and re-run if you want a new random restart.

